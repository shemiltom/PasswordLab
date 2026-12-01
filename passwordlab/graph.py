import itertools
import time
from typing import TypedDict, Literal
import requests
from langgraph.graph import StateGraph, END

from .config import (
    ACCOUNTS_URL, BRUTE_ALPHABET, BRUTE_MAX_LENGTH, DEFENSES_URL,
    DEFAULT_ONLINE_ATTEMPTS, HEALTH_URL, LAB_BASE_URL, LOGIN_URL,
    MAX_ONLINE_RUN_SECONDS, OFFLINE_RUN_URL, ONLINE_WORDLIST,
    REQUEST_TIMEOUT_SECONDS,
)
from .safety import (
    SafetyError, validate_algorithm, validate_engine,
    validate_mode, validate_online_limit, validate_target,
)
from .storage import save_online_experiment

_LEET = str.maketrans({"a": "@", "e": "3", "o": "0", "s": "$", "i": "1"})


class AgentState(TypedDict, total=False):
    workflow: Literal["online", "offline"]
    mode: str
    target: str
    max_attempts: int
    confirmed: bool
    algorithm: str
    engine: str
    wordlist_choice: str
    accounts: list[str]
    defense_enabled: bool
    attempts: int
    successes: int
    blocked_attempts: int
    offline_result: dict
    elapsed: float
    status: str
    error: str
    report: str


def _online_candidates(mode: str):
    if mode == "brute_force":
        for length in range(1, BRUTE_MAX_LENGTH + 1):
            for ch in itertools.product(BRUTE_ALPHABET, repeat=length):
                yield "".join(ch)
        return
    words = [l.strip() for l in ONLINE_WORDLIST.read_text(encoding="utf-8").splitlines() if l.strip()]
    if mode == "dictionary":
        yield from words
        return
    seen = set()
    for w in words:
        if w not in seen:
            seen.add(w)
            yield w
    for w in words:
        for v in (w.capitalize(), w.translate(_LEET), f"{w}123", f"{w}!"):
            if v not in seen:
                seen.add(v)
                yield v


def validate_scope(state: AgentState) -> AgentState:
    try:
        validate_target(state.get("target", LAB_BASE_URL))
        if state.get("confirmed") is not True:
            raise SafetyError("Explicit execution confirmation is required (--confirm).")
        wf = state.get("workflow", "online")
        if wf == "online":
            validate_online_limit(state.get("max_attempts", DEFAULT_ONLINE_ATTEMPTS))
            validate_mode(state.get("mode", ""), online=True)
        else:
            validate_mode(state.get("mode", "dictionary"), online=False)
            validate_algorithm(state.get("algorithm", "md5_raw"))
            validate_engine(state.get("engine", "auto"))

        resp = requests.get(HEALTH_URL, timeout=5)
        resp.raise_for_status()
        hjson = resp.json()
        if hjson.get("environment") != "synthetic-local-lab":
            raise SafetyError("Target service is not synthetic-local-lab.")
        return {**state, "defense_enabled": bool(hjson.get("defenses_active", False)), "status": "validated"}
    except Exception as exc:
        return {**state, "status": "rejected", "error": str(exc)}


def load_targets(state: AgentState) -> AgentState:
    if state.get("status") != "validated":
        return state
    try:
        resp = requests.get(ACCOUNTS_URL, timeout=5)
        resp.raise_for_status()
        return {**state, "accounts": resp.json()["accounts"], "status": "targets_loaded"}
    except Exception as exc:
        return {**state, "status": "rejected", "error": str(exc)}


def plan_simulation(state: AgentState) -> AgentState:
    if state.get("status") != "targets_loaded":
        return state
    return {**state, "status": "planned"}


def execute_simulation(state: AgentState) -> AgentState:
    if state.get("status") != "planned":
        return state

    started = time.monotonic()
    if state.get("workflow") == "offline":
        try:
            resp = requests.post(
                OFFLINE_RUN_URL,
                json={
                    "algorithm": state.get("algorithm", "md5_raw"),
                    "mode": state.get("mode", "dictionary"),
                    "engine": state.get("engine", "auto"),
                    "wordlist_choice": state.get("wordlist_choice", "sample"),
                },
                timeout=REQUEST_TIMEOUT_SECONDS,
            )
            resp.raise_for_status()
            return {**state, "offline_result": resp.json(), "elapsed": time.monotonic() - started, "status": "completed"}
        except Exception as exc:
            return {**state, "elapsed": time.monotonic() - started, "status": "stopped", "error": str(exc)}

    attempts = successes = blocked = 0
    limit = state.get("max_attempts", DEFAULT_ONLINE_ATTEMPTS)
    mode = state["mode"]
    defense_on = bool(state.get("defense_enabled", False))
    try:
        for user in state["accounts"]:
            for cand in _online_candidates(mode):
                if attempts >= limit:
                    break
                if time.monotonic() - started > MAX_ONLINE_RUN_SECONDS:
                    raise SafetyError("Maximum experiment runtime reached.")
                r = requests.post(LOGIN_URL, json={"username": user, "password": cand}, timeout=5)
                attempts += 1
                if r.status_code == 429:
                    blocked += 1
                    defense_on = True
                    break
                r.raise_for_status()
                if r.json().get("authenticated") is True:
                    successes += 1
                    break
            if attempts >= limit:
                break
        elapsed = time.monotonic() - started
        risk = "MITIGATED" if (successes == 0 and blocked > 0) else ("CRITICAL" if successes >= 3 else ("HIGH" if successes >= 1 else "MODERATE"))
        save_online_experiment(mode, attempts, successes, blocked, defense_on, elapsed, "completed", risk)
        return {**state, "attempts": attempts, "successes": successes, "blocked_attempts": blocked, "defense_enabled": defense_on, "elapsed": elapsed, "status": "completed"}
    except Exception as exc:
        elapsed = time.monotonic() - started
        risk = "MITIGATED" if (successes == 0 and blocked > 0) else ("HIGH" if successes >= 1 else "MODERATE")
        save_online_experiment(mode, attempts, successes, blocked, defense_on, elapsed, "stopped", risk)
        return {**state, "attempts": attempts, "successes": successes, "blocked_attempts": blocked, "defense_enabled": defense_on, "elapsed": elapsed, "status": "stopped", "error": str(exc)}


def analyse_results(state: AgentState) -> AgentState:
    if state.get("status") not in {"completed", "stopped"}:
        return state
    if state.get("workflow") == "offline":
        r = state.get("offline_result", {})
        report = (
            f"Workflow: OFFLINE ({r.get('engine_used', 'n/a')}) | Algorithm: {r.get('label', 'n/a')}\n"
            f"Mode: {r.get('mode')} | Cracked: {r.get('cracked_count')}/{r.get('total_hashes')} ({r.get('crack_rate_pct')}%)\n"
            f"Throughput: {r.get('hashes_per_sec', 0):,.1f} H/s | Elapsed: {r.get('elapsed_seconds', 0)}s | RockYou ETA: {r.get('projected_rockyou_eta')}\n"
            f"Command: {r.get('command_executed')}"
        )
        return {**state, "report": report}

    att = state.get("attempts", 0)
    suc = state.get("successes", 0)
    blk = state.get("blocked_attempts", 0)
    rate = (suc / att * 100) if att else 0.0
    report = (
        f"Workflow: ONLINE | Mode: {state.get('mode')} | Status: {state.get('status')}\n"
        f"Blue-Team Defences: {'ENABLED' if state.get('defense_enabled') else 'DISABLED'}\n"
        f"Attempts: {att} | Compromises: {suc} ({rate:.2f}%) | Blocked (HTTP 429): {blk} | Elapsed: {state.get('elapsed', 0):.3f}s\n"
        "Defences: Use Argon2id/scrypt with unique 128-bit salts, >=12-char passphrases, breached-password screening, rate limiting/Fail2ban, and FIDO2 MFA."
    )
    return {**state, "report": report}


def _route_val(s: AgentState):
    return "load_targets" if s.get("status") == "validated" else "analyse_results"


def _route_tgt(s: AgentState):
    return "plan_simulation" if s.get("status") == "targets_loaded" else "analyse_results"


def build_graph():
    g = StateGraph(AgentState)
    g.add_node("validate_scope", validate_scope)
    g.add_node("load_targets", load_targets)
    g.add_node("plan_simulation", plan_simulation)
    g.add_node("execute_simulation", execute_simulation)
    g.add_node("analyse_results", analyse_results)
    g.set_entry_point("validate_scope")
    g.add_conditional_edges("validate_scope", _route_val, {"load_targets": "load_targets", "analyse_results": "analyse_results"})
    g.add_conditional_edges("load_targets", _route_tgt, {"plan_simulation": "plan_simulation", "analyse_results": "analyse_results"})
    g.add_edge("plan_simulation", "execute_simulation")
    g.add_edge("execute_simulation", "analyse_results")
    g.add_edge("analyse_results", END)
    return g.compile()
