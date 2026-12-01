import hashlib
import hmac
import os
import time
from collections import deque
from datetime import datetime, timezone

from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from .config import ALGORITHM_REGISTRY
from .corpus import demonstrate_salting, export_all_lab_hash_files
from .cracker_runner import build_cli_preview, detect_tools, run_algorithm_race, run_custom_passwords_attack, run_offline_attack
from .forensics import audit_nist_800_63b, parse_cracker_output
from .safety import SafetyError
from .storage import list_offline_benchmarks, list_online_experiments, save_offline_benchmark

app = FastAPI(
    title="PasswordLab API — FastAPI + John/Hashcat + Blue-Team Lab",
    version="3.0.0",
    description="Localhost-only synthetic authentication target & offline John the Ripper / Hashcat lab.",
)

PBKDF2_ITERATIONS = 120_000


def _pbkdf2(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)


# Online synthetic accounts (unique 128-bit salts per user — no static salt flaw!)
_ONLINE_SEED = {
    "student01": "abc1",
    "student02": "sunshine",
    "student03": "c1a",
    "student04": "correct-horse",
    "student05": "123456",
}
_USERS = {
    u: {"salt": (s := os.urandom(16)), "digest": _pbkdf2(pw, s)}
    for u, pw in _ONLINE_SEED.items()
}
_DUMMY_SALT = os.urandom(16)

_DEFENSE_STATE = {
    "rate_limit_enabled": False,
    "progressive_delay_enabled": False,
    "max_failures_per_account": 3,
    "lockout_seconds": 30,
    "delay_step_seconds": 0.25,
    "max_delay_seconds": 1.25,
}
_FAILED_COUNTS: dict[str, int] = {}
_LOCKED_UNTIL: dict[str, float] = {}
_AUDIT_LOG: deque[dict] = deque(maxlen=250)


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=32, pattern=r"^[a-zA-Z0-9_]+$")
    password: str = Field(min_length=1, max_length=64)


class DefenseUpdate(BaseModel):
    rate_limit_enabled: bool | None = None
    progressive_delay_enabled: bool | None = None
    max_failures_per_account: int | None = Field(default=None, ge=1, le=20)
    lockout_seconds: int | None = Field(default=None, ge=5, le=300)


class OfflineRunRequest(BaseModel):
    algorithm: str = "md5_raw"
    mode: str = "dictionary"
    engine: str = "auto"
    wordlist_choice: str = "sample"
    max_ops: int = Field(default=3500, ge=1, le=25000)
    timeout_s: float = Field(default=10.0, ge=0.5, le=30.0)


class OfflineRaceRequest(BaseModel):
    mode: str = "dictionary"
    max_ops: int = Field(default=3500, ge=1, le=25000)
    per_algo_s: float = Field(default=1.5, ge=0.5, le=5.0)


class ImportRequest(BaseModel):
    tool: str = "John the Ripper"
    algorithm: str = "md5crypt ($1$)"
    raw_text: str = Field(min_length=1, max_length=25000)


class ScreenRequest(BaseModel):
    candidate: str = Field(min_length=1, max_length=128)


class SaltDemoRequest(BaseModel):
    sample: str = Field(default="Summer2026!", min_length=1, max_length=64)


def _log_auth(username: str, outcome: str, latency_ms: float, alert: bool = False) -> None:
    _AUDIT_LOG.appendleft({
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "username": username,
        "outcome": outcome,
        "latency_ms": round(latency_ms, 2),
        "anomaly_alert": alert,
    })


def _lockout_remaining(username: str, now: float) -> float:
    exp = _LOCKED_UNTIL.get(username, 0.0)
    if exp > now:
        return exp - now
    if username in _LOCKED_UNTIL:
        _LOCKED_UNTIL.pop(username, None)
        _FAILED_COUNTS[username] = 0
    return 0.0


# --- Online Auth & Blue-Team Endpoints (PasswordLab Pro) ---
@app.get("/health")
def health():
    return {
        "status": "ok",
        "environment": "synthetic-local-lab",
        "app": "PasswordLab",
        "version": "3.0.0",
        "defenses_active": bool(_DEFENSE_STATE["rate_limit_enabled"] or _DEFENSE_STATE["progressive_delay_enabled"]),
    }


@app.get("/lab/accounts")
def get_accounts():
    return {"accounts": sorted(_USERS.keys())}


@app.get("/lab/security-posture")
def security_posture():
    now = time.monotonic()
    return {
        "kdf": "PBKDF2-HMAC-SHA256",
        "iterations": PBKDF2_ITERATIONS,
        "unique_per_user_salts": len({v["salt"] for v in _USERS.values()}) == len(_USERS),
        "salt_bits": 128,
        "constant_time_compare": True,
        "active_lockouts": sum(1 for u in _USERS if _lockout_remaining(u, now) > 0),
        **_DEFENSE_STATE,
    }


@app.get("/lab/defenses")
def get_defenses():
    now = time.monotonic()
    return {**_DEFENSE_STATE, "active_lockouts": sum(1 for u in _USERS if _lockout_remaining(u, now) > 0)}


@app.post("/lab/defenses")
def update_defenses(payload: DefenseUpdate):
    for key in ("rate_limit_enabled", "progressive_delay_enabled", "max_failures_per_account", "lockout_seconds"):
        val = getattr(payload, key)
        if val is not None:
            _DEFENSE_STATE[key] = val
    return get_defenses()


@app.post("/lab/defenses/reset")
def reset_defenses():
    _FAILED_COUNTS.clear()
    _LOCKED_UNTIL.clear()
    _AUDIT_LOG.clear()
    return {"status": "reset", "active_lockouts": 0}


@app.get("/lab/audit-log")
def get_audit_log(limit: int = 80):
    return {"events": list(_AUDIT_LOG)[:max(1, min(limit, 250))]}


@app.post("/login")
def login(payload: LoginRequest):
    started = time.monotonic()
    username = payload.username

    if _DEFENSE_STATE["rate_limit_enabled"]:
        rem = _lockout_remaining(username, started)
        if rem > 0:
            _log_auth(username, "BLOCKED_429", (time.monotonic() - started) * 1000, alert=True)
            return JSONResponse(
                status_code=429,
                headers={"Retry-After": str(int(rem) + 1)},
                content={"authenticated": False, "blocked": True, "retry_after_seconds": round(rem, 1)},
            )

    rec = _USERS.get(username)
    salt = rec["salt"] if rec else _DUMMY_SALT
    candidate = _pbkdf2(payload.password, salt)
    ok = rec is not None and hmac.compare_digest(rec["digest"], candidate)

    if ok:
        _FAILED_COUNTS[username] = 0
        _log_auth(username, "SUCCESS", (time.monotonic() - started) * 1000, alert=False)
        return {"authenticated": True, "blocked": False}

    fails = _FAILED_COUNTS.get(username, 0) + 1
    _FAILED_COUNTS[username] = fails
    if _DEFENSE_STATE["progressive_delay_enabled"]:
        time.sleep(min(fails * _DEFENSE_STATE["delay_step_seconds"], _DEFENSE_STATE["max_delay_seconds"]))

    alert = fails >= _DEFENSE_STATE["max_failures_per_account"]
    if _DEFENSE_STATE["rate_limit_enabled"] and alert:
        _LOCKED_UNTIL[username] = time.monotonic() + _DEFENSE_STATE["lockout_seconds"]

    _log_auth(username, "FAILED", (time.monotonic() - started) * 1000, alert=alert)
    return {"authenticated": False, "blocked": False}


# --- Offline John the Ripper / Hashcat / Python Orchestration Endpoints ---
@app.get("/api/tools/status")
def tools_status():
    return {"tools": detect_tools(), "algorithms": ALGORITHM_REGISTRY}


@app.post("/api/offline/run")
def api_offline_run(payload: OfflineRunRequest):
    try:
        res = run_offline_attack(
            algorithm=payload.algorithm,
            mode=payload.mode,
            engine=payload.engine,
            wordlist_choice=payload.wordlist_choice,
            max_ops=payload.max_ops,
            timeout_s=payload.timeout_s,
        )
        save_offline_benchmark(res, source="passwordlab_offline_run")
        return res
    except (SafetyError, RuntimeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/offline/race")
def api_offline_race(payload: OfflineRaceRequest):
    try:
        race = run_algorithm_race(mode=payload.mode, max_ops=payload.max_ops, per_algo_s=payload.per_algo_s)
        for r in race["results"]:
            save_offline_benchmark(r, source="passwordlab_race")
        return race
    except (SafetyError, RuntimeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/offline/import")
def api_offline_import(payload: ImportRequest):
    return parse_cracker_output(payload.raw_text)


@app.post("/api/offline/export-hashes")
def api_offline_export():
    return {"exported": export_all_lab_hash_files()}


@app.post("/api/defense/screen-password")
def api_screen_password(payload: ScreenRequest):
    return audit_nist_800_63b(payload.candidate)


@app.post("/api/defense/salt-demo")
def api_salt_demo(payload: SaltDemoRequest):
    return demonstrate_salting(payload.sample)


@app.get("/api/history")
def api_history():
    return {
        "online": list_online_experiments(limit=50),
        "offline": list_offline_benchmarks(limit=50),
    }


class CustomOfflineRequest(BaseModel):
    passwords: list[str] = Field(min_length=1, max_length=25)
    algorithm: str = "md5_raw"
    mode: str = "hybrid"
    max_ops: int = Field(default=3500, ge=1, le=25000)
    timeout_s: float = Field(default=3.0, ge=0.5, le=10.0)


@app.post("/api/offline/custom")
def api_offline_custom(payload: CustomOfflineRequest):
    try:
        res = run_custom_passwords_attack(
            custom_passwords=payload.passwords,
            algorithm=payload.algorithm,
            mode=payload.mode,
            max_ops=payload.max_ops,
            timeout_s=payload.timeout_s,
        )
        save_offline_benchmark(res, source="passwordlab_custom")
        return res
    except (SafetyError, RuntimeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/api/offline/cli-preview")
def api_cli_preview(algorithm: str = "md5_raw", mode: str = "dictionary", engine: str = "auto", wordlist_choice: str = "sample"):
    return build_cli_preview(algorithm, mode, engine, wordlist_choice)
