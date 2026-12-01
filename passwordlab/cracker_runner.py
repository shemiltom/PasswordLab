import itertools
import re
import shutil
import subprocess
import time
import uuid
from pathlib import Path

from .config import (
    ALGORITHM_REGISTRY,
    BRUTE_ALPHABET,
    BRUTE_MAX_LENGTH,
    EXPORTS_DIR,
    KALI_ROCKYOU_PATH,
    ROCKYOU_TOTAL_ENTRIES,
    SAMPLE_WORDLIST,
)
from .corpus import (
    build_hash_corpus,
    compute_digest,
    export_hash_file,
    load_synthetic_accounts,
    verify_digest,
)
from .forensics import correlate_cracking_forensics
from .safety import (
    SafetyError,
    validate_algorithm,
    validate_engine,
    validate_mode,
    validate_offline_budget,
    validate_workspace_file,
)

_VOWEL_LEET = str.maketrans({"a": "@", "e": "3", "o": "0", "i": "1"})
_FULL_LEET = str.maketrans({"a": "@", "e": "3", "o": "0", "s": "$", "i": "1"})


def detect_tools() -> dict:
    """Detect whether John the Ripper, Hashcat, OpenSSL, and Kali rockyou.txt are available."""
    john_path = shutil.which("john")
    hashcat_path = shutil.which("hashcat")
    openssl_path = shutil.which("openssl")
    kali_rockyou = KALI_ROCKYOU_PATH.exists()
    return {
        "john_installed": john_path is not None,
        "john_path": john_path or "",
        "hashcat_installed": hashcat_path is not None,
        "hashcat_path": hashcat_path or "",
        "openssl_installed": openssl_path is not None,
        "kali_rockyou_available": kali_rockyou,
        "kali_rockyou_path": str(KALI_ROCKYOU_PATH) if kali_rockyou else "",
        "sample_wordlist_path": str(SAMPLE_WORDLIST),
    }


def format_eta(seconds: float) -> str:
    if seconds <= 0:
        return "< 1s"
    if seconds < 60:
        return f"{seconds:.1f}s"
    if seconds < 3600:
        return f"{seconds / 60:.1f} mins"
    if seconds < 86400:
        return f"{seconds / 3600:.1f} hrs"
    days = seconds / 86400
    return f"{days:.1f} days" if days < 365 else f"{days / 365:.1f} years"


def _resolve_wordlist(wordlist_choice: str) -> Path:
    if wordlist_choice == "rockyou" and KALI_ROCKYOU_PATH.exists():
        return validate_workspace_file(KALI_ROCKYOU_PATH, allow_kali_rockyou=True)
    return validate_workspace_file(SAMPLE_WORDLIST)


def generate_python_candidates(mode: str, wordlist_path: Path | None = None):
    validate_mode(mode, online=False)
    if mode == "brute_force":
        for length in range(1, BRUTE_MAX_LENGTH + 1):
            for tup in itertools.product(BRUTE_ALPHABET, repeat=length):
                yield "".join(tup)
        return

    src = wordlist_path or SAMPLE_WORDLIST
    base_words: list[str] = []
    with src.open("r", encoding="utf-8", errors="ignore") as h:
        for line in h:
            w = line.strip()
            if w:
                base_words.append(w)

    if mode == "dictionary":
        for w in base_words:
            yield w
        return

    # Hybrid rule-mangling mode
    seen: set[str] = set()
    for w in base_words:
        if w not in seen:
            seen.add(w)
            yield w
    suffixes = ("!", "123", "2026", "2026!")
    for w in base_words[:120]:
        if not any(ch.isalpha() for ch in w):
            continue
        cap = w.capitalize()
        v_leet = cap.translate(_VOWEL_LEET)
        f_leet = cap.translate(_FULL_LEET)
        variants = [cap, v_leet, f_leet]
        for s in suffixes:
            variants.extend([f"{cap}{s}", f"{v_leet}{s}", f"{f_leet}{s}"])
        for v in variants:
            if v not in seen:
                seen.add(v)
                yield v


def run_john_cracker(
    algorithm: str,
    mode: str = "dictionary",
    wordlist_choice: str = "sample",
    timeout_s: float = 15.0,
) -> dict:
    """Invoke real John the Ripper (`john`) safely with shell=False and isolated potfile."""
    john_bin = shutil.which("john")
    if not john_bin:
        raise RuntimeError("John the Ripper (`john`) is not installed or not in PATH.")

    meta = ALGORITHM_REGISTRY[algorithm]
    john_fmt = meta.get("john_format")
    if not john_fmt:
        raise RuntimeError(f"Algorithm '{algorithm}' is not mapped to a John format; use Python engine.")

    hash_file = validate_workspace_file(export_hash_file(algorithm, include_username=True))
    wl_path = _resolve_wordlist(wordlist_choice)
    pot_file = validate_workspace_file(EXPORTS_DIR / f"john_{uuid.uuid4().hex[:8]}.pot")

    cmd = [john_bin, f"--format={john_fmt}", f"--pot={pot_file}"]
    if mode == "dictionary":
        cmd.append(f"--wordlist={wl_path}")
    elif mode == "hybrid":
        cmd.extend([f"--wordlist={wl_path}", "--rules"])
    else:
        cmd.append("--mask=?l?l?l")
    cmd.append(str(hash_file))

    started = time.perf_counter()
    timed_out = False
    raw_log = ""
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s, shell=False)
        raw_log = (proc.stdout or "") + "\n" + (proc.stderr or "")
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        raw_log = ((exc.stdout or b"").decode("utf-8", errors="ignore") if isinstance(exc.stdout, bytes) else (exc.stdout or ""))

    elapsed = max(time.perf_counter() - started, 1e-4)

    # Read cracked credentials with `john --show`
    show_cmd = [john_bin, "--show", f"--format={john_fmt}", f"--pot={pot_file}", str(hash_file)]
    show_proc = subprocess.run(show_cmd, capture_output=True, text=True, timeout=5, shell=False)
    cracked: dict[str, str] = {}
    for line in (show_proc.stdout or "").splitlines():
        if ":" in line and "password hashes cracked" not in line.lower():
            u, pw = line.split(":", 1)
            cracked[u.strip()] = pw.strip()

    # Extract speed if reported (e.g., 2502c/s)
    hps = 0.0
    m_speed = re.search(r"([\d.]+)\s*([KMG]?)c/s", raw_log)
    if m_speed:
        val = float(m_speed.group(1))
        mult = {"": 1.0, "K": 1e3, "M": 1e6, "G": 1e9}[m_speed.group(2)]
        hps = val * mult
    if hps <= 0:
        wl_lines = sum(1 for _ in wl_path.open("rb")) if wl_path.exists() else 150
        hps = min(wl_lines, 50000) / elapsed

    # Clean temporary potfile
    if pot_file.exists():
        pot_file.unlink(missing_ok=True)

    accts = load_synthetic_accounts()
    total = len(accts)
    forensics = correlate_cracking_forensics(accts, cracked)
    return {
        "engine_used": "John the Ripper (Native Binary)",
        "command_executed": " ".join(cmd),
        "algorithm": algorithm,
        "label": meta["label"],
        "mode": mode,
        "total_hashes": total,
        "cracked_count": len(cracked),
        "crack_rate_pct": round(len(cracked) / total * 100, 2) if total else 0.0,
        "cracked_credentials": cracked,
        "hashes_per_sec": round(hps, 1),
        "elapsed_seconds": round(elapsed, 3),
        "projected_rockyou_eta": format_eta(ROCKYOU_TOTAL_ENTRIES / max(hps, 0.01)),
        "stopped_reason": "timeout_cap_reached" if timed_out else "completed",
        "raw_output": (raw_log.strip() + "\n--- john --show ---\n" + (show_proc.stdout or "").strip())[-2000:],
        "forensics": forensics,
    }


def run_hashcat_cracker(
    algorithm: str,
    mode: str = "dictionary",
    wordlist_choice: str = "sample",
    timeout_s: float = 15.0,
) -> dict:
    """Invoke real Hashcat (`hashcat`) safely with shell=False and isolated potfile."""
    hc_bin = shutil.which("hashcat")
    if not hc_bin:
        raise RuntimeError("Hashcat (`hashcat`) is not installed or not in PATH.")

    meta = ALGORITHM_REGISTRY[algorithm]
    hc_mode = meta.get("hashcat_mode")
    if not hc_mode:
        raise RuntimeError(f"Algorithm '{algorithm}' is not mapped to a Hashcat -m mode; use Python engine.")

    hash_file = validate_workspace_file(export_hash_file(algorithm, include_username=False))
    wl_path = _resolve_wordlist(wordlist_choice)
    pot_file = validate_workspace_file(EXPORTS_DIR / f"hc_{uuid.uuid4().hex[:8]}.pot")

    # Map digest -> username for clean forensic correlation
    accts = load_synthetic_accounts()
    corpus = build_hash_corpus(algorithm, accts)
    digest_to_user = {r["formatted"]: r["username"] for r in corpus}
    # Re-write exact corpus so salted digests match hash_file
    hash_file.write_text("\n".join(r["formatted"] for r in corpus) + "\n", encoding="utf-8")

    cmd = [hc_bin, "-m", hc_mode, f"--potfile-path={pot_file}", "--force", "--quiet"]
    if mode in {"dictionary", "hybrid"}:
        cmd.extend(["-a", "0", str(hash_file), str(wl_path)])
    else:
        cmd.extend(["-a", "3", str(hash_file), "?l?l?l"])

    started = time.perf_counter()
    timed_out = False
    raw_log = ""
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s, shell=False)
        raw_log = (proc.stdout or "") + "\n" + (proc.stderr or "")
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        raw_log = ((exc.stdout or b"").decode("utf-8", errors="ignore") if isinstance(exc.stdout, bytes) else (exc.stdout or ""))

    elapsed = max(time.perf_counter() - started, 1e-4)

    show_cmd = [hc_bin, "-m", hc_mode, "--show", f"--potfile-path={pot_file}", str(hash_file)]
    show_proc = subprocess.run(show_cmd, capture_output=True, text=True, timeout=5, shell=False)
    cracked: dict[str, str] = {}
    for line in (show_proc.stdout or "").splitlines():
        if ":" in line:
            h_str, pw = line.rsplit(":", 1)
            uname = digest_to_user.get(h_str.strip(), h_str.strip()[:18])
            cracked[uname] = pw.strip()

    if pot_file.exists():
        pot_file.unlink(missing_ok=True)

    wl_lines = sum(1 for _ in wl_path.open("rb")) if wl_path.exists() else 150
    hps = min(wl_lines, 50000) / elapsed
    total = len(accts)
    forensics = correlate_cracking_forensics(accts, cracked)
    return {
        "engine_used": "Hashcat (Native Binary)",
        "command_executed": " ".join(cmd),
        "algorithm": algorithm,
        "label": meta["label"],
        "mode": mode,
        "total_hashes": total,
        "cracked_count": len(cracked),
        "crack_rate_pct": round(len(cracked) / total * 100, 2) if total else 0.0,
        "cracked_credentials": cracked,
        "hashes_per_sec": round(hps, 1),
        "elapsed_seconds": round(elapsed, 3),
        "projected_rockyou_eta": format_eta(ROCKYOU_TOTAL_ENTRIES / max(hps, 0.01)),
        "stopped_reason": "timeout_cap_reached" if timed_out else "completed",
        "raw_output": (raw_log.strip() + "\n--- hashcat --show ---\n" + (show_proc.stdout or "").strip())[-2000:],
        "forensics": forensics,
    }


def run_python_cracker(
    algorithm: str,
    mode: str = "dictionary",
    max_ops: int = 3500,
    timeout_s: float = 2.0,
) -> dict:
    """Cross-platform built-in Python offline cracking engine (fallback when john/hashcat absent)."""
    meta = ALGORITHM_REGISTRY[algorithm]
    if not meta.get("supports_python"):
        # Fall back to md5_raw or pbkdf2_sha256 equivalent note if user picked unix crypt without john/hashcat
        raise RuntimeError(f"Algorithm '{algorithm}' requires native John the Ripper or Hashcat (or select md5_raw, sha256_raw, pbkdf2_sha256, or scrypt_memhard).")

    accts = load_synthetic_accounts()
    corpus = build_hash_corpus(algorithm, accts)
    is_unsalted = not meta["salted"]
    started = time.perf_counter()
    hash_ops = 0
    cracked: dict[str, str] = {}
    stopped_reason = "wordlist_exhausted"

    if is_unsalted:
        digest_map: dict[str, list[str]] = {}
        for rec in corpus:
            digest_map.setdefault(rec["digest_hex"], []).append(rec["username"])
        for cand in generate_python_candidates(mode):
            if hash_ops >= max_ops:
                stopped_reason = "max_ops_reached"
                break
            if (time.perf_counter() - started) >= timeout_s:
                stopped_reason = "timeout_cap_reached"
                break
            d_hex = compute_digest(cand, algorithm)["digest_hex"]
            hash_ops += 1
            if d_hex in digest_map:
                for u in digest_map[d_hex]:
                    cracked[u] = cand
                if len(cracked) == len(corpus):
                    stopped_reason = "all_hashes_cracked"
                    break
    else:
        remaining = list(corpus)
        for cand in generate_python_candidates(mode):
            if not remaining:
                stopped_reason = "all_hashes_cracked"
                break
            next_rem = []
            hit_cap = False
            for rec in remaining:
                if hash_ops >= max_ops:
                    stopped_reason = "max_ops_reached"
                    hit_cap = True
                    next_rem.append(rec)
                    continue
                if (time.perf_counter() - started) >= timeout_s:
                    stopped_reason = "timeout_cap_reached"
                    hit_cap = True
                    next_rem.append(rec)
                    continue
                hash_ops += 1
                if verify_digest(cand, rec):
                    cracked[rec["username"]] = cand
                else:
                    next_rem.append(rec)
            remaining = next_rem
            if hit_cap:
                break

    elapsed = max(time.perf_counter() - started, 1e-6)
    hps = hash_ops / elapsed
    total = len(corpus)
    forensics = correlate_cracking_forensics(accts, cracked)
    return {
        "engine_used": "PasswordLab Python Engine",
        "command_executed": f"python_engine(algorithm={algorithm}, mode={mode}, max_ops={max_ops})",
        "algorithm": algorithm,
        "label": meta["label"],
        "mode": mode,
        "total_hashes": total,
        "cracked_count": len(cracked),
        "crack_rate_pct": round(len(cracked) / total * 100, 2) if total else 0.0,
        "cracked_credentials": cracked,
        "hashes_per_sec": round(hps, 1),
        "elapsed_seconds": round(elapsed, 4),
        "projected_rockyou_eta": format_eta(ROCKYOU_TOTAL_ENTRIES / max(hps, 0.01)),
        "stopped_reason": stopped_reason,
        "raw_output": f"Tested {hash_ops} hash ops in {elapsed:.4f}s ({hps:,.1f} H/s). Cracked {len(cracked)}/{total}.",
        "forensics": forensics,
    }


def run_offline_attack(
    algorithm: str,
    mode: str = "dictionary",
    engine: str = "auto",
    wordlist_choice: str = "sample",
    max_ops: int = 3500,
    timeout_s: float = 10.0,
) -> dict:
    """Unified offline dispatcher supporting native John, Hashcat, or built-in Python engine."""
    validate_algorithm(algorithm)
    validate_mode(mode, online=False)
    validate_engine(engine)
    validate_offline_budget(max_ops, timeout_s)

    tools = detect_tools()
    meta = ALGORITHM_REGISTRY[algorithm]

    if engine == "john":
        return run_john_cracker(algorithm, mode=mode, wordlist_choice=wordlist_choice, timeout_s=timeout_s)
    if engine == "hashcat":
        return run_hashcat_cracker(algorithm, mode=mode, wordlist_choice=wordlist_choice, timeout_s=timeout_s)
    if engine == "python":
        return run_python_cracker(algorithm, mode=mode, max_ops=max_ops, timeout_s=min(timeout_s, 4.0))

    # Auto mode: prefer native John/Hashcat if available & supported, else Python engine
    if tools["john_installed"] and meta.get("john_format"):
        return run_john_cracker(algorithm, mode=mode, wordlist_choice=wordlist_choice, timeout_s=timeout_s)
    if tools["hashcat_installed"] and meta.get("hashcat_mode"):
        return run_hashcat_cracker(algorithm, mode=mode, wordlist_choice=wordlist_choice, timeout_s=timeout_s)
    return run_python_cracker(algorithm, mode=mode, max_ops=max_ops, timeout_s=min(timeout_s, 3.0))


def run_algorithm_race(mode: str = "dictionary", max_ops: int = 3500, per_algo_s: float = 1.5) -> dict:
    """Race Raw MD5, Raw SHA-256, Salted PBKDF2-SHA256, and Memory-Hard scrypt side-by-side."""
    validate_mode(mode, online=False)
    validate_offline_budget(max_ops, per_algo_s)
    results = []
    for algo in ("md5_raw", "sha256_raw", "pbkdf2_sha256", "scrypt_memhard"):
        results.append(run_python_cracker(algo, mode=mode, max_ops=max_ops, timeout_s=per_algo_s))
    fastest = max(r["hashes_per_sec"] for r in results)
    slowest = min(r["hashes_per_sec"] for r in results if r["hashes_per_sec"] > 0)
    return {
        "mode": mode,
        "results": results,
        "slowdown_factor": round(fastest / max(slowest, 0.01), 1),
    }


def build_cli_preview(algorithm: str, mode: str, engine: str, wordlist_choice: str) -> dict:
    """Return exact, copy-ready Kali Linux John the Ripper and Hashcat commands for the CA."""
    meta = ALGORITHM_REGISTRY.get(algorithm, {})
    wl = "/usr/share/wordlists/rockyou.txt" if wordlist_choice == "rockyou" else "data/rockyou_sample.txt"
    j_fmt = meta.get("john_format") or "raw-md5"
    hc_m = meta.get("hashcat_mode") or "0"
    hfile = f"exports/hashes_{algorithm}_john.txt"

    if mode == "dictionary":
        john_cmd = f"john --format={j_fmt} --wordlist={wl} {hfile} && john --show --format={j_fmt} {hfile}"
        hc_cmd = f"hashcat -m {hc_m} -a 0 {hfile} {wl} --force && hashcat -m {hc_m} --show {hfile}"
    elif mode == "hybrid":
        john_cmd = f"john --format={j_fmt} --wordlist={wl} --rules {hfile} && john --show --format={j_fmt} {hfile}"
        hc_cmd = f"hashcat -m {hc_m} -a 0 {hfile} {wl} -r /usr/share/hashcat/rules/best64.rule --force"
    else:
        john_cmd = f"john --format={j_fmt} --mask='?l?l?l' {hfile}"
        hc_cmd = f"hashcat -m {hc_m} -a 3 {hfile} ?l?l?l --force"

    return {"john": john_cmd, "hashcat": hc_cmd, "engine_selected": engine}


def run_custom_passwords_attack(
    custom_passwords: list[str],
    algorithm: str = "md5_raw",
    mode: str = "dictionary",
    max_ops: int = 3500,
    timeout_s: float = 3.0,
) -> dict:
    """Hash a user-supplied list of synthetic passwords and run the bounded Python cracker on them."""
    validate_algorithm(algorithm)
    validate_mode(mode, online=False)
    validate_offline_budget(max_ops, timeout_s)
    meta = ALGORITHM_REGISTRY[algorithm]
    if not meta.get("supports_python"):
        raise SafetyError(
            f"Custom live list cracking uses the cross-platform Python engine; choose md5_raw, sha256_raw, pbkdf2_sha256, or scrypt_memhard."
        )

    cleaned = [p.strip() for p in custom_passwords if p.strip()][:25]
    if not cleaned:
        raise SafetyError("Provide at least one synthetic password to test.")

    custom_accts = [
        {"username": f"custom_{idx:02d}", "password": pw, "department": "Custom Test"}
        for idx, pw in enumerate(cleaned, start=1)
    ]
    corpus = build_hash_corpus(algorithm, custom_accts)
    is_unsalted = not meta["salted"]
    started = time.perf_counter()
    hash_ops = 0
    cracked: dict[str, str] = {}
    stopped_reason = "wordlist_exhausted"

    if is_unsalted:
        digest_map: dict[str, list[str]] = {}
        for rec in corpus:
            digest_map.setdefault(rec["digest_hex"], []).append(rec["username"])
        for cand in generate_python_candidates(mode):
            if hash_ops >= max_ops:
                stopped_reason = "max_ops_reached"
                break
            if (time.perf_counter() - started) >= timeout_s:
                stopped_reason = "timeout_cap_reached"
                break
            d_hex = compute_digest(cand, algorithm)["digest_hex"]
            hash_ops += 1
            if d_hex in digest_map:
                for u in digest_map[d_hex]:
                    cracked[u] = cand
                if len(cracked) == len(corpus):
                    stopped_reason = "all_hashes_cracked"
                    break
    else:
        remaining = list(corpus)
        for cand in generate_python_candidates(mode):
            if not remaining:
                stopped_reason = "all_hashes_cracked"
                break
            next_rem = []
            hit_cap = False
            for rec in remaining:
                if hash_ops >= max_ops:
                    stopped_reason = "max_ops_reached"
                    hit_cap = True
                    next_rem.append(rec)
                    continue
                if (time.perf_counter() - started) >= timeout_s:
                    stopped_reason = "timeout_cap_reached"
                    hit_cap = True
                    next_rem.append(rec)
                    continue
                hash_ops += 1
                if verify_digest(cand, rec):
                    cracked[rec["username"]] = cand
                else:
                    next_rem.append(rec)
            remaining = next_rem
            if hit_cap:
                break

    elapsed = max(time.perf_counter() - started, 1e-6)
    hps = hash_ops / elapsed
    total = len(corpus)
    forensics = correlate_cracking_forensics(custom_accts, cracked)
    return {
        "engine_used": "PasswordLab Python Engine (Custom Corpus)",
        "command_executed": f"custom_corpus_attack(count={total}, algorithm={algorithm}, mode={mode})",
        "algorithm": algorithm,
        "label": meta["label"],
        "mode": mode,
        "total_hashes": total,
        "cracked_count": len(cracked),
        "crack_rate_pct": round(len(cracked) / total * 100, 2) if total else 0.0,
        "cracked_credentials": cracked,
        "hashes_per_sec": round(hps, 1),
        "elapsed_seconds": round(elapsed, 4),
        "projected_rockyou_eta": format_eta(ROCKYOU_TOTAL_ENTRIES / max(hps, 0.01)),
        "stopped_reason": stopped_reason,
        "raw_output": f"Tested {hash_ops} hash ops on {total} custom synthetic credentials in {elapsed:.4f}s.",
        "forensics": forensics,
    }
