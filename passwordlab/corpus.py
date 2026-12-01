import hashlib
import hmac
import json
import os
import shutil
import subprocess
from pathlib import Path

from .config import ACCOUNTS_FILE, ALGORITHM_REGISTRY, EXPORTS_DIR


def load_synthetic_accounts(path: Path | None = None) -> list[dict]:
    src = path or ACCOUNTS_FILE
    with src.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def compute_digest(password: str, algorithm: str, salt: bytes | None = None) -> dict:
    if algorithm not in ALGORITHM_REGISTRY:
        raise ValueError(f"Unsupported algorithm: {algorithm}")
    pw_bytes = password.encode("utf-8")

    if algorithm == "md5_raw":
        h = hashlib.md5(pw_bytes).hexdigest()
        return {"algorithm": algorithm, "salt_hex": "", "digest_hex": h, "formatted": h}

    if algorithm == "sha256_raw":
        h = hashlib.sha256(pw_bytes).hexdigest()
        return {"algorithm": algorithm, "salt_hex": "", "digest_hex": h, "formatted": h}

    if algorithm in {"md5crypt", "sha512crypt"}:
        openssl_bin = shutil.which("openssl")
        if not openssl_bin:
            raise RuntimeError(f"OpenSSL binary is required to generate {algorithm} hashes.")
        flag = "-1" if algorithm == "md5crypt" else "-6"
        proc = subprocess.run(
            [openssl_bin, "passwd", flag, "-stdin"],
            input=password + "\n",
            capture_output=True,
            text=True,
            timeout=5,
            check=True,
        )
        formatted = proc.stdout.strip()
        return {"algorithm": algorithm, "salt_hex": "", "digest_hex": formatted, "formatted": formatted}

    salt_bytes = salt if salt is not None else os.urandom(16)
    salt_hex = salt_bytes.hex()

    if algorithm == "pbkdf2_sha256":
        iters = ALGORITHM_REGISTRY[algorithm]["iterations"]
        dk = hashlib.pbkdf2_hmac("sha256", pw_bytes, salt_bytes, iters).hex()
        return {
            "algorithm": algorithm,
            "salt_hex": salt_hex,
            "digest_hex": dk,
            "formatted": f"pbkdf2:sha256:{iters}${salt_hex}${dk}",
        }

    cfg = ALGORITHM_REGISTRY[algorithm]
    if hasattr(hashlib, "scrypt"):
        dk = hashlib.scrypt(pw_bytes, salt=salt_bytes, n=cfg["n"], r=cfg["r"], p=cfg["p"], dklen=32).hex()
        return {
            "algorithm": algorithm,
            "salt_hex": salt_hex,
            "digest_hex": dk,
            "formatted": f"scrypt:{cfg['n']}:{cfg['r']}:{cfg['p']}${salt_hex}${dk}",
        }
    dk = hashlib.pbkdf2_hmac("sha256", pw_bytes, salt_bytes, 300_000).hex()
    return {
        "algorithm": algorithm,
        "salt_hex": salt_hex,
        "digest_hex": dk,
        "formatted": f"pbkdf2-fallback:300000${salt_hex}${dk}",
    }


def verify_digest(candidate: str, record: dict) -> bool:
    salt_hex = record.get("salt_hex", "")
    salt_bytes = bytes.fromhex(salt_hex) if salt_hex else None
    computed = compute_digest(candidate, record["algorithm"], salt=salt_bytes)
    return hmac.compare_digest(computed["digest_hex"], record["digest_hex"])


def build_hash_corpus(algorithm: str, accounts: list[dict] | None = None) -> list[dict]:
    accts = accounts if accounts is not None else load_synthetic_accounts()
    out = []
    for a in accts:
        d = compute_digest(a["password"], algorithm)
        out.append({
            "username": a["username"],
            "department": a.get("department", "General"),
            "algorithm": algorithm,
            "salt_hex": d["salt_hex"],
            "digest_hex": d["digest_hex"],
            "formatted": d["formatted"],
        })
    return out


def export_hash_file(algorithm: str, output_dir: Path | None = None, include_username: bool = True) -> Path:
    """Write a John/Hashcat-compatible synthetic hash file inside the workspace."""
    out_dir = output_dir or EXPORTS_DIR
    out_dir.mkdir(parents=True, exist_ok=True)
    corpus = build_hash_corpus(algorithm)
    suffix = "john" if include_username else "hashcat"
    target = out_dir / f"hashes_{algorithm}_{suffix}.txt"
    if include_username:
        lines = [f"{r['username']}:{r['formatted']}" for r in corpus]
    else:
        lines = [r["formatted"] for r in corpus]
    target.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return target


def export_all_lab_hash_files(output_dir: Path | None = None) -> dict[str, str]:
    exported = {}
    for algo in ("md5_raw", "sha256_raw", "md5crypt", "sha512crypt"):
        try:
            p = export_hash_file(algo, output_dir=output_dir, include_username=True)
            exported[algo] = str(p)
        except RuntimeError:
            # OpenSSL not installed for Unix crypt formats on this host
            pass
    return exported


def demonstrate_salting(sample: str = "Summer2026!") -> dict:
    a_raw = compute_digest(sample, "sha256_raw")["digest_hex"]
    b_raw = compute_digest(sample, "sha256_raw")["digest_hex"]
    a_salt = compute_digest(sample, "pbkdf2_sha256")
    b_salt = compute_digest(sample, "pbkdf2_sha256")
    return {
        "sample": sample,
        "unsalted_user_a": a_raw,
        "unsalted_user_b": b_raw,
        "unsalted_collision": hmac.compare_digest(a_raw, b_raw),
        "salted_user_a": a_salt["formatted"],
        "salted_user_b": b_salt["formatted"],
        "salted_collision": hmac.compare_digest(a_salt["digest_hex"], b_salt["digest_hex"]),
    }
