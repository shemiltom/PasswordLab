import math
import re
from collections import Counter
from pathlib import Path

from .config import SAMPLE_WORDLIST

KEYBOARD_WALKS = {
    "qwerty", "qwertyuiop", "qwerty123", "asdf", "asdfgh", "zxcvbn",
    "12345", "123456", "1234567", "12345678", "123456789", "1234567890",
    "654321", "987654321", "111111", "000000", "123123",
}
SEASON_YEAR_RE = re.compile(r"^(spring|summer|autumn|fall|winter)\d{2,4}[!@#$%^&*]?$", re.IGNORECASE)
LEET_BASE_RE = re.compile(r"^(p@ssw0rd|p@ssword|passw0rd|welc0me|@dmin)", re.IGNORECASE)


def load_blocklist_ranks(path: Path | None = None) -> dict[str, int]:
    src = path or SAMPLE_WORDLIST
    ranks: dict[str, int] = {}
    if not src.exists():
        return ranks
    with src.open("r", encoding="utf-8", errors="ignore") as h:
        for idx, line in enumerate(h, start=1):
            w = line.strip().lower()
            if w and w not in ranks:
                ranks[w] = idx
    return ranks


def estimate_charset(pw: str) -> int:
    pool = 0
    if any(c.islower() for c in pw): pool += 26
    if any(c.isupper() for c in pw): pool += 26
    if any(c.isdigit() for c in pw): pool += 10
    if any(not c.isalnum() for c in pw): pool += 33
    return pool


def shannon_entropy_bits(pw: str) -> float:
    if not pw:
        return 0.0
    counts = Counter(pw)
    n = len(pw)
    return round(-sum((c / n) * math.log2(c / n) for c in counts.values()) * n, 2)


def keyspace_size(charset: int, length: int) -> int:
    return int(charset ** length) if charset > 0 and length > 0 else 0


def classify_pattern(pw: str, ranks: dict[str, int] | None = None) -> str:
    low = pw.lower()
    rmap = ranks if ranks is not None else load_blocklist_ranks()
    if low in KEYBOARD_WALKS:
        return "Keyboard Walk / Sequential"
    if pw.isdigit():
        return "Numeric-Only"
    if SEASON_YEAR_RE.match(pw):
        return "Predictable Season+Year"
    if LEET_BASE_RE.match(pw):
        return "Predictable Leetspeak"
    if low in rmap:
        if re.search(r"\d+$", low) and any(c.isalpha() for c in low):
            return "Dictionary Word + Digit Suffix"
        return "Breached Dictionary Word"
    if ("-" in pw or " " in pw) and len(pw) >= 16:
        return "Multi-Word Passphrase"
    if len(pw) <= 6:
        return "Critically Short (<=6 chars)"
    if len(pw) >= 14 and estimate_charset(pw) >= 62:
        return "High-Entropy Random String"
    return "Mixed / Complex Alphanumeric"


def audit_nist_800_63b(pw: str, ranks: dict[str, int] | None = None) -> dict:
    rmap = ranks if ranks is not None else load_blocklist_ranks()
    low = pw.lower()
    rank = rmap.get(low)
    pattern = classify_pattern(pw, rmap)
    pool = estimate_charset(pw)
    shannon = shannon_entropy_bits(pw)
    issues = []

    if len(pw) < 8:
        issues.append("FAIL: Below NIST SP 800-63B minimum floor of 8 characters.")
    elif len(pw) < 12:
        issues.append("WARN: Below recommended >=12-character organisational passphrase target.")
    if rank is not None or low in KEYBOARD_WALKS:
        note = f" (rank #{rank} in RockYou sample)" if rank else ""
        issues.append(f"FAIL: Matches breached-password / sequential blocklist{note}.")
    if SEASON_YEAR_RE.match(pw) or LEET_BASE_RE.match(pw):
        issues.append("WARN: Predictable human substitution pattern vulnerable to Hashcat/John rule attacks.")

    compliant = (
        len(pw) >= 12
        and rank is None
        and low not in KEYBOARD_WALKS
        and not SEASON_YEAR_RE.match(pw)
        and not LEET_BASE_RE.match(pw)
    )
    risk = "CRITICAL" if (rank is not None or low in KEYBOARD_WALKS or len(pw) < 8) else (
        "HIGH" if (len(pw) < 12 or SEASON_YEAR_RE.match(pw) or LEET_BASE_RE.match(pw)) else "LOW"
    )
    return {
        "length": len(pw),
        "charset_pool": pool,
        "shannon_bits": shannon,
        "dict_rank": rank,
        "pattern": pattern,
        "risk_tier": risk,
        "nist_compliant": compliant,
        "decision": "ACCEPTED" if compliant else "REJECTED",
        "issues": issues or ["PASS: Meets NIST SP 800-63B length and blocklist screening criteria."],
    }


def correlate_cracking_forensics(accounts: list[dict], cracked_map: dict[str, str]) -> dict:
    ranks = load_blocklist_ranks()
    records = []
    by_pattern: dict[str, dict[str, int]] = {}
    by_length = {
        "<=6 chars": {"total": 0, "cracked": 0},
        "7-11 chars": {"total": 0, "cracked": 0},
        "12-15 chars": {"total": 0, "cracked": 0},
        "16+ chars": {"total": 0, "cracked": 0},
    }

    for acct in accounts:
        user, pw = acct["username"], acct["password"]
        is_cracked = user in cracked_map
        audit = audit_nist_800_63b(pw, ranks)
        bucket = "<=6 chars" if len(pw) <= 6 else ("7-11 chars" if len(pw) <= 11 else ("12-15 chars" if len(pw) <= 15 else "16+ chars"))
        by_length[bucket]["total"] += 1
        if is_cracked:
            by_length[bucket]["cracked"] += 1
        pat = audit["pattern"]
        by_pattern.setdefault(pat, {"total": 0, "cracked": 0})
        by_pattern[pat]["total"] += 1
        if is_cracked:
            by_pattern[pat]["cracked"] += 1
        records.append({
            "username": user,
            "department": acct.get("department", "General"),
            "cracked": is_cracked,
            "length": audit["length"],
            "shannon_bits": audit["shannon_bits"],
            "pattern": pat,
            "risk_tier": audit["risk_tier"],
            "nist_compliant": audit["nist_compliant"],
        })

    total = len(accounts)
    cracked_n = sum(1 for r in records if r["cracked"])
    return {
        "total_accounts": total,
        "cracked_count": cracked_n,
        "crack_rate_pct": round((cracked_n / total * 100) if total else 0.0, 2),
        "by_length": by_length,
        "by_pattern": by_pattern,
        "records": records,
    }


def parse_cracker_output(raw_text: str) -> dict:
    """Parse `john --show` (user:plain) or `hashcat --show` (hash:plain) output."""
    ranks = load_blocklist_ranks()
    entries = []
    seen = set()
    by_pattern: dict[str, int] = {}
    for line in raw_text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or ":" not in s:
            continue
        if "password hashes cracked" in s.lower() or s.lower().startswith("loaded "):
            continue
        ident, plain = s.split(":", 1)
        ident, plain = ident.strip(), plain.strip()
        if not plain or (ident, plain) in seen:
            continue
        seen.add((ident, plain))
        audit = audit_nist_800_63b(plain, ranks)
        by_pattern[audit["pattern"]] = by_pattern.get(audit["pattern"], 0) + 1
        entries.append({
            "identifier": ident[:32],
            "recovered_password": plain,
            "length": audit["length"],
            "shannon_bits": audit["shannon_bits"],
            "pattern": audit["pattern"],
            "risk_tier": audit["risk_tier"],
            "nist_compliant": audit["nist_compliant"],
        })
    return {"count": len(entries), "by_pattern": by_pattern, "entries": entries}
