import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from .config import DB_PATH


def connect(db_path: Path | None = None) -> sqlite3.Connection:
    target = db_path or DB_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(target)
    conn.row_factory = sqlite3.Row
    conn.execute("""
        CREATE TABLE IF NOT EXISTS online_experiments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            mode TEXT NOT NULL,
            attempts INTEGER NOT NULL,
            successes INTEGER NOT NULL,
            blocked_attempts INTEGER NOT NULL DEFAULT 0,
            defense_enabled INTEGER NOT NULL DEFAULT 0,
            elapsed_seconds REAL NOT NULL,
            status TEXT NOT NULL,
            risk_level TEXT NOT NULL DEFAULT 'UNKNOWN'
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS offline_benchmarks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            source TEXT NOT NULL,
            engine TEXT NOT NULL,
            mode TEXT NOT NULL,
            algorithm TEXT NOT NULL,
            total_hashes INTEGER NOT NULL,
            cracked_count INTEGER NOT NULL,
            crack_rate_pct REAL NOT NULL,
            hashes_per_sec REAL NOT NULL,
            elapsed_seconds REAL NOT NULL,
            projected_rockyou_eta TEXT NOT NULL,
            notes TEXT NOT NULL DEFAULT ''
        )
    """)
    conn.commit()
    _seed_kali_baselines(conn)
    return conn


def _seed_kali_baselines(conn: sqlite3.Connection) -> None:
    if conn.execute("SELECT COUNT(*) FROM offline_benchmarks WHERE source = 'kali_rockyou_lab'").fetchone()[0] > 0:
        return
    rows = [
        ("2026-11-28T20:45:00+00:00", "kali_rockyou_lab", "John the Ripper (Kali)", "dictionary (rockyou.txt)", "md5crypt ($1$ Unix Salted)", 11, 6, 54.55, 2502.0, 656.83, "~1.87 hrs (1h 52m)", "Kali Linux 2 OpenMP threads; recovered password123, welcome, qwerty."),
        ("2026-11-28T20:58:00+00:00", "kali_rockyou_lab", "John the Ripper (Kali)", "dictionary (rockyou.txt)", "sha512crypt ($6$ 5,000 Rounds)", 10, 2, 20.0, 49.0, 80.66, "~35 days", "Kali Linux 2 OpenMP threads; ~51x slower than md5crypt; qwerty fell in ~10s."),
    ]
    conn.executemany("""
        INSERT INTO offline_benchmarks(created_at, source, engine, mode, algorithm, total_hashes, cracked_count, crack_rate_pct, hashes_per_sec, elapsed_seconds, projected_rockyou_eta, notes)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, rows)
    conn.commit()


def save_online_experiment(mode: str, attempts: int, successes: int, blocked: int, defense_enabled: bool, elapsed: float, status: str, risk: str, db_path: Path | None = None) -> None:
    with connect(db_path) as conn:
        conn.execute("""
            INSERT INTO online_experiments(created_at, mode, attempts, successes, blocked_attempts, defense_enabled, elapsed_seconds, status, risk_level)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (datetime.now(timezone.utc).isoformat(), mode, int(attempts), int(successes), int(blocked), 1 if defense_enabled else 0, round(elapsed, 4), status, risk))
        conn.commit()


def save_offline_benchmark(res: dict, source: str = "passwordlab_live", db_path: Path | None = None) -> None:
    with connect(db_path) as conn:
        conn.execute("""
            INSERT INTO offline_benchmarks(created_at, source, engine, mode, algorithm, total_hashes, cracked_count, crack_rate_pct, hashes_per_sec, elapsed_seconds, projected_rockyou_eta, notes)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            datetime.now(timezone.utc).isoformat(),
            source,
            res.get("engine_used", "Python"),
            res.get("mode", "dictionary"),
            res.get("label", res.get("algorithm", "")),
            int(res.get("total_hashes", 0)),
            int(res.get("cracked_count", 0)),
            float(res.get("crack_rate_pct", 0.0)),
            float(res.get("hashes_per_sec", 0.0)),
            float(res.get("elapsed_seconds", 0.0)),
            str(res.get("projected_rockyou_eta", "n/a")),
            f"Stopped: {res.get('stopped_reason', 'completed')}",
        ))
        conn.commit()


def list_online_experiments(limit: int = 50, db_path: Path | None = None) -> list[dict]:
    with connect(db_path) as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM online_experiments ORDER BY id DESC LIMIT ?", (int(limit),)).fetchall()]


def list_offline_benchmarks(limit: int = 50, db_path: Path | None = None) -> list[dict]:
    with connect(db_path) as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM offline_benchmarks ORDER BY id DESC LIMIT ?", (int(limit),)).fetchall()]
