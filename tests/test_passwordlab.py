import tempfile
import unittest
from pathlib import Path

from passwordlab.config import HARD_MAX_OFFLINE_OPS, HARD_MAX_ONLINE_ATTEMPTS, LAB_BASE_URL, MAX_OFFLINE_SECONDS
from passwordlab.corpus import compute_digest, demonstrate_salting, export_hash_file, verify_digest
from passwordlab.cracker_runner import build_cli_preview, detect_tools, run_algorithm_race, run_custom_passwords_attack, run_offline_attack
from passwordlab.forensics import audit_nist_800_63b, keyspace_size, parse_cracker_output
from passwordlab.safety import (
    SafetyError,
    require_confirmation,
    validate_algorithm,
    validate_engine,
    validate_mode,
    validate_offline_budget,
    validate_online_limit,
    validate_target,
    validate_workspace_file,
)
from passwordlab.storage import list_offline_benchmarks, list_online_experiments, save_offline_benchmark, save_online_experiment


class TestPasswordLabPro(unittest.TestCase):
    def test_safety_guardrails(self):
        validate_target(LAB_BASE_URL)
        validate_target("http://localhost:8000/")
        for bad in ("http://example.com:8000", "http://127.0.0.1:8080", "https://127.0.0.1:8000", ""):
            with self.assertRaises(SafetyError):
                validate_target(bad)
        self.assertEqual(validate_online_limit(100), 100)
        with self.assertRaises(SafetyError):
            validate_online_limit(HARD_MAX_ONLINE_ATTEMPTS + 1)
        with self.assertRaises(SafetyError):
            validate_offline_budget(HARD_MAX_OFFLINE_OPS + 1, 5.0)
        with self.assertRaises(SafetyError):
            validate_offline_budget(1000, MAX_OFFLINE_SECONDS + 5.0)
        with self.assertRaises(SafetyError):
            require_confirmation(False)
        with self.assertRaises(SafetyError):
            validate_engine("hydra")
        with self.assertRaises(SafetyError):
            validate_algorithm("des_broken")
        with self.assertRaises(SafetyError):
            validate_mode("credential_stuffing")
        with self.assertRaises(SafetyError):
            validate_workspace_file(Path("/etc/shadow"))

    def test_salting_and_digest_verification(self):
        demo = demonstrate_salting("Summer2026!")
        self.assertTrue(demo["unsalted_collision"])
        self.assertFalse(demo["salted_collision"])
        for algo in ("md5_raw", "sha256_raw", "pbkdf2_sha256", "scrypt_memhard"):
            rec = compute_digest("velvet-harbor-compass-84", algo)
            self.assertTrue(verify_digest("velvet-harbor-compass-84", rec))
            self.assertFalse(verify_digest("wrong", rec))

    def test_offline_python_engine_and_race(self):
        res = run_offline_attack("md5_raw", mode="hybrid", engine="python", max_ops=3500, timeout_s=2.0)
        self.assertGreaterEqual(res["cracked_count"], 7)
        self.assertIn("acct_08_seasonal", res["cracked_credentials"])

        race = run_algorithm_race(mode="dictionary", max_ops=1000, per_algo_s=0.6)
        self.assertEqual(len(race["results"]), 4)
        self.assertGreater(race["slowdown_factor"], 10.0)

    def test_forensics_potfile_parser_and_storage(self):
        parsed = parse_cracker_output("user_qwerty:qwerty\nuser_welcome:welcome\n2 password hashes cracked\n")
        self.assertEqual(parsed["count"], 2)
        self.assertEqual(audit_nist_800_63b("qwerty")["decision"], "REJECTED")
        self.assertEqual(audit_nist_800_63b("correct-horse-battery-staple")["decision"], "ACCEPTED")
        self.assertEqual(keyspace_size(6, 3), 216)

        tools = detect_tools()
        self.assertIn("john_installed", tools)
        self.assertIn("hashcat_installed", tools)

        with tempfile.TemporaryDirectory() as tmp:
            p = export_hash_file("md5_raw", output_dir=Path(tmp))
            self.assertTrue(p.exists())
            db = Path(tmp) / "test.db"
            self.assertEqual(len(list_offline_benchmarks(db_path=db)), 2)
            save_offline_benchmark(
                {"engine_used": "John", "mode": "dictionary", "label": "md5", "total_hashes": 12, "cracked_count": 6, "crack_rate_pct": 50.0, "hashes_per_sec": 2500.0, "elapsed_seconds": 1.2, "projected_rockyou_eta": "1.6 hrs"},
                db_path=db,
            )
            self.assertEqual(len(list_offline_benchmarks(db_path=db)), 3)
            save_online_experiment("dictionary", 45, 5, 0, False, 17.8, "completed", "CRITICAL", db_path=db)
            self.assertEqual(len(list_online_experiments(db_path=db)), 1)


    def test_custom_corpus_and_cli_preview(self):
        prev = build_cli_preview("md5crypt", "dictionary", "john", "rockyou")
        self.assertIn("--format=md5crypt", prev["john"])
        self.assertIn("-m 500", prev["hashcat"])
        res = run_custom_passwords_attack(["password123", "Summer2026!", "velvet-harbor-compass-84"], algorithm="md5_raw", mode="hybrid")
        self.assertEqual(res["cracked_count"], 2)


if __name__ == "__main__":
    unittest.main()
