from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
EXPORTS_DIR = BASE_DIR / "exports"
DB_PATH = DATA_DIR / "passwordlab.db"
SAMPLE_WORDLIST = DATA_DIR / "rockyou_sample.txt"
ONLINE_WORDLIST = DATA_DIR / "synthetic_dictionary.txt"
ACCOUNTS_FILE = DATA_DIR / "synthetic_accounts.json"
KALI_ROCKYOU_PATH = Path("/usr/share/wordlists/rockyou.txt")

# Fixed localhost-only FastAPI endpoint
BIND_HOST = "127.0.0.1"
BIND_PORT = 8000
LAB_BASE_URL = f"http://{BIND_HOST}:{BIND_PORT}"

HEALTH_URL = f"{LAB_BASE_URL}/health"
ACCOUNTS_URL = f"{LAB_BASE_URL}/lab/accounts"
LOGIN_URL = f"{LAB_BASE_URL}/login"
DEFENSES_URL = f"{LAB_BASE_URL}/lab/defenses"
DEFENSES_RESET_URL = f"{LAB_BASE_URL}/lab/defenses/reset"
AUDIT_LOG_URL = f"{LAB_BASE_URL}/lab/audit-log"
POSTURE_URL = f"{LAB_BASE_URL}/lab/security-posture"
TOOLS_STATUS_URL = f"{LAB_BASE_URL}/api/tools/status"
OFFLINE_RUN_URL = f"{LAB_BASE_URL}/api/offline/run"
OFFLINE_RACE_URL = f"{LAB_BASE_URL}/api/offline/race"
OFFLINE_IMPORT_URL = f"{LAB_BASE_URL}/api/offline/import"
OFFLINE_EXPORT_URL = f"{LAB_BASE_URL}/api/offline/export-hashes"
OFFLINE_CUSTOM_URL = f"{LAB_BASE_URL}/api/offline/custom"
CLI_PREVIEW_URL = f"{LAB_BASE_URL}/api/offline/cli-preview"
SCREEN_URL = f"{LAB_BASE_URL}/api/defense/screen-password"
SALT_DEMO_URL = f"{LAB_BASE_URL}/api/defense/salt-demo"
HISTORY_URL = f"{LAB_BASE_URL}/api/history"

# Hard safety ceilings
HARD_MAX_ONLINE_ATTEMPTS = 200
DEFAULT_ONLINE_ATTEMPTS = 100
MAX_ONLINE_RUN_SECONDS = 20.0
MAX_OFFLINE_SECONDS = 30.0
HARD_MAX_OFFLINE_OPS = 25_000
REQUEST_TIMEOUT_SECONDS = 35.0
BRUTE_ALPHABET = "abc123"
BRUTE_MAX_LENGTH = 3
ROCKYOU_TOTAL_ENTRIES = 14_344_391

VALID_ONLINE_MODES = frozenset({"dictionary", "hybrid", "brute_force"})
VALID_OFFLINE_MODES = frozenset({"dictionary", "hybrid", "brute_force"})
VALID_ENGINES = frozenset({"auto", "john", "hashcat", "python"})

# Exact John the Ripper (--format) and Hashcat (-m) mappings
ALGORITHM_REGISTRY = {
    "md5_raw": {
        "label": "Raw MD5 (Unsalted Legacy)",
        "category": "Fast / Broken",
        "salted": False,
        "memory_hard": False,
        "john_format": "raw-md5",
        "hashcat_mode": "0",
        "supports_python": True,
    },
    "sha256_raw": {
        "label": "Raw SHA-256 (Unsalted Fast)",
        "category": "Fast / Unsuitable",
        "salted": False,
        "memory_hard": False,
        "john_format": "raw-sha256",
        "hashcat_mode": "1400",
        "supports_python": True,
    },
    "md5crypt": {
        "label": "md5crypt ($1$ Unix Salted)",
        "category": "Legacy Salted",
        "salted": True,
        "memory_hard": False,
        "john_format": "md5crypt",
        "hashcat_mode": "500",
        "supports_python": False,
    },
    "sha512crypt": {
        "label": "sha512crypt ($6$ 5,000 Rounds)",
        "category": "Iterated Unix Crypt",
        "salted": True,
        "memory_hard": False,
        "john_format": "sha512crypt",
        "hashcat_mode": "1800",
        "supports_python": False,
    },
    "pbkdf2_sha256": {
        "label": "PBKDF2-HMAC-SHA256 (100k iters, Salted)",
        "category": "Iterated KDF",
        "salted": True,
        "memory_hard": False,
        "iterations": 100_000,
        "john_format": None,
        "hashcat_mode": None,
        "supports_python": True,
    },
    "scrypt_memhard": {
        "label": "scrypt (N=16384, r=8, p=1, Salted)",
        "category": "Memory-Hard KDF",
        "salted": True,
        "memory_hard": True,
        "n": 16384,
        "r": 8,
        "p": 1,
        "john_format": None,
        "hashcat_mode": None,
        "supports_python": True,
    },
}
