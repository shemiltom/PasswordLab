from pathlib import Path
from urllib.parse import urlparse

from .config import (
    ALGORITHM_REGISTRY,
    BASE_DIR,
    HARD_MAX_OFFLINE_OPS,
    HARD_MAX_ONLINE_ATTEMPTS,
    KALI_ROCKYOU_PATH,
    LAB_BASE_URL,
    MAX_OFFLINE_SECONDS,
    VALID_ENGINES,
    VALID_OFFLINE_MODES,
    VALID_ONLINE_MODES,
)


class SafetyError(ValueError):
    """Raised when a simulation violates localhost scope or ethical guardrails."""


def validate_target(url: str) -> None:
    if not isinstance(url, str) or not url:
        raise SafetyError("Rejected: target URL must be a non-empty string.")
    parsed = urlparse(url)
    if (
        parsed.scheme != "http"
        or parsed.hostname not in {"127.0.0.1", "localhost"}
        or parsed.port != 8000
        or parsed.path not in {"", "/"}
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise SafetyError("Rejected: target must be the localhost lab on port 8000.")
    if parsed.port != urlparse(LAB_BASE_URL).port:
        raise SafetyError("Rejected: unexpected laboratory port.")


def validate_online_limit(limit: int) -> int:
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise SafetyError("Attempt limit must be a positive integer.")
    if limit > HARD_MAX_ONLINE_ATTEMPTS:
        raise SafetyError(f"Attempt limit exceeds hard ceiling ({HARD_MAX_ONLINE_ATTEMPTS}).")
    return limit


def validate_offline_budget(max_ops: int, timeout_s: float) -> tuple[int, float]:
    if isinstance(max_ops, bool) or not isinstance(max_ops, int) or not (1 <= max_ops <= HARD_MAX_OFFLINE_OPS):
        raise SafetyError(f"Offline max ops must be between 1 and {HARD_MAX_OFFLINE_OPS}.")
    if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)) or not (0.2 <= timeout_s <= MAX_OFFLINE_SECONDS):
        raise SafetyError(f"Offline timeout must be between 0.2s and {MAX_OFFLINE_SECONDS}s.")
    return max_ops, float(timeout_s)


def validate_mode(mode: str, online: bool = True) -> str:
    allowed = VALID_ONLINE_MODES if online else VALID_OFFLINE_MODES
    if mode not in allowed:
        raise SafetyError(f"Invalid mode '{mode}'. Allowed: {', '.join(sorted(allowed))}.")
    return mode


def validate_engine(engine: str) -> str:
    if engine not in VALID_ENGINES:
        raise SafetyError(f"Invalid engine '{engine}'. Allowed: {', '.join(sorted(VALID_ENGINES))}.")
    return engine


def validate_algorithm(algorithm: str) -> str:
    if algorithm not in ALGORITHM_REGISTRY:
        raise SafetyError(f"Unsupported algorithm '{algorithm}'.")
    return algorithm


def require_confirmation(confirmed: bool) -> None:
    if confirmed is not True:
        raise SafetyError("Execution not authorised. Re-run with --confirm.")


def validate_workspace_file(path: Path, allow_kali_rockyou: bool = False) -> Path:
    resolved = path.resolve()
    if allow_kali_rockyou and resolved == KALI_ROCKYOU_PATH.resolve():
        return resolved
    base = BASE_DIR.resolve()
    try:
        resolved.relative_to(base)
    except ValueError as exc:
        raise SafetyError(f"Path '{path}' escapes the PasswordLab workspace boundary.") from exc
    return resolved
