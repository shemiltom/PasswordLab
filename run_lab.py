"""One-command launcher for PasswordLab (FastAPI backend + Streamlit Command Center)."""
import subprocess
import sys
import time
import urllib.request


def _wait_for_api(url: str = "http://127.0.0.1:8000/health", timeout: float = 12.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.5) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(0.4)
    return False


def main() -> None:
    py = sys.executable
    print("[PasswordLab] Starting FastAPI backend on http://127.0.0.1:8000 ...")
    api_proc = subprocess.Popen(
        [py, "-m", "uvicorn", "passwordlab.server:app", "--host", "127.0.0.1", "--port", "8000"],
    )
    try:
        if _wait_for_api():
            print("[PasswordLab] FastAPI online (Swagger docs: http://127.0.0.1:8000/docs)")
        else:
            print("[PasswordLab] Warning: FastAPI took longer than expected to respond.")

        print("[PasswordLab] Launching Streamlit Command Center on http://localhost:8501 ...")
        ui_proc = subprocess.Popen(
            [py, "-m", "streamlit", "run", "passwordlab/dashboard.py"],
        )
        ui_proc.wait()
    except KeyboardInterrupt:
        print("\n[PasswordLab] Shutting down cleanly...")
    finally:
        api_proc.terminate()
        try:
            api_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            api_proc.kill()


if __name__ == "__main__":
    main()
