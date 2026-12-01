import argparse
import requests
from .config import DEFENSES_RESET_URL, DEFENSES_URL, DEFAULT_ONLINE_ATTEMPTS, LAB_BASE_URL
from .graph import build_graph


def main():
    parser = argparse.ArgumentParser(description="PasswordLab — LangGraph Online & Offline John/Hashcat CLI Agent")
    parser.add_argument("--workflow", choices=["online", "offline"], default="online")
    parser.add_argument("--mode", choices=["dictionary", "hybrid", "brute_force"], default="dictionary")
    parser.add_argument("--max-attempts", type=int, default=DEFAULT_ONLINE_ATTEMPTS)
    parser.add_argument("--algorithm", default="md5_raw", help="Offline algorithm (md5_raw, sha256_raw, md5crypt, sha512crypt, pbkdf2_sha256, scrypt_memhard)")
    parser.add_argument("--engine", choices=["auto", "john", "hashcat", "python"], default="auto")
    parser.add_argument("--wordlist", choices=["sample", "rockyou"], default="sample")
    parser.add_argument("--defenses", choices=["on", "off"], default=None)
    parser.add_argument("--confirm", action="store_true")
    args = parser.parse_args()

    if args.confirm and args.workflow == "online" and args.defenses is not None:
        requests.post(DEFENSES_RESET_URL, timeout=5)
        enabled = args.defenses == "on"
        requests.post(DEFENSES_URL, json={"rate_limit_enabled": enabled, "progressive_delay_enabled": enabled}, timeout=5)

    res = build_graph().invoke({
        "workflow": args.workflow,
        "mode": args.mode,
        "target": LAB_BASE_URL,
        "max_attempts": args.max_attempts,
        "algorithm": args.algorithm,
        "engine": args.engine,
        "wordlist_choice": args.wordlist,
        "confirmed": args.confirm,
    })
    print("\n=== PasswordLab Agent Report ===")
    print(res.get("report", res.get("error", "No report generated.")))
    if res.get("error"):
        print("Agent message:", res["error"])


if __name__ == "__main__":
    main()
