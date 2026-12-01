import math
import sys
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd
import requests
import streamlit as st

_PARENT = Path(__file__).resolve().parent.parent
if str(_PARENT) not in sys.path:
    sys.path.insert(0, str(_PARENT))

from passwordlab.config import (
    ALGORITHM_REGISTRY,
    AUDIT_LOG_URL,
    CLI_PREVIEW_URL,
    DEFENSES_RESET_URL,
    DEFENSES_URL,
    HARD_MAX_ONLINE_ATTEMPTS,
    HEALTH_URL,
    LAB_BASE_URL,
    MAX_OFFLINE_SECONDS,
    MAX_ONLINE_RUN_SECONDS,
    OFFLINE_CUSTOM_URL,
    OFFLINE_EXPORT_URL,
    OFFLINE_IMPORT_URL,
    OFFLINE_RACE_URL,
    OFFLINE_RUN_URL,
    POSTURE_URL,
    REQUEST_TIMEOUT_SECONDS,
    SALT_DEMO_URL,
    SCREEN_URL,
    TOOLS_STATUS_URL,
)
from passwordlab.forensics import keyspace_size
from passwordlab.graph import build_graph
from passwordlab.storage import list_offline_benchmarks, list_online_experiments

st.set_page_config(page_title="PasswordLab — John/Hashcat + Red/Blue Lab", layout="wide")
st.title("PasswordLab — Cryptographic Defence & Attack Simulation Lab")
st.caption(
    "FastAPI + LangGraph + Streamlit • Native John the Ripper & Hashcat Orchestration • "
    "Localhost Synthetic Lab (127.0.0.1:8000)"
)


def _api_get(url: str, params: dict | None = None):
    try:
        r = requests.get(url, params=params, timeout=REQUEST_TIMEOUT_SECONDS)
        return r.json() if r.ok else None
    except requests.RequestException:
        return None


def _api_post(url: str, payload: dict | None = None):
    try:
        r = requests.post(url, json=payload or {}, timeout=REQUEST_TIMEOUT_SECONDS)
        if r.ok:
            return r.json(), None
        try:
            err = r.json().get("detail", r.text)
        except Exception:
            err = r.text
        return None, err
    except requests.RequestException as exc:
        return None, str(exc)


# Sidebar: Live Environment & Engine Detection
health = _api_get(HEALTH_URL)
tools_info = _api_get(TOOLS_STATUS_URL)
tools = (tools_info or {}).get("tools", {})

st.sidebar.header("Lab Environment Status")
if health:
    st.sidebar.success(f"FastAPI Online (`{health.get('environment')}`)")
    st.sidebar.markdown("[Open FastAPI Swagger `/docs`](http://127.0.0.1:8000/docs)")
else:
    st.sidebar.error("FastAPI Offline")
    st.sidebar.code("python run_lab.py")

if tools:
    st.sidebar.divider()
    st.sidebar.subheader("Detected Cracking Engines")
    st.sidebar.write(f"- **John the Ripper:** {'INSTALLED' if tools.get('john_installed') else 'Python fallback ready'}")
    st.sidebar.write(f"- **Hashcat:** {'INSTALLED' if tools.get('hashcat_installed') else 'Python fallback ready'}")
    st.sidebar.write(f"- **OpenSSL (crypt):** {'INSTALLED' if tools.get('openssl_installed') else 'Not in PATH'}")
    st.sidebar.write(f"- **Kali rockyou.txt:** {'FOUND (14.34M)' if tools.get('kali_rockyou_available') else 'Bundled RockYou sample'}")

tabs = st.tabs([
    "1. John & Hashcat Runner",
    "2. 4-Algorithm Speed Race",
    "3. Online Red vs. Blue Lab",
    "4. Forensics & NIST 800-63B",
    "5. History & CA Export",
    "6. Architecture & Safety",
])

# ==============================================================================
# TAB 1: Live John the Ripper & Hashcat Runner + Custom Synthetic List Tester
# ==============================================================================
with tabs[0]:
    st.subheader("Live Offline Hash Cracking — John the Ripper, Hashcat & Built-In Python Engine")
    st.caption(
        "Generates fresh synthetic hashes inside `exports/`, executes the selected engine under strict "
        "`shell=False` and timeout bounds, and correlates every cracked vs. uncracked password."
    )

    c1, c2, c3, c4 = st.columns(4)
    engine_choice = c1.selectbox("Cracking Engine", ["auto", "john", "hashcat", "python"], index=0)
    algo_keys = list(ALGORITHM_REGISTRY.keys())
    algo_choice = c2.selectbox("Hash Algorithm", algo_keys, format_func=lambda k: ALGORITHM_REGISTRY[k]["label"])
    mode_choice = c3.selectbox("Attack Mode", ["dictionary", "hybrid", "brute_force"])
    wl_options = ["sample", "rockyou"] if tools.get("kali_rockyou_available") else ["sample"]
    wl_choice = c4.selectbox("Wordlist", wl_options)

    timeout_s = st.slider("Safety Timeout Ceiling (seconds)", 1.0, float(MAX_OFFLINE_SECONDS), 10.0, 0.5)

    # Dynamic Kali John & Hashcat Command Preview
    preview = _api_get(
        CLI_PREVIEW_URL,
        params={"algorithm": algo_choice, "mode": mode_choice, "engine": engine_choice, "wordlist_choice": wl_choice},
    )
    if preview:
        with st.expander("Equivalent Kali Linux John the Ripper & Hashcat CLI Commands", expanded=False):
            st.markdown("**John the Ripper:**")
            st.code(preview["john"], language="bash")
            st.markdown("**Hashcat:**")
            st.code(preview["hashcat"], language="bash")

    if st.button("Execute Offline Cracking Simulation", type="primary"):
        with st.spinner(f"Running {engine_choice} ({mode_choice}) against {algo_choice}..."):
            data, err = _api_post(
                OFFLINE_RUN_URL,
                {
                    "algorithm": algo_choice,
                    "mode": mode_choice,
                    "engine": engine_choice,
                    "wordlist_choice": wl_choice,
                    "max_ops": 3500,
                    "timeout_s": timeout_s,
                },
            )
        if err:
            st.error(f"Execution failed: {err}")
        elif data:
            st.success(f"Completed using **{data['engine_used']}** (`{data['stopped_reason']}`)")
            m1, m2, m3, m4 = st.columns(4)
            m1.metric("Cracked Hashes", f"{data['cracked_count']} / {data['total_hashes']}")
            m2.metric("Compromise Rate", f"{data['crack_rate_pct']}%")
            m3.metric("Throughput", f"{data['hashes_per_sec']:,.1f} H/s")
            m4.metric("Full RockYou.txt ETA", data["projected_rockyou_eta"])

            st.code(data["command_executed"], language="bash")

            forensics = data.get("forensics", {})
            if forensics.get("records"):
                st.subheader("Forensic Credential Correlation")
                st.dataframe(pd.DataFrame(forensics["records"]), width="stretch")

            with st.expander("Raw Engine Output / `--show` Telemetry"):
                st.code(data.get("raw_output", ""), language="text")

    st.divider()
    with st.expander("Test Your Own Custom Synthetic Password List (Live Demo Extra)"):
        st.caption("Enter synthetic sample passwords (one per line — never real passwords) to hash and test live.")
        custom_text = st.text_area(
            "Custom synthetic passwords",
            value="password123\nSummer2026!\nP@ssw0rd2026\nvelvet-harbor-compass-84",
            height=105,
        )
        cc1, cc2 = st.columns(2)
        c_algo = cc1.selectbox("Algorithm", ["md5_raw", "sha256_raw", "pbkdf2_sha256", "scrypt_memhard"], key="c_algo")
        c_mode = cc2.selectbox("Mode", ["hybrid", "dictionary", "brute_force"], key="c_mode")
        if st.button("Hash & Crack Custom List"):
            pws = [ln.strip() for ln in custom_text.splitlines() if ln.strip()]
            cdata, cerr = _api_post(OFFLINE_CUSTOM_URL, {"passwords": pws, "algorithm": c_algo, "mode": c_mode})
            if cerr:
                st.error(cerr)
            elif cdata:
                st.success(f"Cracked {cdata['cracked_count']}/{cdata['total_hashes']} ({cdata['crack_rate_pct']}%) at {cdata['hashes_per_sec']:,.1f} H/s")
                st.dataframe(pd.DataFrame(cdata["forensics"]["records"]), width="stretch")

# ==============================================================================
# TAB 2: 4-Algorithm Speed Race
# ==============================================================================
with tabs[1]:
    st.subheader("Live 4-Algorithm Speed Race (MD5 vs. SHA-256 vs. PBKDF2-100k vs. scrypt)")
    rc1, rc2 = st.columns(2)
    race_mode = rc1.selectbox("Race Attack Mode", ["dictionary", "hybrid", "brute_force"], key="race_mode")
    race_budget = rc2.slider("Time Budget per Algorithm (seconds)", 0.5, 4.0, 1.5, 0.5)

    if st.button("Launch 4-Algorithm Speed Race", type="primary"):
        with st.spinner("Racing Raw MD5, Raw SHA-256, Salted PBKDF2-SHA256, and Memory-Hard scrypt..."):
            race_data, err = _api_post(
                OFFLINE_RACE_URL,
                {"mode": race_mode, "max_ops": 3500, "per_algo_s": race_budget},
            )
        if err:
            st.error(f"Race failed: {err}")
        elif race_data:
            rdf = pd.DataFrame(race_data["results"])
            st.success(f"Observed Defensive Slowdown (Fastest vs. Slowest): **~{race_data['slowdown_factor']:,.1f}x**")
            st.dataframe(
                rdf[["label", "cracked_count", "total_hashes", "crack_rate_pct", "hashes_per_sec", "elapsed_seconds", "projected_rockyou_eta"]],
                width="stretch",
            )
            st.subheader("Throughput Comparison (Hashes / Second)")
            st.bar_chart(rdf.set_index("label")[["hashes_per_sec"]])

# ==============================================================================
# TAB 3: Online Red vs. Blue Lab (With One-Click LangGraph Benchmark!)
# ==============================================================================
with tabs[2]:
    st.subheader("Online Synthetic Authentication Target & One-Click Red vs. Blue Benchmark")
    posture = _api_get(POSTURE_URL)
    defenses = _api_get(DEFENSES_URL)
    if not posture or not defenses:
        st.warning("Start the FastAPI backend (`python run_lab.py`) to run live online Red-vs-Blue simulations.")
    else:
        p1, p2, p3, p4 = st.columns(4)
        p1.metric("Auth KDF", f"{posture['kdf']} ({posture['iterations']:,})")
        p2.metric("Unique 128-Bit Salts", "YES" if posture["unique_per_user_salts"] else "NO")
        p3.metric("HTTP 429 Rate Limit", "ON" if defenses["rate_limit_enabled"] else "OFF")
        p4.metric("Active Lockouts", posture["active_lockouts"])

        st.markdown("**One-Click Live Demo (Runs LangGraph Agent with Blue-Team Defences OFF, then ON):**")
        bm_mode = st.selectbox("Online Simulation Mode", ["dictionary", "hybrid", "brute_force"], key="bm_mode")
        if st.button("Run Live Red-vs-Blue Benchmark (LangGraph)", type="primary"):
            graph = build_graph()
            with st.spinner("Phase 1/2: Running Red-Team Baseline (Defences OFF)..."):
                _api_post(DEFENSES_RESET_URL)
                _api_post(DEFENSES_URL, {"rate_limit_enabled": False, "progressive_delay_enabled": False})
                base_res = graph.invoke({"workflow": "online", "mode": bm_mode, "target": LAB_BASE_URL, "max_attempts": 100, "confirmed": True})
            with st.spinner("Phase 2/2: Running Blue-Team Hardened (HTTP 429 + Progressive Delay ON)..."):
                _api_post(DEFENSES_RESET_URL)
                _api_post(DEFENSES_URL, {"rate_limit_enabled": True, "progressive_delay_enabled": True, "max_failures_per_account": 3, "lockout_seconds": 30})
                hard_res = graph.invoke({"workflow": "online", "mode": bm_mode, "target": LAB_BASE_URL, "max_attempts": 100, "confirmed": True})

            comp_df = pd.DataFrame([
                {"Posture": "Baseline (Defences OFF)", "Attempts": base_res.get("attempts", 0), "Compromises": base_res.get("successes", 0), "Blocked (429)": base_res.get("blocked_attempts", 0), "Elapsed (s)": round(base_res.get("elapsed", 0.0), 2)},
                {"Posture": "Hardened (Blue-Team ON)", "Attempts": hard_res.get("attempts", 0), "Compromises": hard_res.get("successes", 0), "Blocked (429)": hard_res.get("blocked_attempts", 0), "Elapsed (s)": round(hard_res.get("elapsed", 0.0), 2)},
            ])
            st.success("Red-vs-Blue Benchmark Completed!")
            st.dataframe(comp_df, width="stretch")
            st.bar_chart(comp_df.set_index("Posture")[["Attempts", "Compromises", "Blocked (429)"]])

        st.divider()
        with st.form("online_bt_form"):
            st.markdown("**Manual Blue-Team Controls**")
            rl_on = st.checkbox("Enable HTTP 429 Rate Limiting & Temporary Lockout", value=bool(defenses["rate_limit_enabled"]))
            pd_on = st.checkbox("Enable Progressive Backoff Delay on Failures", value=bool(defenses["progressive_delay_enabled"]))
            max_f = st.slider("Failed Attempts Before Lockout", 1, 10, int(defenses["max_failures_per_account"]))
            lock_s = st.slider("Lockout Duration (seconds)", 10, 120, int(defenses["lockout_seconds"]))
            b1, b2 = st.columns(2)
            if b1.form_submit_button("Apply Blue-Team Controls"):
                _api_post(DEFENSES_URL, {"rate_limit_enabled": rl_on, "progressive_delay_enabled": pd_on, "max_failures_per_account": max_f, "lockout_seconds": lock_s})
                st.rerun()
            if b2.form_submit_button("Reset Lockouts & Audit Log"):
                _api_post(DEFENSES_RESET_URL)
                st.rerun()

        logs = _api_get(AUDIT_LOG_URL)
        if logs and logs.get("events"):
            st.subheader("Live Server Mini-SIEM Audit Log (Zero Plaintext Passwords Logged)")
            st.dataframe(pd.DataFrame(logs["events"]), width="stretch")

    online_rows = list_online_experiments(limit=30)
    if online_rows:
        odf = pd.DataFrame(online_rows)
        st.subheader("Online Experiment History (SQLite)")
        st.dataframe(odf, width="stretch")

# ==============================================================================
# TAB 4: Forensics, Potfile Importer, Salting & NIST SP 800-63B
# ==============================================================================
with tabs[3]:
    col_l, col_r = st.columns(2)
    with col_l:
        st.subheader("Import Kali `john --show` / `hashcat --show` Output")
        imp_txt = st.text_area(
            "Paste recovered lines (`user:password` or `hash:password`)",
            value="user_password123:password123\nuser_welcome:welcome\nuser_qwerty:qwerty",
            height=115,
        )
        if st.button("Analyse Pasted Cracker Output", type="primary"):
            parsed, err = _api_post(OFFLINE_IMPORT_URL, {"raw_text": imp_txt})
            if err:
                st.error(err)
            elif parsed and parsed["count"] > 0:
                st.success(f"Parsed {parsed['count']} recovered credentials.")
                st.dataframe(pd.DataFrame(parsed["entries"]), width="stretch")
                st.bar_chart(pd.Series(parsed["by_pattern"], name="Cracked Count"))

        if st.button("Export Synthetic Hash Files (`exports/`)"):
            exp, _ = _api_post(OFFLINE_EXPORT_URL)
            if exp:
                st.success(f"Exported: {exp['exported']}")

    with col_r:
        st.subheader("NIST SP 800-63B & Breached-Password Gate")
        sample_pw = st.text_input("Synthetic sample password", value="correct-horse-battery-staple")
        if st.button("Audit Password Policy"):
            res, _ = _api_post(SCREEN_URL, {"candidate": sample_pw})
            if res:
                (st.success if res["nist_compliant"] else st.error)(
                    f"Decision: {res['decision']} | Pattern: {res['pattern']} | Risk: {res['risk_tier']} | Entropy: {res['shannon_bits']} bits"
                )
                for iss in res["issues"]:
                    st.write(f"- {iss}")

        st.divider()
        st.subheader("Unique 128-Bit Salting vs. Unsalted Collision")
        salt_pw = st.text_input("Shared synthetic password", value="Summer2026!")
        if st.button("Compare Salted vs. Unsalted Digests"):
            sres, _ = _api_post(SALT_DEMO_URL, {"sample": salt_pw})
            if sres:
                st.code(
                    f"Unsalted SHA-256 Collision: {sres['unsalted_collision']}\n"
                    f"  User A: {sres['unsalted_user_a'][:42]}...\n"
                    f"  User B: {sres['unsalted_user_b'][:42]}...\n\n"
                    f"Unique 128-Bit Salted PBKDF2 Collision: {sres['salted_collision']}\n"
                    f"  User A: {sres['salted_user_a'][:52]}...\n"
                    f"  User B: {sres['salted_user_b'][:52]}..."
                )

    st.divider()
    st.subheader("Exponential Brute-Force Keyspace Growth Explorer")
    kl, ka = st.columns(2)
    sim_len = kl.slider("Password Length (chars)", 1, 16, 12)
    cs_map = {"Lab Bounded (|A|=6)": 6, "Lowercase (|A|=26)": 26, "Alphanumeric (|A|=62)": 62, "Printable ASCII (|A|=95)": 95}
    pool = cs_map[ka.selectbox("Character Set", list(cs_map.keys()), index=3)]
    st.info(f"**Search Space:** `{keyspace_size(pool, sim_len):.3e}` combinations (~**{sim_len * math.log2(pool):.1f} bits**)")
    st.line_chart(pd.DataFrame({"Length": range(1, sim_len + 1), "Log10(Keyspace)": [round(k * math.log10(pool), 2) for k in range(1, sim_len + 1)]}).set_index("Length"))

# ==============================================================================
# TAB 5: Unified History & CA Findings Exporter
# ==============================================================================
with tabs[4]:
    st.subheader("Unified Offline & Kali RockYou.txt Benchmark History")
    off_rows = list_offline_benchmarks(limit=50)
    if off_rows:
        df_off = pd.DataFrame(off_rows)
        st.dataframe(df_off, width="stretch")

        c_exp1, c_exp2 = st.columns(2)
        c_exp1.download_button(
            "Download Offline Benchmarks (CSV)",
            df_off.to_csv(index=False).encode("utf-8"),
            file_name="passwordlab_offline_benchmarks.csv",
            mime="text/csv",
        )
        md_lines = [
            "# PasswordLab — CA Findings Export",
            f"Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
            "",
            "| Source | Engine | Mode | Algorithm | Cracked | Throughput (H/s) | RockYou ETA |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
        for r in off_rows[:25]:
            md_lines.append(
                f"| {r['source']} | {r['engine']} | {r['mode']} | {r['algorithm']} | "
                f"{r['cracked_count']}/{r['total_hashes']} ({r['crack_rate_pct']}%) | {r['hashes_per_sec']:,.1f} | {r['projected_rockyou_eta']} |"
            )
        c_exp2.download_button(
            "Download CA Findings Summary (Markdown)",
            ("\n".join(md_lines) + "\n").encode("utf-8"),
            file_name="passwordlab_ca_findings.md",
            mime="text/markdown",
        )

# ==============================================================================
# TAB 6: Architecture & Safety Model
# ==============================================================================
with tabs[5]:
    st.subheader("Defence-in-Depth Safety Boundaries & LangGraph Architecture")
    st.markdown(
        f"- **Localhost Containment:** FastAPI binds strictly to `127.0.0.1:8000`; `safety.py` rejects external hosts, non-lab ports, and missing `--confirm`.\n"
        f"- **Safe Subprocess Execution:** Native `john` and `hashcat` invocations use `subprocess.run(..., shell=False)`, allowlisted flags, isolated temporary `.pot` files, workspace-confined paths, and a hard **{MAX_OFFLINE_SECONDS:.0f}s** timeout.\n"
        f"- **Online Ceilings:** Hard cap of **{HARD_MAX_ONLINE_ATTEMPTS} attempts** and **{MAX_ONLINE_RUN_SECONDS:.0f}s** runtime; LangGraph respects HTTP 429 rate limits (no lockout bypass).\n"
        f"- **LangGraph 5-Node Pipeline:** `validate_scope` -> `load_targets` -> `plan_simulation` -> `execute_simulation` -> `analyse_results`."
    )
