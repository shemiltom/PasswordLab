# PasswordLab — FastAPI + LangGraph + Streamlit + John the Ripper & Hashcat Lab

An original cryptographic defence analysis and password attack/defence simulation platform built on the **FastAPI + LangGraph + Streamlit** stack — designed to surpass `passwordlab_agent` with **native John the Ripper & Hashcat orchestration**, **one-command startup (`python run_lab.py`)**, **dark-mode SOC theming**, **custom password list testing**, and **one-click Red-vs-Blue benchmarking**.

## Quick Start (Single Command!)
```bash
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
# Kali Linux / macOS: source .venv/bin/activate
pip install -r requirements.txt

# Launch BOTH FastAPI (127.0.0.1:8000) and Streamlit (localhost:8501) together:
python run_lab.py
```

## Optional Manual / CLI Commands
```bash
# Run automated safety & cryptographic tests
pytest -v

# Run LangGraph CLI agent (Online Red vs. Blue or Offline John/Hashcat)
python -m passwordlab.cli --workflow online --mode dictionary --defenses off --confirm
python -m passwordlab.cli --workflow online --mode dictionary --defenses on --confirm
python -m passwordlab.cli --workflow offline --algorithm md5_raw --mode hybrid --engine auto --confirm
```
