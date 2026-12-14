# SentinelX (`soc-cyber`)

**AI-Driven Security Operations Center (SOC), Zero-Trust IAM & Network Monitoring Gateway**

SentinelX combines FastAPI policy enforcement, Redis-backed session/IP blacklisting and TOTP MFA, SQLite incident history, XGBoost network classification with TreeSHAP explanations, and UEBA behavioral anomaly monitoring behind a unified Streamlit control center.

---

## Active Architecture (v1.1.0)

| Component | Entry Point / Module | Role |
|---|---|---|
| **Unified Gateway** | `sentinelx_unified_gateway.py` | FastAPI gateway (`X-API-Key` auth), `/detect/`, `/analyze_identity`, `/iam/evaluate-session/`, `/sensor/telemetry`, `/events`, `/stats`, `/whitelist/*` |
| **Live Dashboard** | `sentinelx_live_dashboard.py` | Analyst console with network monitoring, SHAP explanations, security logs, IAM, UEBA, MFA, IP block history and reports. Settings includes infrastructure health and the local simulation. |
| **Zero-Trust TOTP MFA** | `sentinelx_mfa.py` | Redis-backed TOTP enrollment, challenge, replay-protected verification, and session grant status |
| **Live Sensor (Monitor-Only)** | `sensor_live.py` | Outgoing Scapy packet window aggregator posting to `/sensor/telemetry` (no automatic OS firewall blocking) |
| **Forwarding Demo (Opt-In)** | `sentinelx_demo_forward.py` | Localhost-only upstream fixture demo enabled when `SENTINELX_ENABLE_FORWARD_DEMO=true` |

### ML Models & Offline Evaluation

- **Network Detection (`xgb_model_light.pkl`)**: Trained by `train_light.py` on `UNSW_NB15_training-set.csv` using `spkts`, `sbytes`, and `rate`, with per-event TreeSHAP (`pred_contribs=True`) in `sentinelx_unified_gateway.py`.
- **Network Benchmark (`sentinelx_compare_network_models.py`)**: Compares XGBoost vs LightGBM with `GroupShuffleSplit` on hashed feature groups and saves results to `sentinelx_model_evaluation/comparison.json`.
- **Identity / UEBA v1 (`ueba_model.pkl`)**: Active IAM Isolation Forest model paired with `step_up_signals` policy rules.
- **Identity / UEBA v2 (`ueba_model_v2.pkl`)**: Monitor-only Isolation Forest trained on causal 60-second account features (`train_ueba_v2.py` on `train_data.csv`, evaluated in `ueba_v2_report.json` and `ueba_v2_test_results.csv`; compared in `compare_ueba.py`).

---

## Setup & Running Locally

### 1. Install dependencies & configure environment

```bash
pip install -r requirements.txt
```

In each PowerShell terminal used for the gateway or dashboard, set the same private API key and connection settings. Replace the example key before starting. The commands below read shell environment variables. Use `.env.example` as a reference for optional settings.

```powershell
$env:SENTINELX_API_KEY = "your-strong-secret-key"
$env:SENTINELX_REDIS_URL = "redis://127.0.0.1:6379/0"
$env:SENTINELX_API_URL = "http://127.0.0.1:8001"
```

Start Redis (e.g., via Docker Compose or a local Redis instance):

```bash
docker compose up -d redis
```

To start the optional Postgres service, set `POSTGRES_PASSWORD` in the Compose environment first.
For the optional offline network benchmark, also run `python -m pip install lightgbm`.

### 2. Start the Unified Gateway & Dashboard

```bash
uvicorn sentinelx_unified_gateway:app --host 127.0.0.1 --port 8001
streamlit run sentinelx_live_dashboard.py
```

Open the console on `http://127.0.0.1:8501`. On first use, open the setup file shown on the login screen in your Windows user profile. Enter its one-time code and choose an administrator password of at least 12 characters. SentinelX permits one administrator account. Subsequent visits start at administrator sign-in. The dashboard stores a salted password hash in the current user's local SentinelX application-data folder. The FastAPI key stays on the server. Session inactivity expires after 30 minutes. The MFA demo uses a separate identity and codes from the enrolled authenticator app.

### 3. Optional: Run the Live Monitor-Only Sensor

```bash
python sensor_live.py --iface 10 --duration 60
```

> Enable `SENTINELX_SENSOR_MODEL_MONITOR=true` on the gateway to record experimental `sensor-model-monitor` observations without triggering blocks.

---

## Verification & Demo Scripts

| Script | Purpose |
|---|---|
| `python simulate_attack.py --require-models` | Verifies IAM blacklist, network block, Redis counters, and cached-retry idempotency against a running gateway |
| `python sentinelx_soc_live_check.py` | Isolated Windows loopback capture (Scapy/Npcap) + gateway + Streamlit `AppTest` check |
| `python sentinelx_gateway_demo_check.py` | Isolated end-to-end gateway, TOTP MFA, and local forwarding demo test |
| `python sentinelx_api_forwarding_lab.py` | Isolated unit test of IAM decision policy against a local HTTP fixture |
| `python sentinelx_mfa_case.py --self-test` | Isolated TOTP enrollment & verification smoke test against local Redis |
| `python sentinelx_mfa_terminal.py` | Interactive localhost TOTP authenticator terminal demo |
| `python sentinelx_forward_preview.py` | Temporary local forwarding preview server on `http://127.0.0.1:8013/demo/summary` |

---

## Legacy / Prototype Files

The repository still retains earlier prototype scripts (MongoDB-based v0 gateway/dashboards and exploratory scripts) for reference, including `main.py`, `dashboard.py`, `database.py`, `sentinelx_analytics_dashboard.py`, `check_db.py`, `fake_attack.py`, `real_sensor.py`, `test_bot.py`, `test_redis_ai.py`, `test_sensor.py`, `model.py`, `explore.py`, and `train_Ueba_model.py`. Use the **Unified Gateway** (`sentinelx_unified_gateway.py`) and **Live Dashboard** (`sentinelx_live_dashboard.py`) for all active workflows.

---

## Disclaimer

This tool is intended for educational purposes, authorized security testing, and defensive network monitoring. Always ensure you have explicit permission before capturing network traffic or testing firewall/blocking rules.

---

## License

Distributed under the **MIT License**. See [LICENSE](LICENSE) for details.
