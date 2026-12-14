# SentinelX (`soc-cyber`)

**AI-Driven Security Operations Center (SOC), Zero-Trust IAM & Network Monitoring Gateway**

SentinelX combines FastAPI policy enforcement, Redis-backed session/IP blacklisting and TOTP MFA, SQLite incident history, XGBoost network classification with TreeSHAP explanations, and UEBA behavioral anomaly monitoring behind a unified Streamlit control center.

---

## Active Architecture (v1.2.0)

```mermaid
flowchart LR
    subgraph Clients
        SOC[Streamlit Analyst Console]
        SEN[Sensor: sensor_live.py]
        SIM[simulate_attack.py / API clients]
    end

    subgraph Gateway["FastAPI Unified Gateway"]
        MW[Security middleware\nheaders, body cap, rate limit]
        IAM[Zero-Trust IAM policy\nUEBA v1 + policy rules]
        XGB[XGBoost Network Detection\nTreeSHAP explanations]
        MFA[TOTP MFA Module]
        API[REST API\n/events /stats /sessions /blacklist]
    end

    subgraph Storage
        REDIS[(Redis\nblacklists, counters, MFA,\nsessions, UEBA v2 window)]
        SQLITE[(SQLite WAL\nincidents, trusted_ips,\nsensor_deliveries)]
        MODEL[Joblib/XGBoost\nbundled models]
    end

    SOC -->|X-API-Key| MW
    SEN -->|/sensor/telemetry| MW
    SIM --> MW
    MW --> IAM
    MW --> XGB
    MW --> MFA
    MW --> API
    IAM --> REDIS
    IAM --> SQLITE
    XGB --> REDIS
    XGB --> SQLITE
    XGB --> MODEL
    MFA --> REDIS
    API --> REDIS
    API --> SQLITE
```

| Component | Entry Point / Module | Role |
|---|---|---|
| **Unified Gateway** | `sentinelx_unified_gateway.py` | Compatibility facade: FastAPI app, `X-API-Key` auth, security middleware, wiring, and legacy module names |
| **Gateway Package** | `sentinelx_gateway/` | Modular implementation: `schemas.py`, `storage.py`, `redis_store.py`, `detection.py`, `integrations.py`, `routes_monitoring.py`, `routes_iam.py`, `routes_admin.py`, `routes_network.py` |
| **Live Dashboard** | `sentinelx_live_dashboard.py` | Console: Overview, SOC, Threat Detection, Network Monitoring, Investigation, XAI, Zero-Trust IAM, Active Sessions, UEBA, MFA Challenges, Blacklisted IPs, Logs, Reports, Users & Roles, Settings |
| **UI Components** | `sentinelx_ui.py` | Navigation, styling, charts, risk bands, and event investigation table |
| **Console Accounts & RBAC** | `sentinelx_admin.py` | Multi-user SQLite accounts with PBKDF2-HMAC-SHA256, roles (`admin` / `analyst` / `viewer`), permissions, lockout, idle timeout |
| **Zero-Trust TOTP MFA** | `sentinelx_mfa.py` | Redis-backed TOTP enrollment, challenge, replay-protected verification, 5-failure lockout, session grant status |
| **Live Sensor (Monitor-Only)** | `sensor_live.py` | Outgoing Scapy packet window aggregator posting to `/sensor/telemetry` (no automatic OS firewall blocking) |
| **Forwarding Demo (Opt-In)** | `sentinelx_demo_forward.py` | Localhost-only upstream fixture demo enabled when `SENTINELX_ENABLE_FORWARD_DEMO=true` |
| **Launcher** | `start_sentinelx.py` | Starts gateway and dashboard with one shared API key; optional TLS via env vars |
| **Production Deployment** | `Dockerfile`, `docker-compose.yml`, `deploy/nginx.conf` | Non-root container image, TLS reverse proxy (443 dashboard / 8443 gateway), persistent `/data` volume |

### API Endpoints

All endpoints except `GET /` require `X-API-Key`. Interactive docs are disabled by default; set `SENTINELX_ENABLE_DOCS=true` only when you need `/docs` and `/redoc` locally.

| Method & Path | Purpose |
|---|---|
| `GET /` | Public liveness and enabled integration flags |
| `GET /ready` | Readiness probe (Redis + models) |
| `POST /detect/` | XGBoost network decision + TreeSHAP explanation; blocks malicious IPs unless whitelisted |
| `POST /analyze_identity` <br> `POST /iam/evaluate-session/` | Zero-Trust IAM decision (`Allow` / `MFARequired` / `Blacklist`), risk score, explanation, session tracking |
| `POST /iam/mfa/enroll` | Start TOTP enrollment for account/session |
| `POST /iam/mfa/challenge` | Issue step-up challenge for enrolled account |
| `POST /iam/verify-otp/` | Verify enrollment or session TOTP code (replay-protected) |
| `POST /iam/mfa/status` | Enrollment and session grant status |
| `POST /sensor/telemetry` | Monitor-only sensor window ingestion with deduplication |
| `GET /events?limit=1..500` | Recent incident history with explanations and SHAP data |
| `GET /stats` | Redis counters + live counts (`active_sessions`, `blocked_ips`, `pending_mfa_challenges`, `mfa_enrolled_accounts`, `verified_sessions`, …) |
| `GET /sessions?limit=1..200` | Active tracked sessions with TTL and MFA grant status |
| `GET /blacklist` | Active IP blocks with remaining TTL and blacklisted token count |
| `POST /blacklist/remove` | Remove an IP block (audited as an admin event) |
| `GET /whitelist/list` <br> `POST /whitelist/add` <br> `POST /whitelist/remove` | Manage trusted IPs in SQLite |

### Security Controls

- **Authentication & validation**: constant-time `X-API-Key` comparison; Pydantic v2 input bounds (non-negative/numeric finite features, strict IPv4/IPv6 validation, username control-character rejection).
- **Gateway hardening**: security headers (`nosniff`, `DENY`, `no-referrer`, `Permissions-Policy`, `Cache-Control: no-store`), request body cap (`SENTINELX_MAX_BODY_BYTES`), per-client Redis rate limiting (`SENTINELX_RATE_LIMIT_PER_MINUTE`), audit logging of 401/403/429.
- **MFA & sessions**: TOTP via `pyotp`, challenge TTL 180s, grant TTL 300s, replay protection, 5-attempt 300s lockout, hashed Redis keys, session inventory TTL `SENTINELX_SESSION_TTL_SECONDS` (default 1800s).
- **Dashboard auth & RBAC**: multi-user local SQLite accounts with PBKDF2-HMAC-SHA256 (600k iterations), per-account 5-attempt lockout, 30-minute idle timeout, and three roles:
  - `admin`: full console access plus user management (`Users & Roles`: create, change role, reset password, delete; the last administrator cannot be demoted or deleted).
  - `analyst`: read access plus IP unblock, trusted IP management, MFA demo, and gateway simulation.
  - `viewer`: read-only event, session, and page access (no mutation forms or simulation).
  - Legacy single-account `analyst` databases migrate automatically to an `admin` account on first use. Gateway API key stays server-side.
- **Storage**: parameterized SQLite queries with WAL and busy timeout; Redis Lua scripts for atomic block/counter operations.
- **TLS**: optional local HTTPS via `SENTINELX_TLS_CERTFILE` / `SENTINELX_TLS_KEYFILE` (see below). For production, terminate TLS at a reverse proxy and disable interactive docs.
- **Legacy hardening**: `main.py` (legacy prototype) now validates IP addresses before firewall commands, uses argument lists (`shell=False`), and uses `secrets` + constant-time OTP comparison. It still lacks API authentication and is not the production entry point.

### ML Models & Offline Evaluation

- **Network Detection (`xgb_model_light.pkl`)**: Trained by `train_light.py` on `UNSW_NB15_training-set.csv` using `spkts`, `sbytes`, and `rate`. Training uses `GroupShuffleSplit` on hashed feature triples so identical feature groups never cross train/test splits; the script refuses to overwrite an existing model without `--overwrite`.
  - Held-out evaluation: 60,898 train / 21,434 test rows, accuracy 89.05%, precision 89.97%, recall 92.47%, F1 91.20%, false positive rate 16.38%, ROC AUC 0.9644.
  - Per-event explanations use TreeSHAP (`pred_contribs=True`, log-odds). `base_value + sum(contributions)` matches the XGBoost margin (verified in tests), converted to attack probability via sigmoid. Each network event stores SHAP contributions, top feature, and a human-readable summary.
- **CatBoost**: CatBoost is not implemented in this repository; the offline comparison is XGBoost vs LightGBM (`sentinelx_compare_network_models.py` → `sentinelx_model_evaluation/comparison.json`).
- **Identity / UEBA v1 (`ueba_model.pkl`)**: Active IAM Isolation Forest model paired with `step_up_signals` policy rules (0–49 Allow, 50–84 step-up MFA, 85–100 Blacklist).
- **Identity / UEBA v2 (`ueba_model_v2.pkl`)**: Monitor-only Isolation Forest trained on causal 60-second account features (`hour_sin`, `hour_cos`, `weekend`, `ip_changed`, `log_requests_60s`; `train_ueba_v2.py` on `train_data.csv`, evaluated in `ueba_v2_report.json` and `ueba_v2_test_results.csv`; compared in `compare_ueba.py`). Time-based 60/20/20 split; alert threshold is the 99th percentile of calibration scores. Test flagged 1,210 of 106,406 events (1.14%). These are unsupervised anomaly flags, not confirmed attacks; v2 does not change access decisions.
  - Fixed a timestamp-resolution bug: the 60-second sliding window now forces nanoseconds so pandas 3 microsecond timestamps do not corrupt the window calculation.

---

## Setup & Running Locally

### 1. Install dependencies & configure environment

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-runtime.txt
```

Full development/optional dependencies (LightGBM benchmark, legacy MongoDB/shap) are in `requirements.txt`. Use `.env.example` as a reference for optional settings.

In each PowerShell terminal used for the gateway or dashboard, set the same private API key and connection settings. Replace the example key before starting.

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

Single launcher (shares a generated API key, starts both processes, Ctrl+C stops both):

```powershell
.\.venv\Scripts\python.exe start_sentinelx.py
```

Or run separately:

```bash
uvicorn sentinelx_unified_gateway:app --host 127.0.0.1 --port 8001
streamlit run sentinelx_live_dashboard.py
```

Open the console on `http://127.0.0.1:8501`. On first use, open the setup file shown on the login screen in your Windows user profile. Enter its one-time code and choose an administrator password of at least 12 characters. Subsequent visits start at console sign-in. Administrators can add `analyst` and `viewer` accounts from **Users & Roles**; the last administrator account is protected from demotion or deletion. The dashboard stores salted password hashes in the current user's local SentinelX application-data folder. The FastAPI key stays on the server. Session inactivity expires after 30 minutes. The MFA demo uses a separate identity and codes from the enrolled authenticator app.

### 3. Optional: Run the Live Monitor-Only Sensor

```bash
python sensor_live.py --iface 10 --duration 60
```

> Enable `SENTINELX_SENSOR_MODEL_MONITOR=true` on the gateway to record experimental `sensor-model-monitor` observations without triggering blocks.

### 4. Optional Local HTTPS/TLS

Set both PEM files to enable HTTPS for gateway and dashboard started via `start_sentinelx.py`:

```powershell
$env:SENTINELX_TLS_CERTFILE = "C:\certs\sentinelx-cert.pem"
$env:SENTINELX_TLS_KEYFILE = "C:\certs\sentinelx-key.pem"
$env:REQUESTS_CA_BUNDLE = "C:\certs\ca.pem"  # when using a private/self-signed CA
.\.venv\Scripts\python.exe start_sentinelx.py
```

Streamlit warns that its built-in TLS is not recommended for production; use a TLS-terminating reverse proxy (for example nginx/Caddy) in production, bind services to localhost, and keep `SENTINELX_ENABLE_DOCS=false` (the default).

### 5. Production Deployment: Docker Compose + HTTPS Reverse Proxy

The Compose production stack runs the gateway and dashboard as non-root containers on an internal Docker network and exposes them only through an Nginx TLS reverse proxy:

- `https://<host>/` → Streamlit console (HTTPS 443 by default, WebSocket upgrade for `/_stcore/stream`)
- `https://<host>:8443/` → FastAPI gateway (HTTPS 8443 by default, `X-API-Key` required)

The gateway and dashboard ports are not published to the host. Persistent SQLite data (incident history and console accounts) lives in the named volume `sentinelx_data` at `/data` inside the containers.

1. Generate or install TLS certificates in `deploy/certs/fullchain.pem` and `deploy/certs/privkey.pem` (the directory is git-ignored). For a local test with a self-signed certificate:

```bash
mkdir -p deploy/certs
openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -keyout deploy/certs/privkey.pem -out deploy/certs/fullchain.pem \
  -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
```

For a real deployment, use certificates from your CA (for example Let's Encrypt) with `fullchain.pem` and `privkey.pem` names. Keep `privkey.pem` readable only by the deployment host.

2. Create an untracked `.env` beside `docker-compose.yml` (never commit it) with a strong API key and any optional settings from `.env.example`:

```bash
SENTINELX_API_KEY=<generate with: openssl rand -base64 32>
# Optional:
# SENTINELX_HTTPS_PORT=443
# SENTINELX_GATEWAY_HTTPS_PORT=8443
# POSTGRES_PASSWORD=<only if using the optional legacy Postgres service>
```

3. Validate the Compose model, then build and start only the production services:

```bash
docker compose config --quiet
docker compose up -d --build redis gateway dashboard proxy
docker compose ps
```

The gateway refuses to start if `SENTINELX_API_KEY` is empty. Optional `rabbitmq` or legacy `postgres` services are not started unless you include them explicitly. To enable RabbitMQ integration, start it with `docker compose up -d rabbitmq` and set `SENTINELX_ENABLE_RABBITMQ=true` in `.env`. SOAR defaults to `http://host.docker.internal:5678/webhook/sentinelx-alert` and can be overridden with `SENTINELX_SOAR_URL`.

4. Open `https://localhost/` (or your host/port) and complete first-time setup. On first start the one-time setup code is written to `/data/analyst.setup` in the dashboard container:

```bash
docker compose exec dashboard cat /data/analyst.setup
```

Enter that code and create the administrator account, then add analysts/viewers from **Users & Roles**.

5. Point API clients or the sensor to `https://<host>:8443` with header `X-API-Key: <SENTINELX_API_KEY>`. The Nginx proxy sets HSTS and security headers, enforces a 1 MB body limit, and forwards the real client IP so gateway rate limiting applies per client. Keep `SENTINELX_ENABLE_DOCS=false`; interactive docs are not exposed by default. Pin `STREAMLIT_SERVER_COOKIE_SECRET` (for example via a Compose override or environment entry) if you need signed dashboard cookies to survive container restarts.

Container notes: the image (`Dockerfile`) installs `requirements-runtime.txt` on `python:3.13-slim`, runs as UID 10001, drops Linux capabilities, and mounts `/data` from `sentinelx_data`. `.dockerignore` excludes datasets, virtualenvs, logs, local databases, tests, and TLS certificates from the build context while keeping the bundled `.pkl` models and runtime evaluation report.

Backups: `sentinelx_backup.py` uses SQLite's online backup API to copy the incident and console-account databases consistently while services are running:

```bash
docker compose exec gateway python sentinelx_backup.py --output-dir /data/backups
```

For local runs, execute `python sentinelx_backup.py --output-dir backups`. Copy the timestamped `.sqlite3` files off the host (and off the Docker volume) to a separate location.

---

## Testing & Verification

### Automated isolated tests (no Redis server or network required)

The test suite uses an in-memory Redis stand-in (`tests/fake_redis.py`) and FastAPI `TestClient` plus Streamlit `AppTest`.

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -t . -v
```

Current result: **26 tests passed** covering gateway authentication/security headers/body and rate limits/input validation, IAM blacklist/step-up/allow decisions, session tracking, MFA enrollment/verification/replay/lockout, network SHAP/blocking/blacklist/unblock, whitelist, sensor monitor-only dedup, multi-user admin auth/roles/last-admin protection, legacy account migration, read-only viewer console enforcement, leakage-free group split, TreeSHAP margin consistency, causal UEBA v2 features, and dashboard-to-gateway integration. The `Tests` GitHub Actions workflow runs compilation and the same isolated suite automatically. Gateway architecture stays backward compatible with the historical `sentinelx_unified_gateway.py` module-level API while implementation lives in `sentinelx_gateway/`.

### Live verification & demo scripts

| Script | Purpose |
|---|---|
| `python simulate_attack.py --require-models` | Verifies IAM blacklist, network block, Redis counters, and cached-retry idempotency against a running gateway |
| `python sentinelx_soc_live_check.py` | Isolated Windows loopback capture (Scapy/Npcap) + gateway + Streamlit `AppTest` check |
| `python sentinelx_gateway_demo_check.py` | Isolated end-to-end gateway, TOTP MFA, and local forwarding demo test (requires live Redis) |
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
