# SentinelX local demonstration

Tested with 64-bit Python 3.13 on Windows. Start Docker Desktop with Linux containers. Extract all files into the same directory, open PowerShell there and run:

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-runtime.txt
docker compose up -d redis
.\.venv\Scripts\python.exe start_sentinelx.py
```

Open http://127.0.0.1:8501. First use on a new Windows profile requires the one-time setup code in the local file shown on screen. Create a unique administrator password of at least 12 characters. Existing installations use their saved local accounts (older single-account databases are migrated to an administrator automatically). Administrators can manage `admin`, `analyst`, and `viewer` accounts from the Users & Roles page. The launcher shares a private gateway key between the two processes. Ctrl+C stops both. To stop the Redis service started here, run `docker compose stop redis`.

The package includes trained models and the offline evaluation report. Incident history begins with the first local event. For a demonstration with synthetic feature inputs, use Settings → Gateway simulation with external integrations disabled. Network Monitoring also supports an optional live sensor with Npcap installed. Explainable AI shows SHAP contributions for model-scored network events.

The offline XGBoost benchmark recovered 12,166 of 13,157 labeled attacks and flagged 1,356 of 8,277 benign examples. These results apply to the held-out dataset; real sensor windows use aggregated observations. UEBA v2 flagged 1,210 of 106,406 test events. The evaluation does not establish a labeled attack-detection accuracy for UEBA.

The isolated verification commands are `python sentinelx_gateway_demo_check.py` (Redis) and `python sentinelx_soc_live_check.py` (Windows with Npcap loopback capture). The offline automated suite runs without Redis or network access:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -t . -v
```

Optional local HTTPS is enabled by setting both `SENTINELX_TLS_CERTFILE` and `SENTINELX_TLS_KEYFILE` before running `start_sentinelx.py`; set `REQUESTS_CA_BUNDLE` to the CA certificate when using a private/self-signed certificate. For production, use the containerized Nginx TLS reverse-proxy stack described in README.md (`Dockerfile`, `docker-compose.yml`, `deploy/nginx.conf`, certificates in `deploy/certs/`). Interactive API docs (`/docs` and `/redoc`) are disabled by default; set `SENTINELX_ENABLE_DOCS=true` only for local development.
