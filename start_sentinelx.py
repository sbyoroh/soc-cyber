"""Start the local SentinelX gateway and console in the same environment."""
import argparse
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time

import requests


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--monitor", action="store_true",
                        help="Score sensor windows in monitor-only mode with external actions disabled.")
    options = parser.parse_args()
    root = Path(__file__).resolve().parent
    env = os.environ.copy()
    if options.monitor:
        env.update(SENTINELX_SENSOR_MODEL_MONITOR="true", SENTINELX_ENABLE_SOAR="false",
                   SENTINELX_ENABLE_RABBITMQ="false")
    env.setdefault("SENTINELX_API_KEY", secrets.token_urlsafe(32))
    cert = env.get("SENTINELX_TLS_CERTFILE", "").strip()
    key_file = env.get("SENTINELX_TLS_KEYFILE", "").strip()
    if bool(cert) != bool(key_file):
        raise SystemExit("Set both SENTINELX_TLS_CERTFILE and SENTINELX_TLS_KEYFILE, or neither.")
    scheme = "https" if cert else "http"
    env["SENTINELX_API_URL"] = f"{scheme}://127.0.0.1:8001"
    gateway_command = [sys.executable, "-m", "uvicorn", "sentinelx_unified_gateway:app",
                       "--host", "127.0.0.1", "--port", "8001"]
    dashboard_command = [sys.executable, "-m", "streamlit", "run", "sentinelx_live_dashboard.py",
                         "--server.address=127.0.0.1", "--server.port=8501"]
    if cert:
        gateway_command += ["--ssl-certfile", cert, "--ssl-keyfile", key_file]
        dashboard_command += [f"--server.sslCertFile={cert}", f"--server.sslKeyFile={key_file}"]
    processes = []
    try:
        gateway = subprocess.Popen(gateway_command, cwd=root, env=env)
        processes.append(gateway)
        for _ in range(60):
            if gateway.poll() is not None:
                raise SystemExit("Gateway exited. Check port 8001 and the log above.")
            try:
                response = requests.get(env["SENTINELX_API_URL"] + "/ready",
                                        headers={"X-API-Key": env["SENTINELX_API_KEY"]},
                                        timeout=1, allow_redirects=False)
                if response.status_code == 200:
                    break
            except requests.ConnectionError:
                pass
            time.sleep(0.5)
        else:
            raise SystemExit("Gateway readiness failed. Check Redis and the bundled models.")
        dashboard = subprocess.Popen(dashboard_command, cwd=root, env=env)
        processes.append(dashboard)
        while all(p.poll() is None for p in processes):
            time.sleep(0.5)
        return next(p.returncode for p in processes if p.poll() is not None)
    except KeyboardInterrupt:
        return 0
    finally:
        for process in reversed(processes):
            if process.poll() is None:
                process.terminate()
            process.wait()


if __name__ == "__main__":
    sys.exit(main())
