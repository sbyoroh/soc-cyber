"""Run the isolated SentinelX Gateway demo; no existing credentials are needed."""
import hashlib
import http.client
import json
import os
import secrets
import socket
import tempfile
import threading
import time
from pathlib import Path

import pandas as pd
import pyotp
import uvicorn
from sentinelx_api_forwarding_lab import Handler, local_server


def run():
    namespace = "sentinelx-gateway-demo:" + secrets.token_hex(16)
    demo_key = secrets.token_urlsafe(32)
    hits = []

    class Upstream(Handler):
        def do_GET(self):
            if self.path != "/fixture":
                return self.reply(404, b"not found")
            hits.append(True)
            self.reply(200, b'{"service":"sentinelx-demo","message":"Protected resource"}')

    with tempfile.TemporaryDirectory() as work, local_server(Upstream) as port, socket.socket() as sock:
        # البوابة والخدمة تعملان محليا فقط، مع سجل تحقق منفصل.
        os.environ.update(
            SENTINELX_ENABLE_FORWARD_DEMO="true",
            SENTINELX_API_KEY=demo_key,
            SENTINELX_REDIS_URL="redis://127.0.0.1:6379/0",
            SENTINELX_REDIS_NAMESPACE=namespace,
            SENTINELX_DEMO_UPSTREAM_PORT=str(port),
            SENTINELX_ENABLE_SOAR="false",
            SENTINELX_ENABLE_RABBITMQ="false",
        )
        import sentinelx_unified_gateway as gw
        gw.EVENT_DB = Path(work) / "gateway.sqlite3"

        sock.bind(("127.0.0.1", 0))
        gateway_port = sock.getsockname()[1]
        server = uvicorn.Server(uvicorn.Config(gw.app, log_level="warning", access_log=False, proxy_headers=False))
        thread = threading.Thread(target=server.run, kwargs={"sockets":[sock]}, daemon=True)
        thread.start()
        count = 0

        # نقارن الرد بعدد مرات وصول الطلب للخدمة، مش برقم الحالة وحده.
        def check(label, path, body, expected, forwarded=False, authenticated=True, detail=None):
            nonlocal count
            old_hits = len(hits)
            headers = {"Content-Type":"application/json"}
            if authenticated:
                headers["X-API-Key"] = demo_key
            conn = http.client.HTTPConnection("127.0.0.1", gateway_port, timeout=7)
            try:
                conn.request("POST", path, json.dumps(body), headers)
                response = conn.getresponse()
                status = response.status
                payload = json.loads(response.read())
            finally:
                conn.close()
            if status != expected or len(hits) - old_hits != int(forwarded):
                raise RuntimeError(f"{label}: unexpected HTTP {status} or upstream delivery")
            if detail is not None and payload.get("detail") != detail:
                raise RuntimeError(f"{label}: unexpected decision")
            if forwarded and payload.get("upstream", {}).get("service") != "sentinelx-demo":
                raise RuntimeError(f"{label}: request did not return protected resource")
            count += 1
            print(f"PASS {label}: HTTP {status}; forwarded={forwarded}",flush=True)
            return payload

        try:
            gw.redis_client.ping()
            deadline = time.monotonic() + 12
            while not server.started:
                if not thread.is_alive() or time.monotonic() > deadline:
                    raise RuntimeError("The isolated gateway did not start.")
                time.sleep(0.05)

            # نختار خصائص اختبار يصنفها النموذج الفعلي طبيعية وتطلب منها السياسة تحققاً إضافياً.
            candidates = [
                (hour, rotations, rate, failures)
                for hour in (12, 9, 18, 0, 23, 5)
                for rotations in (0, 1, 2)
                for rate in (5, 10, 30, 60, 100, 110, 300)
                for failures in (0, 1, 2, 3, 4, 5)
            ]
            frame = pd.DataFrame(
                [(h, int(i > 0), r, f) for h, i, r, f in candidates],
                columns=["hour_of_day","ip_change_flag","request_rate","failed_login_attempts"],
            )
            normal = medium = high = None
            for (h, i, r, f), value in zip(candidates, gw.ueba_model.predict(frame)):
                data = gw.IdentityInput(username="demo-user", token=secrets.token_urlsafe(24),
                    login_hour=h, ip_rotations=i, request_rate=r, failed_attempts=f)
                if value == -1 and high is None:
                    high = data.model_dump()
                elif value != -1 and gw.step_up_signals(data) and medium is None:
                    medium = data.model_dump()
                elif value != -1 and not gw.step_up_signals(data) and normal is None:
                    normal = data.model_dump()
            if normal is None or medium is None or high is None:
                raise RuntimeError("The current UEBA model did not provide all three demo cases.")

            forward = "/demo/forward/"
            verify = "/iam/verify-otp/"
            step_up = "Step-up verification required."
            session = {k: medium[k] for k in ("username","token")}
            check("No API key",forward,normal,401,authenticated=False)
            check("Low risk",forward,normal,200,True)
            check("Medium risk before MFA",forward,medium,403,detail=step_up)
            enrollment = check("Enroll test account","/iam/mfa/enroll",session,200)
            totp = pyotp.TOTP(enrollment["secret"])
            def counter():
                return int(gw.redis_client.time()[0]) // 30
            first = counter()
            check("Confirm test enrollment",verify,
                  {**session,"challenge_id":enrollment["challenge_id"],"code":totp.at(first*30)},200)
            check("Enrollment alone does not grant access",forward,medium,403,detail=step_up)
            challenge = check("Request step-up","/iam/mfa/challenge",session,200)
            data = {**session,"challenge_id":challenge["challenge_id"]}
            print("Waiting for the next test code window (up to 30 seconds).",flush=True)
            while counter() <= first:
                time.sleep(0.25)
            current=counter()
            ignored = {totp.at(k*30) for k in range(current-1,current+2)}
            wrong=next(f"{k:06d}" for k in range(10) if f"{k:06d}" not in ignored)
            check("Incorrect code",verify,{**data,"code":wrong},401)
            check("Still blocked after wrong code",forward,medium,403,detail=step_up)
            good=totp.at(counter()*30)
            check("Correct test code",verify,{**data,"code":good},200)
            check("Verified session",forward,medium,200,True)
            check("Consumed challenge cannot be replayed",verify,{**data,"code":good},410)
            check("Different session still requires MFA",forward,
                  {**medium,"token":secrets.token_urlsafe(24)},403,detail=step_up)
            check("High risk model output",forward,high,403,detail="Session blocked.")
            check("Blacklisted session cannot start MFA","/iam/mfa/challenge",
                  {k:high[k] for k in ("username","token")},403)
            for who in (session["username"],):
                user_hash = hashlib.sha256(who.encode()).hexdigest()
                session_hash = hashlib.sha256(session["token"].encode()).hexdigest()
                assert 0 < gw.redis_client.ttl(gw.redis_key(f"mfa:grant:{user_hash}:{session_hash}")) <= 300
            print(f"PASS: {count} checks, two requests reached the service. No live configuration changed.",flush=True)
        finally:
            server.should_exit = True
            thread.join(10)
            try:
                owned = list(gw.redis_client.scan_iter(match=namespace + ":*"))
                if owned:
                    gw.redis_client.delete(*owned)
            finally:
                gw.redis_client.close()


if __name__ == "__main__":
    run()

