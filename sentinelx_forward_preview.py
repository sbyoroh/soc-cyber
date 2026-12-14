"""Run an isolated, temporary SentinelX forwarding preview on localhost:8013."""
import hashlib
import html
import http.client
import json
import os
import secrets
import threading
import time

import uvicorn
from fastapi.responses import HTMLResponse
from sentinelx_api_forwarding_lab import Handler, local_server


# يشغّل عرض التمرير في نسخة محلية مؤقتة ويجمع نتائج الفحص من دون استخدام البوابة الحالية.
def run():
    checks = []
    served = []
    state = {"value": "running checks"}

    # يمثّل الخدمة المحمية في العرض على منفذ محلي مؤقت.
    class Fixture(Handler):
        # يسجّل وصول الطلب التجريبي ويعيد رد الخدمة المتوقع.
        def do_GET(self):
            if self.path != "/fixture":
                self.reply(404, b"not found")
                return
            served.append(self.path)
            self.reply(200, b'{"service":"sentinelx-demo","message":"Protected test resource"}')

    with local_server(Fixture) as upstream_port:
        key = secrets.token_urlsafe(32)
        token = secrets.token_urlsafe(32)
        os.environ.update(SENTINELX_ENABLE_FORWARD_DEMO="true",
                          SENTINELX_API_KEY=key,
                          SENTINELX_REDIS_URL="redis://127.0.0.1:6379/0",
                          SENTINELX_REDIS_NAMESPACE="sentinelx-preview:"+secrets.token_hex(12),
                          SENTINELX_DEMO_UPSTREAM_PORT=str(upstream_port),
                          SENTINELX_ENABLE_SOAR="false", SENTINELX_ENABLE_RABBITMQ="false")
        import sentinelx_unified_gateway as gateway
        gateway.save_event = lambda *args: True  # No writes to existing event history.
        gateway.evaluate_v2_monitor = lambda *args: {"mode": "isolated-preview"}
        blocked_key = gateway.redis_key("blacklist:token:" + hashlib.sha256(token.encode()).hexdigest())

        # يعرض حالات الاختبار في صفحة محلية من دون نشر مفاتيح أو رموز.
        @gateway.app.get("/demo/summary", response_class=HTMLResponse, include_in_schema=False)
        async def summary():
            rows = "".join(f"<li>{html.escape(name)}: HTTP {status}; reached service: {str(reached).lower()}</li>"
                           for name, status, reached in checks)
            return HTMLResponse(f"""<!doctype html><meta charset="utf-8"><title>SentinelX Forwarding Demo</title>
                <main style="font:18px system-ui;margin:3rem auto;max-width:48rem;padding:1rem">
                <h1>SentinelX Forwarding Demo</h1>
                <p>Isolated local preview. The original gateway is unchanged.</p>
                <h2>{html.escape(state["value"])}</h2><ol>{rows}</ol></main>""",
                headers={"Cache-Control": "no-store", "X-SentinelX-Demo": "forward-preview"})

        # يقارن رد البوابة بعدد الطلبات التي استلمتها الخدمة التجريبية.
        def request(name, authorized, expected, forwarded):
            before = len(served)
            headers = {"Content-Type": "application/json"}
            if authorized:
                headers["X-API-Key"] = key
            payload = json.dumps({"username":"forward-demo", "token":token, "login_hour":12,
                                  "request_rate":5, "failed_attempts":0, "ip_rotations":0})
            with_connection = http.client.HTTPConnection("127.0.0.1", 8013, timeout=4)
            try:
                with_connection.request("POST", "/demo/forward/", payload, headers)
                response = with_connection.getresponse()
                status = response.status
                response.read()
            finally:
                with_connection.close()
            actual = len(served)>before
            checks.append((name, status, actual))
            if (status,actual)!=(expected,forwarded):
                raise RuntimeError("Unexpected demo response.")

        config = uvicorn.Config(gateway.app, host="127.0.0.1", port=8013, log_level="warning",
                                access_log=False, proxy_headers=False)
        server = uvicorn.Server(config)

        # ينتظر جاهزية العرض ثم يفحص الطلب المسموح والمحظور والطلب من غير مفتاح.
        def test():
            try:
                for _ in range(100):
                    if server.started:
                        break
                    time.sleep(0.1)
                else:
                    raise RuntimeError("Gateway did not start.")
                request("Missing API key", False, 401, False)
                request("Allowed session", True, 200, True)
                gateway.redis_client.set(blocked_key, "blocked", ex=30)
                try:
                    request("Blacklisted session", True, 403, False)
                finally:
                    gateway.redis_client.delete(blocked_key)
                state["value"]="3 checks passed"
            except Exception as exc:
                state["value"]="Check failed: " + type(exc).__name__

        threading.Thread(target=test, daemon=True).start()
        timer=threading.Timer(1800, lambda: setattr(server, "should_exit", True))
        timer.daemon=True
        timer.start()
        try:
            server.run()
        finally:
            timer.cancel()
            gateway.redis_client.close()

if __name__ == "__main__":
    run()
