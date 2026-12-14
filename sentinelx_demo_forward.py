"""Opt-in localhost demo, not a general-purpose proxy or production login."""
import asyncio
import http.client
import ipaddress
import json
import os

from fastapi import BackgroundTasks, Depends, HTTPException, Request
from pydantic import BaseModel


# يقرأ ردًا محدود الحجم من الخدمة التجريبية المحلية دون إرسال بيانات اعتماد المستخدم.
def fetch_demo_resource(port):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        conn.request("GET", "/fixture", headers={"Accept": "application/json"})
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError("Unexpected upstream status")
        raw = response.read(8193)
        if len(raw) > 8192:
            raise ValueError("Oversize upstream response")
        data = json.loads(raw)
        if not isinstance(data, dict) or data.get("service") != "sentinelx-demo":
            raise ValueError("Unexpected upstream response")
        return {"service": "sentinelx-demo", "message": str(data.get("message", ""))[:256]}
    except (OSError, http.client.HTTPException, ValueError) as exc:
        raise HTTPException(502, "Local demo service unavailable.") from exc
    finally:
        conn.close()


# يسجّل مسار التمرير التجريبي فقط عند تفعيله صراحةً في الإعدادات.
def install_demo_forward(app, authenticate, session_input, evaluate):
    if os.getenv("SENTINELX_ENABLE_FORWARD_DEMO", "").lower() != "true":
        return
    try:
        port = int(os.getenv("SENTINELX_DEMO_UPSTREAM_PORT", "8012"))
        if not 1024 <= port <= 65535:
            raise ValueError
    except ValueError as exc:
        raise RuntimeError("Set a valid SentinelX demo upstream port.") from exc

    # يفحص مصدر الطلب وقرار الهوية قبل السماح بالوصول إلى المورد التجريبي.
    async def forward_demo(data: BaseModel, request: Request, background_tasks: BackgroundTasks):
        try:
            local = request.client and ipaddress.ip_address(request.client.host).is_loopback
        except ValueError:
            local = False
        if not local:
            raise HTTPException(403, "Local demo traffic only.")
        # Use the peer IP, not the optional IP claimed in demo request data.
        result = await asyncio.to_thread(
            evaluate, data.model_copy(update={"ip_address": request.client.host}), request, background_tasks
        )
        decision = result.get("decision")
        if decision == "MFARequired":
            raise HTTPException(403, "Step-up verification required.")
        if decision == "Blacklist":
            raise HTTPException(403, "Session blocked.")
        if decision != "Allow":
            raise HTTPException(503, "Access decision unavailable.")
        return {"decision": "Allow", "upstream": await asyncio.to_thread(fetch_demo_resource, port)}

    # Bind the concrete session schema before FastAPI inspects the endpoint.
    forward_demo.__annotations__["data"] = session_input
    app.post("/demo/forward/", dependencies=[Depends(authenticate)])(forward_demo)


if __name__ == "__main__":
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    # يوفّر موردًا محليًا ثابتًا لتجربة التمرير من غير الاعتماد على خدمة خارجية.
    class Fixture(BaseHTTPRequestHandler):
        # يعيد البيانات التجريبية للمسار المحدد فقط.
        def do_GET(self):
            if self.path != "/fixture":
                self.send_error(404)
                return
            body = b'{"service":"sentinelx-demo","message":"Protected test resource"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    with ThreadingHTTPServer(("127.0.0.1", 8012), Fixture) as server:
        print("SentinelX demo upstream listening on 127.0.0.1:8012", flush=True)
        server.serve_forever()
