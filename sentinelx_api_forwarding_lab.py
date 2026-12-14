"""HTTP forwarding lab for SentinelX. Localhost only; never touches the running gateway."""
import http.client
import logging
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from types import SimpleNamespace

from sentinelx_gateway import routes_iam

# يحدّد حالات السماح والتحقق والحظر وتعطّل المخزن قبل تشغيل الاختبار.
CASES = {
    "/normal": (0, False, False),
    "/step-up": (3, False, False),
    "/verified": (3, True, False),
    "/blocked": (3, True, True),
    "/store-down": (3, False, False),
}

# يشغّل منطق قرار الهوية من المشروع ببيانات اختبار بدل تحميل الخدمة الحالية.
def policy(path):
    failures, verified, anomaly = CASES[path]
    # يمثّل ردود التخزين المطلوبة لكل حالة، بما فيها التعطل، داخل المختبر فقط.
    class Store:
        def key(self, key):
            return key
        def call(self, operation, key):
            if path == "/store-down":
                raise OSError("Synthetic Redis outage")
            if operation == "exists":
                return False
            if operation == "get":
                return "verified" if verified else None
            raise ValueError(operation)
        def save_block(self, *args, **kwargs):
            return True
    class Engine:
        require_model = staticmethod(lambda model, _name: model)
        ueba_model = SimpleNamespace(predict=lambda frame: [-1 if anomaly else 1])
    class App:
        def post(self, *args, **kwargs):
            return lambda function: function
    routes = routes_iam.install_iam_routes(
        App(), lambda: None, redis_store=Store(), store=None, engine=Engine(),
        save_event=None, evaluate_v2_monitor=None, logger=logging.getLogger("lab"),
        get_session_ttl=lambda: 0,
    )
    identity = SimpleNamespace(username="test-user",token="isolated-demo-token",
                               login_hour=12,ip_rotations=0,request_rate=5,failed_attempts=failures)
    return routes["identity_decision"](identity,"192.0.2.20",None)["decision"]

# يوفّر ردود HTTP بسيطة للخوادم المحلية المؤقتة في الاختبار.
class Handler(BaseHTTPRequestHandler):
    # يكتم السجل الاعتيادي حتى تظل مخرجات الاختبار واضحة.
    def log_message(self, *args):
        pass
    # يرسل حالة HTTP وجسم الرد مع طول المحتوى.
    def reply(self, status, body):
        self.send_response(status)
        self.send_header("Content-Type","text/plain")
        self.send_header("Content-Length",str(len(body)))
        self.end_headers()
        self.wfile.write(body)

# يفتح خادم اختبار على عنوان الجهاز فقط، ويغلقه عند انتهاء الحالة.
@contextmanager
def local_server(handler):
    with ThreadingHTTPServer(("127.0.0.1",0), handler) as server:
        t=Thread(target=server.serve_forever,kwargs={"poll_interval":0.05},daemon=True)
        t.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            t.join(timeout=2)

# يرسل طلب GET محليًا ويقرأ الحالة والجسم قبل إغلاق الاتصال.
def get(port, path):
    conn=http.client.HTTPConnection("127.0.0.1",port,timeout=3)
    try:
        conn.request("GET",path)
        res=conn.getresponse()
        return res.status,res.read()
    finally:
        conn.close()

# يتحقق من نتيجة كل طلب ومن وصوله فعليًا إلى الخدمة التجريبية أو توقفه قبلها.
def run():
    upstream_calls=[]
    # يمثّل الخدمة التي يستقبل منها المختبر الرد بعد السماح.
    class Upstream(Handler):
        # يعدّ الطلبات التي وصلت إلى المورد التجريبي ويعيد ردًا ثابتًا.
        def do_GET(self):
            if self.path!="/fixture":
                self.reply(404,b"not-found")
                return
            upstream_calls.append(self.path)
            self.reply(200,b"response-from-test-service")
    with local_server(Upstream) as upstream_port:
        # يمثّل طبقة التمرير في الاختبار دون التأثير على البوابة العاملة.
        class Gate(Handler):
            # يمنع أو يمرّر الطلب المحلي طبقًا لقرار السياسة المعزولة.
            def do_GET(self):
                if self.path not in CASES:
                    self.reply(404,b"not-found")
                    return
                try:
                    decision=policy(self.path)
                except (OSError, RuntimeError, ValueError):
                    self.reply(503,b"policy-unavailable")
                    return
                if decision=="Allow":
                    try:
                        status,body=get(upstream_port,"/fixture")
                    except OSError:
                        status,body=502,b"upstream-unavailable"
                    self.reply(status,body)
                elif decision=="MFARequired":
                    self.reply(403,b"step-up-required")
                elif decision=="Blacklist":
                    self.reply(403,b"denied")
                else:
                    self.reply(503,b"unknown-policy-decision")
        with local_server(Gate) as gate_port:
            for path,status,body,forward in [
                ("/normal",200,b"response-from-test-service",True),
                ("/step-up",403,b"step-up-required",False),
                ("/verified",200,b"response-from-test-service",True),
                ("/blocked",403,b"denied",False),
                ("/store-down",503,b"policy-unavailable",False),
            ]:
                before=len(upstream_calls)
                assert get(gate_port,path)==(status,body), path
                assert len(upstream_calls)-before==int(forward), path
                print("PASS",path,"HTTP",status,"reached upstream" if forward else "did not reach upstream")
    print("5 passed. Isolated fixture; no change to the running gateway.")

if __name__=="__main__":
    run()
