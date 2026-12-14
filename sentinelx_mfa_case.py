"""Local SentinelX MFA test case. Does not use or change the running gateway."""
import os
import secrets
import sys

from fastapi import FastAPI, HTTPException
from redis import Redis
from redis.exceptions import RedisError

import sentinelx_mfa_terminal as cli
from sentinelx_mfa import MFASession, MFAVerification, install_mfa


# يشغّل تجربة التحقق في مساحة معزولة على Redis بدل استخدام مفتاح البوابة العاملة.
def launch(smoke=False):
    redis = Redis(host="127.0.0.1", port=6379, decode_responses=True,
                  socket_timeout=2, socket_connect_timeout=2)
    prefix = "sentinelx:isolated-demo:" + secrets.token_hex(16) + ":"
    keys = set()

    # يعزل مفاتيح كل تجربة ويسجّلها لحذف بيانات التجربة عند الانتهاء.
    def scoped(name):
        key = prefix + name
        keys.add(key)
        return key

    app = FastAPI()
    install_mfa(app, redis, scoped, lambda: None)
    routes = {
        "/iam/mfa/enroll": MFASession,
        "/iam/mfa/challenge": MFASession,
        "/iam/verify-otp/": MFAVerification,
        "/iam/mfa/status": MFASession,
    }
    handlers = {r.path: r.endpoint for r in app.routes if r.path in routes}
    previous = os.environ.get("SENTINELX_API_KEY")
    os.environ["SENTINELX_API_KEY"] = "local-demo-only-" + secrets.token_urlsafe(24)
    smoke_secret = None
    smoke_attempt = 0
    if smoke:
        import pyotp

    # يمرّر طلب الاختبار إلى نفس منطق التحقق دون تشغيل خادم إضافي.
    def call(_local_key, path, payload):
        nonlocal smoke_secret
        try:
            result = handlers[path](routes[path](**payload))
        except HTTPException as exc:
            if exc.status_code == 401 and path == "/iam/verify-otp/":
                raise cli.IncorrectCode("Code rejected.")
            raise RuntimeError(f"MFA {exc.status_code}: {exc.detail}") from None
        if smoke and path == "/iam/mfa/enroll":
            smoke_secret = result["secret"]
        return result

    # يولّد رمزًا داخليًا لفحص آلي بحساب الاختبار فقط دون عرضه.
    def smoke_code(_prompt):
        nonlocal smoke_attempt
        seconds = redis.time()[0]
        offset = 30 if smoke_attempt == 0 else 0
        smoke_attempt += 1
        return pyotp.TOTP(smoke_secret).at(seconds - offset)

    try:
        redis.ping()
        if smoke:
            messages = []
            cli.run(call=call, read=smoke_code, pause=lambda _: None, out=messages.append)
            if "SentinelX verified this demo session. This is not device access." not in messages:
                raise RuntimeError("Demo session was not verified.")
            print("PASS: granted a new test session after enrollment and fresh TOTP with local Redis.")
        else:
            print("SentinelX isolated Authenticator case. No existing gateway API key is needed.")
            print("Keep this terminal open and add the new account using Manual Entry / Time-based.")
            cli.run(call=call)
    finally:
        if previous is None:
            os.environ.pop("SENTINELX_API_KEY", None)
        else:
            os.environ["SENTINELX_API_KEY"] = previous
        try:
            if keys:
                redis.delete(*keys)
        finally:
            redis.close()


if __name__ == "__main__":
    try:
        launch(smoke="--self-test" in sys.argv[1:])
    except (EOFError, KeyboardInterrupt):
        print("\nDemo cancelled.")
        sys.exit(1)
    except (RedisError, RuntimeError, cli.getpass.GetPassWarning) as exc:
        print("Demo stopped:", exc)
        sys.exit(1)
