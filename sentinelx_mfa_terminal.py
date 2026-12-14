"""Interactive localhost-only SentinelX TOTP demo."""
import getpass
import http.client
import json
import os
import re
import secrets
import sys
import warnings


# يطلب المدخل السري من ترمنال تفاعلي من غير إظهاره أثناء الكتابة.
def hidden(prompt):
    if not sys.stdin.isatty():
        raise RuntimeError("Open this demo in an interactive Windows terminal.")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        return getpass.getpass(prompt).strip()


# يميّز رفض رمز التحقق عن أخطاء الاتصال أو رفض مفتاح البوابة.
class IncorrectCode(RuntimeError):
    pass


# يرسل طلبات الديمو إلى البوابة المحلية ويحوّل أخطاءها إلى رسائل واضحة.
def post(key, path, payload):
    conn = http.client.HTTPConnection("127.0.0.1", 8001, timeout=5)
    try:
        conn.request("POST", path, json.dumps(payload),
                     {"X-API-Key": key, "Content-Type": "application/json"})
        reply = conn.getresponse()
        raw = reply.read(16384)
        if reply.status != 200:
            if reply.status == 401:
                try:
                    detail = json.loads(raw).get("detail")
                except (ValueError, AttributeError):
                    detail = None
                if path == "/iam/verify-otp/" and detail == "Invalid or already-used code.":
                    raise IncorrectCode("Incorrect or already-used authenticator code.")
                raise RuntimeError("SentinelX gateway API key rejected. This is not your six-digit code.")
            raise RuntimeError({
                410: "The challenge expired. Restart the demo to try again.",
                429: "Too many attempts. Wait five minutes.",
                503: "The local gateway's MFA storage is unavailable.",
            }.get(reply.status, f"The gateway returned HTTP {reply.status}."))
        return json.loads(raw)
    finally:
        conn.close()


# يقود المستخدم من إعداد حساب تجريبي إلى تأكيد الجلسة برمز جديد.
def run(call=post, read=hidden, pause=input, out=print):
    key = os.environ.get("SENTINELX_API_KEY") or read("SentinelX gateway API key (hidden): ")
    if not key:
        raise RuntimeError("An API key is required.")
    session = {"username": "terminal-demo-" + secrets.token_hex(5),
               "token": secrets.token_urlsafe(32)}

    # يتأكد من صيغة الرمز ويسمح بمحاولة أخرى داخل نفس الإعداد عند الرفض.
    def verify(challenge, prompt):
        for attempt in range(5):
            code = read(prompt)
            while not re.fullmatch(r"[0-9]{6}", code):
                code = read("Enter exactly six digits (hidden): ")
            try:
                result = call(key, "/iam/verify-otp/",
                              {**session, "challenge_id": challenge["challenge_id"], "code": code})
            except IncorrectCode:
                if attempt == 4:
                    raise RuntimeError("Five rejected codes. Wait five minutes before trying this account again.")
                out("Code rejected. In Authenticator, select " + session["username"]
                    + " and wait for a fresh code. This setup is still open.")
                continue
            if result.get("verified") is not True:
                raise RuntimeError("Verification was not confirmed.")
            return

    setup = call(key, "/iam/mfa/enroll", session)
    out("Add a time-based account in your authenticator: " + session["username"])
    out("Setup key (private; do not share): " + setup["secret"])
    verify(setup, "First six-digit code (hidden): ")
    out("Authenticator enrolled.")
    pause("Wait for the authenticator to show a NEW code, then press Enter. ")
    verify(call(key, "/iam/mfa/challenge", session), "New six-digit code (hidden): ")
    status = call(key, "/iam/mfa/status", session)
    if status.get("session_verified") is not True:
        raise RuntimeError("The gateway did not confirm this session.")
    out("SentinelX verified this demo session. This is not device access.")


if __name__ == "__main__":
    print("SentinelX Authenticator demo (localhost only)")
    try:
        run()
    except (OSError, ValueError, KeyError, RuntimeError, getpass.GetPassWarning) as exc:
        print("Demo stopped:", exc)
    except (EOFError, KeyboardInterrupt):
        print("\nDemo cancelled.")
    input("Press Enter to close.")
