# منطق التسجيل والتحقق برموز TOTP مع حفظ حالة الطلب والجلسة في Redis.
import hashlib
import hmac
import json
import secrets

import pyotp
from fastapi import Depends, HTTPException
from pydantic import BaseModel, Field
from redis.exceptions import RedisError, WatchError

# يحدد اسم الحساب المستخدم في عمليات التحقق الإضافي.
class MFAAccount(BaseModel):
    username: str = Field(min_length=1, max_length=128)


# يربط اسم الحساب بقيمة الجلسة التي يجري التحقق منها.
class MFASession(MFAAccount):
    token: str = Field(min_length=16, max_length=4096)


# يجمع بيانات الجلسة ومعرّف طلب التحقق والرمز المدخل.
class MFAVerification(MFASession):
    challenge_id: str = Field(pattern=r"^[a-f0-9]{48}$")
    code: str = Field(pattern=r"^[0-9]{6}$")


# يسجّل مسارات إعداد التحقق الإضافي وطلبه وفحص حالته في البوابة.
def install_mfa(app, client, key, authenticate):
    # يستخدم بصمة ثابتة للقيمة بدل وضعها مباشرةً في مفاتيح التخزين.
    def digest(value):
        return hashlib.sha256(value.encode()).hexdigest()

    # يحدد سجلات Redis الخاصة بسر الحساب، والإعداد المعلّق، والمحاولات السابقة.
    def account_keys(username):
        user = digest(username)
        return (
            key(f"mfa:secret:{user}"),
            key(f"mfa:pending:{user}"),
            key(f"mfa:last:{user}"),
            key(f"mfa:failures:{user}"),
        )

    # يقرأ الوقت من Redis حتى تستخدم عمليات التحقق ساعة واحدة.
    def clock():
        seconds, micros = client.time()
        return int(seconds) + int(micros) / 1_000_000

    # ينشئ طلب تحقق مؤقتًا مرتبطًا بالحساب والجلسة والغرض منه.
    def issue(data, purpose, secret):
        challenge_id = secrets.token_hex(24)
        record = json.dumps({
            "user": digest(data.username),
            "token": digest(data.token),
            "purpose": purpose,
            "secret_hash": digest(secret),
        }, sort_keys=True)
        client.set(key(f"mfa:challenge:{challenge_id}"), record, ex=180)
        return {
            "challenge_id": challenge_id,
            "expires_in": 180,
            "decision": "MFARequired",
        }

    # يبدأ ربط التطبيق بحساب جديد؛ لا يصبح الإعداد فعّالًا قبل تأكيد أول رمز.
    @app.post("/iam/mfa/enroll", dependencies=[Depends(authenticate)])
    def enroll(data: MFASession):
        try:
            active, pending, _, failures = account_keys(data.username)
            if int(client.get(failures) or 0) >= 5:
                raise HTTPException(429, "Try again after five minutes.")
            if client.exists(active):
                raise HTTPException(409, "MFA is already enrolled.")
            secret = pyotp.random_base32()
            if not client.set(pending, secret, nx=True, ex=300):
                raise HTTPException(409, "Enrollment pending; use its challenge or wait five minutes.")
            result = issue(data, "enroll", secret)
            result.update({
                "secret": secret,
                "provisioning_uri": pyotp.TOTP(secret).provisioning_uri(
                    name=data.username, issuer_name="SentinelX"
                ),
                "note": "Add secret to an authenticator; then verify to activate.",
            })
            return result
        except RedisError:
            raise HTTPException(503, "MFA storage unavailable.")

    # يطلب تحققًا لجلسة غير محظورة بعد اكتمال تسجيل الحساب.
    @app.post("/iam/mfa/challenge", dependencies=[Depends(authenticate)])
    def challenge(data: MFASession):
        try:
            active, _, _, failures = account_keys(data.username)
            if int(client.get(failures) or 0) >= 5:
                raise HTTPException(429, "Try again after five minutes.")
            if client.exists(key(f"blacklist:token:{digest(data.token)}")):
                raise HTTPException(403, "Session is blacklisted.")
            secret = client.get(active)
            if not secret:
                raise HTTPException(409, "Enroll MFA first.")
            return issue(data, "session", secret)
        except RedisError:
            raise HTTPException(503, "MFA storage unavailable.")

    # يتأكد من ارتباط الرمز بالطلب الحالي ويسجّل النتيجة دون السماح بإعادة استعماله.
    @app.post("/iam/verify-otp/", dependencies=[Depends(authenticate)])
    def verify(data: MFAVerification):
        active, pending, last, failures = account_keys(data.username)
        challenge_key = key(f"mfa:challenge:{data.challenge_id}")
        blacklist = key(f"blacklist:token:{digest(data.token)}")
        grant = key(f"mfa:grant:{digest(data.username)}:{digest(data.token)}")
        try:
            for _ in range(5):
                try:
                    with client.pipeline() as pipe:
                        pipe.watch(challenge_key, active, pending, last, failures, blacklist)
                        raw = pipe.get(challenge_key)
                        if not raw:
                            raise HTTPException(410, "Challenge expired or consumed.")
                        record = json.loads(raw)
                        if (record["user"] != digest(data.username)
                                or record["token"] != digest(data.token)):
                            raise HTTPException(403, "Challenge does not match this session.")
                        if int(pipe.get(failures) or 0) >= 5:
                            raise HTTPException(429, "Try again after five minutes.")
                        enrolling = record["purpose"] == "enroll"
                        secret = pipe.get(pending if enrolling else active)
                        if not secret or digest(secret) != record["secret_hash"]:
                            raise HTTPException(410, "Enrollment or challenge is no longer valid.")
                        if enrolling and pipe.exists(active):
                            raise HTTPException(409, "MFA is already enrolled.")
                        if not enrolling and pipe.exists(blacklist):
                            raise HTTPException(403, "Session is blacklisted.")
                        counter = int(clock() // 30)
                        totp = pyotp.TOTP(secret)
                        matches = [
                            step for step in range(max(0, counter - 1), counter + 2)
                            if hmac.compare_digest(totp.at(step * 30), data.code)
                        ]
                        matched = max(matches) if matches else None
                        previous = int(pipe.get(last) or -1)
                        valid = matched is not None and matched > previous
                        if not valid:
                            pipe.multi()
                            pipe.incr(failures)
                            pipe.expire(failures, 300)
                            pipe.execute()
                            raise HTTPException(401, "Invalid or already-used code.")
                        pipe.multi()
                        pipe.set(last, matched, ex=86400)
                        pipe.delete(challenge_key, failures)
                        if enrolling:
                            pipe.set(active, secret)
                            pipe.delete(pending)
                        else:
                            pipe.set(grant, "verified", ex=300)
                        pipe.execute()
                        return {
                            "verified": True,
                            "purpose": record["purpose"],
                            "session_grant_seconds": 0 if enrolling else 300,
                            "note": "Enrollment does not create a session grant.",
                        }
                except WatchError:
                    continue
            raise HTTPException(409, "Concurrent update; retry.")
        except RedisError:
            raise HTTPException(503, "MFA storage unavailable.")

    # يعرض هل الحساب مسجّل والجلسة موثّقة، والمدة الباقية إن وجدت.
    @app.post("/iam/mfa/status", dependencies=[Depends(authenticate)])
    def status(data: MFASession):
        try:
            active, _, _, _ = account_keys(data.username)
            grant = key(f"mfa:grant:{digest(data.username)}:{digest(data.token)}")
            blocked = bool(client.exists(key(f"blacklist:token:{digest(data.token)}")))
            ttl = client.ttl(grant)
            return {
                "enrolled": bool(client.exists(active)),
                "session_verified": ttl > 0 and not blocked,
                "remaining_seconds": max(0, ttl) if not blocked else 0,
                "blacklisted": blocked,
            }
        except RedisError:
            raise HTTPException(503, "MFA storage unavailable.")
         
