"""Zero-Trust IAM evaluation, session tracking, and UEBA v2 monitoring routes."""
import hashlib
import json

from datetime import datetime, timezone

import pandas as pd

from fastapi import BackgroundTasks, Depends, HTTPException, Request
from redis.exceptions import RedisError

from sentinelx_gateway.schemas import IdentityInput


def step_up_signals(data):
    """Demo policy for ambiguous sessions; not a calibrated model score."""
    reasons = []
    if data.ip_rotations >= 2:
        reasons.append("repeated_ip_changes")
    if data.failed_attempts >= 3:
        reasons.append("recent_login_failures")
    if data.request_rate >= 100:
        reasons.append("high_request_rate")
    if (data.login_hour < 6 or data.login_hour >= 23) and data.ip_rotations:
        reasons.append("unusual_hour_with_ip_change")
    return reasons


def install_iam_routes(
    app,
    authenticate,
    *,
    redis_store,
    store,
    engine,
    save_event,
    evaluate_v2_monitor,
    logger,
    get_session_ttl,
):
    def identity_decision(data, ip, background_tasks):
        token_hash = hashlib.sha256(data.token.encode("utf-8")).hexdigest()
        blacklist_key = redis_store.key(f"blacklist:token:{token_hash}")
        if redis_store.call("exists", blacklist_key):
            return {
                "username": data.username,
                "decision": "Blacklist",
                "risk_score": 100,
                "cached": True,
                "detection_mode": "redis",
                "mfa_verified": False,
                "risk_factors": ["blacklisted_token"],
                "explanation": "This session token is already blacklisted.",
            }

        model_object = engine.require_model(engine.ueba_model, "UEBA")
        features = pd.DataFrame(
            [{
                "hour_of_day": data.login_hour,
                "ip_change_flag": int(data.ip_rotations > 0),
                "request_rate": data.request_rate,
                "failed_login_attempts": data.failed_attempts,
            }],
            columns=[
                "hour_of_day",
                "ip_change_flag",
                "request_rate",
                "failed_login_attempts",
            ],
        )
        try:
            anomaly = int(model_object.predict(features)[0]) == -1
        except Exception:
            logger.exception("UEBA prediction failed.")
            raise HTTPException(
                status_code=503,
                detail="UEBA prediction failed. Check server logs.",
            )

        reasons = [] if anomaly else step_up_signals(data)
        verified = False
        decision = "Blacklist" if anomaly else "Allow"
        risk_score = 85 if anomaly else (50 if reasons else 10)
        if reasons:
            user_hash = hashlib.sha256(data.username.encode("utf-8")).hexdigest()
            grant_key = redis_store.key(f"mfa:grant:{user_hash}:{token_hash}")
            verified = redis_store.call("get", grant_key) == "verified"
            if not verified:
                decision = "MFARequired"

        fresh = False
        if anomaly:
            fresh = redis_store.save_block(blacklist_key, username=data.username)

        risk_factors = (["ueba_anomaly"] if anomaly else []) + reasons
        if anomaly:
            explanation = "Behavioral anomaly model flagged this session; access was blocked."
        elif decision == "MFARequired":
            explanation = "Additional verification required: " + ", ".join(reasons) + "."
        elif verified:
            explanation = "Step-up verification satisfied for this session."
        else:
            explanation = "Session allowed: no anomaly or step-up signal detected."

        return {
            "username": data.username,
            "decision": decision,
            "risk_score": risk_score,
            "ueba_anomaly": anomaly,
            "mfa_verified": verified,
            "step_up_reasons": reasons,
            "risk_factors": risk_factors,
            "explanation": explanation,
            "cached": anomaly and not fresh,
            "detection_mode": "model",
        }

    def record_session(username, token, ip, result):
        user_hash = hashlib.sha256(username.encode("utf-8")).hexdigest()
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        record = {
            "username": username,
            "ip_address": ip,
            "last_seen": datetime.now(timezone.utc).isoformat(),
            "decision": result.get("decision"),
            "risk_score": result.get("risk_score"),
            "mfa_verified": bool(result.get("mfa_verified")),
        }
        try:
            redis_store.client.set(
                redis_store.key(f"session:{user_hash}:{token_hash}"),
                json.dumps(record),
                ex=get_session_ttl(),
            )
        except RedisError:
            logger.warning("Session tracking failed.", exc_info=True)

    @app.post("/analyze_identity", dependencies=[Depends(authenticate)])
    @app.post("/iam/evaluate-session/", dependencies=[Depends(authenticate)])
    def analyze_identity(
        data: IdentityInput,
        request: Request,
        background_tasks: BackgroundTasks,
    ):
        ip = data.ip_address or (
            request.client.host if request.client else "unknown"
        )
        result = identity_decision(data, ip, background_tasks)
        result["ueba_v2"] = evaluate_v2_monitor(data.username, ip)
        record_session(data.username, data.token, ip, result)
        result["event_recorded"] = save_event("IAM", ip, data.username, result)
        return result

    return {
        "analyze_identity": analyze_identity,
        "identity_decision": identity_decision,
        "record_session": record_session,
    }
