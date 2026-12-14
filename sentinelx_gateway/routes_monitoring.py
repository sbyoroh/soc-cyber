"""Health check, readiness, stats, session, and event history routes."""
from fastapi import Depends, Query


def install_monitoring_routes(
    app,
    authenticate,
    *,
    redis_store,
    store,
    engine,
    flags,
    get_sensor_monitor,
):
    @app.get("/")
    def root():
        return {
            "message": "SentinelX Unified Gateway is running.",
            "network_detection_mode": (
                "model" if engine.network_model is not None else "unavailable"
            ),
            "identity_detection_mode": (
                "model" if engine.ueba_model is not None else "unavailable"
            ),
            "identity_v2_mode": (
                "monitor-only"
                if engine.ueba_v2_bundle is not None
                else "unavailable"
            ),
            "firewall_enabled": flags["soar"],
            "soar_enabled": flags["soar"],
            "rabbitmq_enabled": flags["rabbitmq"],
            "sensor_model_monitor_enabled": get_sensor_monitor(),
        }

    @app.get("/ready", dependencies=[Depends(authenticate)])
    def readiness():
        redis_store.call("ping")
        engine.require_model(engine.network_model, "Network")
        engine.require_model(engine.ueba_model, "UEBA")
        return {
            "redis": "ready",
            "network_model": "ready",
            "ueba_model": "ready",
            "ueba_v2": (
                "monitor-only"
                if engine.ueba_v2_bundle is not None
                else "unavailable"
            ),
        }

    @app.get("/stats", dependencies=[Depends(authenticate)])
    def get_system_stats():
        values = redis_store.evaluate_stats()
        return {
            "threats_detected": int(values[0]),
            "threats_blocked": int(values[1]),
            "high_risk": int(values[2]),
            "blocked_ips": len(redis_store.scan("blacklist:ip:*")),
            "blocked_tokens": len(redis_store.scan("blacklist:token:*")),
            "active_sessions": len(redis_store.scan("session:*")),
            "verified_sessions": len(redis_store.scan("mfa:grant:*")),
            "pending_mfa_challenges": len(redis_store.scan("mfa:challenge:*")),
            "mfa_enrolled_accounts": len(redis_store.scan("mfa:secret:*")),
        }

    @app.get("/sessions", dependencies=[Depends(authenticate)])
    def list_sessions(limit: int = Query(default=100, ge=1, le=200)):
        prefix = redis_store.key("session:")
        keys = redis_store.scan("session:*", limit=limit)
        ttls = dict(zip(keys, redis_store.ttls(keys)))
        sessions = []
        for key in keys:
            suffix = key[len(prefix):] if key.startswith(prefix) else ""
            if ":" not in suffix:
                continue
            user_hash, token_hash = suffix.split(":", 1)
            raw = redis_store.call("get", key)
            if not raw:
                continue
            try:
                import json

                record = json.loads(raw)
            except (TypeError, ValueError):
                continue
            if not isinstance(record, dict):
                continue
            grant_key = redis_store.key(f"mfa:grant:{user_hash}:{token_hash}")
            verified = int(redis_store.call("ttl", grant_key)) > 0
            sessions.append({
                "username": record.get("username"),
                "ip_address": record.get("ip_address"),
                "last_seen": record.get("last_seen"),
                "decision": record.get("decision"),
                "risk_score": record.get("risk_score"),
                "mfa_verified": verified,
                "remaining_seconds": max(0, int(ttls.get(key, -1))),
            })
        sessions.sort(key=lambda item: item.get("last_seen") or "", reverse=True)
        return {"sessions": sessions, "count": len(sessions)}

    @app.get("/events", dependencies=[Depends(authenticate)])
    def get_events(limit: int = Query(default=100, ge=1, le=500)):
        return {"events": store.get_events(limit)}

    return {
        "root": root,
        "readiness": readiness,
        "get_system_stats": get_system_stats,
        "list_sessions": list_sessions,
        "get_events": get_events,
    }
