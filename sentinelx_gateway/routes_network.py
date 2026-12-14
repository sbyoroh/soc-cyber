"""Network detection and sensor telemetry routes."""
import math

from fastapi import BackgroundTasks, Depends, HTTPException

from sentinelx_gateway.schemas import NetworkInput, SensorReading


def install_network_routes(
    app,
    authenticate,
    *,
    redis_store,
    store,
    engine,
    save_event,
    schedule_integrations,
    flags,
    logger,
    get_sensor_monitor,
):
    def network_decision(data, background_tasks):
        trusted = store.whitelist_lookup(data.ip_address)
        blacklist_key = redis_store.key(f"blacklist:ip:{data.ip_address}")

        if not trusted and redis_store.call("exists", blacklist_key):
            return {
                "status": "Malicious",
                "action": "RedisBlocked",
                "cached": True,
                "detection_mode": "redis",
                "explanation": "Source IP is already blocked in Redis.",
            }

        attack = engine.predict_network(data)
        explanation = engine.explain_network(data)
        explanation_text = (
            explanation.get("summary") if explanation else None
        )

        if trusted:
            if attack:
                redis_store.call("incr", redis_store.key("threats_detected"))
            return {
                "status": "Malicious" if attack else "Safe",
                "action": "Whitelisted",
                "cached": False,
                "detection_mode": "model",
                "shap": explanation,
                "explanation": explanation_text,
            }

        if not attack:
            return {
                "status": "Safe",
                "action": "Pass",
                "cached": False,
                "detection_mode": "model",
                "shap": explanation,
                "explanation": explanation_text,
            }

        fresh = redis_store.save_block(blacklist_key)

        if fresh:
            schedule_integrations(
                background_tasks,
                {
                    "event_type": "network_threat",
                    "ip": data.ip_address,
                    "username": "N/A",
                    "risk_score": 99,
                    "decision": "RedisBlocked",
                },
                blocked=True,
                enable_soar=flags["soar"],
                enable_rabbitmq=flags["rabbitmq"],
                logger=logger,
            )

        return {
            "status": "Malicious",
            "action": "RedisBlocked",
            "cached": not fresh,
            "detection_mode": "model",
            "shap": explanation,
            "explanation": explanation_text,
        }

    @app.post("/detect/", dependencies=[Depends(authenticate)])
    def detect_network(
        data: NetworkInput,
        background_tasks: BackgroundTasks,
    ):
        result = network_decision(data, background_tasks)
        result["event_recorded"] = save_event(
            "Network",
            data.ip_address,
            None,
            result,
        )
        return result

    @app.post(
        "/sensor/telemetry",
        dependencies=[Depends(authenticate)],
    )
    def sensor_telemetry(data: SensorReading):
        event = {
            **data.model_dump(),
            "kind": "Network",
            "username": None,
            "decision": "MonitorOnly",
            "status": "Unscored",
            "detection_mode": "sensor",
            "cached": False,
        }
        event["rate"] = round(data.spkts / data.window_seconds, 2)

        if get_sensor_monitor():
            try:
                sample = NetworkInput(
                    ip_address=data.ip_address,
                    spkts=data.spkts,
                    sbytes=data.sbytes,
                    rate=event["rate"],
                )
                model = engine.require_model(engine.network_model, "Network")
                try:
                    score = float(
                        model.predict_proba(engine.network_features(sample))[0, 1]
                    )
                except Exception as exc:
                    logger.exception("Network monitor prediction failed.")
                    raise HTTPException(
                        503, "Network monitor prediction unavailable."
                    ) from exc
                if not math.isfinite(score):
                    raise ValueError("Invalid network score")
                event["model_score"] = score
                event["monitor_threshold"] = 0.53
                event["model_observation"] = (
                    "Model flagged window"
                    if score > event["monitor_threshold"]
                    else "Model did not flag window"
                )
                event["status"] = "Scored"
                event["detection_mode"] = "sensor-model-monitor"
                explanation = engine.explain_network(sample)
                if explanation is not None:
                    event["shap"] = explanation
                    event["explanation"] = explanation.get("summary")
            except HTTPException:
                event["model_observation"] = "Model unavailable"
            except ValueError:
                event["model_observation"] = "Invalid computed rate"

        if not store.record_sensor(data.event_id, event):
            return {
                "recorded": True,
                "duplicate": True,
                "mode": "monitor-only",
            }
        return {
            "recorded": True,
            "duplicate": False,
            "mode": "monitor-only",
            "event_id": data.event_id,
            "model_observation": event.get("model_observation"),
        }

    return {
        "network_decision": network_decision,
        "detect_network": detect_network,
        "sensor_telemetry": sensor_telemetry,
    }
