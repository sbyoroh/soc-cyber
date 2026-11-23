import hashlib
import hmac
import ipaddress
import json
import logging
import os
import pickle
from pathlib import Path

import joblib
import pandas as pd
import redis
import requests

from fastapi import (
    BackgroundTasks,
    Depends,
    FastAPI,
    HTTPException,
    Request,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import APIKeyHeader
from pydantic import (
    AliasChoices,
    BaseModel,
    Field,
    field_validator,
)
from redis.backoff import NoBackoff
from redis.exceptions import RedisError
from redis.retry import Retry


# =========================================================
# Configuration
# =========================================================

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("sentinelx")

BASE_DIR = Path(__file__).resolve().parent
API_KEY = os.getenv("SENTINELX_API_KEY", "").strip()

REDIS_URL = os.getenv(
    "SENTINELX_REDIS_URL",
    "redis://127.0.0.1:6379/0",
)
PREFIX = os.getenv(
    "SENTINELX_REDIS_NAMESPACE",
    "sentinelx",
).rstrip(":")

BLOCK_TTL = 86400

# Optional external integrations.
# Disabled by default for the Redis-only simulation.
ENABLE_SOAR = (
    os.getenv("SENTINELX_ENABLE_SOAR", "false").lower() == "true"
)
ENABLE_RABBITMQ = (
    os.getenv("SENTINELX_ENABLE_RABBITMQ", "false").lower()
    == "true"
)

app = FastAPI(
    title="SentinelX Unified Gateway",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:8501",
        "http://127.0.0.1:8501",
    ],
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "X-API-Key"],
)


# =========================================================
# Authentication
# =========================================================

api_key_header = APIKeyHeader(
    name="X-API-Key",
    auto_error=False,
)


def authenticate(key=Depends(api_key_header)):
    if not API_KEY:
        raise HTTPException(
            status_code=503,
            detail="SENTINELX_API_KEY is not configured.",
        )

    if not key or not hmac.compare_digest(key, API_KEY):
        raise HTTPException(
            status_code=401,
            detail="Invalid API key.",
        )


# =========================================================
# Redis
# =========================================================

redis_client = redis.Redis.from_url(
    REDIS_URL,
    decode_responses=True,
    socket_connect_timeout=3,
    socket_timeout=3,
    retry=Retry(NoBackoff(), 0),
)


def redis_call(method, *args, **kwargs):
    try:
        return getattr(redis_client, method)(*args, **kwargs)
    except RedisError:
        logger.exception("Redis operation failed: %s", method)
        raise HTTPException(
            status_code=503,
            detail="Redis unavailable. Check the Redis service.",
        )


def redis_key(suffix):
    return f"{PREFIX}:{suffix}"


# Atomic blacklist + counters update.
# Existing blocks do not increase counters or renew their TTL.
BLOCK_SCRIPT = """
local clock = redis.call('TIME')
local now = tonumber(clock[1]) + tonumber(clock[2]) / 1000000

redis.call('ZREMRANGEBYSCORE', KEYS[4], '-inf', now)

if redis.call('EXISTS', KEYS[3]) == 1 then
    return 0
end

redis.call('SET', KEYS[3], 'blocked', 'EX', ARGV[1])
redis.call('INCR', KEYS[1])
redis.call('INCR', KEYS[2])

if ARGV[2] ~= '' then
    redis.call(
        'ZADD',
        KEYS[4],
        now + tonumber(ARGV[1]),
        ARGV[2]
    )
end

return 1
"""


def save_block(blacklist_key, username=None):
    user_hash = ""
    if username:
        user_hash = hashlib.sha256(
            username.encode("utf-8")
        ).hexdigest()

    created = redis_call(
        "eval",
        BLOCK_SCRIPT,
        4,
        redis_key("threats_detected"),
        redis_key("threats_blocked"),
        blacklist_key,
        redis_key("high_risk_accounts"),
        BLOCK_TTL,
        user_hash,
    )

    return bool(created)


STATS_SCRIPT = """
local clock = redis.call('TIME')
local now = tonumber(clock[1]) + tonumber(clock[2]) / 1000000

redis.call('ZREMRANGEBYSCORE', KEYS[3], '-inf', now)

return {
    tonumber(redis.call('GET', KEYS[1]) or '0'),
    tonumber(redis.call('GET', KEYS[2]) or '0'),
    redis.call('ZCARD', KEYS[3])
}
"""


# =========================================================
# AI models
# =========================================================

def model_path(variable, default_filename):
    path = Path(os.getenv(variable, default_filename))
    if not path.is_absolute():
        path = BASE_DIR / path
    return path


network_model = None
ueba_model = None

# Load each model independently.
# Only load trusted model artifacts.
try:
    path = model_path(
        "SENTINELX_NETWORK_MODEL",
        "xgb_model_light.pkl",
    )
    with path.open("rb") as model_file:
        network_model = pickle.load(model_file)

    logger.info("Network model loaded.")
except Exception:
    logger.exception("Network model could not be loaded.")

try:
    path = model_path(
        "SENTINELX_UEBA_MODEL",
        "ueba_model.pkl",
    )
    ueba_model = joblib.load(path)

    logger.info("UEBA model loaded.")
except Exception:
    logger.exception("UEBA model could not be loaded.")


def require_model(model_object, name):
    if model_object is None:
        raise HTTPException(
            status_code=503,
            detail=f"{name} model is not loaded. Check server logs.",
        )
    return model_object


# =========================================================
# Input validation
# =========================================================

class NetworkInput(BaseModel):
    ip_address: str
    spkts: int = Field(ge=0)
    sbytes: int = Field(ge=0)
    rate: float = Field(ge=0, allow_inf_nan=False)

    @field_validator("ip_address")
    @classmethod
    def validate_ip(cls, value):
        return str(ipaddress.ip_address(value))


class IdentityInput(BaseModel):
    username: str = Field(min_length=1, max_length=128)
    token: str = Field(min_length=16, max_length=4096)
    ip_address: str | None = None

    login_hour: float = Field(
        default=12,
        ge=0,
        lt=24,
        allow_inf_nan=False,
    )
    ip_rotations: int = Field(default=0, ge=0)
    request_rate: float = Field(
        default=10,
        ge=0,
        allow_inf_nan=False,
        validation_alias=AliasChoices(
            "request_rate",
            "access_velocity",
        ),
    )
    failed_attempts: int = Field(default=0, ge=0)

    @field_validator("ip_address")
    @classmethod
    def validate_ip(cls, value):
        if value is None:
            return None
        return str(ipaddress.ip_address(value))


# =========================================================
# Optional SOAR and RabbitMQ integrations
# =========================================================

def trigger_n8n_soar(
    event_type,
    ip,
    username,
    risk_score,
    decision,
):
    url = os.getenv(
        "SENTINELX_SOAR_URL",
        "http://127.0.0.1:5678/webhook/sentinelx-alert",
    )

    payload = {
        "event_type": event_type,
        "ip": ip,
        "username": username,
        "score": risk_score,
        "decision": decision,
    }

    try:
        response = requests.post(
            url,
            json=payload,
            timeout=3,
        )
        response.raise_for_status()
    except requests.RequestException:
        logger.error("SOAR delivery failed.")


def publish_to_rabbitmq(event_data):
    connection = None

    try:
        import pika

        parameters = pika.ConnectionParameters(
            host=os.getenv(
                "SENTINELX_RABBITMQ_HOST",
                "127.0.0.1",
            ),
            connection_attempts=1,
            socket_timeout=3,
            stack_timeout=5,
            blocked_connection_timeout=3,
        )

        connection = pika.BlockingConnection(parameters)
        channel = connection.channel()

        channel.queue_declare(queue="iam_risk_logs")
        channel.basic_publish(
            exchange="",
            routing_key="iam_risk_logs",
            body=json.dumps(event_data),
        )
    except Exception:
        logger.error("RabbitMQ publishing failed.")
    finally:
        if connection is not None and connection.is_open:
            try:
                connection.close()
            except Exception:
                logger.error("RabbitMQ connection close failed.")


def schedule_integrations(tasks, event, blocked):
    if ENABLE_RABBITMQ:
        tasks.add_task(publish_to_rabbitmq, event)

    if blocked and ENABLE_SOAR:
        tasks.add_task(
            trigger_n8n_soar,
            event["event_type"],
            event["ip"],
            event["username"],
            event["risk_score"],
            event["decision"],
        )


# =========================================================
# Health and statistics
# =========================================================

@app.get("/")
def root():
    return {
        "message": "SentinelX Unified Gateway is running.",
        "network_detection_mode": (
            "model" if network_model is not None else "unavailable"
        ),
        "identity_detection_mode": (
            "model" if ueba_model is not None else "unavailable"
        ),
        # No OS firewall commands are executed by this gateway.
        # SOAR may perform external actions if explicitly enabled.
        "firewall_enabled": ENABLE_SOAR,
        "soar_enabled": ENABLE_SOAR,
        "rabbitmq_enabled": ENABLE_RABBITMQ,
    }


@app.get("/ready", dependencies=[Depends(authenticate)])
def readiness():
    redis_call("ping")
    require_model(network_model, "Network")
    require_model(ueba_model, "UEBA")

    return {
        "redis": "ready",
        "network_model": "ready",
        "ueba_model": "ready",
    }


@app.get("/stats", dependencies=[Depends(authenticate)])
def get_system_stats():
    values = redis_call(
        "eval",
        STATS_SCRIPT,
        3,
        redis_key("threats_detected"),
        redis_key("threats_blocked"),
        redis_key("high_risk_accounts"),
    )

    return {
        "threats_detected": int(values[0]),
        "threats_blocked": int(values[1]),
        "high_risk": int(values[2]),
    }


# =========================================================
# Identity detection
# =========================================================

@app.post(
    "/analyze_identity",
    dependencies=[Depends(authenticate)],
)
@app.post(
    "/iam/evaluate-session/",
    dependencies=[Depends(authenticate)],
)
def analyze_identity(
    data: IdentityInput,
    request: Request,
    background_tasks: BackgroundTasks,
):
    token_hash = hashlib.sha256(
        data.token.encode("utf-8")
    ).hexdigest()

    blacklist_key = redis_key(
        f"blacklist:token:{token_hash}"
    )

    if redis_call("exists", blacklist_key):
        return {
            "username": data.username,
            "decision": "Blacklist",
            "risk_score": 100,
            "cached": True,
            "detection_mode": "redis",
        }

    model_object = require_model(ueba_model, "UEBA")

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

    decision = "Blacklist" if anomaly else "Allow"
    risk_score = 85 if anomaly else 10

    fresh = False
    if anomaly:
        fresh = save_block(
            blacklist_key,
            username=data.username,
        )

    ip = data.ip_address
    if ip is None:
        ip = request.client.host if request.client else "unknown"

    event = {
        "event_type": "identity_threat" if anomaly else "identity_allow",
        "ip": ip,
        "username": data.username,
        "risk_score": risk_score,
        "decision": decision,
    }

    # Do not duplicate integrations for concurrent cached blocks.
    if not anomaly or fresh:
        schedule_integrations(
            background_tasks,
            event,
            blocked=anomaly,
        )

    return {
        "username": data.username,
        "decision": decision,
        "risk_score": risk_score,
        "ueba_anomaly": anomaly,
        "cached": anomaly and not fresh,
        "detection_mode": "model",
    }


# =========================================================
# Network detection
# =========================================================

@app.post("/detect/", dependencies=[Depends(authenticate)])
def detect_network(
    data: NetworkInput,
    background_tasks: BackgroundTasks,
):
    blacklist_key = redis_key(
        f"blacklist:ip:{data.ip_address}"
    )

    if redis_call("exists", blacklist_key):
        return {
            "status": "Malicious",
            "action": "RedisBlocked",
            "cached": True,
            "detection_mode": "redis",
        }

    model_object = require_model(
        network_model,
        "Network",
    )

    features = pd.DataFrame(
        [{
            "spkts": data.spkts,
            "sbytes": data.sbytes,
            "rate": data.rate,
        }],
        columns=["spkts", "sbytes", "rate"],
    )

    try:
        attack = int(model_object.predict(features)[0]) == 1
    except Exception:
        logger.exception("Network prediction failed.")
        raise HTTPException(
            status_code=503,
            detail="Network prediction failed. Check server logs.",
        )

    if not attack:
        return {
            "status": "Safe",
            "action": "Pass",
            "cached": False,
            "detection_mode": "model",
        }

    fresh = save_block(blacklist_key)

    if fresh:
        event = {
            "event_type": "network_threat",
            "ip": data.ip_address,
            "username": "N/A",
            "risk_score": 99,
            "decision": "RedisBlocked",
        }

        schedule_integrations(
            background_tasks,
            event,
            blocked=True,
        )

    return {
        "status": "Malicious",
        "action": "RedisBlocked",
        "cached": not fresh,
        "detection_mode": "model",

    }
# ===== Persistent event history =====
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from fastapi import Query

EVENT_DB = BASE_DIR / "sentinelx_events.sqlite3"

_EVENT_SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    payload TEXT NOT NULL
)
"""


def save_event(kind, ip, username, result):
    event = {
        "kind": kind,
        "ip_address": ip,
        "username": username,
        "decision": result.get("decision", result.get("action")),
        "status": result.get("status"),
        "risk_score": result.get("risk_score"),
        "detection_mode": result.get("detection_mode"),
        "cached": bool(result.get("cached", False)),
    }

    try:
        with closing(sqlite3.connect(EVENT_DB, timeout=10)) as conn:
            conn.execute(_EVENT_SCHEMA)
            conn.execute(
                "INSERT INTO incidents(timestamp, payload) VALUES (?, ?)",
                (
                    datetime.now(timezone.utc).isoformat(),
                    json.dumps(event),
                ),
            )
            conn.commit()
        return True

    except sqlite3.Error:
        logger.exception("Event storage failed")
        return False


_original_identity_handler = analyze_identity
_original_network_handler = detect_network

# Replace the registered handlers with versions that also save events.
app.router.routes[:] = [
    route
    for route in app.router.routes
    if getattr(route, "path", None) not in {
        "/analyze_identity",
        "/iam/evaluate-session/",
        "/detect/",
        "/events",
    }
]


@app.post("/analyze_identity", dependencies=[Depends(authenticate)])
@app.post("/iam/evaluate-session/", dependencies=[Depends(authenticate)])
def logged_identity(
    data: IdentityInput,
    request: Request,
    background_tasks: BackgroundTasks,
):
    result = _original_identity_handler(
        data, request, background_tasks
    )

    ip = data.ip_address or (
        request.client.host if request.client else "unknown"
    )

    result["event_recorded"] = save_event(
        "IAM", ip, data.username, result
    )
    return result


@app.post("/detect/", dependencies=[Depends(authenticate)])
def logged_network(
    data: NetworkInput,
    background_tasks: BackgroundTasks,
):
    result = _original_network_handler(data, background_tasks)

    result["event_recorded"] = save_event(
        "Network", data.ip_address, None, result
    )
    return result


@app.get("/events", dependencies=[Depends(authenticate)])
def get_events(limit: int = Query(default=100, ge=1, le=500)):
    try:
        with closing(sqlite3.connect(EVENT_DB, timeout=10)) as conn:
            conn.execute(_EVENT_SCHEMA)
            rows = conn.execute(
                """
                SELECT id, timestamp, payload
                FROM incidents
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()

        return {
            "events": [
                {
                    "id": row[0],
                    "timestamp": row[1],
                    **json.loads(row[2]),
                }
                for row in rows
            ]
        }

    except sqlite3.Error:
        logger.exception("Event retrieval failed")
        raise HTTPException(
            status_code=503,
            detail="Event storage unavailable",
        )


app.openapi_schema = None