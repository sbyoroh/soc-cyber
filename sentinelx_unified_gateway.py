# بوابة SentinelX الموحدة لقرارات الشبكة والهوية، وسجل الأحداث والتكاملات.
import hashlib
import hmac
import ipaddress
import json
import logging
import math
import os
import pickle
import sqlite3
import uuid

from contextlib import closing
from datetime import datetime, timezone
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
    Query,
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

from sentinelx_mfa import install_mfa


# =========================================================
# Configuration
# =========================================================

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("sentinelx")

BASE_DIR = Path(__file__).resolve().parent
EVENT_DB = BASE_DIR / "sentinelx_events.sqlite3"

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

ENABLE_SOAR = (
    os.getenv("SENTINELX_ENABLE_SOAR", "false").lower()
    == "true"
)

ENABLE_RABBITMQ = (
    os.getenv("SENTINELX_ENABLE_RABBITMQ", "false").lower()
    == "true"
)

SENSOR_MODEL_MONITOR = (
    os.getenv("SENTINELX_SENSOR_MODEL_MONITOR", "false").lower() == "true"
)

UEBA_TIMEZONE = os.getenv(
    "SENTINELX_UEBA_TIMEZONE",
    "Africa/Cairo",
)

app = FastAPI(
    title="SentinelX Unified Gateway",
    version="1.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:8501",
        "http://127.0.0.1:8501",
        "http://localhost:8502",
        "http://127.0.0.1:8502",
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


# يقارن مفتاح الطلب بالمفتاح المهيأ للبوابة ويرفض الطلب إذا غاب أو لم يطابقه.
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


# يضيف مساحة أسماء SentinelX إلى مفتاح Redis لعزل مفاتيحه عن غيره.
def redis_key(suffix):
    return f"{PREFIX}:{suffix}"


# ينفّذ العملية على Redis ويعيد خطأ خدمة واضحًا إذا تعذّر الاتصال.
def redis_call(method, *args, **kwargs):
    try:
        return getattr(redis_client, method)(*args, **kwargs)
    except RedisError:
        logger.exception("Redis operation failed: %s", method)
        raise HTTPException(
            status_code=503,
            detail="Redis unavailable. Check the Redis service.",
        )


# يجمّع تحديث الحظر والعدادات في عملية Redis واحدة.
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

# يحسب العدادات الحالية بعد استبعاد القيود المنتهية.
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


# يحفظ قرار الحظر ويحدّث العدادات بصورة متسقة دون عدّ القرار المكرر مرتين.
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


# =========================================================
# Models
# =========================================================

def model_path(variable, default_filename):
    path = Path(os.getenv(variable, default_filename))
    return path if path.is_absolute() else BASE_DIR / path


network_model = None
ueba_model = None
ueba_v2_bundle = None

V2_FEATURES = [
    "hour_sin",
    "hour_cos",
    "weekend",
    "ip_changed",
    "log_requests_60s",
]

try:
    with model_path(
        "SENTINELX_NETWORK_MODEL",
        "xgb_model_light.pkl",
    ).open("rb") as model_file:
        network_model = pickle.load(model_file)

    logger.info("Network model loaded.")

except Exception:
    logger.exception("Network model could not be loaded.")


try:
    ueba_model = joblib.load(
        model_path("SENTINELX_UEBA_MODEL", "ueba_model.pkl")
    )
    logger.info("UEBA model loaded.")

except Exception:
    logger.exception("UEBA model could not be loaded.")


try:
    candidate = joblib.load(
        model_path(
            "SENTINELX_UEBA_V2_MODEL",
            "ueba_model_v2.pkl",
        )
    )

    if (
        not isinstance(candidate, dict)
        or candidate.get("version") != 2
        or candidate.get("feature_version")
        != "causal_account_activity_v1"
        or candidate.get("features") != V2_FEATURES
        or not math.isfinite(float(candidate["threshold"]))
        or not hasattr(candidate.get("model"), "score_samples")
    ):
        raise ValueError("Unexpected UEBA v2 artifact.")

    ueba_v2_bundle = candidate
    logger.info("UEBA v2 loaded: monitor-only.")

except Exception:
    logger.exception(
        "UEBA v2 unavailable; existing decisions remain active."
    )


# يمنع إصدار قرار بالنموذج إذا لم يكن متاحًا بدل التخمين.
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

    # يحوّل عنوان الشبكة المدخل إلى صيغة معيارية أو يرفضه إذا لم يكن صالحًا.
    @field_validator("ip_address")
    @classmethod
    def validate_ip(cls, value):
        return str(ipaddress.ip_address(value.strip()))


# يحدد مدخلات تقييم جلسة الهوية مثل الساعة وتغيّر العنوان ومعدل الطلبات.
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

    # يقبل غياب العنوان الاختياري، ويطبّع صيغته عندما يكون موجودًا.
    @field_validator("ip_address")
    @classmethod
    def validate_ip(cls, value):
        if value is None:
            return None
        return str(ipaddress.ip_address(value.strip()))


# يوسّع مدخلات الشبكة بالحقول التي يحتاجها استقبال القياس من الحساس.
class SensorReading(NetworkInput):
    event_id: str = Field(min_length=16, max_length=64)
    window_seconds: float = Field(
        gt=0,
        le=86400,
        allow_inf_nan=False,
    )


# يحدد شكل طلب إضافة عنوان موثوق أو حذفه.
class WhitelistIP(BaseModel):
    ip_address: str

    # يوحّد صيغة العنوان قبل مقارنته بعناوين قائمة الثقة.
    @field_validator("ip_address")
    @classmethod
    def normalize_ip(cls, value):
        return str(ipaddress.ip_address(value.strip()))


# =========================================================
# Persistent event history
# =========================================================

EVENT_SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    payload TEXT NOT NULL
)
"""

# يعرّف تخزين العناوين الموثوقة محليًا في SQLite.
WHITELIST_SCHEMA = """
CREATE TABLE IF NOT EXISTS trusted_ips (
    ip_address TEXT PRIMARY KEY,
    added_at TEXT NOT NULL
)
"""


# يحفظ نتيجة التقييم والحقول المعروضة في سجل الأحداث المحلي.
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
        "ueba_v2": result.get("ueba_v2"),
        "mfa_verified": result.get("mfa_verified"),
        "step_up_reasons": result.get("step_up_reasons"),
    }

    if kind == "Network" and result.get("shap") is not None:
        event["shap"] = result["shap"]

    try:
        with closing(
            sqlite3.connect(EVENT_DB, timeout=10)
        ) as conn:
            conn.execute(EVENT_SCHEMA)
            conn.execute(
                "INSERT INTO incidents(timestamp, payload) "
                "VALUES (?, ?)",
                (
                    datetime.now(timezone.utc).isoformat(),
                    json.dumps(event),
                ),
            )
            conn.commit()

        return True

    except sqlite3.Error:
        logger.exception("Event storage failed.")
        return False


# يسترجع عددًا محدودًا من الأحداث الأخيرة من قاعدة البيانات المحلية.
@app.get("/events", dependencies=[Depends(authenticate)])
def get_events(limit: int = Query(default=100, ge=1, le=500)):
    try:
        with closing(
            sqlite3.connect(EVENT_DB, timeout=10)
        ) as conn:
            conn.execute(EVENT_SCHEMA)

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
        logger.exception("Event retrieval failed.")
        raise HTTPException(
            status_code=503,
            detail="Event storage unavailable.",
        )


# =========================================================
# Optional integrations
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

    try:
        response = requests.post(
            url,
            json={
                "event_type": event_type,
                "ip": ip,
                "username": username,
                "score": risk_score,
                "decision": decision,
            },
            timeout=3,
        )
        response.raise_for_status()

    except requests.RequestException:
        logger.error("SOAR delivery failed.")


# ينشر حدث الأمان في صف الرسائل إذا كانت الخدمة مهيأة.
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
        logger.exception("RabbitMQ publishing failed.")

    finally:
        if connection is not None and connection.is_open:
            try:
                connection.close()
            except Exception:
                logger.error("RabbitMQ connection close failed.")


# يضع إرسال الأحداث والتكاملات في الخلفية بدل إطالة زمن رد البوابة.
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
# UEBA v2: monitor-only
# =========================================================

V2_CONTEXT_SCRIPT = """
local t = redis.call('TIME')
local now = tonumber(t[1]) + tonumber(t[2]) / 1000000
local previous = redis.call('GET', KEYS[1])

redis.call(
    'ZREMRANGEBYSCORE',
    KEYS[2],
    '-inf',
    '(' .. tostring(now - 60)
)

redis.call('ZADD', KEYS[2], now, ARGV[2])
local count = redis.call('ZCARD', KEYS[2])

redis.call('EXPIRE', KEYS[2], 120)
redis.call('SET', KEYS[1], ARGV[1], 'EX', 86400)

local changed = 0
if previous and previous ~= ARGV[1] then
    changed = 1
end

return {changed, count, t[1], t[2]}
"""


# يسجّل قراءة UEBA v2 للمقارنة فقط من غير تغيير قرار السماح أو الحظر.
def evaluate_v2_monitor(username, ip):
    if ueba_v2_bundle is None:
        return {
            "mode": "monitor-only",
            "status": "unavailable",
        }

    try:
        normalized_ip = str(ipaddress.ip_address(ip))

        account_hash = hashlib.sha256(
            username.encode("utf-8")
        ).hexdigest()

        values = redis_client.eval(
            V2_CONTEXT_SCRIPT,
            2,
            redis_key(f"ueba_v2:{account_hash}:ip"),
            redis_key(f"ueba_v2:{account_hash}:requests"),
            normalized_ip,
            uuid.uuid4().hex,
        )

        seconds = (
            int(values[2]) + int(values[3]) / 1_000_000
        )

        stamp = pd.Timestamp(
            seconds,
            unit="s",
            tz="UTC",
        ).tz_convert(UEBA_TIMEZONE)

        hour = (
            stamp.hour
            + stamp.minute / 60
            + stamp.second / 3600
        )

        features = pd.DataFrame(
            [{
                "hour_sin": math.sin(2 * math.pi * hour / 24),
                "hour_cos": math.cos(2 * math.pi * hour / 24),
                "weekend": int(stamp.dayofweek >= 5),
                "ip_changed": int(values[0]),
                "log_requests_60s": math.log1p(int(values[1])),
            }],
            columns=V2_FEATURES,
        )

        score = float(
            -ueba_v2_bundle["model"].score_samples(features)[0]
        )

        if not math.isfinite(score):
            raise ValueError("Non-finite anomaly score.")

        threshold = float(ueba_v2_bundle["threshold"])

        return {
            "mode": "monitor-only",
            "status": "scored",
            "anomaly_score": score,
            "threshold": threshold,
            "is_anomaly": score > threshold,
            "requests_60s": int(values[1]),
            "ip_changed": bool(values[0]),
            "timezone": UEBA_TIMEZONE,
            "timestamp": stamp.isoformat(),
        }

    except Exception:
        logger.exception("UEBA v2 monitor evaluation failed.")

        return {
            "mode": "monitor-only",
            "status": "unavailable",
        }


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
        "identity_v2_mode": (
            "monitor-only"
            if ueba_v2_bundle is not None
            else "unavailable"
        ),
        # No OS firewall commands are executed here.
        # Enabled SOAR may perform external actions.
        "firewall_enabled": ENABLE_SOAR,
        "soar_enabled": ENABLE_SOAR,
        "rabbitmq_enabled": ENABLE_RABBITMQ,
        "sensor_model_monitor_enabled": SENSOR_MODEL_MONITOR,
    }


# يفحص Redis وتوافر النموذجين لتحديد هل البوابة جاهزة لمعالجة الطلبات.
@app.get("/ready", dependencies=[Depends(authenticate)])
def readiness():
    redis_call("ping")
    require_model(network_model, "Network")
    require_model(ueba_model, "UEBA")

    return {
        "redis": "ready",
        "network_model": "ready",
        "ueba_model": "ready",
        "ueba_v2": (
            "monitor-only"
            if ueba_v2_bundle is not None
            else "unavailable"
        ),
    }


# يعرض عدادات الكشف والحظر من Redis للوحة التحكم.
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
# Identity detection: existing enforcement model
# =========================================================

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


# يطبّق قرار الهوية بالترتيب: الحظر المحفوظ، تقييم النموذج، ثم التحقق الإضافي عند الحاجة.
def identity_decision(data, ip, background_tasks):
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

    reasons = [] if anomaly else step_up_signals(data)
    verified = False
    decision = "Blacklist" if anomaly else "Allow"
    risk_score = 85 if anomaly else (50 if reasons else 10)
    if reasons:
        user_hash = hashlib.sha256(data.username.encode("utf-8")).hexdigest()
        grant_key = redis_key(f"mfa:grant:{user_hash}:{token_hash}")
        verified = redis_call("get", grant_key) == "verified"
        if not verified:
            decision = "MFARequired"

    fresh = False

    if anomaly:
        fresh = save_block(
            blacklist_key,
            username=data.username,
        )

    if not anomaly or fresh:
        schedule_integrations(
            background_tasks,
            {
                "event_type": (
                    "identity_threat"
                    if anomaly
                    else ("identity_mfa_required" if decision == "MFARequired"
                          else "identity_allow")
                ),
                "ip": ip,
                "username": data.username,
                "risk_score": risk_score,
                "decision": decision,
            },
            blocked=anomaly,
        )

    return {
        "username": data.username,
        "decision": decision,
        "risk_score": risk_score,
        "ueba_anomaly": anomaly,
        "mfa_verified": verified,
        "step_up_reasons": reasons,
        "cached": anomaly and not fresh,
        "detection_mode": "model",
    }


# يقيّم طلب الهوية، ويضيف قراءة v2 للمراقبة، ويسجّل القرار للوحة.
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
    ip = data.ip_address or (
        request.client.host if request.client else "unknown"
    )

    result = identity_decision(
        data,
        ip,
        background_tasks,
    )

    # v2 adds observations only.
    # It cannot change the decision or block counters.
    result["ueba_v2"] = evaluate_v2_monitor(
        data.username,
        ip,
    )

    result["event_recorded"] = save_event(
        "IAM",
        ip,
        data.username,
        result,
    )

    return result


# =========================================================
# Whitelist
# =========================================================

def whitelist_lookup(ip):
    try:
        with closing(
            sqlite3.connect(EVENT_DB, timeout=10)
        ) as conn:
            conn.execute(WHITELIST_SCHEMA)

            return conn.execute(
                "SELECT 1 FROM trusted_ips WHERE ip_address=?",
                (ip,),
            ).fetchone() is not None

    except sqlite3.Error:
        logger.exception("Whitelist lookup failed.")
        raise HTTPException(
            status_code=503,
            detail="Whitelist storage unavailable.",
        )


# يعرض العناوين الموجودة في قائمة الثقة.
@app.get(
    "/whitelist/list",
    dependencies=[Depends(authenticate)],
)
def whitelist_list():
    try:
        with closing(
            sqlite3.connect(EVENT_DB, timeout=10)
        ) as conn:
            conn.execute(WHITELIST_SCHEMA)

            rows = conn.execute(
                "SELECT ip_address, added_at "
                "FROM trusted_ips ORDER BY ip_address"
            ).fetchall()

        return {
            "whitelist": [
                {
                    "ip_address": row[0],
                    "added_at": row[1],
                }
                for row in rows
            ]
        }

    except sqlite3.Error:
        logger.exception("Whitelist read failed.")
        raise HTTPException(
            status_code=503,
            detail="Whitelist storage unavailable.",
        )


# يحفظ عنوانًا موثوقًا بعد التحقق من صيغته.
@app.post(
    "/whitelist/add",
    dependencies=[Depends(authenticate)],
)
def whitelist_add(data: WhitelistIP):
    try:
        with closing(
            sqlite3.connect(EVENT_DB, timeout=10)
        ) as conn:
            conn.execute(WHITELIST_SCHEMA)

            changed = conn.execute(
                "INSERT OR IGNORE INTO trusted_ips "
                "(ip_address, added_at) VALUES (?, ?)",
                (
                    data.ip_address,
                    datetime.now(timezone.utc).isoformat(),
                ),
            ).rowcount

            conn.commit()

    except sqlite3.Error:
        logger.exception("Whitelist write failed.")
        raise HTTPException(
            status_code=503,
            detail="Whitelist storage unavailable.",
        )

    recorded = save_event(
        "Admin",
        data.ip_address,
        None,
        {
            "decision": (
                "WhitelistAdded"
                if changed
                else "WhitelistAlreadyPresent"
            ),
            "detection_mode": "admin",
            "cached": False,
        },
    )

    return {
        "message": (
            "IP added" if changed else "IP was already present"
        ),
        "event_recorded": recorded,
    }


# يزيل عنوانًا من قائمة الثقة حتى يعامله محرك الكشف كسائر العناوين.
@app.post(
    "/whitelist/remove",
    dependencies=[Depends(authenticate)],
)
def whitelist_remove(data: WhitelistIP):
    try:
        with closing(
            sqlite3.connect(EVENT_DB, timeout=10)
        ) as conn:
            conn.execute(WHITELIST_SCHEMA)

            changed = conn.execute(
                "DELETE FROM trusted_ips WHERE ip_address=?",
                (data.ip_address,),
            ).rowcount

            conn.commit()

    except sqlite3.Error:
        logger.exception("Whitelist removal failed.")
        raise HTTPException(
            status_code=503,
            detail="Whitelist storage unavailable.",
        )

    recorded = save_event(
        "Admin",
        data.ip_address,
        None,
        {
            "decision": (
                "WhitelistRemoved"
                if changed
                else "WhitelistNotPresent"
            ),
            "detection_mode": "admin",
            "cached": False,
        },
    )

    return {
        "message": (
            "IP removed" if changed else "IP was not present"
        ),
        "event_recorded": recorded,
    }


# =========================================================
# Network detection
# =========================================================

# تقييم الشبكة بالنموذج فقط من غير تنفيذ حظر أو تغيير عدادات.
# نفس ترتيب الخصائص للتنبؤ وحساب أثر كل خاصية.
def network_features(data):
    return pd.DataFrame(
        [{
            "spkts": data.spkts,
            "sbytes": data.sbytes,
            "rate": data.rate,
        }],
        columns=["spkts", "sbytes", "rate"],
    )

# TreeSHAP من نموذج XGBoost نفسه. تعطل الشرح لا يغير قرار الكشف.
def explain_network(data):
    try:
        import math
        from xgboost import DMatrix

        model = network_model
        if model is None:
            return None
        booster = model.get_booster()
        features = network_features(data)
        end = getattr(model, "best_iteration", None)
        iteration_range = (0, end + 1) if end is not None else (0, 0)
        values = booster.predict(
            DMatrix(features, missing=model.missing),
            pred_contribs=True,
            iteration_range=iteration_range,
        )[0]
        values = [float(v) for v in values]
        if len(values) != len(features.columns) + 1 or not all(
            math.isfinite(v) for v in values
        ):
            return None
        return {
            "method": "TreeSHAP",
            "unit": "log odds",
            "base_value": values[-1],
            "contributions": dict(zip(features.columns, values[:-1])),
        }
    except Exception:
        logger.warning("Network SHAP unavailable.", exc_info=True)
        return None


def predict_network(data):
    model_object = require_model(network_model, "Network")

    features = network_features(data)

    try:
        attack = int(model_object.predict(features)[0]) == 1

    except Exception:
        logger.exception("Network prediction failed.")
        raise HTTPException(
            status_code=503,
            detail="Network prediction failed. Check server logs.",
        )

    return attack


def network_decision(data, background_tasks):
    trusted = whitelist_lookup(data.ip_address)

    blacklist_key = redis_key(
        f"blacklist:ip:{data.ip_address}"
    )

    if not trusted and redis_call("exists", blacklist_key):
        return {
            "status": "Malicious",
            "action": "RedisBlocked",
            "cached": True,
            "detection_mode": "redis",
        }

    attack = predict_network(data)
    explanation = explain_network(data)

    if trusted:
        if attack:
            redis_call(
                "incr",
                redis_key("threats_detected"),
            )

        return {
            "status": "Malicious" if attack else "Safe",
            "action": "Whitelisted",
            "cached": False,
            "detection_mode": "model",
            "shap": explanation,
        }

    if not attack:
        return {
            "status": "Safe",
            "action": "Pass",
            "cached": False,
            "detection_mode": "model",
            "shap": explanation,
        }

    fresh = save_block(blacklist_key)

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
        )

    return {
        "status": "Malicious",
        "action": "RedisBlocked",
        "cached": not fresh,
        "detection_mode": "model",
        "shap": explanation,
    }


# يستقبل خصائص الشبكة ويعيد قرار الكشف بعد مراعاة قائمة الثقة.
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


# =========================================================
# Sensor telemetry: monitor-only
# =========================================================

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

    event["rate"] = round(
        data.spkts / data.window_seconds,
        2,
    )

    # التقييم التجريبي للمراقبة فقط ولا يستدعي منطق الحظر.
    if SENSOR_MODEL_MONITOR:
        try:
            sample = NetworkInput(
                ip_address=data.ip_address,
                spkts=data.spkts,
                sbytes=data.sbytes,
                rate=event["rate"],
            )
            # Calibrated for aggregate monitor windows; enforcement uses predict_network.
            model = require_model(network_model, "Network")
            try:
                score = float(model.predict_proba(network_features(sample))[0, 1])
            except Exception as exc:
                logger.exception("Network monitor prediction failed.")
                raise HTTPException(503, "Network monitor prediction unavailable.") from exc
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
            explanation = explain_network(sample)
            if explanation is not None:
                event["shap"] = explanation
        except HTTPException:
            event["model_observation"] = "Model unavailable"
        except ValueError:
            event["model_observation"] = "Invalid computed rate"

    try:
        with closing(
            sqlite3.connect(EVENT_DB, timeout=10)
        ) as conn:
            conn.execute(EVENT_SCHEMA)

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS sensor_deliveries (
                    event_id TEXT PRIMARY KEY
                )
                """
            )

            inserted = conn.execute(
                "INSERT OR IGNORE INTO sensor_deliveries "
                "(event_id) VALUES (?)",
                (data.event_id,),
            ).rowcount

            if not inserted:
                return {
                    "recorded": True,
                    "duplicate": True,
                    "mode": "monitor-only",
                }

            conn.execute(
                "INSERT INTO incidents(timestamp, payload) "
                "VALUES (?, ?)",
                (
                    datetime.now(timezone.utc).isoformat(),
                    json.dumps(event),
                ),
            )

            conn.commit()

        return {
            "recorded": True,
            "duplicate": False,
            "mode": "monitor-only",
            "event_id": data.event_id,
            "model_observation": event.get("model_observation"),
        }

    except sqlite3.Error:
        logger.exception("Sensor telemetry storage failed.")
        raise HTTPException(
            status_code=503,
            detail="Sensor storage unavailable.",
        )


install_mfa(
    app,
    redis_client,
    redis_key,
    authenticate,
)

from sentinelx_demo_forward import install_demo_forward

# يسجّل مسار التمرير الاختياري؛ لا يتفعّل في التشغيل العادي دون الإعداد المخصص.
install_demo_forward(app, authenticate, IdentityInput, analyze_identity)
