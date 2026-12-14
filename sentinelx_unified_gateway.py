"""SentinelX Unified Gateway facade.

Keeps the historical module-level names used by launchers, scripts, and tests
while delegating implementation to the sentinelx_gateway package.
"""
import hmac
import logging
import os
import time

from pathlib import Path

import redis

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.security import APIKeyHeader
from redis.backoff import NoBackoff
from redis.exceptions import RedisError
from redis.retry import Retry

from sentinelx_gateway.detection import (
    V2_FEATURES,
    DetectionEngine,
    model_path,
)
from sentinelx_gateway.integrations import (
    publish_to_rabbitmq,
    schedule_integrations,
    trigger_n8n_soar,
)
from sentinelx_gateway.redis_store import (
    BLOCK_SCRIPT,
    STATS_SCRIPT,
    RedisStore,
)
from sentinelx_gateway.routes_admin import install_admin_routes
from sentinelx_gateway.routes_iam import (
    install_iam_routes,
    step_up_signals,
)
from sentinelx_gateway.routes_monitoring import install_monitoring_routes
from sentinelx_gateway.routes_network import install_network_routes
from sentinelx_gateway.schemas import (
    IdentityInput,
    NetworkInput,
    SensorReading,
    WhitelistIP,
)
from sentinelx_gateway.storage import (
    EVENT_SCHEMA,
    SENSOR_SCHEMA,
    WHITELIST_SCHEMA,
    EventStore,
)
from sentinelx_mfa import install_mfa


logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("sentinelx")

BASE_DIR = Path(__file__).resolve().parent
EVENT_DB = Path(
    os.getenv(
        "SENTINELX_EVENT_DB",
        str(BASE_DIR / "sentinelx_events.sqlite3"),
    )
)

API_KEY = os.getenv("SENTINELX_API_KEY", "").strip()
REDIS_URL = os.getenv("SENTINELX_REDIS_URL", "redis://127.0.0.1:6379/0")
PREFIX = os.getenv("SENTINELX_REDIS_NAMESPACE", "sentinelx").rstrip(":")
BLOCK_TTL = 86400
ENABLE_SOAR = os.getenv("SENTINELX_ENABLE_SOAR", "false").lower() == "true"
ENABLE_RABBITMQ = os.getenv("SENTINELX_ENABLE_RABBITMQ", "false").lower() == "true"
SENSOR_MODEL_MONITOR = (
    os.getenv("SENTINELX_SENSOR_MODEL_MONITOR", "false").lower() == "true"
)
UEBA_TIMEZONE = os.getenv("SENTINELX_UEBA_TIMEZONE", "Africa/Cairo")


def env_int(name, default, minimum=0):
    try:
        return max(minimum, int(os.getenv(name, str(default))))
    except ValueError:
        return default


RATE_LIMIT_PER_MINUTE = env_int("SENTINELX_RATE_LIMIT_PER_MINUTE", 300)
MAX_BODY_BYTES = env_int("SENTINELX_MAX_BODY_BYTES", 1_000_000, minimum=1024)
SESSION_TTL = env_int("SENTINELX_SESSION_TTL_SECONDS", 1800)
DOCS_ENABLED = os.getenv("SENTINELX_ENABLE_DOCS", "false").lower() == "true"

app = FastAPI(
    title="SentinelX Unified Gateway",
    version="1.2.0",
    docs_url="/docs" if DOCS_ENABLED else None,
    redoc_url="/redoc" if DOCS_ENABLED else None,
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

redis_client = redis.Redis.from_url(
    REDIS_URL,
    decode_responses=True,
    socket_connect_timeout=3,
    socket_timeout=3,
    retry=Retry(NoBackoff(), 0),
)
redis_store = RedisStore(redis_client, PREFIX, BLOCK_TTL, logger)
store = EventStore(lambda: EVENT_DB, logger)
engine = DetectionEngine(BASE_DIR, logger)

network_model = engine.network_model
ueba_model = engine.ueba_model
ueba_v2_bundle = engine.ueba_v2_bundle

api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


def authenticate(key=Depends(api_key_header)):
    if not API_KEY:
        raise HTTPException(
            status_code=503,
            detail="SENTINELX_API_KEY is not configured.",
        )
    if not key or not hmac.compare_digest(key, API_KEY):
        raise HTTPException(status_code=401, detail="Invalid API key.")


def redis_key(suffix):
    return redis_store.key(suffix)


def redis_call(method, *args, **kwargs):
    return redis_store.call(method, *args, **kwargs)


def scan_keys(pattern, limit=1000):
    return redis_store.scan(pattern, limit=limit)


def key_ttls(keys):
    return redis_store.ttls(keys)


def save_block(blacklist_key, username=None):
    return redis_store.save_block(blacklist_key, username=username)


def require_model(model_object, name):
    return engine.require_model(model_object, name)


def network_features(data):
    return engine.network_features(data)


def explain_network(data):
    return engine.explain_network(data)


def predict_network(data):
    return engine.predict_network(data)


def evaluate_v2_monitor(username, ip):
    return engine.evaluate_v2_monitor(
        redis_store, UEBA_TIMEZONE, username, ip
    )


def save_event(kind, ip, username, result):
    return store.save_event(kind, ip, username, result)


def get_events(limit):
    return store.get_events(limit)


def whitelist_lookup(ip):
    return store.whitelist_lookup(ip)


event_db = store.connect


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            declared = int(content_length)
        except ValueError:
            return JSONResponse(
                status_code=400,
                content={"detail": "Invalid Content-Length."},
            )
        if declared > MAX_BODY_BYTES:
            return JSONResponse(
                status_code=413,
                content={"detail": "Request body too large."},
            )

    client_host = request.client.host if request.client else "unknown"
    if RATE_LIMIT_PER_MINUTE > 0:
        window = int(time.time() // 60)
        rate_key = redis_key(f"ratelimit:{client_host}:{window}")
        try:
            used = redis_client.incr(rate_key)
            if used == 1:
                redis_client.expire(rate_key, 65)
            if used > RATE_LIMIT_PER_MINUTE:
                return JSONResponse(
                    status_code=429,
                    content={"detail": "Rate limit exceeded. Try again shortly."},
                    headers={"Retry-After": "60"},
                )
        except RedisError:
            pass

    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault(
        "Permissions-Policy",
        "geolocation=(), microphone=(), camera=()",
    )
    response.headers.setdefault("Cache-Control", "no-store")
    if response.status_code in (401, 403, 429):
        logger.warning(
            "Security event status=%s method=%s path=%s client=%s",
            response.status_code,
            request.method,
            request.url.path,
            client_host,
        )
    return response


def _save_event_proxy(*args):
    return save_event(*args)


def _evaluate_v2_proxy(username, ip):
    return evaluate_v2_monitor(username, ip)


monitoring_routes = install_monitoring_routes(
    app,
    authenticate,
    redis_store=redis_store,
    store=store,
    engine=engine,
    flags={
        "soar": ENABLE_SOAR,
        "rabbitmq": ENABLE_RABBITMQ,
    },
    get_sensor_monitor=lambda: SENSOR_MODEL_MONITOR,
)
integration_flags = {
    "soar": ENABLE_SOAR,
    "rabbitmq": ENABLE_RABBITMQ,
}

iam_routes = install_iam_routes(
    app,
    authenticate,
    redis_store=redis_store,
    store=store,
    engine=engine,
    save_event=_save_event_proxy,
    evaluate_v2_monitor=_evaluate_v2_proxy,
    logger=logger,
    get_session_ttl=lambda: SESSION_TTL,
)

admin_routes = install_admin_routes(
    app,
    authenticate,
    redis_store=redis_store,
    store=store,
    save_event=_save_event_proxy,
)

network_routes = install_network_routes(
    app,
    authenticate,
    redis_store=redis_store,
    store=store,
    engine=engine,
    save_event=_save_event_proxy,
    schedule_integrations=schedule_integrations,
    flags=integration_flags,
    logger=logger,
    get_sensor_monitor=lambda: SENSOR_MODEL_MONITOR,
)

root = monitoring_routes["root"]
readiness = monitoring_routes["readiness"]
get_system_stats = monitoring_routes["get_system_stats"]
list_sessions = monitoring_routes["list_sessions"]
identity_decision = iam_routes["identity_decision"]
record_session = iam_routes["record_session"]
analyze_identity = iam_routes["analyze_identity"]
whitelist_list = admin_routes["whitelist_list"]
whitelist_add = admin_routes["whitelist_add"]
whitelist_remove = admin_routes["whitelist_remove"]
list_blacklist = admin_routes["list_blacklist"]
blacklist_remove = admin_routes["blacklist_remove"]
network_decision = network_routes["network_decision"]
detect_network = network_routes["detect_network"]
sensor_telemetry = network_routes["sensor_telemetry"]

install_mfa(
    app,
    redis_client,
    redis_key,
    authenticate,
)

from sentinelx_demo_forward import install_demo_forward

install_demo_forward(app, authenticate, IdentityInput, analyze_identity)
