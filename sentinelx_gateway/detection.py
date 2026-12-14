"""Model loading, network inference/SHAP, and UEBA v2 monitor evaluation."""
import hashlib
import ipaddress
import joblib
import math
import os
import pickle
import uuid

from pathlib import Path

import pandas as pd

from fastapi import HTTPException

V2_FEATURES = [
    "hour_sin",
    "hour_cos",
    "weekend",
    "ip_changed",
    "log_requests_60s",
]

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


def model_path(base_dir, variable, default_filename):
    path = Path(os.getenv(variable, default_filename))
    return path if path.is_absolute() else base_dir / path


class DetectionEngine:
    def __init__(self, base_dir, logger):
        self.logger = logger
        self.network_model = None
        self.ueba_model = None
        self.ueba_v2_bundle = None

        try:
            with model_path(base_dir, "SENTINELX_NETWORK_MODEL", "xgb_model_light.pkl").open("rb") as model_file:
                self.network_model = pickle.load(model_file)
            logger.info("Network model loaded.")
        except Exception:
            logger.exception("Network model could not be loaded.")

        try:
            self.ueba_model = joblib.load(model_path(base_dir, "SENTINELX_UEBA_MODEL", "ueba_model.pkl"))
            logger.info("UEBA model loaded.")
        except Exception:
            logger.exception("UEBA model could not be loaded.")

        try:
            candidate = joblib.load(
                model_path(base_dir, "SENTINELX_UEBA_V2_MODEL", "ueba_model_v2.pkl")
            )
            if (
                not isinstance(candidate, dict)
                or candidate.get("version") != 2
                or candidate.get("feature_version") != "causal_account_activity_v1"
                or candidate.get("features") != V2_FEATURES
                or not math.isfinite(float(candidate["threshold"]))
                or not hasattr(candidate.get("model"), "score_samples")
            ):
                raise ValueError("Unexpected UEBA v2 artifact.")
            self.ueba_v2_bundle = candidate
            logger.info("UEBA v2 loaded: monitor-only.")
        except Exception:
            logger.exception("UEBA v2 unavailable; existing decisions remain active.")

    def require_model(self, model_object, name):
        if model_object is None:
            raise HTTPException(
                status_code=503,
                detail=f"{name} model is not loaded. Check server logs.",
            )
        return model_object

    def network_features(self, data):
        return pd.DataFrame(
            [{"spkts": data.spkts, "sbytes": data.sbytes, "rate": data.rate}],
            columns=["spkts", "sbytes", "rate"],
        )

    def explain_network(self, data):
        try:
            from xgboost import DMatrix

            model = self.network_model
            if model is None:
                return None
            booster = model.get_booster()
            features = self.network_features(data)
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
            contributions = dict(zip(features.columns, values[:-1]))
            labels = {
                "spkts": "Packet count",
                "sbytes": "Bytes sent",
                "rate": "Packet rate",
            }
            top_feature = max(contributions, key=lambda name: abs(contributions[name]))
            impact = contributions[top_feature]
            if all(value == 0 for value in contributions.values()):
                summary = "No feature materially changed the attack likelihood."
            else:
                direction = (
                    "raised" if impact > 0
                    else "lowered" if impact < 0
                    else "did not change"
                )
                summary = (
                    f"{labels.get(top_feature, top_feature)} {direction} "
                    "the attack likelihood the most."
                )
            return {
                "method": "TreeSHAP",
                "unit": "log odds",
                "base_value": values[-1],
                "contributions": contributions,
                "top_feature": top_feature,
                "top_contribution": impact,
                "summary": summary,
            }
        except Exception:
            self.logger.warning("Network SHAP unavailable.", exc_info=True)
            return None

    def predict_network(self, data):
        model_object = self.require_model(self.network_model, "Network")
        features = self.network_features(data)
        try:
            return int(model_object.predict(features)[0]) == 1
        except Exception:
            self.logger.exception("Network prediction failed.")
            raise HTTPException(
                status_code=503,
                detail="Network prediction failed. Check server logs.",
            )

    def evaluate_v2_monitor(self, redis_store, timezone, username, ip):
        if self.ueba_v2_bundle is None:
            return {"mode": "monitor-only", "status": "unavailable"}
        try:
            normalized_ip = str(ipaddress.ip_address(ip))
            account_hash = hashlib.sha256(username.encode("utf-8")).hexdigest()
            values = redis_store.client.eval(
                V2_CONTEXT_SCRIPT,
                2,
                redis_store.key(f"ueba_v2:{account_hash}:ip"),
                redis_store.key(f"ueba_v2:{account_hash}:requests"),
                normalized_ip,
                uuid.uuid4().hex,
            )
            seconds = int(values[2]) + int(values[3]) / 1_000_000
            stamp = pd.Timestamp(seconds, unit="s", tz="UTC").tz_convert(timezone)
            hour = stamp.hour + stamp.minute / 60 + stamp.second / 3600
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
            score = float(-self.ueba_v2_bundle["model"].score_samples(features)[0])
            if not math.isfinite(score):
                raise ValueError("Non-finite anomaly score.")
            threshold = float(self.ueba_v2_bundle["threshold"])
            return {
                "mode": "monitor-only",
                "status": "scored",
                "anomaly_score": score,
                "threshold": threshold,
                "is_anomaly": score > threshold,
                "requests_60s": int(values[1]),
                "ip_changed": bool(values[0]),
                "timezone": timezone,
                "timestamp": stamp.isoformat(),
            }
        except Exception:
            self.logger.exception("UEBA v2 monitor evaluation failed.")
            return {"mode": "monitor-only", "status": "unavailable"}
