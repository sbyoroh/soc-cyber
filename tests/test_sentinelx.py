"""Isolated regression tests for SentinelX (no external Redis or network needed)."""
import hashlib
import ipaddress
import math
import secrets
import sys
import tempfile
import types
import unittest
from pathlib import Path

import pandas as pd
import pyotp
import redis

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.fake_redis import FakeRedis

FAKE = FakeRedis()
redis.Redis.from_url = lambda *args, **kwargs: FAKE

import os

os.environ.setdefault("SENTINELX_API_KEY", "test-api-key-for-unit-tests")
os.environ.setdefault("SENTINELX_REDIS_NAMESPACE", "sentinelx-tests")
os.environ["SENTINELX_ENABLE_SOAR"] = "false"
os.environ["SENTINELX_ENABLE_RABBITMQ"] = "false"
os.environ["SENTINELX_ENABLE_FORWARD_DEMO"] = "false"

from fastapi.testclient import TestClient

import sentinelx_admin as admin
import sentinelx_unified_gateway as gw
from train_ueba_v2 import prepare_features

HEADERS = {"X-API-Key": gw.API_KEY}


def unique_ip():
    value = (0x20010DB8 << 96) | secrets.randbits(96)
    return str(ipaddress.IPv6Address(value))


def identity_payload(**overrides):
    payload = {
        "username": "test-user-" + secrets.token_hex(6),
        "token": secrets.token_urlsafe(24),
        "ip_address": unique_ip(),
        "login_hour": 12,
        "ip_rotations": 0,
        "request_rate": 10,
        "failed_attempts": 0,
    }
    payload.update(overrides)
    return payload


class GatewayTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(gw.app)

    def setUp(self):
        FAKE.reset()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        gw.EVENT_DB = Path(self.tmp.name) / "events.sqlite3"
        gw.RATE_LIMIT_PER_MINUTE = 1000
        gw.MAX_BODY_BYTES = 1_000_000
        gw.SENSOR_MODEL_MONITOR = False

    def get(self, path, headers=HEADERS):
        return self.client.get(path, headers=headers)

    def post(self, path, payload, headers=HEADERS):
        return self.client.post(path, json=payload, headers=headers)

    def stats(self):
        response = self.get("/stats")
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()


class TestGatewaySecurity(GatewayTestCase):
    def test_public_health_and_security_headers(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        self.assertEqual(response.headers["Referrer-Policy"], "no-referrer")
        self.assertEqual(response.headers["Cache-Control"], "no-store")

    def test_authentication_required(self):
        self.assertEqual(self.client.get("/events").status_code, 401)
        self.assertEqual(
            self.client.get("/events", headers={"X-API-Key": "wrong"}).status_code,
            401,
        )
        self.assertEqual(self.get("/events").status_code, 200)

    def test_missing_configured_key_returns_503(self):
        previous = gw.API_KEY
        try:
            gw.API_KEY = ""
            response = self.get("/events")
            self.assertEqual(response.status_code, 503)
        finally:
            gw.API_KEY = previous

    def test_interactive_docs_disabled_by_default(self):
        self.assertFalse(gw.DOCS_ENABLED)
        self.assertIsNone(gw.app.docs_url)
        self.assertIsNone(gw.app.redoc_url)
        self.assertEqual(self.client.get("/docs").status_code, 404)
        self.assertEqual(self.client.get("/redoc").status_code, 404)

    def test_invalid_inputs_rejected(self):
        cases = [
            {"ip_address": "not-an-ip", "spkts": 1, "sbytes": 1, "rate": 1},
            {"ip_address": "127.0.0.1", "spkts": -1, "sbytes": 1, "rate": 1},
            {"ip_address": "127.0.0.1", "spkts": 1, "sbytes": 1, "rate": -5},
            {"ip_address": "127.0.0.1", "spkts": 10**13, "sbytes": 1, "rate": 1},
            {"ip_address": "127.0.0.1", "spkts": 1, "sbytes": 1, "rate": "nan"},
        ]
        for payload in cases:
            response = self.post("/detect/", payload)
            self.assertEqual(response.status_code, 422, payload)
        bad_user = self.post(
            "/iam/evaluate-session/",
            identity_payload(username="evil\nuser"),
        )
        self.assertEqual(bad_user.status_code, 422)
        blank_user = self.post(
            "/iam/evaluate-session/",
            identity_payload(username="   "),
        )
        self.assertEqual(blank_user.status_code, 422)

    def test_event_limit_validation(self):
        self.assertEqual(self.get("/events?limit=0").status_code, 422)
        self.assertEqual(self.get("/events?limit=501").status_code, 422)

    def test_body_size_limit(self):
        gw.MAX_BODY_BYTES = 512
        response = self.post(
            "/detect/",
            {
                "ip_address": "127.0.0.1",
                "spkts": 1,
                "sbytes": 1,
                "rate": 1,
                "padding": "x" * 1024,
            },
        )
        self.assertEqual(response.status_code, 413)

    def test_rate_limit(self):
        gw.RATE_LIMIT_PER_MINUTE = 2
        self.assertEqual(self.client.get("/").status_code, 200)
        self.assertEqual(self.client.get("/").status_code, 200)
        limited = self.client.get("/")
        self.assertEqual(limited.status_code, 429)
        self.assertEqual(limited.headers.get("Retry-After"), "60")


class TestIdentityMFA(GatewayTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        candidates = [
            (hour, rotations, rate, failures)
            for hour in (12, 9, 18, 0, 23, 5)
            for rotations in (0, 1)
            for rate in (5, 10, 30, 60, 100, 110, 300)
            for failures in (0, 1, 2, 3, 4, 5)
        ]
        frame = pd.DataFrame(
            [(h, int(i > 0), r, f) for h, i, r, f in candidates],
            columns=[
                "hour_of_day",
                "ip_change_flag",
                "request_rate",
                "failed_login_attempts",
            ],
        )
        predictions = gw.ueba_model.predict(frame)
        cls.cases = {"normal": None, "step_up": None, "anomaly": None}
        for (hour, rotations, rate, failures), value in zip(candidates, predictions):
            if cls.cases["anomaly"] is None and value == -1:
                cls.cases["anomaly"] = (hour, rotations, rate, failures)
                continue
            if value == -1:
                continue
            probe = types.SimpleNamespace(
                login_hour=hour,
                ip_rotations=rotations,
                request_rate=rate,
                failed_attempts=failures,
            )
            reasons = gw.step_up_signals(probe)
            if reasons and cls.cases["step_up"] is None:
                cls.cases["step_up"] = (hour, rotations, rate, failures)
            if not reasons and cls.cases["normal"] is None:
                cls.cases["normal"] = (hour, rotations, rate, failures)
            if all(cls.cases.values()):
                break
        if not all(cls.cases.values()):
            raise RuntimeError("UEBA model did not provide test cases.")

    def payload_for(self, kind):
        hour, rotations, rate, failures = self.cases[kind]
        return identity_payload(
            login_hour=hour,
            ip_rotations=rotations,
            request_rate=rate,
            failed_attempts=failures,
        )

    def test_high_risk_blacklisted_once_with_explanation(self):
        before = self.stats()
        payload = identity_payload(
            login_hour=2,
            ip_rotations=5,
            request_rate=200,
            failed_attempts=10,
        )
        first = self.post("/iam/evaluate-session/", payload)
        self.assertEqual(first.status_code, 200, first.text)
        body = first.json()
        self.assertEqual(body["decision"], "Blacklist")
        self.assertIs(body["cached"], False)
        self.assertIs(body["ueba_anomaly"], True)
        self.assertIn("ueba_anomaly", body["risk_factors"])
        self.assertTrue(body["explanation"])
        self.assertEqual(body["ueba_v2"]["mode"], "monitor-only")
        after = self.stats()
        self.assertEqual(after["threats_detected"] - before["threats_detected"], 1)
        self.assertEqual(after["threats_blocked"] - before["threats_blocked"], 1)
        self.assertEqual(after["high_risk"] - before["high_risk"], 1)

        repeat = self.post("/iam/evaluate-session/", payload)
        self.assertEqual(repeat.status_code, 200)
        self.assertEqual(repeat.json()["decision"], "Blacklist")
        self.assertIs(repeat.json()["cached"], True)
        self.assertEqual(
            repeat.json()["risk_factors"],
            ["blacklisted_token"],
        )
        self.assertEqual(self.stats(), after)
        stored = self.get("/events").json()["events"]
        self.assertTrue(stored)
        self.assertTrue(stored[0]["explanation"])

        # A blacklisted token cannot start an MFA challenge.
        challenge = self.post(
            "/iam/mfa/challenge",
            {"username": payload["username"], "token": payload["token"]},
        )
        self.assertEqual(challenge.status_code, 403)

    def test_low_risk_allowed_and_tracked_session(self):
        payload = self.payload_for("normal")
        response = self.post("/iam/evaluate-session/", payload)
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["decision"], "Allow")
        self.assertEqual(body["risk_score"], 10)
        self.assertIs(body["ueba_anomaly"], False)
        self.assertIn("allowed", body["explanation"].lower())
        sessions = self.get("/sessions").json()
        self.assertEqual(sessions["count"], 1)
        session = sessions["sessions"][0]
        self.assertEqual(session["username"], payload["username"])
        self.assertEqual(session["ip_address"], payload["ip_address"])
        self.assertEqual(session["decision"], "Allow")
        self.assertIs(session["mfa_verified"], False)
        self.assertGreater(session["remaining_seconds"], 0)
        self.assertEqual(self.stats()["active_sessions"], 1)

    def test_step_up_mfa_enroll_challenge_verify_and_replay(self):
        payload = self.payload_for("step_up")
        response = self.post("/iam/evaluate-session/", payload)
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["decision"], "MFARequired")
        self.assertEqual(body["risk_score"], 50)
        self.assertTrue(body["step_up_reasons"])
        self.assertTrue(body["risk_factors"])

        session = {"username": payload["username"], "token": payload["token"]}
        enroll = self.post("/iam/mfa/enroll", session)
        self.assertEqual(enroll.status_code, 200, enroll.text)
        enrollment = enroll.json()
        self.assertEqual(enrollment["decision"], "MFARequired")
        totp = pyotp.TOTP(enrollment["secret"])

        def counter():
            return int(FAKE.time()[0]) // 30

        first_code = totp.at(counter() * 30)
        verified_enroll = self.post(
            "/iam/verify-otp/",
            {**session, "challenge_id": enrollment["challenge_id"], "code": first_code},
        )
        self.assertEqual(verified_enroll.status_code, 200, verified_enroll.text)
        self.assertEqual(verified_enroll.json()["purpose"], "enroll")
        self.assertEqual(verified_enroll.json()["session_grant_seconds"], 0)
        replay_enroll = self.post(
            "/iam/verify-otp/",
            {**session, "challenge_id": enrollment["challenge_id"], "code": first_code},
        )
        self.assertEqual(replay_enroll.status_code, 410)

        status = self.post("/iam/mfa/status", session).json()
        self.assertIs(status["enrolled"], True)
        self.assertIs(status["session_verified"], False)

        # Enrollment alone must not satisfy the step-up.
        still_step_up = self.post("/iam/evaluate-session/", payload).json()
        self.assertEqual(still_step_up["decision"], "MFARequired")

        challenge = self.post("/iam/mfa/challenge", session)
        self.assertEqual(challenge.status_code, 200, challenge.text)
        challenge_id = challenge.json()["challenge_id"]
        wrong = next(
            f"{n:06d}"
            for n in range(10)
            if f"{n:06d}"
            not in {
                totp.at(step * 30)
                for step in range(counter() - 1, counter() + 2)
            }
        )
        rejected = self.post(
            "/iam/verify-otp/",
            {**session, "challenge_id": challenge_id, "code": wrong},
        )
        self.assertEqual(rejected.status_code, 401)
        self.assertEqual(
            self.post("/iam/evaluate-session/", payload).json()["decision"],
            "MFARequired",
        )

        FAKE.offset += 30
        fresh_code = totp.at(counter() * 30)
        verified = self.post(
            "/iam/verify-otp/",
            {**session, "challenge_id": challenge_id, "code": fresh_code},
        )
        self.assertEqual(verified.status_code, 200, verified.text)
        self.assertEqual(verified.json()["purpose"], "session")
        self.assertEqual(verified.json()["session_grant_seconds"], 300)

        status = self.post("/iam/mfa/status", session).json()
        self.assertIs(status["enrolled"], True)
        self.assertIs(status["session_verified"], True)
        self.assertGreater(status["remaining_seconds"], 0)
        self.assertLessEqual(status["remaining_seconds"], 300)

        allowed = self.post("/iam/evaluate-session/", payload).json()
        self.assertEqual(allowed["decision"], "Allow")
        self.assertIs(allowed["mfa_verified"], True)
        self.assertIn("satisfied", allowed["explanation"].lower())
        sessions = {
            row["username"]: row
            for row in self.get("/sessions").json()["sessions"]
        }
        self.assertIs(sessions[payload["username"]]["mfa_verified"], True)

        # The same TOTP code cannot be reused for another challenge.
        another = self.post("/iam/mfa/challenge", session)
        self.assertEqual(another.status_code, 200)
        reused = self.post(
            "/iam/verify-otp/",
            {
                **session,
                "challenge_id": another.json()["challenge_id"],
                "code": fresh_code,
            },
        )
        self.assertEqual(reused.status_code, 401)

    def test_mfa_lockout_after_five_failures(self):
        payload = identity_payload(username="lockout-" + secrets.token_hex(4))
        session = {"username": payload["username"], "token": payload["token"]}
        enrollment = self.post("/iam/mfa/enroll", session).json()
        totp = pyotp.TOTP(enrollment["secret"])
        current = int(FAKE.time()[0]) // 30
        enroll_code = totp.at(current * 30)
        response = self.post(
            "/iam/verify-otp/",
            {
                **session,
                "challenge_id": enrollment["challenge_id"],
                "code": enroll_code,
            },
        )
        self.assertEqual(response.status_code, 200)
        challenge = self.post("/iam/mfa/challenge", session).json()
        FAKE.offset += 30
        current = int(FAKE.time()[0]) // 30
        ignored = {totp.at(step * 30) for step in range(current - 1, current + 2)}
        wrong = next(
            f"{n:06d}" for n in range(10) if f"{n:06d}" not in ignored
        )
        for _ in range(5):
            attempt = self.post(
                "/iam/verify-otp/",
                {
                    **session,
                    "challenge_id": challenge["challenge_id"],
                    "code": wrong,
                },
            )
            self.assertEqual(attempt.status_code, 401, attempt.text)
        blocked = self.post(
            "/iam/verify-otp/",
            {
                **session,
                "challenge_id": challenge["challenge_id"],
                "code": totp.at(current * 30),
            },
        )
        self.assertEqual(blocked.status_code, 429)


class TestNetworkDetection(GatewayTestCase):
    ATTACK = {"spkts": 2, "sbytes": 200, "rate": 200000.0051}

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        grid = [
            (spkts, sbytes, rate)
            for spkts in (2, 10, 50, 100, 500)
            for sbytes in (100, 200, 1000, 10000, 100000)
            for rate in (0.5, 1, 5, 10, 100, 1000)
        ]
        frame = pd.DataFrame(grid, columns=["spkts", "sbytes", "rate"])
        scores = gw.network_model.predict_proba(frame)[:, 1]
        index = next(i for i, score in enumerate(scores) if score < 0.1)
        cls.BENIGN = dict(zip(["spkts", "sbytes", "rate"], grid[index]))

    def test_attack_shap_block_listing_and_unblock(self):
        ip = unique_ip()
        before = self.stats()
        response = self.post(
            "/detect/",
            {"ip_address": ip, **self.ATTACK},
        )
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["status"], "Malicious")
        self.assertEqual(body["action"], "RedisBlocked")
        self.assertIs(body["cached"], False)
        shap = body["shap"]
        self.assertEqual(shap["method"], "TreeSHAP")
        self.assertEqual(set(shap["contributions"]), {"spkts", "sbytes", "rate"})
        self.assertIn(shap["top_feature"], shap["contributions"])
        self.assertTrue(shap["summary"])
        self.assertEqual(body["explanation"], shap["summary"])
        after = self.stats()
        self.assertEqual(after["threats_detected"] - before["threats_detected"], 1)
        self.assertEqual(after["threats_blocked"] - before["threats_blocked"], 1)
        self.assertGreaterEqual(after["blocked_ips"], 1)

        repeated = self.post("/detect/", {"ip_address": ip, **self.ATTACK}).json()
        self.assertIs(repeated["cached"], True)
        self.assertEqual(repeated["action"], "RedisBlocked")
        self.assertEqual(self.stats(), after)

        listing = self.get("/blacklist")
        self.assertEqual(listing.status_code, 200, listing.text)
        entries = {row["ip_address"]: row for row in listing.json()["ips"]}
        self.assertIn(ip, entries)
        self.assertGreater(entries[ip]["remaining_seconds"], 0)

        removed = self.post("/blacklist/remove", {"ip_address": ip})
        self.assertEqual(removed.status_code, 200, removed.text)
        self.assertEqual(removed.json()["message"], "IP unblocked")
        self.assertNotIn(
            ip,
            {row["ip_address"] for row in self.get("/blacklist").json()["ips"]},
        )
        again = self.post("/blacklist/remove", {"ip_address": ip}).json()
        self.assertEqual(again["message"], "IP was not blocked")

        reblocked = self.post("/detect/", {"ip_address": ip, **self.ATTACK}).json()
        self.assertIs(reblocked["cached"], False)
        self.assertEqual(reblocked["action"], "RedisBlocked")

    def test_benign_features_pass(self):
        before = self.stats()
        response = self.post(
            "/detect/",
            {"ip_address": unique_ip(), **self.BENIGN},
        )
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["status"], "Safe")
        self.assertEqual(body["action"], "Pass")
        self.assertIsNotNone(body["shap"])
        self.assertEqual(self.stats(), before)

    def test_whitelist_bypasses_blocking(self):
        ip = unique_ip()
        before = self.stats()
        added = self.post("/whitelist/add", {"ip_address": ip})
        self.assertEqual(added.status_code, 200)
        self.assertEqual(added.json()["message"], "IP added")
        listed = self.get("/whitelist/list").json()["whitelist"]
        self.assertIn(ip, [row["ip_address"] for row in listed])
        response = self.post("/detect/", {"ip_address": ip, **self.ATTACK}).json()
        self.assertEqual(response["action"], "Whitelisted")
        self.assertEqual(response["status"], "Malicious")
        self.assertNotIn(
            ip,
            {row["ip_address"] for row in self.get("/blacklist").json()["ips"]},
        )
        after = self.stats()
        self.assertEqual(after["threats_detected"] - before["threats_detected"], 1)
        self.assertEqual(after["threats_blocked"], before["threats_blocked"])

        removed = self.post("/whitelist/remove", {"ip_address": ip}).json()
        self.assertEqual(removed["message"], "IP removed")
        blocked = self.post("/detect/", {"ip_address": ip, **self.ATTACK}).json()
        self.assertEqual(blocked["action"], "RedisBlocked")
        self.assertIs(blocked["cached"], False)
        invalid = self.post("/whitelist/add", {"ip_address": "bad"})
        self.assertEqual(invalid.status_code, 422)

    def test_sensor_telemetry_monitor_only_and_dedup(self):
        ip = unique_ip()
        event_id = secrets.token_hex(16)
        payload = {
            "event_id": event_id,
            "ip_address": ip,
            "spkts": 10,
            "sbytes": 1000,
            "rate": 1,
            "window_seconds": 10,
        }
        before = self.stats()
        first = self.post("/sensor/telemetry", payload)
        self.assertEqual(first.status_code, 200, first.text)
        self.assertEqual(first.json()["mode"], "monitor-only")
        self.assertIs(first.json()["duplicate"], False)
        duplicate = self.post("/sensor/telemetry", payload).json()
        self.assertIs(duplicate["duplicate"], True)
        events = self.get("/events").json()["events"]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["decision"], "MonitorOnly")
        self.assertEqual(events[0]["status"], "Unscored")
        self.assertEqual(events[0]["detection_mode"], "sensor")
        self.assertEqual(self.stats(), before)

        gw.SENSOR_MODEL_MONITOR = True
        second_payload = {**payload, "event_id": secrets.token_hex(16)}
        second = self.post("/sensor/telemetry", second_payload)
        self.assertEqual(second.status_code, 200, second.text)
        self.assertEqual(second.json()["mode"], "monitor-only")
        events = self.get("/events").json()["events"]
        scored = events[0]
        self.assertEqual(scored["status"], "Scored")
        self.assertEqual(scored["detection_mode"], "sensor-model-monitor")
        self.assertIn("model_score", scored)
        self.assertIn("shap", scored)
        self.assertEqual(self.stats()["blocked_ips"], 0)


class TestAdminAuth(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "analyst.sqlite3"

    def test_enrollment_and_verification(self):
        with self.assertRaises(ValueError):
            admin.enroll(self.path, "analyst", "short")
        with self.assertRaises(ValueError):
            admin.enroll(self.path, "", "long-enough-password")
        self.assertFalse(admin.has_account(self.path))
        admin.enroll(self.path, "analyst", "correct-horse-battery")
        self.assertTrue(admin.has_account(self.path))
        self.assertTrue(admin.verify(self.path, "analyst", "correct-horse-battery"))
        self.assertFalse(admin.verify(self.path, "analyst", "wrong-password-123"))
        self.assertFalse(admin.verify(self.path, "other", "correct-horse-battery"))

    def test_lockout_and_expiry(self):
        admin.enroll(self.path, "analyst", "correct-horse-battery")
        for _ in range(admin.ATTEMPT_LIMIT):
            self.assertFalse(admin.verify(self.path, "analyst", "wrong-password"))
        self.assertFalse(admin.verify(self.path, "analyst", "correct-horse-battery"))
        import time as time_module

        now = [time_module.time()]
        previous = admin.time
        try:
            admin.time = types.SimpleNamespace(time=lambda: now[0])
            now[0] += admin.LOCK_SECONDS + 1
            self.assertTrue(
                admin.verify(self.path, "analyst", "correct-horse-battery")
            )
        finally:
            admin.time = previous

    def test_multi_user_roles_and_last_admin_guard(self):
        admin.enroll(self.path, "root-admin", "correct-horse-battery")
        admin.enroll(self.path, "sam-analyst", "correct-horse-battery", "analyst")
        admin.enroll(self.path, "val-viewer", "correct-horse-battery", "viewer")
        with self.assertRaises(ValueError):
            admin.enroll(self.path, "sam-analyst", "correct-horse-battery", "analyst")
        with self.assertRaises(ValueError):
            admin.enroll(self.path, "bob-user", "correct-horse-battery", "owner")
        self.assertEqual(admin.get_user(self.path, "root-admin")["role"], "admin")
        self.assertEqual(admin.get_user(self.path, "sam-analyst")["role"], "analyst")
        self.assertEqual(admin.authenticate(self.path, "sam-analyst", "correct-horse-battery")["role"], "analyst")
        self.assertIsNone(admin.authenticate(self.path, "sam-analyst", "wrong-password-123"))
        with self.assertRaises(ValueError):
            admin.set_role(self.path, "root-admin", "viewer")
        admin.set_role(self.path, "sam-analyst", "admin")
        admin.set_role(self.path, "root-admin", "analyst")
        with self.assertRaises(ValueError):
            admin.set_role(self.path, "sam-analyst", "viewer")
        with self.assertRaises(ValueError):
            admin.delete_user(self.path, "sam-analyst")
        admin.reset_password(self.path, "val-viewer", "new-correct-horse-battery")
        self.assertTrue(admin.verify(self.path, "val-viewer", "new-correct-horse-battery"))
        self.assertTrue(admin.delete_user(self.path, "val-viewer"))
        self.assertIsNone(admin.get_user(self.path, "val-viewer"))
        self.assertIn("users:manage", admin.PERMISSIONS["admin"])
        self.assertNotIn("users:manage", admin.PERMISSIONS["analyst"])
        self.assertNotIn("blacklist:manage", admin.PERMISSIONS["viewer"])
        self.assertIn("whitelist:manage", admin.PERMISSIONS["analyst"])

    def test_legacy_analyst_table_is_migrated_to_admin(self):
        import sqlite3
        from contextlib import closing

        salt = secrets.token_bytes(24)
        digest = admin.derive("correct-horse-battery", salt)
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("""CREATE TABLE analyst(
                id INTEGER PRIMARY KEY CHECK(id=1), name TEXT NOT NULL,
                salt BLOB NOT NULL, digest BLOB NOT NULL,
                failures INTEGER NOT NULL DEFAULT 0, until REAL NOT NULL DEFAULT 0)""")
            db.execute(
                "INSERT INTO analyst(id,name,salt,digest) VALUES(1,?,?,?)",
                ("legacy-admin", salt, digest),
            )
            db.commit()
        self.assertTrue(admin.has_account(self.path))
        self.assertTrue(admin.verify(self.path, "legacy-admin", "correct-horse-battery"))
        self.assertEqual(admin.get_user(self.path, "legacy-admin")["role"], "admin")
        admin.enroll(self.path, "second-admin", "correct-horse-battery", "admin")
        self.assertEqual(len(admin.list_users(self.path)), 2)
        with closing(sqlite3.connect(self.path)) as db:
            legacy = db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='analyst'"
            ).fetchone()
        self.assertIsNone(legacy)

    def test_viewer_dashboard_is_read_only(self):
        from streamlit.testing.v1 import AppTest

        password = secrets.token_urlsafe(24)
        admin.enroll(self.path, "qa-viewer", password, "viewer")
        previous = os.environ.get("SENTINELX_ANALYST_DB")
        os.environ["SENTINELX_ANALYST_DB"] = str(self.path)
        try:
            at = AppTest.from_file(
                str(Path(__file__).resolve().parents[1] / "sentinelx_live_dashboard.py"),
                default_timeout=25,
            ).run()
            self.assertFalse(at.exception, at.exception)
            at.text_input[0].set_value("qa-viewer")
            at.text_input[1].set_value(password)
            at.button[0].click().run()
            self.assertFalse(at.exception, at.exception)
            at.sidebar.radio[0].set_value("Users & Roles")
            at.run()
            self.assertFalse(at.exception, at.exception)
            self.assertFalse(
                any(
                    button.label in {"Create account", "Update role", "Reset password", "Delete account"}
                    for button in at.button
                )
            )
            self.assertTrue(any("Only administrators" in item.value for item in at.info))
            self.assertTrue(
                any("Viewer (read-only)" in set(frame.value["Role"]) for frame in at.dataframe)
            )
        finally:
            if previous is None:
                os.environ.pop("SENTINELX_ANALYST_DB", None)
            else:
                os.environ["SENTINELX_ANALYST_DB"] = previous


class TestModelsAndML(unittest.TestCase):
    def test_ueba_v2_feature_pipeline_is_causal(self):
        raw = pd.DataFrame([
            {"account": "a", "IP": "10.0.0.2", "time": "2021-01-01 10:01:05"},
            {"account": "a", "IP": "10.0.0.1", "time": "2021-01-01 10:00:00"},
            {"account": "a", "IP": "10.0.0.2", "time": "2021-01-01 10:00:10"},
            {"account": "b", "IP": "10.0.0.9", "time": "2021-01-01 10:00:00"},
        ])
        prepared = prepare_features(raw)
        account_a = prepared.loc[prepared["account"].eq("a")].reset_index(drop=True)
        self.assertEqual(account_a["IP"].tolist(), ["10.0.0.1", "10.0.0.2", "10.0.0.2"])
        self.assertEqual(account_a["ip_changed"].tolist(), [0, 1, 0])
        expected = [math.log1p(1), math.log1p(2), math.log1p(2)]
        for actual, target in zip(account_a["log_requests_60s"], expected):
            self.assertAlmostEqual(float(actual), target, places=6)
        self.assertTrue((account_a["hour_sin"].abs() <= 1).all())
        self.assertTrue((account_a["weekend"] == 0).all())
        account_b = prepared.loc[prepared["account"].eq("b")]
        self.assertEqual(float(account_b["log_requests_60s"].iloc[0]), math.log1p(1))

    def test_group_split_prevents_duplicate_leakage(self):
        import train_light

        rows = []
        for group in range(60):
            features = (group, group * 10, group / 3 + 0.1)
            label = int(group % 2)
            for _ in range(3):
                rows.append({"spkts": features[0], "sbytes": features[1], "rate": features[2], "label": label})
        frame = pd.DataFrame(rows)
        train, test = train_light.split_groups(frame, seed=42)
        self.assertGreater(len(train), 0)
        self.assertGreater(len(test), 0)
        train_groups = set(
            pd.util.hash_pandas_object(train[train_light.FEATURES], index=False)
        )
        test_groups = set(
            pd.util.hash_pandas_object(test[train_light.FEATURES], index=False)
        )
        self.assertFalse(train_groups & test_groups)

    def test_tree_shap_matches_xgboost_margin(self):
        from numpy.testing import assert_allclose
        from xgboost import DMatrix

        sample = gw.NetworkInput(
            ip_address="203.0.113.5",
            spkts=2,
            sbytes=200,
            rate=200000.0051,
        )
        explanation = gw.explain_network(sample)
        self.assertIsNotNone(explanation)
        frame = gw.network_features(sample)
        margin = float(
            gw.network_model.get_booster().predict(
                DMatrix(frame, missing=gw.network_model.missing),
                output_margin=True,
            )[0]
        )
        reconstructed = explanation["base_value"] + sum(
            explanation["contributions"].values()
        )
        self.assertAlmostEqual(reconstructed, margin, places=4)
        probability = 1 / (1 + math.exp(-reconstructed))
        model_probability = float(gw.network_model.predict_proba(frame)[0, 1])
        self.assertAlmostEqual(probability, model_probability, places=4)
        self.assertEqual(explanation["method"], "TreeSHAP")
        self.assertEqual(explanation["unit"], "log odds")
        self.assertTrue(explanation["summary"])

    def test_v2_monitor_does_not_change_identity_decision(self):
        # Directly exercise the monitor with a fake Redis context.
        FAKE.reset()
        os.environ["SENTINELX_API_KEY"] = "test-api-key-for-unit-tests"
        gw.redis_client = FAKE
        result = gw.evaluate_v2_monitor("monitor-user", "203.0.113.9")
        self.assertEqual(result["mode"], "monitor-only")
        self.assertEqual(result["status"], "scored")
        self.assertIn("anomaly_score", result)
        self.assertIsInstance(result["is_anomaly"], bool)


class TestDashboardIntegration(GatewayTestCase):
    def test_dashboard_uses_live_gateway_data(self):
        from urllib.parse import urlsplit
        from unittest.mock import patch
        from streamlit.testing.v1 import AppTest

        high = identity_payload(
            login_hour=2, ip_rotations=5, request_rate=200, failed_attempts=10
        )
        self.assertEqual(
            self.post("/iam/evaluate-session/", high).json()["decision"], "Blacklist"
        )
        normal = identity_payload(
            login_hour=12, ip_rotations=0, request_rate=10, failed_attempts=0
        )
        allowed = self.post("/iam/evaluate-session/", normal).json()
        self.assertEqual(allowed["decision"], "Allow")

        attack_ip = unique_ip()
        attack = self.post(
            "/detect/",
            {"ip_address": attack_ip, "spkts": 2, "sbytes": 200, "rate": 200000.0051},
        ).json()
        self.assertEqual(attack["action"], "RedisBlocked")
        events = self.get("/events").json()["events"]
        attack_event = next(row for row in events if row["ip_address"] == attack_ip)

        analyst_db = Path(self.tmp.name) / "analyst.sqlite3"
        password = secrets.token_urlsafe(24)
        admin.enroll(analyst_db, "qa-analyst", password)

        def route(url, **kwargs):
            parts = urlsplit(url)
            self.assertIn(parts.hostname, {"127.0.0.1", "localhost"})
            path = parts.path + (f"?{parts.query}" if parts.query else "")
            if "json" in kwargs and kwargs["json"] is not None:
                return self.client.post(
                    path, headers=kwargs.get("headers"), json=kwargs["json"]
                )
            return self.client.get(path, headers=kwargs.get("headers"))

        previous = {
            name: os.environ.get(name)
            for name in ("SENTINELX_ANALYST_DB", "SENTINELX_API_URL", "SENTINELX_API_KEY")
        }
        os.environ["SENTINELX_ANALYST_DB"] = str(analyst_db)
        os.environ["SENTINELX_API_URL"] = "http://127.0.0.1:8001"
        os.environ["SENTINELX_API_KEY"] = gw.API_KEY
        try:
            with patch("requests.get", side_effect=route), patch(
                "requests.post", side_effect=route
            ):
                at = AppTest.from_file(
                    str(ROOT / "sentinelx_live_dashboard.py"), default_timeout=25
                ).run()
                self.assertFalse(at.exception, at.exception)
                at.text_input[0].set_value("qa-analyst")
                at.text_input[1].set_value(password)
                at.button[0].click().run()
                self.assertFalse(at.exception, at.exception)

                at.sidebar.radio[0].set_value("Users & Roles")
                at.run()
                self.assertFalse(at.exception, at.exception)
                self.assertTrue(any(b.label == "Create account" for b in at.button))

                at.sidebar.radio[0].set_value("Active Sessions")
                at.run()
                self.assertFalse(at.exception, at.exception)
                session_tables = [
                    item.value for item in at.dataframe if "Username" in item.value.columns
                ]
                self.assertTrue(session_tables)
                usernames = set().union(*(set(frame["Username"]) for frame in session_tables))
                self.assertIn(normal["username"], usernames)
                self.assertIn(high["username"], usernames)
                self.assertTrue(any("Active sessions" in m.label for m in at.metric))

                at.sidebar.radio[0].set_value("Blacklisted IPs")
                at.run()
                self.assertFalse(at.exception, at.exception)
                block_tables = [
                    item.value for item in at.dataframe if "Blocked IP" in item.value.columns
                ]
                self.assertTrue(block_tables)
                blocked_ips = set().union(*(set(frame["Blocked IP"]) for frame in block_tables))
                self.assertIn(attack_ip, blocked_ips)
                next(w for w in at.selectbox if w.label == "IP to unblock").set_value(attack_ip)
                next(b for b in at.button if b.label == "Unblock IP").click().run()
                self.assertFalse(at.exception, at.exception)
                self.assertNotIn(
                    attack_ip,
                    {row["ip_address"] for row in self.get("/blacklist").json()["ips"]},
                )

                at.sidebar.radio[0].set_value("MFA Challenges")
                at.run()
                self.assertFalse(at.exception, at.exception)
                self.assertTrue(
                    any("Pending MFA challenges" in m.label for m in at.metric)
                )

                at.sidebar.radio[0].set_value("Network Monitoring")
                next(
                    field for field in at.text_input if field.label == "Search events"
                ).set_value(str(attack_event["id"]))
                at.run()
                self.assertFalse(at.exception, at.exception)
                event_tables = [
                    item.value for item in at.dataframe if "Event" in item.value.columns
                ]
                self.assertTrue(
                    any(
                        len(frame) == 1 and frame.iloc[0]["Event"] == attack_event["id"]
                        for frame in event_tables
                    )
                )
                details = at.table[0].value.set_index("Field")["Value"]
                self.assertIn("explanation", details.index)
        finally:
            for name, value in previous.items():
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value


if __name__ == "__main__":
    unittest.main()
