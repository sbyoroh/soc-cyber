# سيناريوهات اختبار محلية للتحقق من قرارات البوابة وعدّاداتها.
import argparse
import ipaddress
import os
import secrets
import sys

import requests


# يقارن نتيجة حالة الاختبار بالسلوك المتوقع ويعرض الفرق عند الفشل.
def check(condition, message):
    if not condition:
        raise RuntimeError(message)


# يشغّل سيناريوهات تحقق على البوابة المحلية ويجمع النتائج للمراجعة.
def main():
    parser = argparse.ArgumentParser(
        description="Test SentinelX model detection and Redis counters."
    )
    parser.add_argument("--require-models", action="store_true")
    parser.add_argument(
        "--base-url",
        default=os.getenv(
            "SENTINELX_API_URL", "http://127.0.0.1:8000"
        ),
    )
    args = parser.parse_args()

    base_url = args.base_url.rstrip("/")
    api_key = os.getenv("SENTINELX_API_KEY", "").strip()

    check(
        bool(api_key),
        "Set SENTINELX_API_KEY to the same key used by the gateway.",
    )

    counter_names = (
        "threats_detected",
        "threats_blocked",
        "high_risk",
    )

    with requests.Session() as session:
        session.headers.update({"X-API-Key": api_key})

        # يرسل الطلب التجريبي إلى واجهة المشروع ويقرأ ردها بالصيغة المتوقعة.
        def call(path, payload=None):
            method = "GET" if payload is None else "POST"
            response = session.request(
                method,
                base_url + path,
                json=payload,
                timeout=10,
            )

            check(
                response.ok,
                f"{method} {path}: HTTP {response.status_code}. "
                "Check the gateway configuration and logs.",
            )

            result = response.json()
            check(
                isinstance(result, dict),
                f"{path} returned an unexpected response.",
            )
            return result

        # يأخذ قراءة من عدادات البوابة لاستخدامها في مقارنة قبل الاختبار وبعده.
        def counters():
            result = call("/stats")
            values = {}

            for name in counter_names:
                value = result.get(name)
                check(
                    type(value) is int and value >= 0,
                    f"/stats is missing a valid '{name}' counter. "
                    "The updated gateway is required.",
                )
                values[name] = value

            return values

        health = call("/")

        check(
            health.get("firewall_enabled") is False,
            "This Redis-only simulation requires the updated gateway "
            "with firewall_enabled=false.",
        )

        network_mode = health.get(
            "network_detection_mode",
            health.get("detection_mode", "unknown"),
        )
        identity_mode = health.get(
            "identity_detection_mode", "unknown"
        )

        print(f"Network detection: {network_mode}")
        print(f"Identity detection: {identity_mode}")

        if args.require_models:
            check(
                network_mode == "model"
                and identity_mode == "model",
                "Both XGBoost and UEBA models must be loaded.",
            )

        before = counters()
        print("\nBefore:", before)

        # يختار عنوانًا مخصصًا لحالة الاختبار لتجنب الخلط بين نتائج السيناريوهات.
        def test_ip():
            address = (
                (0x20010DB8 << 96)
                | secrets.randbits(96)
            )
            return str(ipaddress.IPv6Address(address))

        identity_payload = {
            "username": "simulation_" + secrets.token_hex(8),
            "token": secrets.token_urlsafe(32),
            "ip_address": test_ip(),
            "login_hour": 2,
            "ip_rotations": 5,
            "request_rate": 200,
            "failed_attempts": 10,
        }

        # Known positive example for the bundled demo network model.
        network_payload = {
            "ip_address": test_ip(),
            "spkts": 2,
            "sbytes": 200,
            "rate": 200000.0051,
        }

        print("\n[1/4] Sending suspicious IAM session...")
        identity_result = call(
            "/iam/evaluate-session/",
            identity_payload,
        )

        check(
            identity_result.get("decision") == "Blacklist"
            and identity_result.get("cached") is False,
            "The fresh IAM session was not newly blacklisted.",
        )

        if args.require_models:
            check(
                identity_result.get("detection_mode") == "model"
                and identity_result.get("ueba_anomaly") is True,
                "The UEBA model did not identify an anomaly.",
            )

        print(
            "IAM: Blacklist | UEBA anomaly:",
            identity_result.get("ueba_anomaly"),
        )

        print("\n[2/4] Sending network attack features...")
        network_result = call(
            "/detect/",
            network_payload,
        )

        check(
            network_result.get("status") == "Malicious"
            and network_result.get("action") == "RedisBlocked"
            and network_result.get("cached") is False,
            "The network example was not newly detected and "
            "blocked in Redis. Check the model and whitelist.",
        )

        if args.require_models:
            check(
                network_result.get("detection_mode") == "model",
                "The network decision did not use the model.",
            )

        print("Network: Malicious | RedisBlocked")

        after = counters()
        changes = {
            name: after[name] - before[name]
            for name in counter_names
        }

        print("\nAfter:", after)
        print("Changes:", changes)

        expected = {
            "threats_detected": 2,
            "threats_blocked": 2,
            "high_risk": 1,
        }

        check(
            changes == expected,
            "Unexpected counter changes. Run on an idle demo "
            "namespace and check concurrent traffic or expiry.",
        )

        print("\n[3/4] Repeating the blocked IAM session...")
        cached_identity = call(
            "/iam/evaluate-session/",
            identity_payload,
        )

        check(
            cached_identity.get("decision") == "Blacklist"
            and cached_identity.get("cached") is True,
            "The repeated IAM session was not rejected from cache.",
        )

        print("\n[4/4] Repeating the blocked network request...")
        cached_network = call(
            "/detect/",
            network_payload,
        )

        check(
            cached_network.get("action") == "RedisBlocked"
            and cached_network.get("cached") is True,
            "The repeated network request was not rejected "
            "from the Redis blacklist.",
        )

        final = counters()

        check(
            final == after,
            "Counters changed during cached retries. "
            "Check duplicate counting or concurrent traffic.",
        )

        print("\nFinal:", final)
        print("PASS: +2 detected, +2 Redis blocks, +1 high-risk account.")
        print("PASS: Cached retries did not increase the counters.")
        print("Redis policy blocks do not confirm OS firewall blocking.")


if __name__ == "__main__":
    try:
        main()
    except (
        requests.RequestException,
        RuntimeError,
        ValueError,
    ) as error:
        print(f"\nFAIL: {error}", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        print("\nSimulation interrupted.", file=sys.stderr)
        sys.exit(130)