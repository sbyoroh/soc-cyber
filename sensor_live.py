# يشغّل الحساس ويجهّز بيانات القياس لإرسالها إلى بوابة SentinelX.
import argparse
import os
import threading
import time
import uuid
import requests
from scapy.all import AsyncSniffer, Ether, IP, IPv6, conf


# يجهّز حساس الشبكة ويبدأ جمع بيانات القياس وفق الإعدادات المختارة.
def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--iface", type=int, default=10)
    parser.add_argument("--duration", type=int, default=60)
    args = parser.parse_args()
    if not 5 <= args.duration <= 3600:
        raise SystemExit("Duration must be 5-3600 seconds")
    base = os.getenv("SENTINELX_API_URL", "http://127.0.0.1:8001").rstrip("/")
    key = os.getenv("SENTINELX_API_KEY", "")
    if not key:
        raise SystemExit("Set SENTINELX_API_KEY")
    iface = conf.ifaces.dev_from_index(args.iface)
    mac = str(iface.mac).lower()
    stats = {}
    dropped = [0]
    lock = threading.Lock()

    # يحوّل الحزمة المرصودة إلى بيانات قياس يستخدمها الحساس في التجميع.
    def capture(packet):
        layer = packet[IP] if IP in packet else packet[IPv6] if IPv6 in packet else None
        if layer is None:
            return
        if Ether in packet:
            if packet[Ether].src.lower() != mac:
                return
        elif layer.src != iface.ip:
            return
        with lock:
            if layer.src not in stats and len(stats) >= 16:
                dropped[0] += 1
                return
            item = stats.setdefault(layer.src, [0, 0])
            item[0] += 1
            item[1] += len(packet)

    with requests.Session() as session:
        session.headers["X-API-Key"] = key
        response = session.get(base + "/", timeout=5)
        response.raise_for_status()
        health = response.json()
        if health.get("firewall_enabled") is not False or health.get("soar_enabled", False):
            raise SystemExit("Disable firewall/SOAR for the initial monitoring test")
        spec = session.get(base + "/openapi.json", timeout=5)
        spec.raise_for_status()
        if "/sensor/telemetry" not in spec.json().get("paths", {}):
            raise SystemExit("Restart the gateway with the sensor telemetry patch first")
        sniffer = AsyncSniffer(iface=iface, filter="ip or ip6", prn=capture, store=False)
        print("Interface:", iface.name, "| monitor-only | outgoing packets", flush=True)
        print("The gateway may score windows experimentally; no block actions are requested.", flush=True)
        try:
            sniffer.start()
            started = last = time.monotonic()
            while time.monotonic() - started < args.duration:
                time.sleep(min(3, max(0, args.duration - (time.monotonic() - started))))
                with lock:
                    now = time.monotonic()
                    elapsed = now - last
                    last = now
                    batch = dict(stats)
                    stats.clear()
                    overflow = dropped[0]
                    dropped[0] = 0
                if overflow:
                    print("Unrecorded packets from excess sources:", overflow, flush=True)
                if not batch:
                    print("No outgoing IP packets in this window.", flush=True)
                for ip, (count, size) in batch.items():
                    payload = {"event_id": uuid.uuid4().hex, "ip_address": ip, "spkts": count, "sbytes": size, "rate": round(count / elapsed, 2), "window_seconds": elapsed}
                    try:
                        response = session.post(base + "/sensor/telemetry", json=payload, timeout=(2, 3))
                        response.raise_for_status()
                        if response.json().get("recorded") is not True:
                            raise ValueError("Gateway did not confirm storage")
                        print(f"Recorded: {ip} | packets={count} | bytes={size} | seconds={elapsed:.2f}", flush=True)
                    except (requests.RequestException, ValueError):
                        print(f"Delivery unconfirmed: {ip}, {count} packets; check gateway logs.", flush=True)
        except KeyboardInterrupt:
            print("Sensor stopped by user.", flush=True)
        finally:
            if sniffer.running:
                sniffer.stop()
    print("Monitoring finished.", flush=True)


if __name__ == "__main__":
    main()
