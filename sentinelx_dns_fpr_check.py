"""Capture only the test client's outgoing DNS requests on the physical interface."""
import argparse
import json
import pickle
import secrets
import socket
import threading
import time

import pandas as pd
from scapy.all import AsyncSniffer, DNS, DNSQR, conf
from sentinelx_live_fpr_check import FEATURES, ROOT


def measure(resolver, windows):
    iface, source, _ = conf.route.route(resolver)
    ready = threading.Event()
    bins = [[0, 0] for _ in range(windows)]
    start = None

    def observe(packet):
        if start is not None:
            i = int((float(packet.time) - start) // 3)
            if 0 <= i < windows:
                bins[i][0] += 1
                bins[i][1] += len(packet)

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(2)
        client.connect((resolver, 53))
        port = client.getsockname()[1]
        sniffer = AsyncSniffer(iface=iface, filter=f"udp and src host {source} and src port {port} and dst host {resolver} and dst port 53",
                               prn=observe, store=False, started_callback=ready.set)
        sniffer.start()
        completed = 0
        try:
            if not ready.wait(8):
                raise RuntimeError("Capture unavailable")
            start = time.time()
            for i in range(windows):
                for _ in range(1+i%4):
                    ident = secrets.randbelow(65536)
                    client.send(bytes(DNS(id=ident,rd=1,qd=DNSQR(qname="example.com."))))
                    reply = DNS(client.recv(4096))
                    if reply.id != ident or not reply.qr or reply.rcode != 0:
                        raise RuntimeError("Resolver did not confirm the query")
                    completed += 1
                time.sleep(max(0,start+(i+1)*3-time.time()))
        finally:
            if sniffer.running:
                sniffer.stop()
    if sum(pair[0] for pair in bins) != completed or not all(pair[0] for pair in bins):
        raise RuntimeError("Incomplete capture")
    with (ROOT/"xgb_model_light.pkl").open("rb") as f:
        model = pickle.load(f)
    features = pd.DataFrame([(n,b,round(n/3,2)) for n,b in bins],columns=FEATURES)
    scores = model.predict_proba(features)[:,1]
    folder = ROOT/"sentinelx_model_evaluation"
    threshold = json.loads((folder/"live_false_alarms.json").read_text())["threshold"]
    result = {"source":"Controlled DNS queries to configured resolver via active network interface",
              "confirmed_queries":completed,"windows":windows,"threshold":threshold,
              "before":int(sum(scores>.5)),"candidate":int(sum(scores>threshold)),
              "observations":[dict(**row,score=float(score)) for row,score in zip(features.to_dict("records"),scores)]}
    (folder/"live_dns_false_alarms.json").write_text(json.dumps(result,indent=2))
    print({k:v for k,v in result.items() if k!="observations"})


if __name__ == "__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("resolver",help="Configured IPv4 DNS resolver")
    measure(parser.parse_args().resolver,24)
