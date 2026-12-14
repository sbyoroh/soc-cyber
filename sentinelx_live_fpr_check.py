"""Measure false alarms on real, labeled HTTP traffic captured with Npcap."""
import http.client
import json
import pickle
import random
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import numpy as np
import pandas as pd
from scapy.all import AsyncSniffer, conf
from sklearn.model_selection import train_test_split, GroupShuffleSplit

ROOT = Path(__file__).resolve().parent
FEATURES = ["spkts", "sbytes", "rate"]


class Fixture(BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):
        pass


def capture(windows=36):
    iface = next(i for i in conf.ifaces.values() if "loopback" in str(i.description).lower())
    server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_port
    bins = [[0, 0] for _ in range(windows)]
    ready = threading.Event()
    start = None

    def count(packet):
        if start is not None:
            index = int((float(packet.time) - start) // 3)
            if 0 <= index < windows:
                bins[index][0] += 1
                bins[index][1] += len(packet)

    sniffer = AsyncSniffer(iface=iface, filter=f"ip and dst host 127.0.0.1 and tcp dst port {port}",
                           store=False, prn=count, started_callback=ready.set)
    completed = 0
    try:
        sniffer.start()
        if not ready.wait(8):
            raise RuntimeError("Npcap did not start")
        start = time.time()
        rng = random.Random(451)
        for n in range(windows):
            for _ in range(rng.randint(1, 8)):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
                try:
                    conn.request("POST", "/fixture", b"x"*rng.choice([32, 256, 1024, 4096, 16384, 65536]))
                    response = conn.getresponse()
                    assert response.status == 200 and response.read() == b"ok"
                    completed += 1
                finally:
                    conn.close()
                time.sleep(.04)
            time.sleep(max(0,start + (n+1)*3 - time.time()))
    finally:
        if sniffer.running:
            sniffer.stop()
        server.shutdown()
        server.server_close()
    assert all(count > 0 for count, size in bins)
    return pd.DataFrame([(n,b,round(n/3,2)) for n,b in bins],columns=FEATURES), completed


def run():
    with (ROOT/"xgb_model_light.pkl").open("rb") as file:
        model = pickle.load(file)
    df = pd.read_csv(ROOT/"UNSW_NB15_training-set.csv",usecols=FEATURES+["label"])
    train, hold = train_test_split(df,test_size=.2,random_state=42)
    train_keys = pd.MultiIndex.from_frame(train[FEATURES])
    hold = hold.loc[~pd.MultiIndex.from_frame(hold[FEATURES]).isin(train_keys)]
    groups = pd.util.hash_pandas_object(hold[FEATURES],index=False)
    calibration, evaluation = next(GroupShuffleSplit(n_splits=1,test_size=.5,random_state=83).split(hold,groups=groups))
    scores = model.predict_proba(hold[FEATURES])[:,1]
    labels = hold.label.to_numpy()

    def metrics(indices, threshold):
        actual = labels[indices]
        positive = scores[indices] > threshold
        return {"attacks":int(sum(actual==1)), "detected":int(positive[actual==1].sum()),
                "benign":int(sum(actual==0)), "false_alarms":int(positive[actual==0].sum()),
                "recall":float(positive[actual==1].mean()), "fpr":float(positive[actual==0].mean())}

    # Choose using labeled calibration flows, with at most two percentage points recall loss.
    baseline = metrics(calibration,.5)
    options = [t/100 for t in range(50,96) if metrics(calibration,t/100)["recall"] >= baseline["recall"]-.02]
    threshold = min(options,key=lambda t:(metrics(calibration,t)["false_alarms"],t))
    frame, completed = capture()
    live = model.predict_proba(frame)[:,1]
    report = {"source":"Npcap loopback, outgoing client TCP packets to one owned HTTP fixture; 3-second windows",
              "requests":completed,"threshold":threshold,"recall_loss_budget_pp":2,
              "calibration":{"before":baseline,"candidate":metrics(calibration,threshold)},
              "held_out_flows":{"before":metrics(evaluation,.5),"candidate":metrics(evaluation,threshold)},
              "live_windows":[dict(**r,score=float(v)) for r,v in zip(frame.to_dict("records"),live)],
              "live_false_alarms":{"windows":len(live),"before":int(sum(live>.5)),"candidate":int(sum(live>threshold))}}
    (ROOT/"sentinelx_model_evaluation"/"live_false_alarms.json").write_text(json.dumps(report,indent=2))
    print({k:v for k,v in report.items() if k!="live_windows"},flush=True)


if __name__ == "__main__":
    run()
