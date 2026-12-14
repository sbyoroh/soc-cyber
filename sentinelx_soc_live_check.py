"""Isolated Windows check: test traffic only, no production changes."""

import os
import tempfile
from pathlib import Path
from unittest.mock import patch
os.environ.update(SENTINELX_API_KEY="isolated-soc-check", SENTINELX_SENSOR_MODEL_MONITOR="true", SENTINELX_ENABLE_SOAR="false", SENTINELX_ENABLE_RABBITMQ="false", SENTINELX_ENABLE_FORWARD_DEMO="false")

import socket, threading, time, json
from urllib.request import Request, urlopen
from urllib.error import HTTPError
import uvicorn
class TestClient:
    def __init__(self, app):
        self.sock=socket.socket()
        self.sock.bind(("127.0.0.1",0))
        self.base=f"http://127.0.0.1:{self.sock.getsockname()[1]}"
        self.server=uvicorn.Server(uvicorn.Config(app,log_level="warning",access_log=False))
        self.thread=threading.Thread(target=self.server.run,kwargs={"sockets":[self.sock]},daemon=True)
    def __enter__(self):
        self.thread.start()
        until=time.monotonic()+8
        while not self.server.started and self.thread.is_alive() and time.monotonic()<until: time.sleep(.03)
        assert self.server.started
        return self
    def __exit__(self,*exc):
        self.server.should_exit=True
        self.thread.join(8)
        self.sock.close()
    def call(self,path,method="GET",headers=None,payload=None):
        req=Request(self.base+path,method=method,headers={**(headers or {}),"Content-Type":"application/json"},data=None if payload is None else json.dumps(payload).encode())
        from requests import Response
        response=Response()
        try:
            f=urlopen(req,timeout=5)
        except HTTPError as e:
            f=e
        with f:
            response.status_code=f.code
            response._content=f.read()
            response.url=req.full_url
        return response
    def get(self,path,headers=None): return self.call(path,headers=headers)
    def post(self,path,json,headers=None): return self.call(path,method="POST",headers=headers,payload=json)

from streamlit.testing.v1 import AppTest
import sentinelx_unified_gateway as g


import sys
import secrets
from concurrent.futures import ThreadPoolExecutor
import sensor_live
from scapy.all import conf
assert g.network_model is not None
g.API_KEY=secrets.token_urlsafe(24)
os.environ["SENTINELX_API_KEY"]=g.API_KEY
headers={"X-API-Key":g.API_KEY}
loopback=next((i for i in conf.ifaces.values() if "loopback" in (str(i)+" "+str(i.name)+" "+str(i.description)).lower()),None)
assert loopback is not None, "Npcap loopback not available"
print(f"Loopback device index: {loopback.index}",flush=True)
with tempfile.TemporaryDirectory() as td, TestClient(g.app) as c, socket.socket() as fixture, ThreadPoolExecutor(max_workers=2) as pool:
    g.EVENT_DB=Path(td)/"isolated-live.sqlite3"
    fixture.bind(("127.0.0.1",0))
    fixture.listen(8)
    fixture.settimeout(7)
    port=fixture.getsockname()[1]
    os.environ["SENTINELX_API_URL"]=c.base
    ready=threading.Event()
    real_sniffer=sensor_live.AsyncSniffer
    def restricted_sniffer(*args,**kwargs):
        kwargs.update(filter=f"ip and src host 127.0.0.1 and dst host 127.0.0.1 and tcp dst port {port}",started_callback=ready.set)
        return real_sniffer(*args,**kwargs)
    def send_fixture():
        assert ready.wait(6),"Npcap did not start"
        for _ in range(4):
            with socket.create_connection(("127.0.0.1",port),timeout=2) as tx:
                tx.sendall(b"SentinelX monitor-only fixture")
                rx,_=fixture.accept()
                with rx:
                    assert rx.recv(128)==b"SentinelX monitor-only fixture"
            time.sleep(.15)
    with patch.object(sensor_live,"AsyncSniffer",side_effect=restricted_sniffer), patch.object(sys,"argv",["sensor_live.py","--iface",str(loopback.index),"--duration","5"]), patch.object(g,"redis_call",side_effect=AssertionError("Unexpected Redis")), patch.object(g,"save_block",side_effect=AssertionError("Unexpected block")), patch.object(g,"schedule_integrations",side_effect=AssertionError("Unexpected external integration")):
        producer=pool.submit(send_fixture)
        sensor_live.main()
        producer.result(timeout=8)
        rows=c.get("/events",headers=headers).json()["events"]
        assert rows, "No real loopback events were stored"
        assert all(row["ip_address"]=="127.0.0.1" and row["decision"]=="MonitorOnly" and row["status"]=="Scored" and row["spkts"]>0 for row in rows),rows
    print("PASS: Npcap captured real loopback TCP; HTTP persisted only monitor-only model observations; no blocking.",flush=True)
    event=rows[0]
    from urllib.parse import urlsplit
    def route(url,headers=None,timeout=5,allow_redirects=False):
        uri=urlsplit(url)
        assert uri.hostname=="127.0.0.1"
        if uri.path=="/stats":
            class Stats:
                def raise_for_status(self): pass
                def json(self): return {"threats_detected":0,"threats_blocked":0,"high_risk":0}
            return Stats()
        return c.get(uri.path+("?" + uri.query if uri.query else ""),headers=headers)
    with patch("requests.get",side_effect=route):
        from sentinelx_admin import enroll
        login_db = Path(td) / "analyst.sqlite3"
        os.environ["SENTINELX_ANALYST_DB"] = str(login_db)
        login_password = secrets.token_urlsafe(24)
        enroll(login_db, "qa-analyst", login_password)
        at=AppTest.from_file("sentinelx_live_dashboard.py",default_timeout=25).run()
        assert not at.sidebar.radio and not at.dataframe
        at.text_input[0].set_value("qa-analyst")
        at.text_input[1].set_value(login_password)
        at.button[0].click().run()
        assert not at.exception,at.exception
        at.sidebar.radio[0].set_value("Network Monitoring")
        next(field for field in at.text_input if field.label == "Search events").set_value(event["event_id"])
        at.run()
        assert not at.exception,at.exception
        df=next(item.value for item in at.dataframe if "Event" in item.value.columns)
        assert len(df)==1 and df.iloc[0]["Event"]==event["id"]
        details=at.table[0].value.set_index("Field")["Value"]
        assert details["event_id"]==event["event_id"]
        assert details["model_observation"]==str(event["model_observation"])
        next(b for b in at.sidebar.button if b.label=="Sign out").click().run()
        assert not at.sidebar.radio and not at.dataframe and not at.exception
    print(f"PASS: Dashboard displays same live event; model observation: {event['model_observation']}.",flush=True)

