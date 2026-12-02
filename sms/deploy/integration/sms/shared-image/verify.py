"""Run the isolated four-path fixture against exactly one local Docker image (Python 3.8+)."""
import argparse
import datetime as dt
import json
import os
from pathlib import Path
import subprocess
import sys
import time

IMAGE="open5gs-sms/46088-shared:wp5-20261202"
PROJECT="wp5-vm1-46088-check"
BASE=("namespace","init","postgres","mongodb","db-init","smsc","nrf","scp","udr","udm","ausf","pcf","amf","smsf")
HERE=Path(__file__).resolve().parent


def run(args, *, env=None, check=True, timeout=150):
    p=subprocess.run(list(args),env=env,timeout=timeout,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
                     encoding="utf-8",errors="replace")
    if check and p.returncode:
        raise RuntimeError("command failed: "+" ".join(args[:6])+"\n"+p.stdout[-1600:])
    return p.stdout.strip()


class Fixture:
    def __init__(self, folder, expected):
        self.folder=folder
        self.round="v"+dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d%H%M%S%f")
        self.env=dict(os.environ,WP5_ROUND=self.round)
        self.base=["docker","compose","-p",PROJECT,"-f",str(HERE/"compose.yaml"),"--profile","test"]
        self.expected=expected
        self.evidence=folder/self.round
        self.started=False

    def dc(self,*args,**opts):
        return run(self.base+list(args),env=self.env,**opts)

    def container(self,role):
        return self.dc("ps","-a","-q",role)

    def logs(self,role):
        cid=self.container(role)
        if not cid:return ""
        started=run(["docker","inspect","-f","{{.State.StartedAt}}",cid])
        return run(["docker","logs","--since",started,cid],check=False)

    def sql(self,db,statement):
        return self.dc("exec","-T","postgres","psql","-XqAt","-U","postgres","-d","wp5_"+db,
                       "-v","ON_ERROR_STOP=1","-c","SET search_path="+self.round+"; "+statement)

    def wait(self,label,fn,seconds=90):
        end=time.monotonic()+seconds
        while time.monotonic()<end:
            if fn():return
            time.sleep(.4)
        raise TimeoutError(label)

    def up(self,*roles):
        self.dc("up","-d","--no-deps","--pull","never",*roles)

    def done(self,count):
        return self.sql("centre","SELECT count(*)||','||count(*) FILTER(WHERE state='delivered')||','||"
                        "(SELECT count(*) FROM smsc_ready) FROM smsc_message")==f"{count},{count},0"

    def save(self,name,value):
        (self.evidence/name).write_text(json.dumps(value,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")

    def execute(self):
        info=json.loads(run(["docker","image","inspect",IMAGE]))[0]
        if info["Id"]!=self.expected or (info["Os"],info["Architecture"])!=("linux","amd64"):
            raise RuntimeError("image ID or platform does not match the release")
        model=json.loads(self.dc("config","--format","json"))
        if any(s["image"]!=IMAGE or s.get("ports") for s in model["services"].values()):
            raise RuntimeError("unexpected image or host port in validation Compose")
        ids=run(["docker","ps","-aq","--filter","label=com.docker.compose.project="+PROJECT]).split()
        for cid in ids:
            state=json.loads(run(["docker","inspect",cid]))[0]
            role=state["Config"]["Labels"]["com.docker.compose.service"]
            if state["State"]["Running"] or state["Image"]!=self.expected or role not in model["services"]:
                raise RuntimeError("validation project has an active or different container: "+role)
        self.evidence.mkdir(parents=True,exist_ok=False)
        self.started=True
        self.dc("up","-d","--pull","never",*BASE)
        self.wait("SMSF registration at NRF",lambda:"a5000088-b2ad-4453-b512-000000000001" in self.logs("nrf"))
        self.up("radio")
        self.wait("NAS bidirectional delivery",lambda:"READY NAS-only pair confirmed" in self.logs("radio"))
        self.wait("NAS ledger",lambda:self.done(2))
        self.up("ip-sm-gw","gwbridge")
        self.wait("ISC listening",lambda:self.dc("exec","-T","ip-sm-gw","python3","-c",
                  "import socket; s=socket.socket(); print(s.connect_ex(('127.0.0.1',7060)))")=="0")
        self.up("isc")
        self.wait("IMS registration",lambda:self.sql("centre",
                  "SELECT count(*) FROM smsc_presence WHERE gateway='ip-sm-gw-88' AND state='registered'")=="2")
        self.dc("exec","-T","radio","touch","/checks/"+self.round+"/mixed-go")
        self.wait("first mixed MT",lambda:self.dc("exec","-T","isc","sh","-c",
                  "test -f /checks/"+self.round+"/mixed-mt-received && echo yes || true")=="yes")
        self.dc("kill","-s","SIGKILL","ip-sm-gw","gwbridge")
        self.dc("start","ip-sm-gw","gwbridge")
        self.wait("gateway lease reconciliation",lambda:self.sql("gateway",
                  "SELECT coalesce(max(version),0) FROM gw_sip WHERE attempt IS NOT NULL")=="2")
        self.dc("exec","-T","isc","touch","/checks/"+self.round+"/gateway-recovered")
        self.wait("mixed NAS delivery",lambda:"PASS mixed NAS submission" in self.logs("radio"))
        self.wait("mixed ledger",lambda:self.done(4))
        self.dc("exec","-T","amf","wp5","nas-ledger","3")
        self.dc("stop","-t","5","smsf")
        self.dc("exec","-T","isc","touch","/checks/"+self.round+"/smsf-stopped")
        self.wait("IMS pair with SMSF stopped",lambda:"PASS IMS to IMS in both directions" in self.logs("isc"))
        self.wait("final centre ledger",lambda:self.done(6))
        self.wait("final IMS outbox",lambda:self.sql("gateway",
                  "SELECT count(*) FROM gw_http WHERE NOT done OR error IS NOT NULL")=="0")
        for role in ("radio","isc"):
            state=json.loads(run(["docker","inspect",self.container(role)]))[0]["State"]
            if state["Running"] or state["ExitCode"]!=0:
                self.wait(role+" successful exit",lambda:run(["docker","inspect","-f",
                          "{{.State.Status}} {{.State.ExitCode}}",self.container(role)])=="exited 0",10)
        rows=json.loads(self.sql("centre","""SELECT json_agg(x ORDER BY accepted,id) FROM (
          SELECT m.id,m.accepted,m.owner AS sender,m.state,a.gateway AS receiver,a.id AS attempt,a.version,
          (SELECT json_agg(e.body->>'stage' ORDER BY e.seq) FROM smsc_event e WHERE e.attempt=a.id) AS stages
          FROM smsc_message m JOIN smsc_attempt a ON a.message=m.id) x"""))
        nas,ims="smsf-88","ip-sm-gw-88"
        if [(r["sender"],r["receiver"]) for r in rows]!=[(nas,nas),(nas,nas),(nas,ims),(ims,nas),(ims,ims),(ims,ims)]:
            raise AssertionError("incorrect delivery domains")
        if rows[2]["version"]<2 or any(r["state"]!="delivered" or "rp_ack" not in r["stages"] for r in rows):
            raise AssertionError("missing replay protection or terminal confirmation")
        if len({r["attempt"] for r in rows})!=6:raise AssertionError("duplicate attempt")
        self.save("ledger.json",rows)
        services={}
        for role in model["services"]:
            cid=self.container(role)
            if not cid:raise AssertionError("missing role "+role)
            services[role]=run(["docker","inspect","-f","{{.Image}}",cid])
        if set(services.values())!={self.expected}:raise AssertionError("mixed image IDs")
        self.save("image-roles.json",services)
        print(f"PASS {len(services)} roles, one image ID; 6 delivered, 6 attempts, ready=0; four IMS/NAS directions")

    def close(self):
        if not self.started:return
        try:
            for role in (*BASE,"radio","isc","gwbridge","ip-sm-gw"):
                log=self.logs(role)
                if log:(self.evidence/(role+".log")).write_text(log+"\n",encoding="utf-8")
        finally:
            self.dc("stop","-t","5")


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--evidence",type=Path,default=HERE/"verification")
    args=parser.parse_args()
    fixture=Fixture(args.evidence,(HERE/"image-id.txt").read_text().strip())
    try:fixture.execute()
    finally:fixture.close()
