"""Run the repository's protocol UEs and real control-plane network functions in an isolated SDK."""
import argparse
import asyncio
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import time

spec=importlib.util.spec_from_file_location("centre_fixture",Path(__file__).with_name("centre-sbi-test.py"))
fixture=importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)


def run(build, config, smscd, root):
    root.mkdir(mode=0o700)
    fixture.certs(root)
    port=fixture.port()
    def addr(n):return dict(digits=n,ton=1,npi=1)
    centre=dict(Listen=f"127.0.0.1:{port}",Certificate=str(root/"server.pem"),PrivateKey=str(root/"server.key"),
                ClientCA=str(root/"ca.pem"),LeaseSeconds=12,RetrySeconds=1,ValiditySeconds=600,
                Homes={"46088":dict(SCAddress=addr(fixture.SC),Gateways={"smsf-88":"nas"},
                                    Subscribers=[dict(Address=addr(n),Gateways=["smsf-88"]) for n in fixture.NUMBERS.values()])})
    (root/"centre.json").write_text(json.dumps(centre))
    cp=dict(db_uri=os.environ["SMSF_TEST_MONGODB_URI"],instance_id="a5000088-b2ad-4453-b512-000000000001",
            bind="127.0.0.23:7777",advertise="http://127.0.0.23:7777",nrf="http://127.0.0.10:7777",
            udm="http://127.0.0.12:7777",trusted_ingress=["127.0.0.1","127.0.0.5","127.0.0.200"],
            smsc_origin=f"https://127.0.0.1:{port}",smsc_home="46088",smsc_gateway="smsf-88",smsc_number=fixture.SC,
            smsc_cert=str(root/"smsf.pem"),smsc_key=str(root/"smsf.key"),smsc_ca=str(root/"ca.pem"))
    (root/"smsf.json").write_text(json.dumps(cp))
    subprocess.run([str(smscd),"-config",str(root/"centre.json"),"-provision-routes"],check=True)
    procs={}
    def start(name,args):
        with (root/(name+".log")).open("wb") as log:
            procs[name]=subprocess.Popen(args,stdout=log,stderr=log)
    def stop(name):
        proc=procs.pop(name)
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
            try:proc.wait(5)
            except subprocess.TimeoutExpired:proc.kill();proc.wait()
    def radio(label,**env):
        with (root/(label+".log")).open("wb") as log:
            cmd=[str(build/"tests/nas-sms/nas-sms-radio"),"-c",str(config)]
            if label!="radio-positive":
                subprocess.run(cmd,env=dict(os.environ,**env),stdout=log,stderr=log,check=True,timeout=100)
            else:
                gate=root/"fence-checked"
                ue=subprocess.Popen(cmd,env=dict(os.environ,NAS_SMS_FENCE_GATE=str(gate)),stdout=log,stderr=log)
                try:
                    until=time.monotonic()+30
                    while time.monotonic()<until and ue.poll() is None:
                        if "READY registered for fence check" in (root/(label+".log")).read_text(errors="replace"):
                            break
                        time.sleep(.1)
                    else:raise RuntimeError("UE registration barrier failed")
                    marker=next(l for l in (root/(label+".log")).read_text(errors="replace").splitlines() if l.startswith("READY registered for fence check "))
                    recipient=marker.split()[-1]
                    path="/nudm-uecm/v1/"+recipient+"/registrations/smsf-3gpp-access"
                    # Connect to the actual UDM and SMSF listener addresses in this network namespace.
                    status=asyncio.run(fixture.sbi.request(7777,"DELETE",path,
                           extra=[("x-open5gs-smsf-generation","1")],host="127.0.0.12"))
                    if status!=409:raise AssertionError(f"UDR stale-generation delete returned {status}")
                    status=asyncio.run(fixture.sbi.request(7777,"DELETE","/nsmsf-sms/v2/ue-contexts/"+recipient,
                           extra=[("if-match",'"999999999"')],host="127.0.0.23"))
                    if status!=412:raise AssertionError(f"stale If-Match returned {status}")
                    print("PASS actual UDM/UDR rejected old-generation delete; SMSF rejected stale If-Match",flush=True)
                    gate.touch()
                    if ue.wait(100):raise RuntimeError("radio UE failed")
                finally:
                    if ue.poll() is None:ue.kill();ue.wait()
        print("\n".join(line for line in (root/(label+".log")).read_text(errors="replace").splitlines()
                        if line.startswith("PASS")),flush=True)
    try:
        start("centre",[str(smscd),"-config",str(root/"centre.json")])
        for nf in ("nrf","scp","udr","udm","ausf","pcf","amf","smsf"):
            start(nf,[str(build/f"src/{nf}/open5gs-{nf}d"),"-c",str(root/"smsf.json" if nf=="smsf" else config)])
            time.sleep(.35)
        # Registration is observable at the NRF; avoid starting the UE while a required NF is still booting.
        for _ in range(150):
            for name,p in procs.items():
                if p.poll() is not None:raise RuntimeError(f"{name} exited: {p.returncode}")
            log=(root/"nrf.log").read_text(errors="replace")
            if "a5000088-b2ad-4453-b512-000000000001" in log and "NF registered" in log:
                break
            time.sleep(.1)
        else:raise RuntimeError("NRF did not register SMSF")
        radio("radio-positive")
        subprocess.run([str(build/"tests/nas-sms/smsf-centre-ledger"),"7"],check=True)
        radio("radio-no-subscription",NAS_SMS_NEGATIVE="1")
        stop("smsf")
        radio("radio-backend-down",NAS_SMS_NEGATIVE="1",NAS_SMS_BACKEND_DOWN="1")
    finally:
        for name in reversed(list(procs)):stop(name)
        for key in root.glob("*.key"):key.unlink()


if __name__=="__main__":
    p=argparse.ArgumentParser()
    for name in ("build","config","smscd","evidence"):p.add_argument(name,type=Path)
    a=p.parse_args();run(a.build.resolve(),a.config.resolve(),a.smscd.resolve(),a.evidence.resolve())
