"""Exercise a real legacy AS and a real split IMS gateway across a queue handoff."""
import asyncio
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import signal
import sqlite3
import subprocess
import sys
import time

import handoff
import legacy
from matrix_peer import isc, identity, mo, number


async def exercise(root):
    old=root/"old-config"
    source=root/"original.sqlite3"
    clone=root/"handoff.sqlite3"
    site=json.loads((root/"site.json").read_text())
    with closing(sqlite3.connect(source)) as db:
        db.executescript((old/"queue.sql").read_text())
        # Give one newly accepted MT a deterministic future due time while the
        # other is in flight. The migration must preserve this exact deadline.
        db.execute("""CREATE TRIGGER fixture_due AFTER INSERT ON job WHEN NEW.target=? AND NEW.rp_ref IS NOT NULL
                     BEGIN UPDATE job SET due=due+15 WHERE token=NEW.token; END""".replace("?", "'"+identity(4)+"'"))
    proc=None
    def start(db):
        nonlocal proc
        cfg=(old/"kamailio.cfg").read_text().replace("/var/lib/ims-sms/queue.sqlite3",str(db)).replace("tcp:127.0.0.1:7060","tcp:127.0.0.1:7062")
        (root/"legacy.cfg").write_text(cfg.replace("/etc/kamailio/ims-sms/sms.lua",str(old/"sms.lua")))
        with (root/"legacy.log").open("ab") as log:
            proc=subprocess.Popen(["kamailio","-DD","-E","-f",str(root/"legacy.cfg")],stdout=log,stderr=log,start_new_session=True)
    def stop():
        nonlocal proc
        if proc and proc.poll() is None:
            os.killpg(proc.pid,signal.SIGTERM)
            try:proc.wait(5)
            except subprocess.TimeoutExpired:os.killpg(proc.pid,signal.SIGKILL);proc.wait()
        proc=None
    async def ready(port):
        for _ in range(50):
            try:
                if await isc.request("127.0.0.3",identity(3),"probe",method="OPTIONS",port=port)==200:return
            except OSError:pass
            await asyncio.sleep(.1)
        raise RuntimeError(f"ISC {port} unavailable")
    peer=isc.Peer("127.0.0.3")
    srv=await asyncio.start_server(peer.receive,peer.address,6060)
    stash=[]
    async def packet(predicate):
        end=time.monotonic()+25
        while True:
            for i,(headers,body) in enumerate(stash):
                if predicate(headers,body):return stash.pop(i)
            _,_,fields,body=await asyncio.wait_for(peer.messages.get(),max(.01,end-time.monotonic()))
            stash.append((fields,body))
    async def submit(key,dest,payload,port,reports=False):
        return await isc.request(peer.address,identity(3),key,mo(dest,payload,reports),port=port)
    async def reply(port,target,h,body,key):
        assert await isc.request(peer.address,identity(target),key,bytes([2,body[1]]),h["call-id"],port=port)==202
    async def ack(key):
        return await packet(lambda h,b: b[0]==3 and h.get("in-reply-to")==key)
    async def deliver(payload):
        return await packet(lambda h,b: b[0]==1 and b.endswith(payload))

    def step(action,ok=True):
        argv=[sys.executable,"-B",str(root/"handoff.py"),action,str(clone)]
        if action=="restore-old":argv+=["--nas-guard",str(root/"nas-guard.json")]
        result=subprocess.run(argv,capture_output=True,text=True)
        if ok and result.returncode:raise AssertionError(f"{action}: {result.stderr[-800:]}")
        if not ok and not result.returncode:raise AssertionError(f"{action} should be blocked")
        return result
    def gw_count(sql):return handoff.pg(handoff.G,sql)
    async def until(probe):
        end=time.monotonic()+15
        while time.monotonic()<end:
            if probe():return
            await asyncio.sleep(.15)
        raise TimeoutError("ledger did not drain")
    try:
        start(source);await ready(7062)
        assert await submit("before-cut",3,b"H",7062)==202
        await ack("before-cut")
        old_h,old_mt=await deliver(b"H")
        assert await submit("move-never-sent",4,b"M",7062,True)==202
        _,mo_ack=await ack("move-never-sent")
        def accepted_replies_committed():
            with closing(sqlite3.connect(source)) as initial:
                return initial.execute("SELECT count(*) FROM job WHERE reply_to IS NOT NULL AND finished IS NULL").fetchone()[0]==0
        await until(accepted_replies_committed)
        stop()
        legacy.snapshot(source,clone,"lab-old-"+root.name,site)
        digest=hashlib.file_digest(source.open("rb"),"sha256").hexdigest()
        with closing(legacy.connect(clone)) as db:
            original=dict(db.execute("SELECT * FROM job WHERE target=? AND rp_ref IS NOT NULL",(identity(4),)).fetchone())
        step("stage");step("stage")
        with closing(legacy.connect(clone)) as db:
            parked=db.execute("SELECT document,published FROM split_outbox").fetchall()
            assert len(parked)==1 and not parked[0]["published"]
            document=json.loads(parked[0]["document"])
            assert document["job"]==original and document["oldSubmission"]["call_id"]=="move-never-sent"
            assert db.execute("SELECT count(*) FROM job WHERE token=?",(original["token"],)).fetchone()[0]==0
            handoff.fence(db,False)
        # Stop at the exact cross-database failure boundary: PG committed, SQLite still parked.
        handoff.pg(handoff.C,handoff.IMPORT,document)
        try:
            handoff.pg(handoff.C,handoff.IMPORT,dict(document,accepted=document["accepted"]+1))
        except RuntimeError as err:
            assert "immutable handoff conflict" in str(err)
        else:
            raise AssertionError("changed handoff was silently accepted")
        step("publish");step("publish")
        imported=json.loads(handoff.pg(handoff.C,"""SELECT row_to_json(x) FROM
          (SELECT m.id,extract(epoch from m.expires)::bigint AS expires,extract(epoch from m.due)::bigint AS due,
           m.mt,m.report_prefix AS prefix,m.accepted FROM smsc_message m JOIN split_import i ON i.message=m.id) x"""))
        assert imported["expires"]==original["expires"] and imported["due"]==original["due"] and imported["mt"]==document["mt"]
        assert imported["prefix"]==document["reportPrefix"]
        assert "legacyPending" in step("enable-new",False).stderr
        start(clone);await ready(7062)
        assert await submit("blocked-old",3,b"X",7062)==503
        assert await submit("blocked-new",3,b"X",7060)==503
        await reply(7062,3,old_h,old_mt,"late-old")
        await until(lambda: old_pending(clone)==0)
        step("enable-new");step("enable-new")
        assert await submit("move-never-sent",4,b"M",7060,True)==202
        _,again=await ack("move-never-sent")
        assert again==mo_ack
        assert await submit("move-never-sent",4,b"changed",7060,True)==400
        h,mt=await deliver(b"M")
        await reply(7060,4,h,mt,"imported-rp")
        sr_h,sr=await packet(lambda h,b:b[0]==1 and b[5+b[2]]&3==2)
        assert sr[-1]==0
        await reply(7060,3,sr_h,sr,"imported-status-rp")
        await until(lambda:handoff.pg(handoff.C,"SELECT count(*) FROM smsc_message WHERE state='delivered'")=="2")
        assert handoff.pg(handoff.C,"SELECT count(*) FROM smsc_message WHERE parent=(SELECT message FROM split_import)")=="1"
        print("PASS forward: legacy confirmed its issued attempt, one parked MT survived import replay, original acceptance replayed",flush=True)
        assert await submit("after-cut",4,b"N",7060,True)==202
        _,new_ack=await ack("after-cut");new_h,new_mt=await deliver(b"N")
        step("freeze-new");step("freeze-new")
        (root/"need-guard").touch()
        await until(lambda:(root/"nas-guard.json").is_file())
        assert "live work" in step("restore-old",False).stderr
        assert await submit("blocked-by-rollback",4,b"X",7060)==503
        await reply(7060,4,new_h,new_mt,"late-new")
        report_h,report=await packet(lambda h,b:b[0]==1 and b[5+b[2]]&3==2)
        assert report[-1]==0
        await reply(7060,3,report_h,report,"status-report")
        await until(lambda:handoff.pg(handoff.C,"SELECT count(*) FROM smsc_message WHERE state='delivered'")=="4" and
                    gw_count("SELECT count(*) FROM gw_http WHERE NOT done OR error IS NOT NULL")=="0" and
                    gw_count("SELECT count(*) FROM gw_sip WHERE state<>'done'")=="0")
        step("restore-old");step("restore-old")
        assert await submit("after-cut",4,b"N",7062,True)==202
        _,again=await ack("after-cut");assert again==new_ack
        assert await submit("after-cut",4,b"different",7062,True)==400
        assert await submit("back-on-old",3,b"R",7062)==202
        await ack("back-on-old");h,last=await deliver(b"R");await reply(7062,3,h,last,"postrollback")
        await until(lambda:old_pending(clone)==0)
        with closing(legacy.connect(clone)) as db:
            result=legacy.inventory(db)
            result.update(rollbackMessages=db.execute("SELECT count(*) FROM split_rollback").fetchone()[0],
                          importedId=imported["id"],oldToken=original["token"],originalSHA256=digest)
            result["originalOwnership"]=[dict(token=r["token"],decision=json.loads(r["info"])["decision"])
                                         for r in db.execute("SELECT * FROM split_original ORDER BY token")]
            assert result["rollbackMessages"]==4 and result["transferred"]==1 and result["phase"]=="rollback"
            assert db.execute("SELECT count(*) FROM job WHERE token=?",(original["token"],)).fetchone()[0]==0
        assert digest==hashlib.file_digest(source.open("rb"),"sha256").hexdigest()
        assert not stash and peer.messages.empty()
        (root/"cutover-result.json").write_text(json.dumps(result,indent=2))
        print("PASS rollback: late new RP and status report accounted, original replies preserved, old accepted fresh MO",flush=True)
    finally:
        stop();srv.close();await srv.wait_closed()


def old_pending(path):
    with closing(legacy.connect(path)) as db:return legacy.inventory(db)["legacyPending"]


if __name__=="__main__":
    asyncio.run(exercise(Path(sys.argv[1])))
