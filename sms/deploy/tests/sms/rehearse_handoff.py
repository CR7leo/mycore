"""Isolated old/new queue acceptance using the same named domains as mixed_stack.py."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import tempfile

from mixed_stack import Lab, IMS, SDK, MONGO, BUILD, HERE, REALM, docker


def main():
    p=argparse.ArgumentParser()
    p.add_argument("--run",required=True)
    for key in ("evidence","smsc","gateway","core-config","ims-helpers","legacy-config","cutover-tools"):
        p.add_argument("--"+key,required=True,type=Path)
    p.add_argument("--historical",type=Path,help="also supports audit/import of an immutable source snapshot in its own test run")
    p.add_argument("--v1-bundle",type=Path,required=True)
    args=p.parse_args()
    lab=Lab(args)
    nas_db="smsf_wp5_"+args.run
    site=dict(home="46088",ims="ip-sm-gw-88",nas="smsf-88",sc="+12025550100",nas_db=nas_db,
              numbers={f"sip:861920000000{i}@{REALM}":f"+861920000000{i}" for i in range(1,5)})
    try:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp=Path(tmpdir)
            lab.init(tmp)
            (tmp/"site.json").write_text(json.dumps(site))
            lab.copy(IMS,tmp/"site.json")
            for n in ("legacy.py","handoff.py"):
                lab.copy(IMS,args.cutover_tools/n)
            root=lab.path
            if args.historical:
                digest=hashlib.file_digest(args.historical.open("rb"),"sha256").hexdigest()
                lab.copy(IMS,args.historical,"archive.db")
                def op(*cmd):return json.loads(lab.cmd(IMS,"python3","-B","handoff.py",*cmd,env=lab.env))
                op("snapshot","archive-copy.db","--original","archive.db","--source-id","archive-46088","--site","site.json")
                old=op("stage","archive-copy.db")
                assert old["legacyDone"]==7 and old["parked"]==1
                op("publish","archive-copy.db");op("publish","archive-copy.db")
                try:
                    op("enable-new","archive-copy.db")
                except RuntimeError as err:
                    if "nasRegistered=1" not in str(err):raise
                else:
                    raise AssertionError("historical active NAS registration was overlooked")
                lab.start(IMS,"centre","./smscd","-config","centre.json",env=lab.env)
                lab.wait(lambda:lab.query("centre","SELECT count(*) FROM smsc_message WHERE state='expired'")=="1","original expiry")
                assert lab.query("centre","SELECT count(*) FROM smsc_attempt")=="0"
                assert lab.cmd(IMS,"sha256sum","archive.db").split()[0]==digest
                lab.save("snapshot-ledger.json",dict(originalSHA256=digest,ownership=op("status","archive-copy.db"),
                     centre=lab.ledger(),matches=lab.query("centre","SELECT count(*) FROM split_import")))
            else:
                lab.copy(IMS,HERE/"cutover_peer.py")
                # Verify the actual previous SQL schema can be upgraded in place.
                lab.copy(IMS,args.v1_bundle,"v1.tar")
                lab.cmd(IMS,"mkdir","v1")
                lab.cmd(IMS,"tar","xf","v1.tar","-C","v1")
                previous="prev_"+args.run
                lab.query("gateway",f"CREATE SCHEMA {previous} AUTHORIZATION wp5_gateway;")
                env=dict(lab.env,GW_DATABASE_URL=lab.env["GW_DATABASE_URL"]+"&options=-csearch_path%3D"+previous)
                lab.cmd(IMS,"./v1/usr/local/bin/gwbridge","-config","bridge.json","-init-db",env=env)
                assert lab.query("gateway",f"SELECT version FROM {previous}.gw_schema")=="1"
                lab.query("gateway",f"INSERT INTO {previous}.gw_input(key,home,number,callid,wire,ref,kind) VALUES('old','46088','+1','old','00',0,'submit')")
                lab.cmd(IMS,lab.bridge,"-config","bridge.json","-init-db",env=env)
                assert lab.query("gateway",f"SELECT version FROM {previous}.gw_schema")=="2"
                assert lab.query("gateway",f"SELECT count(*) FROM {previous}.gw_input WHERE key='old' AND cseq IS NULL")=="1"
                lab.cmd(IMS,"mkdir","old-config")
                for n in ("queue.sql","pdu.lua","kamailio.cfg","sms.lua"):
                    data=(args.legacy_config/n).read_text().replace("/etc/kamailio/ims-sms/",root+"/old-config/")
                    (tmp/n).write_text(data,encoding="utf-8",newline="\n")
                    lab.copy(IMS,tmp/n,"old-config/"+n)
                entries="\n".join(f"['{n}']={{'{uri}','tel:{n[1:]}'}}," for uri,n in site["numbers"].items())
                (tmp/"legacy-site.lua").write_text(f"""local realm='{REALM}'
return {{uri='sip:127.0.0.1:7062;transport=tcp',call_domain='legacy.sms.lab',
sc_number='+12025550100',country_code='86',retry_seconds=60,lifetime_seconds=86400,
peers={{['127.0.0.3']=realm}},realms={{[realm]='sip:127.0.0.3:6060;transport=tcp'}},
subscribers={{{entries}}}}}
""")
                lab.copy(IMS,tmp/"legacy-site.lua","old-config/site.lua")
                lab.start(IMS,"centre","./smscd","-config","centre.json",env=lab.env)
                lab.start(SDK,"smsf",BUILD+"/src/smsf/open5gs-smsfd","-c","smsf.json")
                js='const d=db.getSiblingDB("'+nas_db+'"); print(d.schema.countDocuments({_id:"centre"}))'
                lab.wait(lambda:docker("exec",MONGO,"mongosh","--quiet","--eval",js)=="1","SMSF storage identity")
                lab.stop("smsf")
                lab.start(IMS,"bridge",lab.bridge,"-config","bridge.json",env=lab.env)
                lab.start(IMS,"kam","kamailio","-DD","-E","-f",root+"/kamailio.cfg")
                lab.start(IMS,"rehearsal","python3","-B","cutover_peer.py",root,env=lab.env)
                lab.wait(lambda:lab.flag(IMS,"need-guard"),"rollback drain barrier",110)
                assert "open5gs-smsfd" not in docker("top",SDK,"-eo","pid,stat,comm")
                guard_js=(args.cutover_tools/"nas_guard.js").read_text()
                proof=json.loads(docker("exec","-e","CUTOVER_NAS_DB="+nas_db,"-e","CUTOVER_HOME=46088","-e","CUTOVER_GW=smsf-88",
                                      MONGO,"mongosh","--quiet","--eval",guard_js))
                proof.update(source="lab-old-wp5-"+args.run,home="46088",smsfStopped=True)
                (tmp/"nas-guard.json").write_text(json.dumps(proof))
                lab.copy(IMS,tmp/"nas-guard.json")
                lab.save("nas-guard.json",proof)
                lab.wait(lambda:lab.flag(IMS,"rehearsal.exit"),"late receipt and old ingress restoration")
                assert lab.cmd(IMS,"cat","rehearsal.exit")=="0"
                for n in ("cutover-result.json","legacy.log"):
                    docker("cp",f"{IMS}:{root}/{n}",lab.evidence/n)
                lab.cmd(IMS,"python3","-c","import sqlite3;from contextlib import closing;"
                        "a=sqlite3.connect('file:handoff.sqlite3?mode=ro',uri=True);b=sqlite3.connect('final-copy.db');"
                        "a.backup(b);b.close();a.close()")
                docker("cp",f"{IMS}:{root}/final-copy.db",lab.evidence/"final-copy.db")
                lab.save("centre-ledger.json",lab.ledger())
    finally:lab.close()
    print("PASS snapshot replay/expiry" if args.historical else "PASS live handoff and rollback")
if __name__=="__main__":
    main()
