"""Idempotent handoff from a fenced SQLite rehearsal copy to the split services."""
import argparse
import base64
import fcntl
from contextlib import closing
import json
import os
from pathlib import Path
import subprocess
import time
from urllib.parse import parse_qsl, unquote, urlsplit

import legacy


def pg_env(key):
    uri=urlsplit(os.environ[key])
    if uri.scheme not in ("postgres","postgresql") or not uri.hostname or not uri.path.strip("/"):
        raise ValueError(key+" requires a PostgreSQL database URI")
    env=dict(os.environ,PGHOST=uri.hostname,PGDATABASE=unquote(uri.path[1:]),PGPORT=str(uri.port or 5432))
    if uri.username:env["PGUSER"]=unquote(uri.username)
    if uri.password:env["PGPASSWORD"]=unquote(uri.password)
    allowed={"sslmode":"PGSSLMODE","sslrootcert":"PGSSLROOTCERT","sslcert":"PGSSLCERT","sslkey":"PGSSLKEY",
             "connect_timeout":"PGCONNECT_TIMEOUT","options":"PGOPTIONS"}
    for name,value in parse_qsl(uri.query,strict_parsing=True):
        env[allowed[name]]=value
    return env


def pg(key,sql,value=None):
    # The data is sent over stdin; protocol bodies and passwords stay out of argv.
    input_table=""
    if value is not None:
        encoded=base64.b64encode(legacy.canonical(value).encode()).decode("ascii")
        input_table=("CREATE TEMP TABLE input(j jsonb) ON COMMIT DROP; INSERT INTO input VALUES "
                     "(convert_from(decode('"+encoded+"','base64'),'UTF8')::jsonb);\n")
    proc=subprocess.run(["psql","-XqAt","-v","ON_ERROR_STOP=1"],text=True,capture_output=True,
                        env=pg_env(key),input="BEGIN;\n"+input_table+sql.rstrip().rstrip(";")+";\nCOMMIT;")
    if proc.returncode:
        # psql DETAIL and CONTEXT can include the payload or a subscriber address.
        errors=[line for line in proc.stderr.splitlines() if "ERROR:" in line]
        raise RuntimeError(errors[0] if errors else f"psql exited {proc.returncode}")
    return proc.stdout.strip()


C="SMSC_DATABASE_URL"
G="GW_DATABASE_URL"

CENTRE_SETUP="""
CREATE TABLE IF NOT EXISTS split_control(home text PRIMARY KEY,source text NOT NULL,accept_mo boolean NOT NULL);
CREATE TABLE IF NOT EXISTS split_import(source text NOT NULL, token text NOT NULL,message text NOT NULL UNIQUE,
  document jsonb NOT NULL, PRIMARY KEY(source,token));
CREATE OR REPLACE FUNCTION split_mo_fence() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.submission_key IS NOT NULL AND EXISTS(SELECT 1 FROM split_control WHERE home=NEW.home AND NOT accept_mo)
    AND current_setting('smsc.cutover_import',true) IS DISTINCT FROM 'on' THEN
    RAISE EXCEPTION 'new centre submissions frozen' USING ERRCODE='55000';
 END IF;
 RETURN NEW;
END $$;
DO $$ BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid='smsc_message'::regclass AND tgname='split_mo_fence') THEN
   CREATE TRIGGER split_mo_fence BEFORE INSERT ON smsc_message FOR EACH ROW EXECUTE FUNCTION split_mo_fence();
 END IF;
END $$;
"""

IMPORT="""
SET LOCAL smsc.cutover_import='on';
DO $$
DECLARE d jsonb; old jsonb; fwd text[]; back text[];
BEGIN
 FOR d IN SELECT value FROM input,LATERAL jsonb_array_elements(
   CASE jsonb_typeof(j) WHEN 'array' THEN j ELSE jsonb_build_array(j) END) LOOP
 SELECT document INTO old FROM split_import WHERE source=d->>'source' AND token=d#>>'{job,token}';
 IF FOUND THEN
  IF old<>d THEN RAISE EXCEPTION 'immutable handoff conflict'; END IF;
  IF NOT EXISTS(SELECT 1 FROM smsc_message WHERE id=d->>'id') THEN RAISE EXCEPTION 'mapped message missing'; END IF;
  CONTINUE;
 END IF;
 SELECT gateways INTO STRICT fwd FROM smsc_route WHERE home=d->>'home' AND subscriber=d->'recipient';
 SELECT gateways INTO STRICT back FROM smsc_route WHERE home=d->>'home' AND subscriber=d->'origin';
 IF NOT (d->>'owner'=ANY(back)) THEN RAISE EXCEPTION 'legacy submitter is unauthorized'; END IF;
 INSERT INTO split_import(source,token,message,document) VALUES(d->>'source',d#>>'{job,token}',d->>'id',d);
 INSERT INTO smsc_message(id,home,owner,submission_key,origin,recipient,sc,submission,mt,routes,return_routes,
 accepted,expires,due,report_prefix,memory_full)
 VALUES(d->>'id',d->>'home',d->>'owner',d->>'key',d->'origin',d->'recipient',d->'sc',d->'submission',d->>'mt',
 fwd,back,to_timestamp((d->>'accepted')::bigint),to_timestamp((d#>>'{job,expires}')::bigint),
 to_timestamp((d#>>'{job,due}')::bigint),d->>'reportPrefix',(d#>>'{job,memory_full}')::int<>0);
 END LOOP;
END $$;
"""

REPLAY="""
DO $$
DECLARE d jsonb; r gw_input;
BEGIN
 FOR d IN SELECT jsonb_array_elements(j) FROM input LOOP
  INSERT INTO gw_input(key,home,number,callid,kind,wire,ref,reply,cseq,centre_message)
  VALUES(d->>'key',d->>'home',d->>'number',d->>'call',(CASE WHEN left(d->>'wire',2)='06' THEN 'memory' ELSE 'submit' END),
         d->>'wire',(d->>'ref')::int,d->>'reply',(d->>'seq')::bigint,d->>'message')
  ON CONFLICT(key) DO NOTHING;
  SELECT * INTO STRICT r FROM gw_input WHERE key=d->>'key';
  IF r.home<>d->>'home' OR r.number<>d->>'number' OR r.callid<>d->>'call' OR r.wire<>d->>'wire'
   OR r.reply IS DISTINCT FROM (d->>'reply') OR r.cseq IS DISTINCT FROM (d->>'seq')::bigint OR
   r.centre_message IS DISTINCT FROM (d->>'message') THEN
   RAISE EXCEPTION 'gateway replay conflict'; END IF;
 END LOOP;
END $$;
"""


def metadata(db):
    row=db.execute("SELECT * FROM split_source").fetchone()
    return row["source"],json.loads(row["site"]),row["phase"]


def fence(db,opened):
    source,site,_=metadata(db)
    pg(C,CENTRE_SETUP+"""
    LOCK TABLE split_control IN ACCESS EXCLUSIVE MODE;
    DO $$ BEGIN
     IF NOT EXISTS(SELECT 1 FROM smsc_schema WHERE version=1) THEN RAISE EXCEPTION 'unsupported centre schema'; END IF;
     IF NOT EXISTS(SELECT 1 FROM split_control,input WHERE home=j->>'home')
       AND EXISTS(SELECT 1 FROM smsc_message,input WHERE home=j->>'home') THEN
       RAISE EXCEPTION 'target already contains unaccounted home traffic'; END IF;
    END $$;
    INSERT INTO split_control SELECT j->>'home',j->>'source',(j->>'open')::boolean FROM input
     ON CONFLICT(home) DO UPDATE SET accept_mo=excluded.accept_mo WHERE split_control.source=excluded.source;
    DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM split_control,input WHERE home=j->>'home' AND source=j->>'source'
       AND accept_mo=(j->>'open')::boolean) THEN RAISE EXCEPTION 'another source owns the transition'; END IF; END $$;
    """,dict(home=site["home"],source=source,open=opened))
    pg(G,"""LOCK TABLE gw_admission IN ACCESS EXCLUSIVE MODE;
       DO $$ BEGIN IF NOT EXISTS(SELECT 1 FROM gw_schema,input WHERE version=2 AND home=j->>'home' AND gateway=j->>'ims')
         THEN RAISE EXCEPTION 'wrong gateway identity or schema'; END IF; END $$;
       UPDATE gw_admission SET accept_mo=(SELECT (j->>'open')::boolean FROM input) WHERE singleton;
       DO $$ BEGIN IF NOT EXISTS(SELECT 1 FROM gw_admission,input WHERE singleton AND accept_mo=(j->>'open')::boolean)
         THEN RAISE EXCEPTION 'gateway admission fence missing'; END IF; END $$;""",dict(site,open=opened))


def publish(db):
    _,_,phase=metadata(db)
    if phase!="freeze-old":raise ValueError("freeze old admissions first")
    fence(db,False)
    cursor=db.execute("SELECT token,document FROM split_outbox ORDER BY token")
    while batch:=cursor.fetchmany(128):
        pg(C,IMPORT,[json.loads(row["document"]) for row in batch])
        with legacy.transaction(db):
            db.executemany("UPDATE split_outbox SET published=1 WHERE token=?",[(row["token"],) for row in batch])


def enable_new(db):
    _,site,phase=metadata(db)
    if phase=="new":
        fence(db,True)
        return
    if phase!="freeze-old":raise ValueError("wrong cutover phase")
    with legacy.transaction(db):
        counts=legacy.inventory(db)
        for name in ("legacyPending","nasIngress","nasDelivery","nasReplay","nasRegistered","parked"):
            if counts[name]:raise ValueError(f"old side still owns {name}={counts[name]}")
        imported={json.loads(r[0])["key"]:json.loads(r[0])["id"] for r in db.execute("SELECT document FROM split_outbox")}
        batch=[]
        for r in db.execute("SELECT * FROM submission WHERE cseq<>'NAS' AND expires>?",(int(time.time()),)):
            num=site["numbers"][r["sender"]]
            key=legacy.ingress_key(site["home"],num,r["call_id"],r["cseq"])
            rp=bytes.fromhex(r["body"])
            batch.append(dict(home=site["home"],key=key,number=num,call=r["call_id"],seq=r["cseq"],ref=rp[1],
                              wire=rp.hex(),reply=bytes.fromhex(r["result"]).hex(),message=imported.get(key)))
            if len(batch)==128:pg(G,REPLAY,batch);batch=[]
        if batch:pg(G,REPLAY,batch)
        db.execute("UPDATE split_source SET phase='new'")
    fence(db,True)


def freeze_new(db):
    _,site,phase=metadata(db)
    if phase not in ("new","freeze-new"):raise ValueError("wrong rollback phase")
    missing=int(pg(G,"SELECT count(*) FROM gw_input,input WHERE home=j->>'home' AND kind IN ('submit','memory') AND cseq IS NULL",site))
    if missing:raise ValueError(f"cannot reconstruct {missing} pre-v2 ingress keys; keep their original replay owner")
    # Journal first so a retry of enable-new cannot reopen a partially frozen system.
    with legacy.transaction(db):db.execute("UPDATE split_source SET phase='freeze-new'")
    fence(db,False)


def restore_old(db,nas_guard):
    source,site,phase=metadata(db)
    if phase=="rollback":return
    if phase!="freeze-new":raise ValueError("freeze new admissions first")
    # The caller keeps AMF admissions quiesced throughout this offline transfer.
    proof=json.loads(Path(nas_guard).read_text())
    if (proof.get("source")!=source or proof.get("database")!=site["nas_db"] or proof.get("home")!=site["home"] or not proof.get("smsfStopped") or
        any(proof.get(k)!=0 for k in ("registered","openAttempts","pendingMO","liveReplay","unresolvedMT","pendingIntents")) or
        not 0<=time.time()-proof.get("sampledAt",0)<=120):raise ValueError("fresh, drained NAS ownership proof required")
    fence(db,False)
    with legacy.transaction(db):
        home=dict(home=site["home"])
        old=legacy.inventory(db)
        for name in ("legacyPending","nasIngress","nasDelivery","nasReplay","nasRegistered","parked"):
            if old[name]:raise ValueError(f"legacy side still owns {name}={old[name]}")
        counts=json.loads(pg(C,"""SELECT json_build_object('open',count(*) FILTER(WHERE state NOT IN ('expired','failed','delivered')),
                      'ready',(SELECT count(*) FROM smsc_ready WHERE home=(SELECT j->>'home' FROM input)))
                      FROM smsc_message WHERE home=(SELECT j->>'home' FROM input);""",home))
        if any(counts.values()):raise ValueError(f"new centre still owns live work: {counts}")
        pending=int(pg(G,"""SELECT (SELECT count(*) FROM gw_http q WHERE NOT done OR
                  (error IS NOT NULL AND NOT EXISTS(SELECT 1 FROM gw_input i WHERE i.key=q.input_key AND i.reply IS NOT NULL)))
                    +(SELECT count(*) FROM gw_sip WHERE state<>'done');"""))
        if pending:raise ValueError(f"new gateway still owns {pending} transactions")
        reverse={v:k for k,v in site["numbers"].items()}
        if len(reverse)!=len(site["numbers"]):raise ValueError("ambiguous legacy subscriber mapping")
        last_key=""
        while True:
            rows=json.loads(pg(G,"""SELECT coalesce(json_agg(record ORDER BY key),'[]') FROM
                (SELECT key,json_build_object('number',number,'call',callid,'seq',cseq,'wire',wire,'reply',reply,
                 'key',key,'message',centre_message) AS record FROM gw_input,input
                 WHERE kind IN ('submit','memory') AND home=j->>'home' AND key>j->>'after'
                 ORDER BY key LIMIT 128) page""",dict(home,after=last_key)))
            if not rows:break
            last_key=rows[-1]["key"]
            for r in rows:
                if r["seq"] is None or r["reply"] is None:raise ValueError("gateway input lacks recoverable CSeq or RP reply")
                if legacy.ingress_key(site["home"],r["number"],r["call"],str(r["seq"]))!=r["key"]:
                    raise ValueError("gateway ingress key does not match original tuple")
                tpl=(reverse[r["number"]],r["call"],str(r["seq"]))
                old=db.execute("SELECT body,result FROM submission WHERE sender=? AND call_id=? AND cseq=?",tpl).fetchone()
                if old:
                    if (old[0].lower(),old[1].lower())!=(r["wire"],r["reply"]):raise ValueError("legacy replay collision")
                else:
                    # Permit the tool's replay seeds only inside this transaction while the SQLite writer lock is held.
                    db.execute("UPDATE split_source SET phase='old'")
                    db.execute("INSERT INTO submission VALUES(?,?,?,?,?,?)",(*tpl,r["wire"],r["reply"],2**63-1))
                    db.execute("UPDATE split_source SET phase='freeze-new'")
        after=""
        while True:
            messages=json.loads(pg(C,"""SELECT coalesce(json_agg(page ORDER BY id),'[]') FROM
                (SELECT id,state FROM smsc_message,input WHERE home=j->>'home' AND id>j->>'after'
                 ORDER BY id LIMIT 256) page""",dict(home,after=after)))
            if not messages:break
            db.executemany("INSERT OR REPLACE INTO split_rollback VALUES(?,?)",[(r["id"],r["state"]) for r in messages])
            after=messages[-1]["id"]
        db.execute("UPDATE split_source SET phase='rollback'")
        # Re-enable admissions on the old side. Ownership of all imported and new messages stays recorded.
        db.execute("DROP TRIGGER split_old_mo")
        db.execute("DROP TRIGGER split_old_nas")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=("snapshot","status","stage","publish","enable-new","freeze-new","restore-old"))
    p.add_argument("copy",type=Path,help="owned rehearsal database")
    p.add_argument("--original",type=Path)
    p.add_argument("--source-id",help="stable site queue identity across repeated handoffs")
    p.add_argument("--site",type=Path)
    p.add_argument("--nas-guard",type=Path)
    a=p.parse_args()
    if a.action=="snapshot":
        if not all((a.original,a.source_id,a.site)):p.error("snapshot requires --original, --source-id and --site")
        legacy.snapshot(a.original,a.copy,a.source_id,json.loads(a.site.read_text()))
    lock_path=a.copy.resolve().with_suffix(a.copy.suffix+".handoff.lock")
    with lock_path.open("ab") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        with closing(legacy.connect(a.copy)) as db:
            if a.action=="stage":
                if metadata(db)[2] not in ("old","freeze-old"):raise ValueError("not staging an old source")
                fence(db,False)
                legacy.stage(db)
            elif a.action=="publish":publish(db)
            elif a.action=="enable-new":enable_new(db)
            elif a.action=="freeze-new":freeze_new(db)
            elif a.action=="restore-old":
                if not a.nas_guard:p.error("restore-old requires --nas-guard")
                restore_old(db,a.nas_guard)
            print(json.dumps(legacy.inventory(db),sort_keys=True))



if __name__=="__main__":
    main()
