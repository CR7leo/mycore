"""Classify and park convertible legacy MTs on a rehearsal copy of the shared queue."""
import collections
import contextlib
import datetime as dt
import hashlib
import json
from pathlib import Path
import sqlite3
import time
import uuid


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True)


def connect(path):
    db=sqlite3.connect(Path(path).resolve().as_uri()+"?mode=rw",uri=True,isolation_level=None,timeout=5)
    db.row_factory=sqlite3.Row
    return db


@contextlib.contextmanager
def transaction(db):
    db.execute("BEGIN IMMEDIATE")
    try:
        yield
        db.commit()
    except BaseException:
        db.rollback()
        raise


def snapshot(source, output, source_id, site):
    if not source_id or len(source_id)>128 or not site["home"].isascii() or not site["home"].isdigit() or len(site["home"]) not in (5,6):
        raise ValueError("invalid source identity or home PLMN")
    address(site["sc"])
    if not site["nas_db"] or not site["numbers"] or len(set(site["numbers"].values()))!=len(site["numbers"]):
        raise ValueError("require the SMSF database and unique canonical identities")
    for uri,num in site["numbers"].items():
        if not uri.startswith("sip:"):raise ValueError("expected canonical SIP identity")
        address(num)
    source, output=Path(source).resolve(),Path(output).resolve()
    output.touch(exist_ok=False)
    try:
        with contextlib.closing(sqlite3.connect(source.as_uri()+"?mode=ro",uri=True)) as src, contextlib.closing(connect(output)) as db:
            src.backup(db)
            db.execute("CREATE TABLE split_source(source TEXT PRIMARY KEY,site TEXT NOT NULL,phase TEXT NOT NULL)")
            db.execute("INSERT INTO split_source VALUES(?,?,'old')",(source_id,canonical(site)))
            db.execute("CREATE TABLE split_outbox(token TEXT PRIMARY KEY,submission_id TEXT NOT NULL UNIQUE,document TEXT NOT NULL, published INTEGER NOT NULL DEFAULT 0)")
            db.execute("CREATE TABLE split_original(token TEXT PRIMARY KEY, info TEXT NOT NULL)")
            db.execute("CREATE TABLE split_rollback(message_id TEXT PRIMARY KEY,state TEXT NOT NULL)")
    except BaseException:
        # This empty/new artifact is owned by this operation.
        output.unlink()
        raise


def address(number):
    if not number.startswith("+") or not number[1:].isascii() or not number[1:].isdigit() or not 1<=len(number)-1<=15:
        raise ValueError("expected international numeric address")
    return {"digits":number[1:],"ton":1,"npi":1}


def wire(number):
    digits=address(number)["digits"]
    digits+="f"*(len(digits)%2)
    return b"\x91"+bytes.fromhex("".join(digits[i+1]+digits[i] for i in range(0,len(digits),2)))


def accepted_time(scts):
    if len(scts)!=7 or scts[-1]!=0:raise ValueError("unsupported legacy SCTS")
    parts=[(b&15)*10+(b>>4) for b in scts[:-1]]
    if any((b&15)>9 or (b>>4)>9 for b in scts):raise ValueError("invalid SCTS")
    return int(dt.datetime(2000+parts[0],*parts[1:],tzinfo=dt.timezone.utc).timestamp())


def ingress_key(home,number,call,seq):
    if not seq.isascii() or not seq.isdecimal() or str(int(seq))!=seq or int(seq)>2147483647:
        raise ValueError("unsupported IMS CSeq")
    # PostgreSQL jsonb_build_array(... )::text used by gw_ingress.
    return hashlib.sha256(json.dumps([home,number,call,int(seq),"MESSAGE"],ensure_ascii=False).encode()).hexdigest()


def candidate(sub,site):
    numbers=site["numbers"]
    origin=numbers[sub["sender"]]
    rp=bytes.fromhex(sub["body"]);ack=bytes.fromhex(sub["result"])
    if len(rp)<8 or rp[0]!=0 or rp[2]!=0 or len(ack)!=13 or ack[:6]!=bytes([3,rp[1],65,9,1,0]):
        raise ValueError("not a positive RP submission")
    end=4+rp[3]
    if rp[4:end]!=wire(site["sc"]) or end>=len(rp) or rp[end]!=len(rp)-end-1:raise ValueError("SC mismatch")
    tp=rp[end+1:]
    if len(tp)<7 or tp[0]&3!=1 or not 1<=tp[2]<=15:raise ValueError("unsupported submit")
    da_end=4+(tp[2]+1)//2
    dest=next(n for n in numbers.values() if len(n)-1==tp[2] and wire(n)==tp[3:da_end])
    vpf=(tp[0]>>3)&3
    if vpf==1:raise ValueError("unsupported VP")
    ud=da_end+2+(0,7,1,7)[vpf]
    if ud>=len(tp):raise ValueError("truncated TPDU")
    scts=ack[6:]
    mt=bytes([4|(tp[0]&64),len(origin)-1])+wire(origin)+tp[da_end:da_end+2]+scts+tp[ud:]
    prefix=(bytes([6,tp[1]])+tp[2:da_end]+scts).hex() if tp[0]&32 else ""
    is_nas=sub["cseq"]=="NAS"
    key=sub["call_id"] if is_nas else ingress_key(site["home"],origin,sub["call_id"],sub["cseq"])
    return (dest,mt.hex(),prefix,sub["sender"] if prefix else ""), dict(
        accepted=accepted_time(scts), origin=address(origin),recipient=address(dest),sc=address(site["sc"]),
        mt=mt.hex(),reportPrefix=prefix,owner=site["nas"] if is_nas else site["ims"],key=key,
        submission=dict(submissionKey=key,sender=address(origin),scAddress=address(site["sc"]),submitTpdu=tp.hex()),
        oldSubmission=dict(sub))


def job_signature(job,site):
    rp=bytes.fromhex(job["body"]);sc=wire(site["sc"])
    start=bytes([1,job["rp_ref"],len(sc)])+sc+b"\0"
    if not rp.startswith(start) or len(rp)<=len(start)+1 or rp[len(start)]!=len(rp)-len(start)-1:
        raise ValueError("invalid RP delivery")
    return (site["numbers"][job["target"]],rp[len(start)+1:].hex(),(job["report_prefix"] or "").lower(),job["report_to"] or "")


def freeze(db):
    # Existing receipts/registration/memory notifications and earlier NAS inputs
    # continue to be processed by the old AS. No new business MO is admitted.
    db.execute("""CREATE TRIGGER IF NOT EXISTS split_old_mo BEFORE INSERT ON submission
      WHEN (SELECT phase FROM split_source)<>'old' AND substr(lower(NEW.body),1,2)<>'06'
      AND NOT EXISTS(SELECT 1 FROM nas_ingress WHERE NEW.cseq='NAS' AND token=NEW.call_id)
      BEGIN SELECT RAISE(ABORT,'MO admission frozen'); END""")
    db.execute("""CREATE TRIGGER IF NOT EXISTS split_old_nas BEFORE INSERT ON nas_ingress
      WHEN (SELECT phase FROM split_source)<>'old' AND substr(lower(NEW.body),1,2)<>'06'
      BEGIN SELECT RAISE(ABORT,'NAS admission frozen'); END""")
    db.execute("""CREATE TRIGGER IF NOT EXISTS split_no_return BEFORE INSERT ON job
      WHEN EXISTS(SELECT 1 FROM split_outbox WHERE token=NEW.token)
      BEGIN SELECT RAISE(ABORT,'task has transferred'); END""")
    db.execute("UPDATE split_source SET phase='freeze-old' WHERE phase='old'")


def stage(db):
    with transaction(db):
        meta=db.execute("SELECT * FROM split_source").fetchone()
        site=json.loads(meta["site"])
        if meta["phase"] not in ("old","freeze-old"):raise ValueError("source already cut over")
        if meta["phase"]=="freeze-old":
            # Work created later by a legacy ingress or report stays with that owner.
            # Expiry of a formerly ambiguous replay record must not make it transferable.
            return inventory(db)
        freeze(db)
        matches=collections.defaultdict(list)
        for sub in db.execute("SELECT * FROM submission"):
            try:
                sig,data=candidate(sub,site)
                matches[sig].append(data)
            except (KeyError,StopIteration,ValueError,IndexError):
                continue
        jobs=[dict(row) for row in db.execute("SELECT * FROM job")]
        nas={r["token"]:dict(r) for r in db.execute("SELECT * FROM nas_delivery")}
        signatures={}
        for j in jobs:
            if j["rp_ref"] is not None:
                try:signatures[j["token"]]=job_signature(j,site)
                except (KeyError,ValueError,IndexError):pass
        counts=collections.Counter(signatures.values())
        for j in jobs:
            token=j["token"];sig=signatures.get(token)
            why=("complete" if j["finished"] is not None else "nas-transaction" if token in nas else
                 "issued" if j["attempts"] or j["memory_full"] else "protocol-reply" if j["rp_ref"] is None or j["reply_to"] else
                 "ambiguous" if not sig or counts[sig]!=1 or len(matches[sig])!=1 else "transfer")
            db.execute("INSERT OR IGNORE INTO split_original VALUES(?,?)",
                       (token,canonical({"job":j,"nas":nas.get(token),"decision":why})))
            if why!="transfer":continue
            data=matches[sig][0].copy()
            if db.execute("SELECT 1 FROM split_outbox WHERE submission_id=?",(data["owner"]+"/"+data["key"],)).fetchone():
                continue
            data.update(source=meta["source"],home=site["home"],job=j,
                        id=str(uuid.uuid5(uuid.NAMESPACE_URL,canonical([meta["source"],site["home"],token]))))
            db.execute("INSERT INTO split_outbox(token,submission_id,document) VALUES(?,?,?)",
                       (token,data["owner"]+"/"+data["key"],canonical(data)))
            if db.execute("DELETE FROM job WHERE token=? AND finished IS NULL AND attempts=0",(token,)).rowcount!=1:
                raise RuntimeError("lost ownership")
    return inventory(db)


def inventory(db):
    now=int(time.time())
    queries={"legacyPending":"SELECT count(*) FROM job WHERE finished IS NULL",
             "nasIngress":"SELECT count(*) FROM nas_ingress WHERE expires>?",
             "nasDelivery":"SELECT count(*) FROM nas_delivery",
             "nasRegistered":"SELECT count(*) FROM nas_registration",
             "nasReplay":"SELECT count(*) FROM nas_record WHERE expires>?",
             "legacyDone":"SELECT count(*) FROM job WHERE finished IS NOT NULL",
             "parked":"SELECT count(*) FROM split_outbox WHERE published=0",
             "transferred":"SELECT count(*) FROM split_outbox WHERE published=1"}
    counts={k:db.execute(q,(now,) if "?" in q else ()).fetchone()[0] for k,q in queries.items()}
    counts["phase"]=db.execute("SELECT phase FROM split_source").fetchone()[0]
    return counts
