"""Configure the WP5 image from the stopped VM1 site's inventory."""
import json
import os
from pathlib import Path
import pwd
import subprocess
import sys

sys.path.insert(0, "/opt/wp5/validation")
import bootstrap as b


def setup():
    os.umask(0o077)
    site = json.loads(Path("/input/site.json").read_text())
    for directory in (b.NAS, b.CENTRE, b.GW):
        os.chown(directory, 10001, 10001)
        os.chmod(directory, 0o750)
    b.openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256",
              "-out", b.ADMIN / "ca.key")
    b.openssl("req", "-x509", "-new", "-key", b.ADMIN / "ca.key", "-days", "730",
              "-subj", "/CN=VM1-46088-SMS", "-addext", "basicConstraints=critical,CA:true",
              "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-out", b.ADMIN / "ca.pem")
    for directory, name, san, usage in (
            (b.NAS, "smsf-88", "URI:urn:smsc:gateway:smsf-88", "clientAuth"),
            (b.GW, "ip-sm-gw-88", "URI:urn:smsc:gateway:ip-sm-gw-88", "clientAuth"),
            (b.CENTRE, "centre", "IP:127.0.0.1", "serverAuth")):
        b.issue(b.ADMIN, directory, name, san, usage)
    b.write(b.PG / "password", b.secret(b.ADMIN / "pg-password"), pwd.getpwnam("postgres").pw_uid, 0o400)
    # PostgreSQL reads this directory after dropping privileges.
    os.chmod(b.PG, 0o711)
    b.write(b.ADMIN / "round", "vm1_46088")
    for name, directory in (("centre", b.CENTRE), ("gateway", b.GW)):
        secret = b.secret(b.ADMIN / (name + "-password"))
        uri = f"postgresql://wp5_{name}:{secret}@127.0.0.1:5432/wp5_{name}"
        b.write(directory / "db-uri", uri + "?sslmode=disable", 10001)
    b.write(b.GW / "gateway-db.cfg", '#!define GW_DB "gw=>' + uri.replace("postgresql:", "postgres:") + '"\n', 10001)
    def config(path, value):
        b.write(path, json.dumps(value, indent=2) + "\n", 10001)
    def address(number):
        return dict(digits=number[1:], ton=1, npi=1)
    nas, ims = "smsf-88", "ip-sm-gw-88"
    numbers = site["subscribers"]
    subscribers = [dict(Address=address(n), Gateways=[nas, ims] if s["prefer_nas"] else [ims, nas])
                   for n, s in numbers.items()]
    sc = site["sc"][1:]
    config(b.CENTRE / "smsc.json", dict(Listen="127.0.0.1:9443", Certificate="/settings/centre/tls.pem",
           PrivateKey="/settings/centre/tls.key", ClientCA="/settings/centre/ca.pem", DBConnections=32,
           LeaseSeconds=30, RetrySeconds=site["retry"], ValiditySeconds=site["lifetime"],
           Homes={"46088": dict(SCAddress=address(site["sc"]), Gateways={nas:"nas", ims:"ims"}, Subscribers=subscribers)}))
    config(b.GW / "bridge.json", dict(CentreURL="https://127.0.0.1:9443", Certificate="/settings/gw/tls.pem",
           PrivateKey="/settings/gw/tls.key", CentreCA="/settings/gw/ca.pem", Home="46088", Gateway=ims,
           Instance="vm1-46088-gw", CallDomain=site["call_domain"], SCNumber=sc, Workers=4, ClaimWorkers=2))
    config(b.NAS / "smsf.json", dict(site["smsf"], db_uri=site["mongo"], smsc_origin="https://127.0.0.1:9443",
           smsc_gateway=nas, smsc_home="46088", smsc_number=sc, smsc_ca="/settings/nas/ca.pem",
           smsc_cert="/settings/nas/tls.pem", smsc_key="/settings/nas/tls.key"))
    source = Path("/etc/kamailio/ims-sms")
    for filename in ("pdu.lua", "kamailio.cfg", "sms.lua"):
        code = (source / filename).read_text()
        if filename == "sms.lua":
            old = "for _,uri in ipairs({s.uri,'tel:'..num,'tel:'..num:sub(2)}) do"
            if code.count(old) != 1:
                raise ValueError("unexpected gateway alias implementation")
            code = code.replace(old, "for _,uri in ipairs(s.aliases) do")
        b.write(b.GW / filename, code, 10001, 0o640)
    lines = ["return {home='46088', dispatch_batch=64, pending_mo_per_bucket=1024,",
             f"uri='{site['uri']}', sc_number='{site['sc']}', peers={{"]
    for ip in site["peers"]:
        lines.append(f"['{ip}']='{site['realm']}',")
    lines.append("}, subscribers={")
    for number, item in numbers.items():
        aliases = ",".join("'" + alias + "'" for alias in item["aliases"])
        lines.append(f"['{number}']={{uri='{item['uri']}',scscf='{site['scscf']}',"
                     f"aliases={{{aliases}}},mo=true,mt=true}},")
    b.write(b.GW / "site.lua", "\n".join(lines) + "\n}}\n", 10001)


def commission():
    import handoff
    from contextlib import closing
    import fcntl
    with open("/transition/control.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with closing(handoff.legacy.connect("/transition/queue.db")) as db:
            phase = handoff.metadata(db)[2]
            if phase not in ("freeze-old", "new"):
                raise ValueError("handoff phase requires operator review: " + phase)
            for key, directory in ((handoff.C, b.CENTRE), (handoff.G, b.GW)):
                os.environ[key] = (directory / "db-uri").read_text().strip()
            if phase == "freeze-old":
                check = """const old=db.getSiblingDB('open5gs_46088').subscribers;
                    if (!old.findOne({imsi:/^46088/},{_id:1})) quit(41);
                    if (db.getSiblingDB('smsf_46088').getCollectionNames().length) quit(42);
                    print('46088 subscriber DB found; new SMSF database is empty')"""
                rc = subprocess.run(["wp5","mongosh","--quiet","--host","127.0.0.1","--eval",check]).returncode
                if rc:
                    raise ValueError({41:"原签约库没有 46088 签约",42:"SMSF 专库已有数据，需核实归属"}.get(rc, "无法核实原 MongoDB"))
                # The pinned helper only initializes our two PostgreSQL roles/databases,
                # provisions the station routes and installs the gateway schema.
                b.db_init()
                handoff.publish(db)
            handoff.enable_new(db)
            print("WP5_HANDOFF_READY", handoff.legacy.inventory(db), flush=True)


if __name__ == "__main__":
    {"setup": setup, "commission": commission}[sys.argv[1]]()
