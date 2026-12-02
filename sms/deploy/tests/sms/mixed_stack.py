"""Three-artifact 46088 acceptance. Run against the named, isolated fixed containers."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import tempfile
import time

SDK = "open5gs-sms-sdk-fixed"
IMS = "open5gs-sms-ims-test-fixed"
PG = "smsc-pg-test-fixed"
MONGO = "open5gs-sms-mongo-fixed"
BUILD = "/work/split-v1/build"
HERE = Path(__file__).resolve().parent
REALM = "ims.mnc088.mcc460.3gppnetwork.org"


def docker(*args, stdin=None, env=None, timeout=120, check=True):
    result = subprocess.run(["docker", *map(str,args)], input=stdin, text=True,
                            encoding="utf-8", errors="replace", capture_output=True,
                            env=dict(os.environ, **(env or {})), timeout=timeout)
    if check and result.returncode:
        # Arguments and environment can contain credentials. Keep failures payload-free.
        raise RuntimeError(f"Docker {args[0]} failed ({result.returncode}): {result.stderr[-800:]}")
    return result.stdout.strip()


def certs(root):
    openssl = shutil.which("openssl") or shutil.which("openssl",path=r"C:\Program Files\Git\ucrt64\bin")
    if not openssl:
        raise RuntimeError("OpenSSL CLI required")
    def run(*args):
        subprocess.run([openssl,*args],cwd=root,capture_output=True,check=True)
    run("req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=wp5-test-ca",
        "-addext","basicConstraints=critical,CA:true","-addext","keyUsage=critical,keyCertSign,cRLSign",
        "-keyout","ca.key","-out","ca.pem")
    for i,(name,san) in enumerate([("centre","IP:127.0.0.1"),("smsf","URI:urn:smsc:gateway:smsf-88"),
                                    ("ims","URI:urn:smsc:gateway:ip-sm-gw-88")],1):
        run("req","-new","-newkey","rsa:2048","-nodes","-subj","/CN="+name,
            "-keyout",name+".key","-out",name+".csr")
        (root/"ext").write_text("subjectAltName="+san+"\nextendedKeyUsage="+("serverAuth" if i==1 else "clientAuth")+"\n")
        run("x509","-req","-in",name+".csr","-CA","ca.pem","-CAkey","ca.key","-set_serial",str(i),
            "-days","1","-extfile","ext","-out",name+".pem")


class Lab:
    def __init__(self,args):
        if not re.fullmatch("[a-z][a-z0-9_]{0,30}",args.run):
            raise ValueError("invalid run identifier")
        self.args = args
        self.path = "/tmp/wp5-"+args.run
        self.evidence = args.evidence.resolve()
        self.evidence.mkdir(parents=True,exist_ok=False)
        self.running = {}
        self.logs = []
        self.domains = set()
        self.env = {}
        self.schema = "split_"+args.run

    def sql(self,db,query):
        return docker("exec","-i","-u","postgres",PG,"psql","-XqAt","-v","ON_ERROR_STOP=1","-d",db,stdin=query)

    def query(self,role,query):
        return self.sql("wp5_"+role,"SET search_path="+self.schema+";\n"+query)

    def provision(self,role):
        db = "wp5_"+role
        if self.sql("postgres",f"SELECT count(*) FROM pg_stat_activity WHERE usename='{db}'")!="0":
            raise RuntimeError("test database identity is busy")
        pw = secrets.token_hex(24)
        exists = self.sql("postgres",f"SELECT count(*) FROM pg_roles WHERE rolname='{db}'")=="1"
        self.sql("postgres",f"{'ALTER' if exists else 'CREATE'} ROLE {db} LOGIN PASSWORD '{pw}';")
        if self.sql("postgres",f"SELECT count(*) FROM pg_database WHERE datname='{db}'")=="0":
            docker("exec","-u","postgres",PG,"createdb","-O",db,db)
        self.sql(db,f"CREATE SCHEMA {self.schema} AUTHORIZATION {db}; ALTER ROLE {db} IN DATABASE {db} SET search_path={self.schema};")
        return f"postgresql://{db}:{pw}@{PG}:5432/{db}"

    def copy(self,c,file,name=None):
        docker("cp",file,f"{c}:{self.path}/{name or file.name}")

    def cmd(self,c,*args,env=None,wait=True):
        flags = ["-e", "PYTHONDONTWRITEBYTECODE=1"]
        for key in (env or {}): flags += ["-e",key]
        return docker("exec",*([] if wait else ["-d"]),*flags,"-w",self.path,c,*args,env=env)

    def start(self,c,role,*cmd,env=None):
        self.cmd(c,"python3","runner.py",self.path,"run",role,*cmd,env=env,wait=False)
        self.running[role]=c
        self.logs.append((c,role))

    def stop(self,role,kill=False):
        c=self.running[role]
        self.cmd(c,"python3","runner.py",self.path,"kill" if kill else "stop",role)
        del self.running[role]

    def wait(self,fn,label,seconds=90):
        end=time.monotonic()+seconds
        while time.monotonic()<end:
            if fn():return
            for role,c in self.running.items():
                status=self.cmd(c,"sh","-c",f"cat {role}.exit 2>/dev/null || true")
                if status and status!="0":
                    raise RuntimeError(f"{role} exited {status}; waiting for {label}")
            time.sleep(.15)
        raise TimeoutError(label)

    def flag(self,c,name):
        return self.cmd(c,"sh","-c",f"if test -f {name}; then echo yes; fi")=="yes"

    def ledger(self):
        q="""SELECT coalesce(json_agg(x ORDER BY accepted,id),'[]') FROM
        (SELECT m.id, m.accepted,m.state,m.owner AS sender, a.gateway AS receiver,a.id AS attempt,
        a.version, m.parent, (extract(epoch FROM m.accepted)*1000000)::bigint AS accepted_us,
        (extract(epoch FROM a.started)*1000000)::bigint AS claimed_us, (SELECT json_agg(e.body->>'stage' ORDER BY e.seq)
        FROM smsc_event e WHERE e.attempt=a.id) AS stages
        FROM smsc_message m LEFT JOIN smsc_attempt a ON a.message=m.id) x"""
        return json.loads(self.query("centre",q))

    def drained(self,count):
        return self.query("centre","SELECT count(*)||','||count(*) FILTER(WHERE state='delivered')||','||(SELECT count(*) FROM smsc_ready) FROM smsc_message")==f"{count},{count},0"

    def init(self,tmp):
        args=self.args; root=self.path
        for c in (SDK,IMS):
            if docker("inspect","--format","{{.State.Status}}",c)!="running":
                raise RuntimeError(c+" must be running")
            docker("exec",c,"mkdir","-m","700",root)
            self.domains.add(c)
            self.copy(c,HERE/"runner.py")
        old_db="nas_sms_test_"+args.run
        if docker("exec",MONGO,"mongosh","--quiet","--eval",f'print(db.getSiblingDB("{old_db}").getCollectionNames().length)')!="0":
            raise RuntimeError("protocol test database already contains data")
        certs(tmp)
        centre=self.provision("centre"); gw=self.provision("gateway")
        self.env={"GW_DATABASE_URL":gw+"?sslmode=disable","SMSC_DATABASE_URL":centre+"?sslmode=disable"}
        for c,ns in ((SDK,("ca.pem","smsf.key","smsf.pem")),(IMS,("ca.pem","centre.key","centre.pem","ims.key","ims.pem"))):
            for n in ns:self.copy(c,tmp/n)
        def put(c,name,data):
            p=tmp/name
            p.write_text(data,encoding="utf-8",newline="\n")
            self.copy(c,p)
        def putj(c,name,data):put(c,name,json.dumps(data))
        def address(n):return dict(digits=n,ton=1,npi=1)
        nums=["861920000000"+str(i) for i in range(1,5)]
        gateways=["smsf-88","ip-sm-gw-88"]
        putj(IMS,"centre.json",dict(Listen="127.0.0.1:9443",Certificate=root+"/centre.pem",PrivateKey=root+"/centre.key",
            ClientCA=root+"/ca.pem",LeaseSeconds=7,RetrySeconds=1,ValiditySeconds=600,
            Homes={"46088":dict(SCAddress=address("12025550100"),Gateways={gateways[0]:"nas",gateways[1]:"ims"},
                Subscribers=[dict(Address=address(n),Gateways=gateways if i<2 else gateways[::-1]) for i,n in enumerate(nums)])}))
        putj(IMS,"bridge.json",dict(CentreURL="https://127.0.0.1:9443",Certificate=root+"/ims.pem",PrivateKey=root+"/ims.key",
            CentreCA=root+"/ca.pem",Home="46088",Gateway="ip-sm-gw-88",Instance="wp5-ims",
            CallDomain="sms.lab.example",SCNumber="12025550100",Workers=4,ClaimWorkers=2))
        putj(SDK,"smsf.json",dict(db_uri="mongodb://127.0.0.1/smsf_wp5_"+args.run, instance_id="a5000088-b2ad-4453-b512-000000000001",
            bind="127.0.0.23:7777",advertise="http://127.0.0.23:7777",nrf="http://127.0.0.10:7777",udm="http://127.0.0.12:7777",
            trusted_ingress=["127.0.0.1","127.0.0.5","127.0.0.200"],smsc_origin="https://127.0.0.1:9443",smsc_home="46088",
            smsc_number="12025550100",smsc_gateway="smsf-88",smsc_ca=root+"/ca.pem",smsc_cert=root+"/smsf.pem",smsc_key=root+"/smsf.key"))
        core=args.core_config.read_text(encoding="utf-8-sig")
        core,n=re.subn(r"(?m)^db_uri: mongodb://127\.0\.0\.1/nas_sms_test\w*$","db_uri: mongodb://127.0.0.1/"+old_db,core)
        if n!=1:raise ValueError("expected an isolated 46088 protocol UE configuration")
        put(SDK,"core.yaml",core)
        self.copy(IMS,args.smsc,"smscd")
        self.copy(IMS,args.gateway,"gateway.tar")
        self.cmd(IMS,"tar","xf","gateway.tar")
        self.cmd(IMS,"chmod","755","smscd")
        self.bridge=root+"/usr/local/bin/gwbridge"
        # Render from the packaged files so this tests the delivery artifact.
        pkg=root+"/etc/kamailio/ims-sms/"
        lua=self.cmd(IMS,"cat",pkg+"sms.lua").replace("/etc/kamailio/ims-sms/",root+"/")
        put(IMS,"sms.lua",lua)
        self.cmd(IMS,"cp",pkg+"pdu.lua",root+"/pdu.lua")
        site=self.cmd(IMS,"cat",pkg+"site.lua")
        i=site.index("    subscribers = {")
        lines=[f"        ['+{n}'] = {{uri='sip:{n}@'..realm, scscf='sip:127.0.0.3:6060;transport=tcp', mo=true, mt=true}}," for n in nums]
        put(IMS,"site.lua",site[:i]+"    subscribers = {\n"+"\n".join(lines)+"\n    }\n}\n")
        cfg=self.cmd(IMS,"cat",pkg+"kamailio.cfg").replace("/etc/kamailio/ims-sms/",root+"/")
        put(IMS,"kamailio.cfg",cfg)
        put(IMS,"gateway-db.cfg",'#!define GW_DB "gw=>'+gw.replace("postgresql://","postgres://")+'"\n')
        self.cmd(IMS,"chmod","600","gateway-db.cfg","ims.key","centre.key")
        self.copy(IMS,args.ims_helpers,"test_kamailio.py")
        self.copy(IMS,HERE/"matrix_peer.py")
        self.cmd(IMS,"./smscd","-config","centre.json","-provision-routes",env=self.env)
        self.cmd(IMS,self.bridge,"-config","bridge.json","-init-db",env=self.env)
        hashes={n:hashlib.file_digest(p.open("rb"),"sha256").hexdigest() for n,p in [("smscd",args.smsc),("gateway_bundle",args.gateway)]}
        hashes["smsfd"]=self.cmd(SDK,"sha256sum",BUILD+"/src/smsf/open5gs-smsfd").split()[0]
        hashes["gateway_binary"]=self.cmd(IMS,"sha256sum",self.bridge).split()[0]
        self.save("artifacts.json",hashes)

    def save(self,name,obj):
        (self.evidence/name).write_text(json.dumps(obj,indent=2)+"\n",encoding="utf-8")

    def run(self):
        self.start(IMS,"centre","./smscd","-config","centre.json",env=self.env)
        for nf in ("nrf","scp","udr","udm","ausf","pcf","amf","smsf"):
            self.start(SDK,nf,f"{BUILD}/src/{nf}/open5gs-{nf}d","-c","smsf.json" if nf=="smsf" else "core.yaml")
            time.sleep(.25)
        self.wait(lambda:"a5000088-b2ad-4453-b512-000000000001" in self.cmd(SDK,"cat","nrf.log"),"NRF registration")
        self.start(SDK,"radio",BUILD+"/tests/nas-sms/nas-sms-radio","-c","core.yaml",
                   env={"NAS_SMS_TEST_DATABASE":"nas_sms_test_"+self.args.run,"NAS_SMS_MATRIX_GATE":self.path+"/mixed-go"})
        self.wait(lambda:"READY NAS-only" in self.cmd(SDK,"cat","radio.log"),"NAS-only exchange while IMS gateway is down")
        self.wait(lambda:self.drained(2),"NAS-only ledger")
        self.save("nas-isolation.json",self.ledger())
        def start_ims(suffix):
            self.start(IMS,"bridge"+suffix,self.bridge,"-config","bridge.json",env=self.env)
            self.start(IMS,"kam"+suffix,"kamailio","-DD","-E","-f",self.path+"/kamailio.cfg")
        start_ims("a")
        def listening():
            probe = "import socket; s=socket.socket(); s.settimeout(.2); print(s.connect_ex(('127.0.0.1',7060)))"
            return self.cmd(IMS,"python3","-c",probe)=="0"
        self.wait(listening,"ISC ready",15)
        self.start(IMS,"isc","python3","-B","matrix_peer.py",self.path)
        self.wait(lambda:self.flag(IMS,"isc-ready"),"third-party registration")
        self.wait(lambda:self.query("centre","SELECT count(*) FROM smsc_presence WHERE gateway='ip-sm-gw-88' AND state='registered'")=="2","SMSC IMS reachability")
        self.cmd(SDK,"touch","mixed-go")
        self.wait(lambda:self.flag(IMS,"mixed-mt-received"),"NAS to IMS MT")
        self.stop("kama",True);self.stop("bridgea",True)
        start_ims("b")
        self.wait(lambda:self.query("gateway","SELECT coalesce(max(version),0) FROM gw_sip WHERE attempt IS NOT NULL")=="2","reconcile old IMS attempt")
        self.cmd(IMS,"touch","gateway-recovered")
        self.wait(lambda:self.flag(SDK,"radio.exit"),"NAS receiver and detach")
        if self.cmd(SDK,"cat","radio.exit")!="0":raise AssertionError("radio failed")
        self.wait(lambda:self.drained(4),"mixed results")
        self.save("mixed.json",self.ledger())
        self.cmd(SDK,BUILD+"/tests/nas-sms/smsf-centre-ledger","3",
                 env={"SMSF_TEST_MONGODB_URI":"mongodb://127.0.0.1/smsf_wp5_"+self.args.run})
        self.stop("smsf")
        self.cmd(IMS,"touch","smsf-stopped")
        self.wait(lambda:self.flag(IMS,"isc.exit"),"IMS-only exchange")
        if self.cmd(IMS,"cat","isc.exit")!="0":raise AssertionError("ISC failed")
        self.wait(lambda:self.drained(6),"complete matrix")
        rows=self.ledger()
        actual=[(r["sender"],r["receiver"]) for r in rows]
        nas,ims="smsf-88","ip-sm-gw-88"
        assert actual==[(nas,nas),(nas,nas),(nas,ims),(ims,nas),(ims,ims),(ims,ims)],actual
        assert all("rp_ack" in r["stages"] for r in rows)
        assert rows[2]["version"]>=2 and len({r["attempt"] for r in rows})==6
        self.wait(lambda:self.query("gateway","SELECT count(*) FROM gw_http WHERE NOT done OR error IS NOT NULL")=="0","IMS outbox")
        nas_data=json.loads(docker("exec",MONGO,"mongosh","--quiet","--eval",
            'print(JSON.stringify(db.getSiblingDB("smsf_wp5_'+self.args.run+'").centre_attempt.find({},{_id:1,ref:1,tid:1,state:1}).toArray()))'))
        slots={entry["_id"]:entry for entry in nas_data}
        times={}
        for gw,c,role in [(nas,SDK,"radio"),(ims,IMS,"isc")]:
            events=[line.split()[1:] for line in self.cmd(c,"cat",role+".log").splitlines() if line.startswith("TIME ")]
            times[gw]={stage:[x[1:] for x in events if x[0]==stage] for stage in ("mo","mt","rp")}
        for row in rows:
            mo=times[row["sender"]]["mo"].pop(0)
            mt=times[row["receiver"]]["mt"].pop(0)
            rp=times[row["receiver"]]["rp"].pop(0)
            if row["receiver"]==ims:
                assert mt[1].split("@")[0]==row["attempt"] and rp[1]==mt[1]
            else:
                slot=slots[row["attempt"]]
                assert slot["state"]=="done" and (int(mt[1]),int(mt[2]))==(slot["tid"],slot["ref"])
            stamps=[int(mo[0]),row["accepted_us"],row["claimed_us"],int(mt[0]),int(rp[0])]
            assert stamps==sorted(stamps),(row["id"],stamps)
            row["test_timing_ms"]=dict(zip(("mo_to_accept","accept_to_claim","claim_to_mt_read","mt_read_to_rp_send"),
                                           [round((b-a)/1000,3) for a,b in zip(stamps,stamps[1:])]))
        assert all(not entries for stages in times.values() for entries in stages.values())
        self.save("matrix.json",rows)

    def close(self):
        for role in reversed(list(self.running)):
            self.stop(role)
        for c,role in self.logs:
            docker("cp",f"{c}:{self.path}/{role}.log",self.evidence/(role+".log"),check=False)
        # Only this unique run's generated private credentials.
        for c in self.domains:
            self.cmd(c,"python3","-c","from pathlib import Path; files=['ims.key','centre.key','smsf.key','gateway-db.cfg']; [Path(f).unlink(missing_ok=True) for f in files]")


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--run",required=True)
    for key in ("evidence","smsc","gateway","core-config","ims-helpers"):
        parser.add_argument("--"+key,required=True,type=Path)
    args=parser.parse_args()
    lab=Lab(args)
    try:
        with tempfile.TemporaryDirectory() as temp:lab.init(Path(temp))
        lab.run()
    finally:
        lab.close()
    print("PASS four directed paths, separate gateway outages and late RP-ACK after IMS failover")


if __name__=="__main__":
    main()
