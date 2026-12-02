"""Initialize only the isolated loopback 46088 Compose fixture."""
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile

ASSETS=Path("/opt/wp5/validation")
ADMIN=Path("/settings/admin")
CENTRE=Path("/settings/centre")
GW=Path("/settings/gw")
CORE=Path("/settings/core")
NAS=Path("/settings/nas")
PG=Path("/settings/pg")
CHECK=Path("/checks")


def write(path,data,uid=0,mode=0o600):
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as tmp:
        tmp.write(data if isinstance(data,bytes) else data.encode())
        os.fchown(tmp.fileno(),uid,uid)
        os.fchmod(tmp.fileno(),mode)
    os.replace(tmp.name,path)


def secret(path):
    if not path.exists():
        write(path,secrets.token_hex(32))
    value=path.read_text().strip()
    if not re.fullmatch(r"[a-f0-9]{64}",value):
        raise RuntimeError("invalid bootstrap secret "+path.name)
    return value


def openssl(*args):
    subprocess.run(["openssl",*map(str,args)],check=True,stdout=subprocess.DEVNULL)


def issue(pki, target, name, san, usage):
    key=target/"tls.key"
    cert=target/"tls.pem"
    if not key.exists():
        openssl("genpkey","-algorithm","EC","-pkeyopt","ec_paramgen_curve:P-256","-out",key)
    if cert.exists():
        openssl("verify","-CAfile",pki/"ca.pem",cert)
        openssl("x509","-checkend","3600","-noout","-in",cert)
    else:
        with tempfile.TemporaryDirectory() as temp:
            csr=Path(temp)/"request"; ext=Path(temp)/"extensions"
            ext.write_text(f"subjectAltName={san}\nextendedKeyUsage={usage}\n")
            openssl("req","-new","-key",key,"-subj","/CN="+name,"-out",csr)
            openssl("x509","-req","-in",csr,"-CA",pki/"ca.pem","-CAkey",pki/"ca.key",
                    "-set_serial","0x"+secrets.token_hex(16),"-days","365","-extfile",ext,"-out",cert)
    write(target/"ca.pem",(pki/"ca.pem").read_bytes(),10001,0o640)
    for f in (cert,key):
        os.chown(f,10001,10001);os.chmod(f,0o600)


def init():
    run=os.environ["WP5_ROUND"]
    if not re.fullmatch(r"[a-z][a-z0-9_]{0,28}",run):raise ValueError("invalid run ID")
    os.umask(0o077)
    for directory in (CORE,NAS,CENTRE,GW):
        os.chown(directory,10001,10001);os.chmod(directory,0o750)
    if not (ADMIN/"ca.key").exists():
        openssl("genpkey","-algorithm","EC","-pkeyopt","ec_paramgen_curve:P-256","-out",ADMIN/"ca.key")
    if not (ADMIN/"ca.pem").exists():
        openssl("req","-x509","-new","-key",ADMIN/"ca.key","-days","730","-subj","/CN=46088-isolated-test",
                "-addext","basicConstraints=critical,CA:true","-addext","keyUsage=critical,keyCertSign,cRLSign",
                "-out",ADMIN/"ca.pem")
    issue(ADMIN,CENTRE,"centre","IP:127.0.0.1","serverAuth")
    issue(ADMIN,NAS,"smsf-88","URI:urn:smsc:gateway:smsf-88","clientAuth")
    issue(ADMIN,GW,"ip-sm-gw-88","URI:urn:smsc:gateway:ip-sm-gw-88","clientAuth")
    import pwd
    pguser=pwd.getpwnam("postgres")
    write(PG/"password",secret(ADMIN/"pg-password"),pguser.pw_uid,0o400)
    for name,target in (("centre",CENTRE),("gateway",GW)):
        uri=f"postgresql://wp5_{name}:{secret(ADMIN/(name+'-password'))}@127.0.0.1:5432/wp5_{name}?sslmode=disable"
        write(target/"db-uri",uri,10001)
    nums=[f"861920000000{i}" for i in range(1,5)]
    def address(number):return dict(digits=number,ton=1,npi=1)
    def j(path,data):write(path,json.dumps(data,indent=2)+"\n",10001)
    j(CENTRE/"smsc.json",dict(Listen="127.0.0.1:9443",Certificate=str(CENTRE/"tls.pem"),
        PrivateKey=str(CENTRE/"tls.key"),ClientCA=str(CENTRE/"ca.pem"),DBConnections=32,
        LeaseSeconds=7,RetrySeconds=1,ValiditySeconds=600,Homes={"46088":dict(SCAddress=address("12025550100"),
            Gateways={"smsf-88":"nas","ip-sm-gw-88":"ims"},
            Subscribers=[dict(Address=address(n),Gateways=["smsf-88","ip-sm-gw-88"] if i<2 else ["ip-sm-gw-88","smsf-88"]) for i,n in enumerate(nums)])}))
    j(GW/"bridge.json",dict(CentreURL="https://127.0.0.1:9443",Certificate=str(GW/"tls.pem"),PrivateKey=str(GW/"tls.key"),
        CentreCA=str(GW/"ca.pem"),Home="46088",Gateway="ip-sm-gw-88",Instance="vm1-check",CallDomain="sms.lab.example",
        SCNumber="12025550100",Workers=4,ClaimWorkers=2))
    source=Path("/etc/kamailio/ims-sms")
    for name in ("kamailio.cfg","sms.lua","pdu.lua","start-as.sh"):
        write(GW/name,(source/name).read_bytes(),10001,0o750 if name.endswith(".sh") else 0o640)
    site=(source/"site.lua").read_text().split("    subscribers = {")[0]
    entries=[f"        ['+{n}']={{uri='sip:{n}@'..realm,scscf='sip:127.0.0.3:6060;transport=tcp',mo=true,mt=true}}," for n in nums]
    write(GW/"site.lua",site+"    subscribers = {\n"+"\n".join(entries)+"\n    }\n}\n",10001)
    kam_db=(GW/"db-uri").read_text().split("?")[0].replace("postgresql://","postgres://")
    write(GW/"gateway-db.cfg",'#!define GW_DB "gw=>'+kam_db+'"\n',10001)
    test_db="nas_sms_test_"+run
    uri="mongodb://127.0.0.1:27017/smsf_46088_"+run
    j(NAS/"smsf.json",dict(db_uri=uri+"?serverSelectionTimeoutMS=2000&connectTimeoutMS=2000&socketTimeoutMS=4000&w=majority&journal=true",
        instance_id="a5000088-b2ad-4453-b512-000000000001",bind="127.0.0.23:7777",advertise="http://127.0.0.23:7777",
        nrf="http://127.0.0.10:7777",udm="http://127.0.0.12:7777",smsc_origin="https://127.0.0.1:9443",smsc_home="46088",
        smsc_gateway="smsf-88",smsc_number="12025550100",smsc_ca=str(NAS/"ca.pem"),smsc_cert=str(NAS/"tls.pem"),
        smsc_key=str(NAS/"tls.key"),trusted_ingress=["127.0.0.1","127.0.0.5","127.0.0.200"]))
    write(CORE/"core.yaml",(ASSETS/"core.yaml").read_text().replace("mongodb://127.0.0.1/nas_sms_test\n",
          "mongodb://127.0.0.1/"+test_db+"\n"),10001)
    write(CORE/"test-db",test_db,10001);write(CORE/"smsf-uri",uri,10001)
    work=CHECK/run
    work.mkdir(exist_ok=True);os.chown(work,10001,10001);os.chmod(work,0o750)
    write(CHECK/"round",run,10001,0o644)
    write(ADMIN/"round",run)


def db_init():
    run=(ADMIN/"round").read_text()
    env=dict(os.environ,PGPASSWORD=(ADMIN/"pg-password").read_text(),PGHOST="127.0.0.1",PGUSER="postgres")
    def sql(db,query):
        r=subprocess.run(["psql","-XqAt","-v","ON_ERROR_STOP=1","-d",db],input=query,text=True,
                         capture_output=True,env=env)
        if r.returncode:raise RuntimeError("bootstrap SQL failed for "+db)
        return r.stdout.strip()
    for name in ("centre","gateway"):
        role="wp5_"+name
        passwd=(ADMIN/(name+"-password")).read_text()
        if sql("postgres",f"SELECT count(*) FROM pg_roles WHERE rolname='{role}'")=="0":
            sql("postgres",f"CREATE ROLE {role} LOGIN PASSWORD '{passwd}';")
        if sql("postgres",f"SELECT count(*) FROM pg_database WHERE datname='{role}'")=="0":
            sql("postgres",f"CREATE DATABASE {role} OWNER {role};")
        sql(role,f"CREATE SCHEMA IF NOT EXISTS {run} AUTHORIZATION {role}; ALTER ROLE {role} IN DATABASE {role} SET search_path={run};")
    subprocess.run(["wp5","smsc","-config",str(CENTRE/"smsc.json"),"-provision-routes"],check=True)
    subprocess.run(["wp5","gwbridge","-config",str(GW/"bridge.json"),"-init-db"],check=True)


if __name__=="__main__":
    action=sys.argv[1]
    if action=="init":init()
    elif action=="db-init":db_init()
    elif action=="isc":
        import asyncio
        from matrix_peer import matrix
        asyncio.run(matrix(CHECK/(CHECK/"round").read_text()))
    else:raise SystemExit(2)
