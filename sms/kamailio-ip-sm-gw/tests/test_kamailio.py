"""Exercise two real Kamailio gateways against smscd with isolated PostgreSQL databases."""

import asyncio
import os
from pathlib import Path
import hashlib
import json
import signal
import ssl
import subprocess
import urllib.request
import urllib.error
from tempfile import TemporaryDirectory
import time


AS_DIR = Path(os.environ.get('IMS_SMS_DIR', '/etc/kamailio/ims-sms'))
ALICE = 'sip:12025550101@ims.mnc088.mcc460.3gppnetwork.org'
BOB = 'sip:12025550102@ims.mnc088.mcc460.3gppnetwork.org'
SMS_TYPE = 'application/vnd.3gpp.sms'
SUBMIT = bytes.fromhex('00 33 00 07 91 21 20 55 05 01 f0 0e 21 23 0b 91 21 20 55 05 01 f2 00 00 01 41')


def sip(first, headers, body=b''):
    lines = [first, *(f'{k}: {v}' for k, v in headers), f'Content-Length: {len(body)}', '', '']
    return '\r\n'.join(lines).encode() + body


async def read(reader):
    first, *lines = (await reader.readuntil(b'\r\n\r\n'))[:-4].decode().split('\r\n')
    headers = [(k, v.strip()) for k, v in (line.split(':', 1) for line in lines)]
    values = {k.lower(): v for k, v in headers}
    return first, headers, values, await reader.readexactly(int(values.get('content-length', '0')))


async def request(peer, identity, call, body=b'', reply_to=None, method='MESSAGE', content_type=SMS_TYPE, port=7060, to=None, seq=1, expires=None):
    reader, writer = await asyncio.open_connection('127.0.0.1', port, local_addr=(peer, 0))
    host, port = writer.get_extra_info('sockname')
    headers = [('Via', f'SIP/2.0/TCP {host}:{port};branch=z9hG4bK{call}{port};rport'),
               ('Max-Forwards', '20'), ('From', f'<{identity}>;tag=ue'),
               ('To', to or '<sip:127.0.0.1:7060>'), ('Call-ID', call), ('CSeq', str(seq) + ' ' + method),
               ('P-Asserted-Identity', f'<{identity}>'), ('Content-Type', content_type)]
    if expires is not None:
        headers.append(('Expires', str(expires)))
    if reply_to:
        headers.append(('In-Reply-To', reply_to))
    try:
        writer.write(sip(f'{method} sip:127.0.0.1:7060 SIP/2.0', headers, body))
        await writer.drain()
        while True:
            first, _, _, _ = await asyncio.wait_for(read(reader), 3)
            code = int(first.split()[1])
            if code >= 200:
                return code
    finally:
        writer.close()
        await writer.wait_closed()


class Peer:
    def __init__(self, address):
        self.address = address
        self.messages = asyncio.Queue()
        self.response = '200 OK'

    async def receive(self, reader, writer):
        try:
            while True:
                packet = await read(reader)
                _, headers, _, _ = packet
                response = [(k, v + ';tag=scscf' if k.lower() == 'to' else v) for k, v in headers
                            if k.lower() in ('via', 'from', 'to', 'call-id', 'cseq')]
                writer.write(sip('SIP/2.0 ' + self.response, response))
                await writer.drain()
                await self.messages.put(packet)
        except (OSError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()
            await writer.wait_closed()

    async def message(self):
        first, _, fields, body = await asyncio.wait_for(self.messages.get(), 12)
        assert fields['content-type'] == SMS_TYPE, fields
        return first, fields, body



def certs(root):
    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=root, check=True, capture_output=True)
    openssl("req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=WP3-test-CA",
            "-addext","basicConstraints=critical,CA:true","-addext","keyUsage=critical,keyCertSign,cRLSign",
            "-keyout","ca.key","-out","ca.pem")
    for name,san,usage in [("centre","IP:127.0.0.1","serverAuth"),("gw","URI:urn:smsc:gateway:ip-sm-gw-88","clientAuth")]:
        openssl("req","-new","-newkey","rsa:2048","-nodes","-subj","/CN="+name,"-keyout",name+".key","-out",name+".csr")
        (root/"ext").write_text(f"subjectAltName={san}\nextendedKeyUsage={usage}\n")
        openssl("x509","-req","-in",name+".csr","-CA","ca.pem","-CAkey","ca.key","-set_serial",str(1 if name=="centre" else 2),
                "-days","1","-extfile","ext","-out",name+".pem")


async def integration(root):
    certs(root)
    gw_dsn=os.environ["GW_DATABASE_URL"]
    centre=os.environ["SMSC_TEST_BINARY"]
    bridge=os.environ.get("GW_TEST_BINARY","/usr/local/bin/gwbridge")
    db_url=os.environ["GW_KAM_DB_URL"]
    def addr(n): return dict(digits="1202555010"+str(n),ton=1,npi=1)
    cfg=dict(Listen="127.0.0.1:9443",Certificate=str(root/"centre.pem"),PrivateKey=str(root/"centre.key"),
             ClientCA=str(root/"ca.pem"),LeaseSeconds=8,RetrySeconds=1,ValiditySeconds=600,
             Homes={"46088":dict(SCAddress=addr(0),Gateways={"ip-sm-gw-88":"ims"},
                        Subscribers=[dict(Address=addr(i),Gateways=["ip-sm-gw-88"]) for i in (1,2)])})
    (root/"centre.json").write_text(json.dumps(cfg))
    subprocess.run([centre,"-config",str(root/"centre.json"),"-provision-routes"],check=True)
    gc=dict(CentreURL="https://127.0.0.1:9443",Certificate=str(root/"gw.pem"),PrivateKey=str(root/"gw.key"),
            CentreCA=str(root/"ca.pem"),Home="46088",Gateway="ip-sm-gw-88",CallDomain="sms.lab.example",SCNumber="12025550100",Workers=4,ClaimWorkers=2)
    (root/"sms.lua").write_text((AS_DIR/"sms.lua").read_text().replace("/etc/kamailio/ims-sms/",str(AS_DIR)+"/"))
    for name,port in [("a",7060),("b",7061)]:
        (root/(name+".json")).write_text(json.dumps(dict(gc,Instance=name)))
        (root/(name+"-db.cfg")).write_text('#!define GW_DB "gw=>'+db_url+'"\n')
        (root/(name+"-db.cfg")).chmod(0o600)
        base=(AS_DIR/"kamailio.cfg").read_text().replace("tcp:127.0.0.1:7060",f"tcp:127.0.0.1:{port}")
        base=base.replace("/etc/kamailio/ims-sms/gateway-db.cfg",str(root/(name+"-db.cfg")))
        (root/(name+".cfg")).write_text(base.replace("/etc/kamailio/ims-sms/sms.lua",str(root/"sms.lua")))
    subprocess.run([bridge,"-config",str(root/"a.json"),"-init-db"],check=True)
    tls=ssl.create_default_context(cafile=str(root/"ca.pem"));tls.load_cert_chain(root/"gw.pem",root/"gw.key")
    def record(call,num):
        key=hashlib.sha256(json.dumps(["46088","+"+num,call,1,"MESSAGE"]).encode()).hexdigest()
        req=urllib.request.Request("https://127.0.0.1:9443/v1/46088/lookup",
              data=json.dumps(dict(submissionKey=key,sender=dict(digits=num,ton=1,npi=1))).encode(),headers={"Content-Type":"application/json"})
        try:
            with urllib.request.urlopen(req,context=tls,timeout=2) as response:return json.load(response)
        except urllib.error.HTTPError as e:
            if e.code!=404:raise
            return {}
    def sql(q):
        return subprocess.check_output(["psql","-XAt","-v","ON_ERROR_STOP=1",gw_dsn,"-c",q],text=True).strip()
    async def until(probe,seconds=14):
        end=time.monotonic()+seconds
        while time.monotonic()<end:
            if probe():return
            await asyncio.sleep(.1)
        raise AssertionError(f"condition timed out: {probe}")
    alice,bob=Peer("127.0.0.2"),Peer("127.0.0.3")
    servers=[await asyncio.start_server(peer.receive,peer.address,6060) for peer in (alice,bob)]
    procs={}
    def launch(name,args):
        with (root/(name+".log")).open("ab") as log:
            procs[name]=subprocess.Popen(args,stdout=log,stderr=log,start_new_session=True)
    def stop(name):
        p=procs.pop(name,None)
        if p:
            try:
                os.killpg(p.pid,signal.SIGKILL)
            except ProcessLookupError:
                pass
            p.wait()
    async def start_node(name,port):
        launch("bridge-"+name,[bridge,"-config",str(root/(name+".json"))])
        launch("kam-"+name,["kamailio","-DD","-E","-f",str(root/(name+".cfg"))])
        for _ in range(50):
            if procs["kam-"+name].poll() is not None:raise AssertionError("Kamailio "+name+" exited")
            try:
                if await request(alice.address,ALICE,"options",method="OPTIONS",port=port)==200:return
            except (OSError,asyncio.IncompleteReadError):pass
            await asyncio.sleep(.1)
        raise AssertionError("OPTIONS timeout")
    try:
        launch("centre",[centre,"-config",str(root/"centre.json")])
        await start_node("a",7060)
        assert await request("127.0.0.4",ALICE,"bad-peer",SUBMIT)==403
        assert await request(alice.address,"sip:unknown@unknown","bad-pai",SUBMIT)==403
        assert await request(alice.address,ALICE,"mime",b"x",content_type="text/plain")==415
        assert await request(alice.address,ALICE,"voice",method="INVITE")==405
        async def register(port,seq,expires):
            return await request(bob.address,BOB,"third-party",method="REGISTER",to="<"+BOB+">",port=port,seq=seq,expires=expires)
        assert await register(7060,1,0)==200
        await until(lambda: sql("select count(*) from gw_http where path='reachability' and done and error is null")=="1")
        assert await request(alice.address,ALICE,"first",SUBMIT)==202
        _,ack_h,ack=await alice.message()
        assert ack[:6]==bytes.fromhex("033341090100") and ack_h["in-reply-to"]=="first"
        assert record("first","12025550101")["state"]=="queued"
        assert await register(7060,3,600)==200
        assert await register(7060,2,0)==200
        _,mt_h,mt=await bob.message()
        assert mt[0]==1 and mt.endswith(b"\x01A") and "no-fork" in mt_h["request-disposition"]
        assert "+g.3gpp.smsip" in mt_h["accept-contact"]
        await until(lambda:any(e["stage"]=="sip_2xx" for a in record("first","12025550101")["attempts"] for e in a["events"]))
        assert record("first","12025550101")["state"]=="in_flight"
        stop("kam-a");stop("bridge-a")
        await start_node("b",7061)
        await until(lambda: sql("select coalesce(max(version),0) from gw_sip where attempt is not null")=="2")
        assert bob.messages.empty(), "reconcile redispatched MT"
        rp=bytes([2,mt[1]])
        assert await request(alice.address,ALICE,"wrong-user",rp,mt_h["call-id"],port=7061)==488
        assert await request(bob.address,BOB,"wrong-link",rp,"other",port=7061)==488
        assert await request(bob.address,BOB,"wrong-ref",bytes([2,(mt[1]+1)%256]),mt_h["call-id"],port=7061)==488
        assert await request(bob.address,BOB,"mt-ack",rp,mt_h["call-id"],port=7061)==202
        assert await request(bob.address,BOB,"mt-ack-again",rp,mt_h["call-id"],port=7061)==202
        _,status_h,status=await alice.message()
        assert status[0]==1 and status[-1]==0
        assert await request(alice.address,ALICE,"sr-ack",bytes([2,status[1]]),status_h["call-id"],port=7061)==202
        row=record("first","12025550101")
        assert row["state"]=="delivered" and row["reportId"] and len(row["attempts"])==1
        print("PASS third-party deregistration/registration, trusted ISC, PAI, recipient filter and no-fork",flush=True)
        print("PASS A stopped after SIP 2xx; B reconciled the same attempt and accepted only the matching RP-ACK; one status report",flush=True)
        assert await request(alice.address,ALICE,"first",SUBMIT,port=7061)==202
        _,again_h,again=await alice.message()
        assert again==ack and again_h["in-reply-to"]=="first" and record("first","12025550101")["messageId"]==row["messageId"]
        assert await request(alice.address,ALICE,"first",SUBMIT[:-1]+b"B",port=7061)==400
        reverse=bytearray(SUBMIT);reverse[12]=1;reverse[21]=0xf1
        assert await request(bob.address,BOB,"reverse",bytes(reverse),port=7061)==202
        _,_,back_ack=await bob.message();assert back_ack[0]==3
        _,r_h,r=await alice.message();assert r[0]==1
        assert await request(alice.address,ALICE,"back-ack",bytes([2,r[1]]),r_h["call-id"],port=7061)==202
        await until(lambda: record("reverse","12025550102").get("state")=="delivered")
        print("PASS reverse IMS delivery, replay after failover and conflicting MO key",flush=True)
        assert await request(alice.address,ALICE,"bad-sc",SUBMIT.replace(bytes.fromhex("01f0"),bytes.fromhex("01f7")),port=7061)==202
        _,_,err=await alice.message();assert err==bytes.fromhex("05330101")
        print("PASS RP error for invalid SC",flush=True)
        for part in (1,2):
            payload=bytes([5,0,3,0x5f,2,part,0x4f,0x60])
            tp=bytes.fromhex("41240b912120550501f2000808")+payload
            submit=SUBMIT[:11]+bytes([len(tp)])+tp
            key=f"ucs2-{part}"
            assert await request(alice.address,ALICE,key,submit,port=7061)==202
            _,_,ok=await alice.message();assert ok[0]==3
            _,fields,body=await bob.message()
            assert body.endswith(payload) and body[5+body[2]]==0x44
            if part==1:
                assert await request(bob.address,BOB,"memory-full",bytes([4,body[1],1,22]),fields["call-id"],port=7061)==202
                await until(lambda: record(key,"12025550101")["state"]=="retry_pending")
                assert await request(bob.address,BOB,"smma",bytes([6,0x88]),port=7061)==202
                responses=[await bob.message(),await bob.message()]
                assert any(item[2]==bytes([3,0x88]) for item in responses)
                _,retry,repeat=next(item for item in responses if item[2][0]==1)
                assert retry["call-id"]!=fields["call-id"] and repeat[2:]==body[2:]
                fields,body=retry,repeat
            assert await request(bob.address,BOB,"ack-"+key,bytes([2,body[1]]),fields["call-id"],port=7061)==202
            await until(lambda: record(key,"12025550101")["state"]=="delivered")
        print("PASS two UCS2/UDH segments, RP-ERROR 22 and RP-SMMA recovery",flush=True)
        expired=bytes.fromhex("39230b912120550501f20000021010000000000141")
        assert await request(alice.address,ALICE,"expired",SUBMIT[:11]+bytes([len(expired)])+expired,port=7061)==202
        responses=[await alice.message(),await alice.message()]
        _,sh,sr=next(item for item in responses if item[2][0]==1)
        assert sr[-1]==0x46 and any(item[2][0]==3 for item in responses)
        assert await request(alice.address,ALICE,"expired-report",bytes([2,sr[1]]),sh["call-id"],port=7061)==202
        assert record("expired","12025550101")["state"]=="expired" and bob.messages.empty()
        print("PASS expired MT generates only the requested status report",flush=True)
        stop("centre")
        simple=bytearray(SUBMIT);simple[12]=1
        for _ in range(2):assert await request(alice.address,ALICE,"outage",simple,port=7061)==202
        assert sql("select count(*) from gw_input where callid='outage' and reply is null")=="1"
        assert alice.messages.empty()
        stop("bridge-b");stop("kam-b")
        launch("centre",[centre,"-config",str(root/"centre.json")])
        await start_node("a",7060)
        await until(lambda: bool(record("outage","12025550101")),seconds=22)
        _,oh,ok=await alice.message();assert ok[0]==3 and oh["in-reply-to"]=="outage"
        _,oh,ob=await bob.message()
        assert await request(bob.address,BOB,"outage-ack",bytes([2,ob[1]]),oh["call-id"])==202
        await until(lambda: record("outage","12025550101")["state"]=="delivered")
        await until(lambda: sql("select count(*) from gw_http where not done or error is not null")=="0")
        assert sql("select count(*) from gw_sip where attempt is not null and state<>'done'")=="0"
        print("PASS centre outage with duplicate MO, restart on the other gateway, drained HTTP and RP ledgers",flush=True)
        await start_node("b",7061)
        total=24
        keys=[f"burst-{i}" for i in range(total)]
        # Deliver identical MO transactions to different replicas while both poll for MT.
        submitted=await asyncio.gather(*(request(alice.address,ALICE,k,simple,port=7060+(i%2))
                                          for i,k in enumerate(keys+list(reversed(keys)))))
        assert all(status==202 for status in submitted)
        acked=set()
        while len(acked)<total:
            _,headers,rp=await alice.message()
            assert rp[0]==3 and headers["in-reply-to"] in keys
            acked.add(headers["in-reply-to"])
        downlinks=[await bob.message() for _ in keys]
        assert len({h["call-id"] for _,h,_ in downlinks})==total
        assert len({body[1] for _,_,body in downlinks})==total
        replies=await asyncio.gather(*(request(bob.address,BOB,f"burst-rp-{i}",bytes([2,body[1]]),
                                                headers["call-id"],port=7061-(i%2))
                                      for i,(_,headers,body) in enumerate(downlinks)))
        assert all(code==202 for code in replies)
        await until(lambda: sql("select count(*) from gw_http where not done or error is not null")=="0")
        for key in keys:
            row=record(key,"12025550101")
            assert row["state"]=="delivered" and len(row["attempts"])==1
        assert bob.messages.empty()
        print("PASS two active gateway replicas, 48 MO requests, 24 messages, 24 distinct MT transactions and terminal confirmations",flush=True)
        assert sql("select sum(pending) from gw_mo_budget")=="0"
        key="admission-limit"
        bucket=hashlib.sha256(json.dumps(["46088","+12025550101",key,1,"MESSAGE"]).encode()).digest()[0]%64
        sql(f"update gw_mo_budget set pending=1024 where bucket={bucket}")
        try:
            assert await request(alice.address,ALICE,key,simple)==503
            assert sql("select count(*) from gw_input where callid='admission-limit'")=="0"
            # An already accepted RP transaction still replays its result.
            _,h,body=downlinks[0]
            assert await request(bob.address,BOB,"ack-when-full",bytes([2,body[1]]),h["call-id"],port=7061)==202
        finally:
            sql(f"update gw_mo_budget set pending=0 where bucket={bucket}")
        print("PASS seeded full MO budget bucket rejects new admission and preserves RP receipt handling",flush=True)
    except BaseException:
        for p in root.glob("*.log"):
            print(p.name, p.read_text(errors="replace")[-1800:].replace(db_url,"[gateway-db]"),flush=True)
        raise
    finally:
        for name in list(procs):stop(name)
        for srv in servers:srv.close();await srv.wait_closed()


if __name__=="__main__":
    with TemporaryDirectory(prefix="gw-smsc-test-") as temp:
        asyncio.run(integration(Path(temp)))
