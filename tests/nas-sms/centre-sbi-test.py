"""Real SMSF and SMSC; two independent HTTP/2 AMF listeners and UDM/NRF fixtures."""
import argparse
import asyncio
import importlib.util
import json
import os
from email.parser import BytesParser
from pathlib import Path
import socket
import subprocess
import tempfile
import time

from h2.events import DataReceived, RequestReceived, StreamEnded

spec = importlib.util.spec_from_file_location("sbi", Path(__file__).with_name("sbi-store-test.py"))
sbi = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sbi)

A = "a5000088-b2ad-4453-b512-000000000002"
B = "a5000088-b2ad-4453-b512-000000000003"
ALICE = "imsi-460880000000001"
BOB = "imsi-460880000000002"
NUMBERS = {ALICE: "8619200000001", BOB: "8619200000002"}
SC = "12025550100"


def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def bcd(digits):
    digits += "f" * (len(digits) % 2)
    return bytes.fromhex("".join(digits[i+1]+digits[i] for i in range(0, len(digits), 2)))


def multipart(record, cp):
    body = json.dumps(dict(smsRecordId=record, smsPayload=dict(contentId="rp"))).encode()
    return (b"\r\n--smsf-test\r\nContent-Type: application/json\r\n\r\n"+body+
            b"\r\n--smsf-test\r\nContent-Type: application/vnd.3gpp.sms\r\nContent-Id: rp\r\n\r\n"+
            cp+b"\r\n--smsf-test--\r\n")


def certs(root):
    def openssl(*args):
        subprocess.run(["openssl",*args],cwd=root,check=True,capture_output=True)
    openssl("req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=SMSF-Test-CA",
            "-addext","basicConstraints=critical,CA:true","-addext","keyUsage=critical,keyCertSign,cRLSign",
            "-keyout","ca.key","-out","ca.pem")
    for n,name,san,use in [(1,"server","IP:127.0.0.1","serverAuth"),(2,"smsf","URI:urn:smsc:gateway:smsf-88","clientAuth")]:
        openssl("req","-new","-newkey","rsa:2048","-nodes","-subj","/CN="+name,"-keyout",name+".key","-out",name+".csr")
        (root/"ext").write_text(f"subjectAltName={san}\nextendedKeyUsage={use}\n")
        openssl("x509","-req","-in",name+".csr","-CA","ca.pem","-CAkey","ca.key","-set_serial",str(n),
                "-days","1","-extfile","ext","-out",name+".pem")


async def run(smsfd, centre, root):
    certs(root)
    centre_port, sms_port = port(), port()
    inbox = {ALICE: asyncio.Queue(), BOB: asyncio.Queue()}
    endpoints = {}
    removals = []
    udm_rows, udm_versions = {}, {}
    udm_reads, udm_puts = [], []
    write_gate = asyncio.Event()
    interrupted = asyncio.Event()
    fault = [None]
    revoked=set()

    failures = []
    omit_b_endpoint=[True]
    async def peer(reader, writer, role):
        conn=sbi.connection(False)
        streams={}
        writer.write(conn.data_to_send())
        try:
            while data:=await reader.read(65536):
                for ev in conn.receive_data(data):
                    if isinstance(ev,RequestReceived):
                        streams[ev.stream_id]=(dict(ev.headers),bytearray())
                    elif isinstance(ev,DataReceived):
                        streams[ev.stream_id][1].extend(ev.data)
                        conn.acknowledge_received_data(ev.flow_controlled_length,ev.stream_id)
                    elif isinstance(ev,StreamEnded):
                        h,raw=streams.pop(ev.stream_id)
                        path=h[":path"].split("?")[0]
                        method=h[":method"];status=204;response=None
                        if path.endswith("/sms-mng-data"):
                            allowed=path.split("/")[-2] not in revoked
                            status,response=200,dict(moSmsSubscribed=allowed,mtSmsSubscribed=allowed)
                        elif path.endswith("/am-data"):
                            status,response=200,dict(gpsis=["msisdn-"+NUMBERS[path.split("/")[-2]]])
                        elif path.endswith("/smsf-3gpp-access"):
                            who=path.split("/")[-3]
                            if method=="GET":
                                udm_reads.append(who)
                                if who in udm_rows:status,response=200,udm_rows[who]
                                else:status=404
                            else:
                                gen=int(h["x-open5gs-smsf-generation"])
                                point=fault[0][1] if method=="PUT" and fault[0] and fault[0][0]==who else None
                                if point:fault[0]=None
                                if point=="before":
                                    interrupted.set();await write_gate.wait();return
                                if gen<udm_versions.get(who,0):status=409
                                else:
                                    udm_versions[who]=gen
                                    if method=="PUT":
                                        udm_rows[who]=json.loads(raw);udm_puts.append((who,gen))
                                    elif method=="DELETE":
                                        udm_rows.pop(who,None);removals.append(path)
                                if point=="after":
                                    interrupted.set();await write_gate.wait();return
                        elif path.startswith("/nnrf-disc/"):
                            from urllib.parse import parse_qs,urlsplit
                            target=parse_qs(urlsplit(h[":path"]).query)["target-nf-instance-id"][0]
                            svc=dict(serviceInstanceId=target,serviceName="namf-comm",scheme="http",nfServiceStatus="REGISTERED",
                                     versions=[dict(apiVersionInUri="v1",apiFullVersion="1.0.0")],
                                     ipEndPoints=[dict(ipv4Address="127.0.0.1",port=endpoints[target])])
                            status,response=200,dict(validityPeriod=30,nfInstances=[dict(nfInstanceId=target,
                                nfType="AMF",nfStatus="REGISTERED",nfServices=[svc])])
                            if target==B and omit_b_endpoint[0]:
                                response["nfInstances"][0]["nfServices"]=[]
                                omit_b_endpoint[0]=False
                        elif path.endswith("/n1-n2-messages"):
                            assert role in (A,B)
                            envelope=BytesParser().parsebytes(("Content-Type: "+h["content-type"]+"\r\n\r\n").encode()+raw)
                            payload=next(p.get_payload(decode=True) for p in envelope.walk() if p.get("Content-ID")=="n1sms")
                            await inbox[path.split("/")[-2]].put((role,payload))
                            status,response=200,dict(cause="N1_N2_TRANSFER_INITIATED")
                        hdr=[(":status",str(status))]
                        if response:hdr.append(("content-type","application/json"))
                        conn.send_headers(ev.stream_id,hdr,end_stream=response is None)
                        if response:conn.send_data(ev.stream_id,json.dumps(response).encode(),end_stream=True)
                writer.write(conn.data_to_send());await writer.drain()
        except ConnectionError:
            pass
        except Exception as exc:
            failures.append(repr(exc))
        finally:
            writer.close()
    servers=[]
    for role in ("control",A,B):
        srv=await asyncio.start_server(lambda r,w,role=role:peer(r,w,role),"127.0.0.1",0)
        servers.append(srv); endpoints[role]=srv.sockets[0].getsockname()[1]
    control=f"http://127.0.0.1:{endpoints['control']}"
    def address(n):return dict(digits=n,ton=1,npi=1)
    c=dict(Listen=f"127.0.0.1:{centre_port}",Certificate=str(root/"server.pem"),PrivateKey=str(root/"server.key"),
           ClientCA=str(root/"ca.pem"),LeaseSeconds=6,RetrySeconds=1,ValiditySeconds=600,
           Homes={"46088":dict(SCAddress=address(SC),Gateways={"smsf-88":"nas"},
                     Subscribers=[dict(Address=address(n),Gateways=["smsf-88"]) for n in NUMBERS.values()])})
    cfg=dict(db_uri=os.environ["SMSF_TEST_MONGODB_URI"],instance_id="a5000088-b2ad-4453-b512-000000000001",
             bind=f"127.0.0.1:{sms_port}",advertise=f"http://127.0.0.1:{sms_port}",nrf=control,udm=control,
             trusted_ingress=["127.0.0.1"],trusted_mt_ingress=["127.0.0.2"],smsc_origin=f"https://127.0.0.1:{centre_port}",smsc_ca=str(root/"ca.pem"),
             smsc_cert=str(root/"smsf.pem"),smsc_key=str(root/"smsf.key"),smsc_home="46088",smsc_gateway="smsf-88",smsc_number=SC,subscription_refresh_seconds=5)
    (root/"centre.json").write_text(json.dumps(c));(root/"smsf.json").write_text(json.dumps(cfg))
    def start(binary,config):
        with (root/(config+".log")).open("ab") as log:
            return subprocess.Popen([str(binary),"-c" if config=="smsf" else "-config",str(root/(config+".json"))],
                                    stdout=log,stderr=log)
    async def ready(p):
        for _ in range(100):
            if p.poll() is not None:raise RuntimeError("SMSF exited")
            try:
                if await sbi.request(sms_port,"GET","/nsmsf-sms/v2/ue-contexts/"+ALICE)==405:return
            except OSError:pass
            await asyncio.sleep(.05)
        raise RuntimeError("SMSF not ready")
    async def register(supi,amf):
        return await sbi.request(sms_port,"PUT","/nsmsf-sms/v2/ue-contexts/"+supi,
                                 dict(supi=supi,amfId=amf,accessType="3GPP_ACCESS"))
    async def ul(supi,key,cp):
        return await sbi.request(sms_port,"POST","/nsmsf-sms/v2/ue-contexts/"+supi+"/sendsms",multipart(key,cp))
    async def receive(supi):
        role,cp=await asyncio.wait_for(inbox[supi].get(),18)
        assert role==(A if supi==ALICE else B),(role,supi)
        return cp
    subprocess.run([str(centre),"-config",str(root/"centre.json"),"-provision-routes"],check=True)
    core=start(centre,"centre");sms=None
    try:
        sms=start(smsfd,"smsf");await ready(sms)
        for who,point in [(ALICE,"before"),(BOB,"after")]:
            fault[0]=(who,point);interrupted.clear();write_gate.clear()
            task=asyncio.create_task(register(who,A))
            await asyncio.wait_for(interrupted.wait(),6)
            writes_before=len(udm_puts)
            sms.kill();sms.wait();write_gate.set()
            try:await task
            except (ConnectionError,RuntimeError,asyncio.TimeoutError):pass
            sms=start(smsfd,"smsf");await ready(sms)
            end=time.monotonic()+19
            while time.monotonic()<end and (who not in udm_reads or len(udm_puts)==writes_before):
                await asyncio.sleep(.1)
            assert who in udm_reads and len(udm_puts)>writes_before,(who,udm_reads,udm_puts)
            # No new activation request was needed to finish the interrupted UDM intent.
            await asyncio.sleep(.2)
            assert await register(who,A)==204
        print("PASS recovery before/after UDM write; restart reconciles UDM GET and replays the durable intent")
        patch=[{"op":"replace","path":"/amfId","value":B}]
        status,head=await sbi.request(sms_port,"PATCH","/nsmsf-sms/v2/ue-contexts/"+BOB,patch,
                                 [("x-open5gs-amf-instance",A)],with_headers=True)
        assert status==204 and head["etag"].startswith('"')
        current_tag=head["etag"]
        assert await sbi.request(sms_port,"PATCH","/nsmsf-sms/v2/ue-contexts/"+BOB,patch,
                                 [("x-open5gs-amf-instance",A)])==409
        assert await sbi.request(sms_port,"DELETE","/nsmsf-sms/v2/ue-contexts/"+BOB,
                                 extra=[("x-open5gs-amf-instance",A)])==204
        assert not removals
        tp=b"\x21\x23"+bytes([len(NUMBERS[BOB]),0x91])+bcd(NUMBERS[BOB])+bytes.fromhex("00000141")
        sc=b"\x91"+bcd(SC);rp=b"\x00\x33\x00"+bytes([len(sc)])+sc+bytes([len(tp)])+tp
        cp=bytes([9,1,len(rp)])+rp
        # Hold the centre offline through a duplicate submission.
        core.kill();core.wait()
        for _ in range(2):assert await ul(ALICE,"mo.stable",cp)==200
        assert await receive(ALICE)==b"\x89\x04" and await receive(ALICE)==b"\x89\x04"
        assert inbox[BOB].empty()
        core=start(centre,"centre")
        ack=await receive(ALICE); assert ack[3:9]==bytes.fromhex("033341090100"),ack.hex()
        assert await ul(ALICE,"cp-release",b"\x09\x04")==200
        mt=await receive(BOB);assert mt[3]==1 and mt.endswith(b"\x01A"),mt.hex()
        assert await ul(BOB,"transport-cp-ack",bytes([mt[0]^128,4]))==200
        await asyncio.sleep(2)
        sms.kill();sms.wait()
        cfg["instance_id"]="a5000088-b2ad-4453-b512-000000000011"
        (root/"smsf.json").write_text(json.dumps(cfg))
        sms=start(smsfd,"smsf");await ready(sms)
        await asyncio.sleep(8)
        assert inbox[BOB].empty(),"duplicate MT on restart or lease expiry"
        assert await ul(BOB,"wrong-ref",bytes([mt[0]^128,1,2,2,(mt[4]+1)%256]))==200
        assert (await receive(BOB))[1]==4 and inbox[ALICE].empty()
        assert await ul(BOB,"terminal",bytes([mt[0]^128,1,2,2,mt[4]]))==200
        assert (await receive(BOB))[1]==4
        report=await receive(ALICE);assert report[3]==1 and report[-1]==0
        assert await ul(ALICE,"status-ack",bytes([report[0]^128,1,2,2,report[4]]))==200
        assert (await receive(ALICE))[1]==4
        await asyncio.sleep(2)
        assert not failures,failures
        forwarded=bytearray(mt[3:]);forwarded[1]=(mt[4]+1)%256
        ext=bytes([0x39,1,len(forwarded)])+forwarded
        ext_path="/nsmsf-sms/v2/ue-contexts/"+BOB+"/send-mt-sms"
        body=multipart("external",ext)
        assert await sbi.request(sms_port,"POST",ext_path,body)==403
        async def external(payload):
            status,h,b=await sbi.request(sms_port,"POST",ext_path,payload,[("idempotency-key","one-mt")],
                                         with_body=True,source_ip="127.0.0.2")
            if status!=200:return status,b
            env=BytesParser().parsebytes(("Content-Type: "+h["content-type"]+"\r\n\r\n").encode()+b)
            return status,next(part.get_payload(decode=True) for part in env.walk() if part.get("Content-ID")=="mt-report")
        pending=asyncio.create_task(external(body))
        assert await receive(BOB)==ext and not pending.done()
        raw=bytes([2,forwarded[1],0x41,1,0])
        answer=bytes([0xb9,1,len(raw)])+raw
        assert await ul(BOB,"external-rp",answer)==200
        assert (await receive(BOB))[1]==4
        assert await pending==(200,answer)
        assert await external(body)==(200,answer) and inbox[BOB].empty()
        changed=ext[:-1]+bytes([ext[-1]^1])
        assert (await external(multipart("external",changed)))[0]==400
        print("PASS dedicated MT peer, correlated binary delivery report, replay and conflict")
        plain=bytearray(cp)
        plain[len(plain)-len(tp)]=1
        assert await ul(ALICE,"memory-mo",bytes(plain))==200
        assert await receive(ALICE)==b"\x89\x04"
        assert (await receive(ALICE))[3:5]==b"\x03\x33"
        assert await ul(ALICE,"memory-mo-cp",b"\x09\x04")==200
        first=await receive(BOB)
        negative=bytes([first[0]^128,1,4,4,first[4],1,22])
        assert await ul(BOB,"full",negative)==200 and (await receive(BOB))[1]==4
        await asyncio.sleep(1.5)
        assert inbox[BOB].empty()
        assert await ul(BOB,"smma",bytes.fromhex("0901020688"))==200
        assert (await receive(BOB))[1]==4
        packets=[await receive(BOB),await receive(BOB)]
        assert any(p[3:]==bytes.fromhex("0388") for p in packets)
        retry=next(p for p in packets if p[3]==1)
        assert retry[5:]==first[5:]
        assert await ul(BOB,"smma-cp",b"\x09\x04")==200
        assert await ul(BOB,"recovered",bytes([retry[0]^128,1,2,2,retry[4]]))==200
        assert (await receive(BOB))[1]==4
        await asyncio.sleep(1.5)
        print("PASS NAS RP-ERROR 22 waits for RP-SMMA; retried attempt completes")
        revoked.add(ALICE)
        limit=time.monotonic()+15
        while ALICE in udm_rows and time.monotonic()<limit: await asyncio.sleep(.1)
        assert ALICE not in udm_rows,"barring did not clear UDM registration"
        assert await register(ALICE,A)==403
        assert await sbi.request(sms_port,"DELETE","/nsmsf-sms/v2/ue-contexts/"+BOB,
                                 extra=[("if-match",current_tag)])==204
        assert BOB not in udm_rows
        print("PASS changed UDM subscription withdrawn; current ETag remains valid across subscription refresh")
        print("PASS real smscd + SMSF mTLS, MongoDB and PostgreSQL; NAS MO/MT and status report")
        print("PASS AMF-A to AMF-B, late A DELETE ignored, actual first MT on B")
        print("PASS centre outage, duplicate MO, SMSF SIGKILL, lease reconciliation and late terminal RP-ACK")
    except BaseException:
        for p in root.glob("*.log"):print(p.name,p.read_text(errors="replace")[-2500:])
        print("peer errors:",failures);raise
    finally:
        for p in (sms,core):
            if p and p.poll() is None:
                p.terminate()
                try:await asyncio.to_thread(p.wait,6)
                except subprocess.TimeoutExpired:p.kill();p.wait()
        for srv in servers:srv.close();await srv.wait_closed()

if __name__=="__main__":
    parser=argparse.ArgumentParser();parser.add_argument("smsfd",type=Path);parser.add_argument("smscd",type=Path)
    args=parser.parse_args()
    with tempfile.TemporaryDirectory() as root:
        asyncio.run(run(args.smsfd.resolve(),args.smscd.resolve(),Path(root)))
