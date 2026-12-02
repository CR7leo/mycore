"""ISC side of the 46088 split-stack acceptance test; run inside the fixed IMS domain."""
import asyncio
import importlib.util
from pathlib import Path
import sys
import time

module = importlib.util.spec_from_file_location("isc", Path(__file__).with_name("test_kamailio.py"))
isc = importlib.util.module_from_spec(module)
module.loader.exec_module(isc)
REALM = "ims.mnc088.mcc460.3gppnetwork.org"
SC = "12025550100"


def number(i):
    return f"861920000000{i}"


def identity(i):
    return f"sip:{number(i)}@{REALM}"


def bcd(digits):
    digits += "f" * (len(digits) % 2)
    return bytes.fromhex("".join(digits[i+1] + digits[i] for i in range(0, len(digits), 2)))


def mo(target, text=b"A", reports=False):
    digits = number(target)
    tp = bytes([0x21 if reports else 1, 0x23, len(digits), 0x91]) + bcd(digits) + b"\0\x04" + bytes([len(text)]) + text
    sc = b"\x91" + bcd(SC)
    return b"\x00\x33\x00" + bytes([len(sc)]) + sc + bytes([len(tp)]) + tp


async def gate(root, name):
    for _ in range(1500):
        if (root / name).exists():
            return
        await asyncio.sleep(.1)
    raise TimeoutError(name)


async def matrix(root):
    peer = isc.Peer("127.0.0.3")
    class ObservedQueue(asyncio.Queue):
        async def put(self, packet):
            _,_,headers,body=packet
            if body[0]==1:
                print("TIME mt",time.time_ns()//1000,headers["call-id"],body[1],flush=True)
            await super().put(packet)
    peer.messages=ObservedQueue()
    server = await asyncio.start_server(peer.receive, peer.address, 6060)

    async def message():
        first, _, fields, body = await asyncio.wait_for(peer.messages.get(), 120)
        assert fields["content-type"] == isc.SMS_TYPE
        return first, fields, body

    async def submit(sender, target, key, text, replay=True):
        print("TIME mo",time.time_ns()//1000,key,flush=True)
        for _ in range(2 if replay else 1):
            assert await isc.request(peer.address, identity(sender), key, mo(target, text)) == 202

    async def terminal(i, call, body, tag):
        print("TIME rp",time.time_ns()//1000,call,flush=True)
        assert await isc.request(peer.address, identity(i), tag, bytes([2, body[1]]), call) == 202

    async with server:
        for i in (3,4):
            assert await isc.request(peer.address, identity(i), f"wp5-reg-{i}", method="REGISTER",
                                     to="<"+identity(i)+">", expires=3600) == 200
        (root / "isc-ready").touch()
        first, h, body = await message()
        assert first.startswith("MESSAGE "+identity(3)+" ") and body[0] == 1 and body[-1:] == b"A"
        (root / "mixed-mt-received").touch()
        await gate(root, "gateway-recovered")
        assert peer.messages.empty(), "duplicate downlink across restart"
        await terminal(3, h["call-id"], body, "mixed-late-rp")
        print("PASS NAS to IMS: original Call-ID and RP reference confirmed after gateway restart", flush=True)
        await submit(3, 1, "mixed-ims-mo", b"A")
        _, h, ack = await message()
        assert ack[:2] == bytes.fromhex("0333") and h["in-reply-to"] == "mixed-ims-mo"
        await gate(root, "smsf-stopped")
        for sender,target in ((3,4),(4,3)):
            key = f"ims-only-{sender}"
            payload = f"I{sender}".encode()
            await submit(sender,target,key,payload,False)
            got_ack = got_mt = False
            while not (got_ack and got_mt):
                first,h,rp = await message()
                if rp[0] == 3:
                    if h.get("in-reply-to") == "mixed-ims-mo":
                        continue
                    assert h["in-reply-to"] == key and rp[1] == 0x33
                    got_ack = True
                else:
                    assert not got_mt and rp[0] == 1 and rp.endswith(payload)
                    assert first.startswith("MESSAGE "+identity(target)+" ")
                    await terminal(target,h["call-id"],rp,key+"-rp")
                    got_mt = True
        print("PASS IMS to IMS in both directions with SMSF stopped", flush=True)


if __name__ == "__main__":
    asyncio.run(matrix(Path(sys.argv[1])))
