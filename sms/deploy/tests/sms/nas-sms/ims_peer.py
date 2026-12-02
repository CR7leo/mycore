"""Single 46088 ISC peer for the mixed-domain radio test."""
import asyncio
import importlib.util
import os
from pathlib import Path
from uuid import uuid4

module = Path(os.environ['IMS_TEST_HELPERS'])  # IP-SM-GW tests/test_kamailio.py
spec = importlib.util.spec_from_file_location("ims_peer_helpers", module)
peer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(peer)

REALM = "ims.mnc088.mcc460.3gppnetwork.org"
ADDRESS = "127.0.0.3"
C = "sip:8619200000003@" + REALM


async def registration(target, expires):
    reader, writer = await asyncio.open_connection("127.0.0.1", 7060, local_addr=(ADDRESS, 0))
    token = uuid4().hex
    headers = [("Via", f"SIP/2.0/TCP {ADDRESS};branch=z9hG4bK{token}"),
               ("From", f"<sip:scscf@{REALM}>;tag=sc"), ("To", f"<{target}>"),
               ("Call-ID", token), ("CSeq", "1 REGISTER"), ("Expires", str(expires))]
    writer.write(peer.sip("REGISTER sip:127.0.0.1:7060 SIP/2.0", headers))
    await writer.drain()
    while True:
        first, *_ = await peer.read(reader)
        if int(first.split()[1]) >= 200:
            assert first.split()[1] == "200", first
            break
    writer.close()
    await writer.wait_closed()


async def main():
    endpoint = peer.Peer(ADDRESS)
    server = await asyncio.start_server(endpoint.receive, ADDRESS, 6060)
    async with server:
        await registration("sip:8619200000002@" + REALM, 0)
        await registration(C, 300)
        print("READY mixed-domain peer", flush=True)
        packet = await asyncio.wait_for(endpoint.messages.get(), 90)
        first, _, fields, mt = packet
        assert first.startswith("MESSAGE " + C + " ") and mt[0] == 1 and mt[-1] == 65
        assert await peer.request(ADDRESS, C, uuid4().hex, bytes((2, mt[1])), fields["call-id"]) == 202
        print("PASS NAS to IMS payload and RP-ACK", flush=True)
        submit = bytes.fromhex("00330007912120550501f00f01230d91689102000000f100000141")
        call = uuid4().hex
        assert await peer.request(ADDRESS, C, call, submit) == 202
        _, ack_headers, ack = await endpoint.message()
        assert ack_headers["in-reply-to"] == call and ack[:2] == bytes.fromhex("0333")
        print("PASS IMS origin accepted", flush=True)


if __name__ == "__main__":
    asyncio.run(main())
