"""Black-box SMSF regression with HTTP/2 peer fixtures and a delayed real MongoDB response."""
import argparse
import asyncio
import json
from pathlib import Path
import os
from urllib.parse import urlsplit, urlunsplit
import tempfile

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import DataReceived, RequestReceived, ResponseReceived, StreamEnded


def connection(client):
    conn = H2Connection(config=H2Configuration(client_side=client, header_encoding="utf-8"))
    conn.initiate_connection()
    return conn


async def request(port, method, path, body=None, extra=(), host="127.0.0.1", with_headers=False, with_body=False, source_ip=None):
    return await asyncio.wait_for(exchange(port, method, path, body, extra, host, with_headers, with_body, source_ip), 12)


async def exchange(port, method, path, body=None, extra=(), host="127.0.0.1", with_headers=False, with_body=False, source_ip=None):
    reader, writer = await asyncio.open_connection(host, port, local_addr=(source_ip,0) if source_ip else None)
    try:
        conn = connection(True)
        headers = [(":method", method), (":scheme", "http"), (":authority", f"{host}:{port}"),
                   (":path", path)]
        headers.extend(extra)
        if isinstance(body, bytes):
            headers.append(("content-type", 'multipart/related; boundary="smsf-test"'))
        elif body is not None:
            headers.append(("content-type", "application/json-patch+json" if method=="PATCH" else "application/json"))
        conn.send_headers(1, headers, end_stream=body is None)
        if body is not None:
            conn.send_data(1, body if isinstance(body, bytes) else json.dumps(body).encode(), end_stream=True)
        writer.write(conn.data_to_send())
        await writer.drain()
        content=bytearray()
        while data := await reader.read(65536):
            for event in conn.receive_data(data):
                if isinstance(event, ResponseReceived):
                    headers=dict(event.headers)
                    status=int(headers[":status"])
                    if not with_body:
                        return (status,headers) if with_headers else status
                elif with_body and isinstance(event,DataReceived):
                    content.extend(event.data)
                elif with_body and isinstance(event,StreamEnded):
                    return status,headers,bytes(content)
        raise RuntimeError("connection closed without a response")
    finally:
        writer.close()
        await writer.wait_closed()


async def exercise(binary, uri, root):
    operations = []
    n1_transfers = []

    async def peer(reader, writer):
        conn = connection(False)
        paths = {}
        writer.write(conn.data_to_send())
        try:
            while data := await reader.read(65536):
                for event in conn.receive_data(data):
                    if isinstance(event, RequestReceived):
                        headers = dict(event.headers)
                        paths[event.stream_id] = headers[":method"], headers[":path"].split("?")[0]
                    elif isinstance(event, StreamEnded):
                        method, path = paths.pop(event.stream_id)
                        status, body = 204, None
                        if path.endswith("sms-mng-data"):
                            status, body = 200, {"moSmsSubscribed": True, "mtSmsSubscribed": True}
                        elif path.endswith("am-data"):
                            status, body = 200, {"gpsis": ["msisdn-19200000001"]}
                        elif "smsf-3gpp-access" in path:
                            operations.append(method)
                        elif path.startswith("/nnrf-disc/"):
                            status, body = 200, {"validityPeriod": 30, "nfInstances": [
                                {"nfInstanceId": activation["amfId"], "nfType": "AMF", "nfStatus": "REGISTERED",
                                 "nfServices":[{"serviceInstanceId":activation["amfId"],"serviceName":"namf-comm",
                                  "versions":[{"apiVersionInUri":"v1","apiFullVersion":"1.0.0"}],"scheme":"http",
                                  "nfServiceStatus":"REGISTERED","ipEndPoints":[{"ipv4Address":"127.0.0.1","port":server.sockets[0].getsockname()[1]}]}]}]}
                        elif path.endswith("/n1-n2-messages"):
                            n1_transfers.append(path)
                            status, body = 200, {"cause": "N1_N2_TRANSFER_INITIATED"}
                        response = [(":status", str(status))]
                        if body:
                            response.append(("content-type", "application/json"))
                        conn.send_headers(event.stream_id, response, end_stream=body is None)
                        if body:
                            conn.send_data(event.stream_id, json.dumps(body).encode(), end_stream=True)
                writer.write(conn.data_to_send())
                await writer.drain()
        except (ConnectionError, BrokenPipeError):
            pass
        finally:
            writer.close()

    server = await asyncio.start_server(peer, "127.0.0.1", 0)
    endpoint = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}"
    import socket
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    # The proxy gates database replies after startup, while mongod itself remains live.
    target = urlsplit(uri)
    if target.scheme != "mongodb" or not target.hostname or "," in target.netloc:
        raise ValueError("supply one isolated standalone MongoDB endpoint")
    allow_replies = asyncio.Event()
    allow_replies.set()

    async def mongo_proxy(client, downstream):
        upstream, database = await asyncio.open_connection(target.hostname, target.port or 27017)
        async def forward(reader, writer, gate=False):
            try:
                while chunk := await reader.read(65536):
                    if gate:
                        await allow_replies.wait()
                    writer.write(chunk)
                    await writer.drain()
            except ConnectionError:
                pass
            finally:
                writer.close()
        await asyncio.gather(forward(client, database), forward(upstream, downstream, True))

    proxy = await asyncio.start_server(mongo_proxy, "127.0.0.1", 0)
    auth, sep, _ = target.netloc.rpartition("@")
    authority = auth + sep + f"127.0.0.1:{proxy.sockets[0].getsockname()[1]}"
    proxied_uri = urlunsplit(target._replace(netloc=authority))
    cfg = root / "smsf.json"
    cfg.write_text(json.dumps(dict(db_uri=proxied_uri, instance_id="a5000088-b2ad-4453-b512-000000000001",
                                   bind=f"127.0.0.1:{port}", advertise=f"http://127.0.0.1:{port}",
                                   nrf=endpoint, udm=endpoint, amf=endpoint, trusted_ingress=["127.0.0.1"])))
    supi = "imsi-460880000000000"
    path = "/nsmsf-sms/v2/ue-contexts/" + supi
    activation = dict(supi=supi, amfId="a5000088-b2ad-4453-b512-000000000002", accessType="3GPP_ACCESS")
    metadata = json.dumps({"smsRecordId": "sbi-replay", "smsPayload": {"contentId": "rp"}}).encode()
    def multipart(cp):
        return (b"\r\n--smsf-test\r\nContent-Type: application/json\r\n\r\n" + metadata +
                b"\r\n--smsf-test\r\nContent-Type: application/vnd.3gpp.sms\r\nContent-Id: rp\r\n\r\n" +
                cp + b"\r\n--smsf-test--\r\n")
    # Numeric SC address followed by the frozen GSM7-A SMS-SUBMIT vector.
    rp = bytes.fromhex("00330007912120550501f00e21230b912120550501f200000141")
    cp = bytes([9, 1, len(rp)]) + rp
    log_path = root / "smsfd.log"
    with log_path.open("wb") as log:
        proc = await asyncio.create_subprocess_exec(str(binary), "-c", str(cfg), stdout=log, stderr=log)
        try:
            for _ in range(100):
                try:
                    if await request(port, "GET", path) == 405:
                        break
                except OSError:
                    await asyncio.sleep(.05)
            else:
                raise AssertionError("SMSF did not become ready")
            allow_replies.clear()
            activate = asyncio.create_task(request(port, "PUT", path, activation))
            # The registration is waiting on a database reply in the worker.
            await asyncio.sleep(.08)
            deactivate = asyncio.create_task(request(port, "DELETE", path))
            assert await asyncio.wait_for(request(port, "GET", path), .8) == 405
            assert not activate.done() and not deactivate.done() and operations == []
            allow_replies.set()
            assert await asyncio.wait_for(activate, 3) == 201
            assert await asyncio.wait_for(deactivate, 3) == 204
            assert operations == ["PUT", "DELETE"]
            assert await request(port, "PUT", path, activation) == 201
            assert await request(port, "POST", path + "/sendsms", multipart(cp)) == 200
            proc.kill()
            await proc.wait()
            proc = await asyncio.create_subprocess_exec(str(binary), "-c", str(cfg), stdout=log, stderr=log)
            for _ in range(100):
                try:
                    if await request(port, "GET", path) == 405:
                        break
                except OSError:
                    await asyncio.sleep(.05)
            else:
                raise AssertionError("restarted SMSF did not become ready")
            assert await request(port, "PUT", path, activation) == 204
            assert await request(port, "POST", path + "/sendsms", multipart(cp)) == 200
            assert await request(port, "POST", path + "/sendsms", multipart(cp[:-1] + b"B")) == 400
            assert len(n1_transfers) == 2
            assert await request(port, "DELETE", path) == 204
            print("PASS delayed MongoDB I/O, ordered PUT/DELETE, real SMSF hard restart, MO replay/CP response and changed-body conflict")
        except BaseException:
            print(log_path.read_text(errors="replace")[-2400:])
            raise
        finally:
            allow_replies.set()
            if proc.returncode is None:
                proc.terminate()
            try:
                await asyncio.wait_for(proc.wait(), 4)
            except asyncio.TimeoutError:
                proc.kill()
                await proc.wait()
                raise
            proxy.close()
            await proxy.wait_closed()
            server.close()
            await server.wait_closed()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("smsfd", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        asyncio.run(exercise(args.smsfd.resolve(), os.environ["SMSF_TEST_MONGODB_URI"], Path(temp)))
