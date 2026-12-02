"""Loopback contract fixture. TLS identities and the model exist only for one run."""
from contextlib import contextmanager
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
from importlib import resources
import json
from pathlib import Path
import shutil
import ssl
import subprocess
from threading import Thread

from jsonschema import Draft202012Validator, FormatChecker, ValidationError
import yaml

from .model import Model, Rejected

GATEWAYS = {"smsf-88", "ip-sm-gw-88"}


def asset(name):
    data = resources.files(__package__).joinpath("data")
    if not data.is_dir():
        data = Path(__file__).resolve().parents[3] / "contract"
    return data.joinpath(name).read_text(encoding="utf-8")


class Contract:
    def __init__(self):
        spec = yaml.safe_load(asset("openapi.yaml"))
        self.operations = {p.rsplit("/", 1)[1]: operations["post"] for p, operations in spec["paths"].items()}
        self.schemas = spec["components"]["schemas"]
        self.validators = {}
        for name, schema in self.schemas.items():
            Draft202012Validator.check_schema(schema)
            self.validators[name] = Draft202012Validator(schema, format_checker=FormatChecker())

    def validate(self, media, value):
        ref = media["content"]["application/json"]["schema"]["$ref"]
        self.validators[ref.rsplit("/", 1)[1]].validate(value)


def certificate_files(root):
    openssl = shutil.which("openssl")
    if not openssl:
        raise RuntimeError("OpenSSL CLI is required for ephemeral test certificates")

    def run(*args):
        subprocess.run([openssl, *args], cwd=root, check=True, capture_output=True)

    run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=smsc-test-ca",
        "-addext", "basicConstraints=critical,CA:true", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-keyout", "ca.key", "-out", "ca.crt")
    for serial, name in enumerate(["server", *sorted(GATEWAYS)], 1):
        server = name == "server"
        san = "IP:127.0.0.1" if server else "URI:urn:smsc:gateway:" + name
        ext = "subjectAltName=" + san + "\nextendedKeyUsage=" + ("serverAuth" if server else "clientAuth")
        (root / "extensions.cnf").write_text(ext + "\n", encoding="ascii")
        run("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=" + name,
            "-keyout", name + ".key", "-out", name + ".csr")
        run("x509", "-req", "-in", name + ".csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-days", "1",
            "-set_serial", str(serial), "-extfile", "extensions.cnf", "-out", name + ".crt")


def handler(model, spec):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def do_POST(self):
            try:
                sans = self.connection.getpeercert().get("subjectAltName", ())
                allowed = [g for g in GATEWAYS if ("URI", "urn:smsc:gateway:" + g) in sans]
                if len(allowed) != 1:
                    raise Rejected(403, "forbidden")
                gateway = allowed[0]
                parts = self.path.split("/")
                if len(parts) != 4 or parts[1] != "v1" or parts[3] not in spec.operations:
                    raise Rejected(404, "not_found")
                if parts[2] != "46088":
                    raise Rejected(403, "forbidden")
                operation = spec.operations[parts[3]]
                size = int(self.headers.get("Content-Length", 0))
                if size < 1 or size > 16384 or self.headers.get_content_type() != "application/json":
                    raise Rejected(400, "invalid_request")
                data = json.loads(self.rfile.read(size))
                spec.validate(operation["requestBody"], data)
                status, body = getattr(model, operation["operationId"])(gateway, data)
            except (ValueError, ValidationError):
                status, body = 400, {"code": "invalid_request"}
            except Rejected as error:
                status, body = error.status, {"code": error.code}
            payload = json.dumps(body).encode() if body is not None else b""
            self.send_response(status)
            self.send_header("Connection", "close")
            if payload:
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    return Handler


class Peer:
    def __init__(self, port, tls, spec):
        self.port, self.tls, self.spec = port, tls, spec

    def post(self, path, data, expected=200, home="46088"):
        conn = http.client.HTTPSConnection("127.0.0.1", self.port, context=self.tls, timeout=5)
        try:
            conn.request("POST", f"/v1/{home}/{path}", json.dumps(data), {"Content-Type": "application/json"})
            response = conn.getresponse()
            raw = response.read()
        finally:
            conn.close()
        if response.status != expected:
            raise AssertionError((path, expected, response.status, raw))
        responses = self.spec.operations[path]["responses"]
        media = responses.get(str(expected), responses.get("default"))
        if "content" in media:
            body = json.loads(raw)
            self.spec.validate(media, body)
            return body
        if raw:
            raise AssertionError("unexpected body on empty response")


@contextmanager
def fixture(root, spec, vectors, target):
    model = Model(vectors, target)
    server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_tls.load_cert_chain(root / "server.crt", root / "server.key")
    server_tls.load_verify_locations(root / "ca.crt")
    server_tls.verify_mode = ssl.CERT_REQUIRED
    with HTTPServer(("127.0.0.1", 0), handler(model, spec)) as server:
        server.socket = server_tls.wrap_socket(server.socket, server_side=True)
        peers = {}
        for name in [*GATEWAYS, "anonymous"]:
            tls = ssl.create_default_context(cafile=str(root / "ca.crt"))
            if name != "anonymous":
                tls.load_cert_chain(root / (name + ".crt"), root / (name + ".key"))
            peers[name] = Peer(server.server_port, tls, spec)
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
        thread.start()
        try:
            yield model, peers
        finally:
            server.shutdown()
            thread.join()
