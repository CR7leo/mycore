"""Build the Linux gateway bundle from this checkout."""
import argparse
import io
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
CONFIG = ("kamailio.cfg", "sms.lua", "pdu.lua", "site.lua", "start-as.sh", "gateway.example.json")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    parser.add_argument("--arch", choices=("amd64", "arm64"), default="amd64")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="ip-sm-gw-") as tmp:
        binary = Path(tmp) / "gwbridge"
        env = dict(os.environ, CGO_ENABLED="0", GOOS="linux", GOARCH=args.arch)
        subprocess.run(["go", "build", "-trimpath", "-o", str(binary), "./cmd/gwbridge"],
                       cwd=ROOT, env=env, check=True)
        with tarfile.open(args.output, "x") as archive:
            for name in CONFIG:
                data = (ROOT / "config" / name).read_bytes().replace(b"\r\n", b"\n")
                info = tarfile.TarInfo("etc/kamailio/ims-sms/" + name)
                info.size = len(data)
                info.mode = 0o755 if name == "start-as.sh" else 0o644
                archive.addfile(info, io.BytesIO(data))
            info = tarfile.TarInfo("usr/local/bin/gwbridge")
            info.mode, info.size = 0o755, binary.stat().st_size
            with binary.open("rb") as stream:
                archive.addfile(info, stream)


if __name__ == "__main__":
    main()
