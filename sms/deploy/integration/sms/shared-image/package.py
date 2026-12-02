"""Build the verified multi-role image from pinned local artifacts; no network fetches."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[3]
META=HERE.parent/"46088-manifest.json"
CTX=ROOT/".work"/"wp5-shared-image"
OUT=ROOT/"4g5g-hr-delivery"/"sms-wp5-vm1-46088"
TAG="open5gs-sms/46088-shared:wp5-20261202"
SOURCES={
    "core":("open5gs-sms-sdk-fixed","263d207704aac580351e36b4a1899978d60db4c4c760958b36b7a9840cfc293e"),
    "ims":("open5gs-sms-ims-test-fixed","f28489656ff0df0a3ee387f3b1b339535339f44a722bf289e88f75a6dc6e835f"),
    "mongo":("open5gs-sms-mongo-fixed","76f1e3cc36f46a79f98f30736174fa0c55a2ba41d6ce860e4e551e3ffbcce009"),
}
PG="sha256:75dcac3dfb1cd01ca3536910bbc84128759362f8b118bf8c55b38a94f68f3b73"


def docker(*args,output=False):
    if output:
        return subprocess.check_output(["docker",*map(str,args)],text=True,encoding="utf-8").strip()
    subprocess.run(["docker",*map(str,args)],check=True)


def digest(file):
    with file.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()


def write(path,text):
    path.write_text(text.strip()+"\n",encoding="utf-8",newline="\n")


def collect():
    CTX.mkdir(parents=True,exist_ok=True)
    (CTX/".wp5-owned").touch()
    script=CTX/"collect.input"
    write(script,(HERE/"collect.sh").read_text())
    for name,(container,expected) in SOURCES.items():
        if docker("inspect","-f","{{.Image}}",container,output=True)!="sha256:"+expected:
            raise RuntimeError("unexpected source image: "+name)
        docker("cp",script,container+":/tmp/wp5-collect.sh")
        archive=docker("exec",container,"sh","/tmp/wp5-collect.sh",name,output=True)
        if not archive.startswith("/tmp/wp5-"+name+".") or not archive.endswith(".tgz") or "\n" in archive:
            raise RuntimeError("unexpected collector result")
        docker("cp",container+":"+archive,CTX/(name+".tgz"))
        docker("exec",container,"rm","-f","--",archive)
    script.unlink()


def prepare():
    meta=json.loads(META.read_text(encoding="utf-8"))["components"]
    for component,target in (("smsc","smscd"),("ipSmGw","gateway.tar")):
        src=ROOT/meta[component]["path"]
        if digest(src)!=meta[component]["sha256"]:raise RuntimeError("changed input: "+component)
        shutil.copyfile(src,CTX/target)
    assets=CTX/"assets";assets.mkdir(exist_ok=True)
    shutil.copyfile(META,assets/"component-manifest.json")
    checks={}
    for path,sha in meta["open5gs"]["runtimeSHA256"].items():
        file=Path(path).name
        dest=("lib/"+file+".2") if path.startswith("lib/") else ("bin/"+file)
        checks["opt/wp5/core/"+dest]=sha
    checks["usr/local/bin/smscd"]=meta["smsc"]["sha256"]
    checks["usr/local/bin/gwbridge"]=meta["ipSmGw"]["gwbridgeSHA256"]
    # Fail before creating an image if an extracted executable or ABI dependency differs.
    with tarfile.open(CTX/"core.tgz","r:gz") as tar:
        for path,sha in checks.items():
            if path.startswith("opt/wp5/core/") and hashlib.file_digest(tar.extractfile(path),"sha256").hexdigest()!=sha:
                raise RuntimeError("SDK artifact mismatch: "+path)
    write(assets/"verified.sha256","\n".join(v+"  /"+k for k,v in checks.items()))
    write(CTX/"Dockerfile",(HERE/"Dockerfile").read_text())
    write(CTX/"entrypoint.sh",(HERE/"entrypoint.sh").read_text())
    for name in ("bootstrap.py","compose.yaml","verify.py"):
        write(assets/name,(HERE/name).read_text(encoding="utf-8"))
    for name,src in {
        "matrix_peer.py":HERE.parents[2]/"tests/sms/matrix_peer.py",
        "test_kamailio.py":ROOT/".work/sms-projects/kamailio-ip-sm-gw/tests/test_kamailio.py",
        "core.yaml":HERE/"core.yaml",
    }.items():
        write(assets/name,src.read_text(encoding="utf-8-sig"))
    write(CTX/".dockerignore","*\n!core.tgz\n!ims.tgz\n!mongo.tgz\n!gateway.tar\n!smscd\n!assets/\n!assets/**\n!entrypoint.sh\n!Dockerfile")


def build():
    if docker("image","inspect","postgres:18.7-alpine","-f","{{.Id}}",output=True)!=PG:
        raise RuntimeError("PostgreSQL base differs")
    prepare()
    docker("build","--platform","linux/amd64","--pull=false","--network=none","-t",TAG,CTX)
    info=json.loads(docker("image","inspect",TAG,output=True))[0]
    pg=json.loads(docker("image","inspect",PG,output=True))[0]
    if info["Architecture"]!="amd64" or info["Os"]!="linux" or info["RootFS"]["Layers"][:len(pg["RootFS"]["Layers"])]!=pg["RootFS"]["Layers"]:
        raise RuntimeError("unexpected image architecture or parent layers")
    OUT.mkdir(parents=True,exist_ok=True)
    write(OUT/"image-id.txt",info["Id"])


def export():
    expected=(OUT/"image-id.txt").read_text().strip()
    if docker("image","inspect","-f","{{.Id}}",TAG,output=True)!=expected:raise RuntimeError("tag changed")
    target=OUT/"46088-shared-wp5-linux-amd64.tar.gz"
    if target.exists():raise FileExistsError(target)
    # Stream docker save directly into gzip. No duplicate uncompressed image archive.
    with tempfile.NamedTemporaryFile(dir=OUT,delete=False) as tmp:
        name=Path(tmp.name)
    try:
        with subprocess.Popen(["docker","image","save",TAG],stdout=subprocess.PIPE) as proc:
            with name.open("wb") as f,gzip.GzipFile(fileobj=f,mode="wb",compresslevel=5,mtime=0,filename="") as z:
                shutil.copyfileobj(proc.stdout,z,1024*1024)
            if proc.wait():raise RuntimeError("docker save failed")
        os.replace(name,target)
    finally:
        name.unlink(missing_ok=True)
    # Classic Docker stores the config digest as the image ID; containerd can
    # expose the index or the selected platform manifest. Identify this export
    # from its actual config and diff IDs before advertising those alternatives.
    manifests = []
    configs = {}
    with tarfile.open(target, "r|gz") as saved:
        for item in saved:
            if item.name=="manifest.json":
                manifests=json.load(saved.extractfile(item))
            elif item.isfile() and item.size<1024*1024 and item.name.startswith("blobs/sha256/"):
                data=saved.extractfile(item).read()
                if data.startswith(b"{"):
                    doc=json.loads(data)
                    if "rootfs" in doc and "architecture" in doc:
                        configs[item.name]=(hashlib.sha256(data).hexdigest(),doc)
    selected=[entry for entry in manifests if TAG in (entry.get("RepoTags") or [])]
    if len(selected)!=1:raise RuntimeError("expected one tagged runtime in docker save")
    sha,cfg=configs[selected[0]["Config"]]
    local=json.loads(docker("image","inspect",TAG,output=True))[0]
    if (cfg["os"],cfg["architecture"])!=("linux","amd64") or cfg["rootfs"]["diff_ids"]!=local["RootFS"]["Layers"]:
        raise RuntimeError("archive differs from the tested platform")
    platform=docker("image","inspect","--platform","linux/amd64","-f","{{.Id}}",TAG,output=True)
    write(OUT/"image-identities.txt","\n".join(dict.fromkeys([expected,platform,"sha256:"+sha])))
    for f in ("compose.yaml","verify.py","使用说明.txt"):
        shutil.copyfile(HERE/f,OUT/f)
    shutil.copyfile(META,OUT/"component-manifest.json")
    write(OUT/"SHA256SUMS","\n".join(digest(f)+"  "+f.name for f in sorted(OUT.iterdir())
                                      if f.is_file() and f.name!="SHA256SUMS"))


if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("action",choices=["collect","build","export"])
    globals()[p.parse_args().action]()
