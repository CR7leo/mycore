"""Commission the WP5 SMS image on a stopped VM1 cd8729be Compose site."""
import argparse
from contextlib import closing
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile

import yaml
import legacy
import vm1_preflight as pre

KIT = Path(__file__).resolve().parent
STATE = ".wp5-46088"
IMAGE = pre.NEW_TAG
REALM = "ims.mnc088.mcc460.3gppnetwork.org"


def need(ok, message):
    if not ok:
        raise ValueError(message)


def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def queue_id(queue):
    return {p.name: sha(p) for p in (queue, Path(str(queue) + "-wal")) if p.exists()}


def read_site(script, old_smsf, hss):
    def field(name, pattern):
        matches = re.findall(r"^\s*" + name + r"\s*=\s*" + pattern + r"\s*,\s*$", script, re.M)
        need(len(matches) == 1, "无法解析原 site.lua 字段 " + name)
        return matches[0]
    sip = r"sip:[0-9.]+:[0-9]+;transport=tcp"
    uri = field("uri", "'(" + sip + ")'")
    need(hss["hss"]["sms_over_ims"] == uri, "HSS 的 ISC 目标与旧 AS 不一致")
    match = re.findall(r"\['" + re.escape(REALM) + r"'\]\s*=\s*'(" + sip + ")'", script)
    need(len(match) == 1, "无法定位本站 S-CSCF")
    peers = re.findall(r"\['([0-9.]+)'\]\s*=\s*'" + re.escape(REALM) + "'", script)
    need(peers and all(ipaddress.IPv4Address(ip) for ip in peers), "缺少本站 ISC 对端")
    subscribers = {}
    used = set()
    table = re.search(r"\bsubscribers\s*=\s*\{(.*?)^\s*\},?\s*$", script, re.S | re.M)
    need(table, "旧网关缺少号码表")
    for line in table[1].splitlines():
        if not line.strip() or line.lstrip().startswith("--"):
            continue
        m = re.fullmatch(r"\s*\['(\+[1-9][0-9]{0,14})'\]\s*=\s*\{([^{}]+)\},?\s*", line)
        need(m, "原号码表含无法识别的映射")
        number, values = m.groups()
        aliases = [s.strip().strip("'") for s in values.split(",")]
        need(all(re.fullmatch(r"(?:sip:[+\w.-]+@[a-zA-Z0-9.-]+|tel:\+?[0-9]+)", a, re.ASCII) for a in aliases),
             "原号码存在未支持的 SIP/TEL 身份格式")
        if not aliases[0].endswith("@" + REALM):
            continue
        aliases = list(dict.fromkeys(aliases + ["tel:" + number, "tel:" + number[1:]]))
        need(number not in subscribers and not used.intersection(aliases), "本站号码或 SIP/TEL 别名冲突")
        used.update(aliases)
        prefer = "site.nas_sms[site.subscribers['" + number + "'][1]] = true" in script
        subscribers[number] = dict(uri=aliases[0], aliases=aliases, prefer_nas=prefer)
    need(subscribers, "没有 46088 本站签约映射")
    need(hss["db_uri"] == "mongodb://127.0.0.1/open5gs_46088", "请适配现场 MongoDB URI 与授权")
    return dict(uri=uri, scscf=match[0], peers=peers, realm=REALM, subscribers=subscribers,
                sc=field("sc_number", r"'(\+[1-9][0-9]{0,14})'"),
                call_domain=field("call_domain", r"'([a-zA-Z0-9.-]+)'"),
                retry=int(field("retry_seconds", r"(\d+)")), lifetime=int(field("lifetime_seconds", r"(\d+)")),
                smsf={k: old_smsf[k] for k in ("bind", "advertise", "instance_id", "nrf", "udm", "trusted_ingress")},
                mongo="mongodb://127.0.0.1:27017/smsf_46088?serverSelectionTimeoutMS=2000&connectTimeoutMS=2000&socketTimeoutMS=4000&w=majority&journal=true")


def dep(*roles, completed=(), healthy=()):
    return {k: {"condition": "service_healthy" if k in healthy else
                "service_completed_successfully" if k in completed else "service_started"} for k in roles}


def render(model, state, station):
    roles = model["services"]
    def mount(folder, dest, rw=False):
        return dict(type="bind", source=str(state / folder), target=dest, read_only=not rw,
                    bind={"create_host_path":False})
    def service(name, command, mounts, dependencies, uid="10001:10001"):
        s = dict(image=IMAGE, platform="linux/amd64", pull_policy="never", command=command,
                 network_mode="service:namespace", restart="on-failure:5", volumes=mounts,
                 depends_on=dependencies, logging=roles["nrf"]["logging"],
                 labels={"io.open5gs.real.plmn":"46088", "io.open5gs.real.role":name})
        if uid:
            s.update(user=uid, read_only=True, tmpfs=["/tmp", "/run"], cap_drop=["ALL"],
                     security_opt=["no-new-privileges:true"])
        return s
    for name in pre.OLD_CORE - {"smsf"}:
        s = roles[name]
        need(s["command"][0].split("/")[-1] == "open5gs-" + name + "d", "未知旧核心命令 " + name)
        s.update(image=IMAGE, command=[name] + s["command"][1:])
    for name in ("wp5-postgres", "wp5-commission", "smsc", "gwbridge"):
        need(name not in roles, "站点服务名冲突 " + name)
    pg = service("wp5-postgres", ["postgres", "-c", "listen_addresses=127.0.0.1"],
                 [mount("pgdata","/var/lib/postgresql",True), mount("pg","/settings/pg")],
                 dep("net-init", completed=["net-init"]), uid=None)
    pg.update(environment={"PGDATA":"/var/lib/postgresql/vm1","POSTGRES_PASSWORD_FILE":"/settings/pg/password",
                           "POSTGRES_INITDB_ARGS":"--auth-host=scram-sha-256"},
              healthcheck={"test":["CMD","pg_isready","-h","127.0.0.1","-U","postgres"],"interval":"3s","retries":40})
    roles["wp5-postgres"] = pg
    mounts = [mount(name, "/settings/" + name) for name in ("admin","centre","gw")]
    init = service("wp5-commission", ["python3","/tools/vm1_settings.py","commission"],
                   mounts + [mount("tools","/tools"),mount("transition","/transition",True)],
                   dep("wp5-postgres","mongodb", healthy=["wp5-postgres","mongodb"]), uid=None)
    init["restart"] = "no"
    roles["wp5-commission"] = init
    gate = dep("wp5-commission", completed=["wp5-commission"])
    roles["smsc"] = service("smsc", ["smsc","-config","/settings/centre/smsc.json"],
                            [mount("centre","/settings/centre")], gate)
    roles["gwbridge"] = service("gwbridge", ["gwbridge","-config","/settings/gw/bridge.json"],
                                [mount("gw","/settings/gw")], dep("smsc"))
    old = roles["smsf"]
    dns = [v for v in old["volumes"] if v["target"] == "/etc/resolv.conf"]
    need(len(dns) == 1, "原 SMSF DNS 挂载不匹配")
    roles["smsf"] = service("smsf", ["smsf","-c","/settings/nas/smsf.json"], dns + [mount("nas","/settings/nas")],
                            dep("smsc","nrf","udm","mongodb",healthy=["mongodb"]))
    roles["smsf"]["healthcheck"] = old["healthcheck"]
    old = roles["ims-sms"]
    listen = station["uri"][4:].split(";")[0]
    roles["ims-sms"] = service("ims-sms", ["ip-sm-gw","-DD","-E","-f","/etc/kamailio/ims-sms/kamailio.cfg",
                                         "-A","SMS_LISTEN=tcp:" + listen],
                               [mount("gw","/etc/kamailio/ims-sms")], dep("gwbridge","scscf",healthy=["scscf"]))
    roles["ims-sms"].update(container_name=old["container_name"], healthcheck=old["healthcheck"])
    roles["amf"]["depends_on"].update(gate)
    return model


def dc(site, file, *args):
    return ["docker","compose","--project-directory",str(site),"-f",str(file),*args]


def prepare(site, backup):
    state = site / STATE
    path = site / "docker-compose.yaml"
    need(not state.exists(), "已有准备目录，请核对之前的结果或执行 start")
    pre.check(str(site), True)
    model = yaml.safe_load(path.read_text())
    real = json.loads(subprocess.check_output(dc(site,path,"config","--format","json")))["services"]
    for role, target, expected in (("ims-sms","/etc/kamailio/ims-sms","config/ims-sms"),
            ("smsf","/etc/open5gs/smsf.json","config/open5gs/smsf.json"),
            ("hss","/etc/open5gs","config/open5gs"),("ims-sms","/var/lib/ims-sms","data/ims-sms"),
            ("mongodb","/data/db","data/mongodb"),("mariadb","/var/lib/mysql","data/mariadb")):
        actual = pre.bind_path(real,role,target,site)
        need(actual == site / expected, "实际挂载不在预期的冷备目录：" + str(actual))
    station = read_site((site/"config/ims-sms/site.lua").read_text(),
                        json.loads((site/"config/open5gs/smsf.json").read_text()),
                        yaml.safe_load((site/"config/open5gs/hss.yaml").read_text()))
    candidate = render(model, state, station)
    need(backup.is_absolute() and site not in backup.resolve().parents, "冷备文件需设在站点目录外")
    queue = site/"data/ims-sms/queue.sqlite3"
    fingerprint = queue_id(queue)
    # Exclusive output, GNU tar comparison, and no changes to source configuration.
    with backup.open("xb") as f:
        subprocess.run(["tar","-C",str(site),"-cpf","-","."],stdout=f,check=True)
    subprocess.run(["tar","-C",str(site),"--compare","-f",str(backup)],check=True)
    print("COLD_BACKUP_VERIFIED", backup, flush=True)
    with tempfile.TemporaryDirectory(dir=site) as temp:
        work = Path(temp)/"prepared"
        work.mkdir()
        for sub in ("tools","admin","pg","nas","gw","centre","transition","pgdata","input"):
            (work/sub).mkdir()
        # The PostgreSQL entrypoint switches to its database UID after making PGDATA.
        os.chmod(work/"pgdata", 0o711)
        for name in ("vm1_settings.py","legacy.py","handoff.py"):
            shutil.copyfile(KIT/name, work/"tools"/name)
        (work/"input/site.json").write_text(json.dumps(station))
        transition = work/"transition/queue.db"
        legacy.snapshot(queue,transition,"vm1-46088-cd8729be",dict(home="46088",ims="ip-sm-gw-88",nas="smsf-88",
                        sc=station["sc"],nas_db="smsf_46088",numbers={s["uri"]:n for n,s in station["subscribers"].items()}))
        with closing(legacy.connect(transition)) as db:
            counts = legacy.stage(db)
            print("QUEUE", json.dumps(counts), flush=True)
            need(not any(counts[k] for k in ("legacyPending","nasIngress","nasDelivery","nasRegistered","nasReplay")),
                 "旧侧仍有业务或登记，请保留原库，按手册 24.5.6 核账")
            unmapped = db.execute("SELECT DISTINCT sender FROM submission WHERE cseq<>'NAS' AND expires>strftime('%s','now')").fetchall()
            need(all(any(s["uri"] == r[0] for s in station["subscribers"].values()) for r in unmapped),
                 "有效 IMS 重放记录有非本站发送者，请先交接")
        args = ["docker","run","--rm","--network","none"]
        for part in ("admin","pg","nas","gw","centre","tools","input"):
            dest = "/" + part if part in ("tools","input") else "/settings/" + part
            args += ["-v", str(work/part) + ":" + dest + (":ro" if part in ("tools","input") else "")]
        subprocess.run(args + [IMAGE,"python3","/tools/vm1_settings.py","setup"],check=True)
        (work/"candidate.json").write_text(json.dumps(candidate,indent=2,ensure_ascii=False))
        shutil.copy2(path,work/"previous.yaml")
        need(queue_id(queue) == fingerprint, "旧队列在准备期间有变化")
        (work/"checkpoint.json").write_text(json.dumps(dict(queue=fingerprint, original=sha(path),
              candidate=sha(work/"candidate.json"), backup=str(backup))))
        subprocess.run(dc(site,work/"candidate.json","config","--quiet"),check=True)
        work.rename(state)
    print("PREPARED", len(station["subscribers"]), "个 46088 本站号码", flush=True)


def start(site):
    state = site/STATE
    path = site/"docker-compose.yaml"
    saved = json.loads((state/"checkpoint.json").read_text())
    need(sha(state/"candidate.json") == saved["candidate"], "候选配置已变化")
    for module in ("ipvlan","tun","sctp"):
        subprocess.run(["modprobe",module],check=True)
    if sha(path) == saved["original"]:
        pre.check(str(site),True)
        need(queue_id(site/"data/ims-sms/queue.sqlite3") == saved["queue"], "原队列有变化，需重新交接")
        temp = state/"activate.tmp"
        shutil.copy2(state/"candidate.json", temp)
        os.chmod(temp, path.stat().st_mode & 0o777)
        os.chown(temp, path.stat().st_uid, path.stat().st_gid)
        os.replace(temp, path)
    need(sha(path) == saved["candidate"], "现场 Compose 已被另行修改")
    subprocess.run(dc(site,path,"up","-d","--pull","never","--wait","--wait-timeout","420"),check=True)
    names = sorted(pre.OLD_CORE | {"smsc","gwbridge","ims-sms","wp5-postgres"})
    ids = subprocess.check_output(dc(site,path,"ps","-q",*names),text=True).split()
    need(len(ids)==len(names), "候选运行角色数量不符")
    for row in json.loads(subprocess.check_output(["docker","inspect",*ids])):
        need(row["Image"] in pre.NEW_IDS and row["State"]["Running"], "候选角色镜像或进程状态不符")
    print("WP5_SITE_UP", len(ids), "个运行角色共用交付镜像")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=["prepare","start"])
    parser.add_argument("--site",type=Path,required=True)
    parser.add_argument("--backup",type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        site = args.site.resolve(strict=True)
        need(os.geteuid()==0, "请使用 sudo")
        fd = os.open(site,os.O_RDONLY)
        fcntl.flock(fd,fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args.action == "prepare":
            need(args.backup is not None, "prepare 需要 --backup 新文件路径")
            prepare(site,args.backup)
        else:
            start(site)
    except (ValueError, KeyError, OSError, sqlite3.Error, subprocess.CalledProcessError) as error:
        sys.exit("部署停止：" + str(error))
