"""Read-only inventory for the VM1/46088 cd8729be to WP5 maintenance window."""

import argparse
import json
from pathlib import Path
import subprocess
import sys


UNIT = "ims-sms-46088.service"
OLD_CORE = {"nrf", "scp", "udr", "udm", "ausf", "pcf", "amf", "smsf"}
OLD_IDS = {
    "sha256:250f8f9e1586e3c78d0bbba67d1736142551cae3f2d801031bd314cc570fec34",
    "sha256:f7769271ca0cdcd6a056cbb9579823d881a90c2732201a7196db01122c744a35",
    "sha256:61b8f72b7d6c02685cbe029ad9c3301bf0b29b64aaa7375636e81a997dc0b7ef",
}
NEW_TAG = "open5gs-sms/46088-shared:wp5-20261202"
NEW_IDS = {
    "sha256:9d57ced98eebcae843c956dcf6fe2027810812391192446dd1e05aae384a7b7f",
    "sha256:4cbf0b81291b0dc5f534910c3c11005256428a9ef4cb9b45d1443fad75b9e3f5",
    "sha256:7a6346b1511f976245834142a0fb6fc77d11887d5777ccf6738cf683cd002310",
}


def output(*args):
    return subprocess.check_output(args, text=True).strip()


def check_image(tag, expected):
    platform, image_id = output("docker", "image", "inspect", "--format",
                                "{{.Os}}/{{.Architecture}} {{.Id}}", tag).split()
    if platform != "linux/amd64" or image_id not in expected:
        raise ValueError("本机镜像身份不符：" + tag)


def bind_path(services, role, target, site):
    mounts = [m for m in services[role].get("volumes", []) if m["target"] == target]
    if len(mounts) != 1 or mounts[0]["type"] != "bind":
        raise ValueError("需核对实际数据挂载：" + role + " " + target)
    return (site / mounts[0]["source"]).resolve(strict=True)


def check_stopped(site, command, rows):
    services = json.loads(output(*command, "config", "--format", "json"))["services"]
    if any(row["State"]["Status"] not in {"exited", "created", "dead"} for row in rows):
        raise ValueError("原 Compose 项目仍有活动容器，请核对实际停站范围")
    active = output("docker", "ps", "--filter", "label=io.open5gs.real.plmn=46088",
                    "--format", "{{.Names}}")
    if active:
        raise ValueError("发现仍活动的 46088 站点容器：" + ", ".join(active.splitlines()))
    print("已保留的原项目容器数", len(rows))
    if "smsf" not in services:
        raise ValueError("原配置没有 SMSF；AMF 镜像为 " + services["amf"]["image"]
                         + "。请按实际版本生成现场配置")
    for role in sorted(OLD_CORE | {"ims-sms", "namespace", "scscf", "mongodb", "mariadb"}):
        service = services[role]
        if str(service.get("labels", {}).get("io.open5gs.real.plmn")) != "46088":
            raise ValueError("配置的 PLMN 标签不符：" + role)
        if role != "namespace" and service.get("network_mode") != "service:namespace":
            raise ValueError("配置的网络命名空间不符：" + role)
    old_images = {services[role]["image"] for role in OLD_CORE}
    for tag in sorted(old_images):
        check_image(tag, OLD_IDS)
        print("原配置引用的核心镜像", tag)
    for row in rows:
        labels = row["Config"]["Labels"]
        name = labels.get("com.docker.compose.service")
        if Path(labels["com.docker.compose.project.working_dir"]).resolve() != site:
            raise ValueError("遗留容器属于其他目录：" + str(name))
        if name in OLD_CORE and row["Image"] not in OLD_IDS:
            raise ValueError("遗留容器与 cd8729be 基线不符：" + name)
    queue = bind_path(services, "ims-sms", "/var/lib/ims-sms", site) / "queue.sqlite3"
    other = bind_path(services, "smsf", "/var/lib/ims-sms", site) / "queue.sqlite3"
    if not queue.is_file() or not queue.samefile(other):
        raise ValueError("无法确认旧站的共享 SQLite 文件")
    with queue.open("rb") as stream:
        if stream.read(16) != b"SQLite format 3\x00":
            raise ValueError("旧队列的文件头不符")
    print("旧队列", queue)
    for role, target, marker in (("mongodb", "/data/db", "WiredTiger"),
                                 ("mariadb", "/var/lib/mysql", "ibdata1")):
        directory = bind_path(services, role, target, site)
        if not (directory / marker).is_file():
            raise ValueError("缺少数据库数据文件：" + str(directory / marker))
        print(role, directory)
    check_image(NEW_TAG, NEW_IDS)
    print("STOPPED_CONFIG_MATCH：已核对停站配置、数据路径和本机镜像。")
    print("仍需验证备份及队列归属；已移除容器的历史运行身份无法从目录证明。")


def check(directory=None, stopped=False):
    if directory is None:
        directory = output("systemctl", "show", UNIT, "-p", "WorkingDirectory", "--value")
    if not directory or not Path(directory).is_absolute():
        raise ValueError("无法从 systemd 定位 VM1 的正式站点")
    site = Path(directory).resolve(strict=True)
    compose = site / "docker-compose.yaml"
    if not compose.is_file():
        raise ValueError("正式站点缺少 docker-compose.yaml")
    print("站点", site, flush=True)
    command = ["docker", "compose", "--project-directory", str(site), "-f", str(compose)]
    ids = output(*command, "ps", "--all", "--quiet").split()
    rows = json.loads(output("docker", "inspect", *ids)) if ids else []
    if stopped:
        check_stopped(site, command, rows)
        return
    if not ids:
        raise ValueError("Compose 项目没有容器")
    required = OLD_CORE | {"namespace", "mongodb", "ims-sms", "scscf"}
    roles = {}
    for row in rows:
        labels = row["Config"]["Labels"]
        name = labels.get("com.docker.compose.service")
        if name not in required:
            continue
        if name in roles:
            raise ValueError("同一角色存在多个容器：" + name)
        roles[name] = row
        print(name, row["State"]["Status"], row["Config"]["Image"], row["Image"])
        if (labels.get("io.open5gs.real.plmn") != "46088"
                or Path(labels.get("com.docker.compose.project.working_dir", "")).resolve() != site):
            raise ValueError("容器归属与 VM1 站点不符：" + name)
    missing = required.difference(roles)
    if missing:
        raise ValueError("缺少上一版角色：" + ", ".join(sorted(missing)))
    namespace = roles["namespace"]
    peers = {"container:" + namespace["Id"], "container:" + namespace["Name"].lstrip("/")}
    for name, row in roles.items():
        state = row["State"]
        if not state["Running"] or state.get("Health", {}).get("Status", "healthy") != "healthy":
            raise ValueError("角色尚未就绪：" + name)
        if name in OLD_CORE and row["Image"] not in OLD_IDS:
            raise ValueError("运行中的核心镜像与 cd8729be 基线不符：" + name)
        if name != "namespace" and row["HostConfig"]["NetworkMode"] not in peers:
            raise ValueError("角色未加入同一站点网络命名空间：" + name)
    queues = []
    for name in ("smsf", "ims-sms"):
        mounts = [m["Source"] for m in roles[name]["Mounts"]
                  if m["Destination"] == "/var/lib/ims-sms"]
        if len(mounts) != 1:
            raise ValueError("无法定位旧短信队列挂载：" + name)
        queues.append(Path(mounts[0]) / "queue.sqlite3")
    if not queues[0].is_file() or not queues[0].samefile(queues[1]):
        raise ValueError("旧 SMSF 和 IMS 网关的队列文件不一致")
    print("旧队列", queues[0])
    check_image(NEW_TAG, NEW_IDS)
    print("BASELINE_MATCH：旧版运行身份、共享队列路径和候选镜像已匹配。")
    print("进入停站前仍需核对站点配置、旧队列业务状态和回退副本。")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--site", help="原 Compose 站点目录的绝对路径")
    parser.add_argument("--stopped", action="store_true", help="从已停站点的 Compose 及持久化目录核对")
    args = parser.parse_args()
    try:
        check(args.site, args.stopped)
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        sys.exit("停止切换准备：" + str(error))
