"""Run and stop only the test processes belonging to one evidence directory (Linux)."""
import os
from pathlib import Path
import signal
import subprocess
import sys
import time


def identity(pid):
    try:
        fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
        return fields[19] if fields[0] != "Z" else None
    except FileNotFoundError:
        return None


def main():
    root, action, role, *cmd = sys.argv[1:]
    root = Path(root)
    marker = root / (role + ".pid")
    if action == "run":
        with (root / (role + ".log")).open("ab") as log:
            p = subprocess.Popen(cmd, cwd=root, stdout=log, stderr=log, start_new_session=True)
            marker.write_text(f"{p.pid} {identity(p.pid)}")
            code = p.wait()
        (root / (role + ".exit")).write_text(str(code))
        return
    pid, start = marker.read_text().split()
    pid = int(pid)
    if identity(pid) != start:
        return
    os.killpg(pid, signal.SIGKILL if action == "kill" else signal.SIGTERM)
    until = time.monotonic() + 5
    while identity(pid) == start and time.monotonic() < until:
        time.sleep(.05)
    if identity(pid) == start:
        os.killpg(pid, signal.SIGKILL)


if __name__ == "__main__":
    main()
