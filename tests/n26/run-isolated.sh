#!/bin/sh
# Run only inside an isolated Linux network namespace with a local test MongoDB.
set -eu
build=${1:?Usage: sh tests/n26/run-isolated.sh /absolute/build-directory [n26|n26-hr|n26-mod-reject|n26-business|n26-context-loss]}
suite=${2:-n26}
case "$suite" in n26|n26-hr|n26-mod-reject|n26-business|n26-context-loss) ;; *) echo 'Unknown N26 test suite' >&2; exit 1 ;; esac
test "$(id -u)" = 0 || { echo 'NET_ADMIN/root required' >&2; exit 1; }
test -c /dev/net/tun
for link in /sys/class/net/*; do
    case ${link##*/} in lo|ogstun|vstun) ;; *)
        echo 'Refusing: use an isolated network namespace with only test interfaces' >&2
        exit 1 ;;
    esac
done
test -x "$build/tests/n26/n26-idle"
ip link set lo up
if ! ip link show ogstun >/dev/null 2>&1; then
    ip tuntap add dev ogstun mode tun
fi
ip addr replace 10.45.0.1/16 dev ogstun
ip link set ogstun up
# n26.yaml uses only loopback endpoints and database open5gs_n26_test.
meson test -C "$build" --suite "$suite" --no-rebuild --print-errorlogs
