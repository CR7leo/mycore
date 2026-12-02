#!/bin/sh
# Collect installed ELF files without relinking them. Keep each source distribution's loader.
set -eu
umask 022
role=$1
workspace=$(mktemp -d /tmp/wp5-elf.XXXXXXXX)
output=$(mktemp /tmp/wp5-"$role".XXXXXXXX.tgz)
trap 'rm -rf -- "$workspace"' EXIT
prefix="$workspace/opt/wp5/$role"
mkdir -p "$prefix/bin" "$prefix/lib" "$prefix/licenses"
deps="$workspace/dependencies"
: > "$deps"
elf() {
    source=$1
    target=$2
    test -f "$source"
    mkdir -p "$(dirname "$prefix/$target")"
    cp -L -- "$source" "$prefix/$target"
    ldd "$source" > "$workspace/ldd"
    if grep -F 'not found' "$workspace/ldd" >&2; then exit 1; fi
    awk '$2=="=>" && substr($3,1,1)=="/" { print $1, $3 }
         substr($1,1,1)=="/" {n=split($1,a,"/"); print a[n],$1}' "$workspace/ldd" >> "$deps"
}
case "$role" in
core)
    build=/work/split-v1/build
    for nf in nrf scp udr udm ausf pcf amf smsf nssf bsf smf upf mme hss pcrf sgwu sgwc sepp; do
        elf "$build/src/$nf/open5gs-${nf}d" "bin/open5gs-${nf}d"
    done
    elf "$build/tests/nas-sms/nas-sms-radio" bin/nas-sms-radio
    elf "$build/tests/nas-sms/smsf-centre-ledger" bin/smsf-centre-ledger
    extensions="$build/subprojects/freeDiameter/extensions"
    find "$extensions" -name '*.fdx' -type f > "$workspace/extensions"
    while read -r ext; do
        elf "$ext" "extensions/${ext#"$extensions"/}"
    done < "$workspace/extensions"
    cp /work/split-v1/src/LICENSE "$prefix/licenses/Open5GS"
    ;;
ims)
    elf /usr/sbin/kamailio bin/kamailio
    for name in pv tm sl uac rtimer db_postgres sqlops app_lua; do
        elf "/usr/lib/x86_64-linux-gnu/kamailio/modules/$name.so" "modules/$name.so"
    done
    # The isolated verifier, PKI generator and ISC peer use the same Python runtime as the accepted fixture.
    elf /usr/bin/python3 bin/python3
    elf /usr/bin/openssl bin/openssl
    stdlib=$(/usr/bin/python3 -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')
    dest="$prefix/lib/$(basename "$stdlib")"
    mkdir -p "$dest"
    tar -C "$stdlib" --exclude='__pycache__' --exclude='test' --exclude='tests' -cf - . | tar -C "$dest" -xf -
    for mod in "$dest"/lib-dynload/*.so; do
        # Exclude optional bindings with uninstalled dependencies in the upstream distro.
        if ! ldd "$mod" | grep -q 'not found'; then
            ldd "$mod" | awk '$2=="=>" && substr($3,1,1)=="/" {print $1,$3}' >> "$deps"
        fi
    done
    cp /etc/ssl/openssl.cnf "$prefix/openssl.cnf"
    ;;
mongo)
    elf /usr/bin/mongod bin/mongod
    elf /usr/bin/mongosh bin/mongosh
    ;;
*) exit 2 ;;
esac

sort -u "$deps" > "$workspace/sorted"
while read -r name path; do
    if test -f "$prefix/lib/$name"; then
        cmp -s "$path" "$prefix/lib/$name" || { echo "conflicting ABI: $name" >&2; exit 1; }
    else
        cp -L "$path" "$prefix/lib/$name"
    fi
done < "$workspace/sorted"
test -s "$prefix/lib/ld-linux-x86-64.so.2"
# Include distro copyright notices for packages owning the deployed executables and libraries.
if command -v dpkg-query >/dev/null; then
    { awk '{print $2}' "$workspace/sorted"; case "$role" in ims) echo /usr/sbin/kamailio; echo /usr/bin/python3.11; echo /usr/bin/openssl; ls /usr/lib/x86_64-linux-gnu/kamailio/modules/*.so;; mongo) echo /usr/bin/mongod;; esac; } |
    while read -r path; do readlink -f "$path"; done | sort -u > "$workspace/paths"
    xargs -r dpkg-query -S < "$workspace/paths" 2>/dev/null | sed -E 's/: .*//;s/:amd64$//' | sort -u |
    while read -r package; do
        doc="/usr/share/doc/$package/copyright"
        if test -f "$doc"; then cp -L "$doc" "$prefix/licenses/$package"; fi
    done
fi
tar -C "$workspace" -czf "$output" opt
printf '%s\n' "$output"
