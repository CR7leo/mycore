#!/bin/sh
set -eu
case "${0##*/}" in
wp5) role=${1:-help}; if [ "$#" -gt 0 ]; then shift; fi;;
*) role=${0##*/};;
esac
run_elf() {
    tree=/opt/wp5/$1; shift
    exe=$1; shift
    exec "$tree/lib/ld-linux-x86-64.so.2" --library-path "$tree/lib" "$tree/bin/$exe" "$@"
}
case "$role" in
nrf|scp|udr|udm|ausf|pcf|amf|smsf|nssf|bsf|smf|upf|mme|hss|pcrf|sgwu|sgwc|sepp)
    run_elf core "open5gs-${role}d" "$@";;
open5gs-*d) run_elf core "$role" "$@";;
radio)
    if [ -r /settings/core/test-db ]; then
        NAS_SMS_TEST_DATABASE=$(cat /settings/core/test-db)
        NAS_SMS_MATRIX_GATE=/checks/$(cat /checks/round)/mixed-go
        export NAS_SMS_TEST_DATABASE NAS_SMS_MATRIX_GATE
    fi
    run_elf core nas-sms-radio "$@";;
nas-ledger)
    SMSF_TEST_MONGODB_URI=$(cat /settings/core/smsf-uri); export SMSF_TEST_MONGODB_URI
    run_elf core smsf-centre-ledger "$@";;
smsc|smscd)
    if [ -z "${SMSC_DATABASE_URL:-}" ] && [ -r /settings/centre/db-uri ]; then
        SMSC_DATABASE_URL=$(cat /settings/centre/db-uri); export SMSC_DATABASE_URL
    fi
    exec /usr/local/bin/smscd "$@";;
gwbridge)
    if [ -z "${GW_DATABASE_URL:-}" ] && [ -r /settings/gw/db-uri ]; then
        GW_DATABASE_URL=$(cat /settings/gw/db-uri); export GW_DATABASE_URL
    fi
    exec /usr/local/bin/gwbridge "$@";;
ip-sm-gw|kamailio) run_elf ims kamailio -L /opt/wp5/ims/modules "$@";;
postgres) exec /usr/local/bin/docker-entrypoint.sh postgres "$@";;
mongosh) run_elf mongo mongosh "$@";;
mongodb|mongod)
    if [ "$(id -u)" = 0 ]; then
        mkdir -p /data/db
        chown wp5mongo:wp5mongo /data/db
        exec gosu wp5mongo /usr/local/bin/wp5 mongod "$@"
    fi
    run_elf mongo mongod "$@";;
openssl) export OPENSSL_CONF=/opt/wp5/ims/openssl.cnf; run_elf ims openssl "$@";;
python3) export PYTHONHOME=/opt/wp5/ims PYTHONDONTWRITEBYTECODE=1; run_elf ims python3 "$@";;
namespace) exec sleep infinity;;
init|db-init|isc) exec /opt/wp5/commands/python3 /opt/wp5/validation/bootstrap.py "$role" "$@";;
help) printf '%s\n' '46088 linux/amd64 shared image; choose one role per container:' \
    'nrf scp udr udm ausf pcf amf smsf nssf bsf smf upf mme hss pcrf sgwu sgwc sepp' \
    'smsc gwbridge ip-sm-gw mongodb mongosh postgres namespace init db-init radio isc nas-ledger';;
*) echo "unknown role: $role" >&2; exit 2;;
esac
