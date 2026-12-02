#!/bin/sh
set -eu
[ "$#" -eq 1 ] || exit 2
case "$1" in ''|*[!0-9.]*) exit 2 ;; esac
# GW_DB is supplied via a protected Kamailio preprocessor file.
exec /usr/sbin/kamailio -DD -E -f /etc/kamailio/ims-sms/kamailio.cfg -A "SMS_LISTEN=tcp:$1:7060"
