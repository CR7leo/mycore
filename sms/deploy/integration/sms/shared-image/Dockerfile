FROM postgres:18.7-alpine
LABEL org.opencontainers.image.title="Open5GS 46088 shared SMS validation runtime" \
      io.open5gs.plmn="46088" io.open5gs.sms.contract="v1.0.0" io.open5gs.n26="false"
ADD core.tgz ims.tgz mongo.tgz /
ADD gateway.tar /
COPY smscd /usr/local/bin/smscd
COPY assets/ /opt/wp5/validation/
COPY entrypoint.sh /usr/local/bin/wp5
RUN chmod 755 /usr/local/bin/wp5 /usr/local/bin/smscd /usr/local/bin/gwbridge && \
    addgroup -g 10002 wp5mongo && adduser -D -H -u 10002 -G wp5mongo wp5mongo && \
    mkdir -p /usr/sbin /opt/wp5/commands && \
    ln -s /usr/local/bin/wp5 /usr/sbin/kamailio && \
    ln -s /usr/local/bin/wp5 /opt/wp5/commands/openssl && \
    ln -s /usr/local/bin/wp5 /opt/wp5/commands/python3 && \
    cd / && sha256sum -c /opt/wp5/validation/verified.sha256
ENV PATH="/opt/wp5/commands:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
WORKDIR /
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/wp5"]
CMD ["help"]
