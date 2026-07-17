# Build Open5GS from the local checkout.  Invoke from this directory:
#   docker build -f Dockerfile.local -t open5gs:local .
#
# The Prometheus subproject must already exist locally.  Populate it once with:
#   meson subprojects download prometheus-client-c

ARG UBUNTU_VERSION=22.04

FROM ubuntu:${UBUNTU_VERSION} AS builder

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        bison \
        build-essential \
        ca-certificates \
        cmake \
        flex \
        iproute2 \
        libbson-dev \
        libcurl4-gnutls-dev \
        libgcrypt-dev \
        libgnutls28-dev \
        libmicrohttpd-dev \
        libmongoc-dev \
        libnghttp2-dev \
        libssl-dev \
        libsctp-dev \
        libtalloc-dev \
        libtins-dev \
        libyaml-dev \
        meson \
        netbase \
        ninja-build \
        pkg-config \
        python3-pip \
        python3-setuptools \
        python3-wheel && \
    if apt-cache show libidn-dev > /dev/null 2>&1; then \
        apt-get install -y --no-install-recommends libidn-dev; \
    else \
        apt-get install -y --no-install-recommends libidn11-dev; \
    fi && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /src/open5gs

# Uses the local build context; no Open5GS source clone is performed here.
COPY . .

# Do not let Meson attempt a network download for its wrap dependency.
RUN test -f subprojects/prometheus-client-c/CMakeLists.txt && \
    meson setup build \
        --prefix=/usr \
        --sysconfdir=/etc \
        --localstatedir=/var \
        --wrap-mode=nodownload && \
    ninja -C build && \
    DESTDIR=/pkg ninja -C build install

FROM ubuntu:${UBUNTU_VERSION} AS runtime

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        ca-certificates \
        iproute2 \
        libbson-1.0-0 \
        libcurl3-gnutls \
        libgcrypt20 \
        libgnutls30 \
        libmicrohttpd12 \
        libmongoc-1.0-0 \
        libnghttp2-14 \
        libssl3 \
        libsctp1 \
        libtalloc2 \
        libtins4.0 \
        libyaml-0-2 \
        netbase && \
    if apt-cache show libidn12 > /dev/null 2>&1; then \
        apt-get install -y --no-install-recommends libidn12; \
    fi && \
    rm -rf /var/lib/apt/lists/*

COPY --from=builder /pkg/ /

RUN mkdir -p /var/log/open5gs /var/lib/open5gs /run/open5gs

WORKDIR /
