FROM ubuntu:24.04

ARG APKTOOL_VERSION=2.9.3
ARG JADX_VERSION=1.5.0

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        bash \
        ca-certificates \
        curl \
        openjdk-17-jre-headless \
        python3 \
        ripgrep \
        unzip \
    && rm -rf /var/lib/apt/lists/*

RUN curl -fsSL \
        -o /usr/local/bin/apktool.jar \
        "https://bitbucket.org/iBotPeaches/apktool/downloads/apktool_${APKTOOL_VERSION}.jar" \
    && printf '%s\n' '#!/usr/bin/env bash' \
        'exec java -jar /usr/local/bin/apktool.jar "$@"' \
        > /usr/local/bin/apktool \
    && chmod +x /usr/local/bin/apktool

RUN curl -fsSL \
        -o /tmp/jadx.zip \
        "https://github.com/skylot/jadx/releases/download/v${JADX_VERSION}/jadx-${JADX_VERSION}.zip" \
    && mkdir -p /opt/jadx \
    && unzip -q /tmp/jadx.zip -d /opt/jadx \
    && ln -s /opt/jadx/bin/jadx /usr/local/bin/jadx \
    && rm /tmp/jadx.zip

RUN useradd --system --create-home --uid 10001 analyst \
    && mkdir -p /opt/droidtriage /workspace \
    && chown -R analyst:analyst /opt/droidtriage /workspace \
    && chmod 1777 /workspace

WORKDIR /opt/droidtriage

COPY --chown=analyst:analyst rules/ ./rules/
COPY --chown=analyst:analyst container/ ./container/

RUN chmod +x ./container/*.sh

USER analyst

ENTRYPOINT ["/opt/droidtriage/container/entrypoint.sh"]
