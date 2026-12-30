# UltraProbe image: CLI built from source, plus the optional supply scanners
# at the versions recorded in src/supply/versions.ts.
# Scan-time runs need no network. This file does not publish the image.
#
# Base: node:22-trixie-slim (index digest, checked 2026-12-30).
# Trixie ships Python 3.13, which SkillSpector 2.14.0 supports with wheels.

FROM node:22-trixie-slim@sha256:45721e27b64d8e502e2f73c1662ecc4ec1e21da6c750402cbff7b508b4e42298 AS build
WORKDIR /src
COPY package.json package-lock.json tsconfig.json ./
COPY scripts ./scripts
COPY src ./src
COPY bin ./bin
RUN npm ci && npm run build

FROM node:22-trixie-slim@sha256:45721e27b64d8e502e2f73c1662ecc4ec1e21da6c750402cbff7b508b4e42298
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-venv \
 && rm -rf /var/lib/apt/lists/* \
 && python3 -m venv /opt/scanners \
 && /opt/scanners/bin/pip install --no-cache-dir \
      skillspector==2.14.0 \
      cisco-ai-mcp-scanner==4.8.9 \
 && npm install -g agent-threat-rules@4.4.0 \
 && npm cache clean --force \
 && useradd --system --uid 10001 --home-dir /home/ultraprobe --create-home --shell /usr/sbin/nologin ultraprobe \
 && mkdir -p /opt/ultraprobe /scan \
 && chown -R ultraprobe:ultraprobe /home/ultraprobe /scan

COPY --from=build /src/package.json /opt/ultraprobe/package.json
COPY --from=build /src/dist /opt/ultraprobe/dist
COPY --from=build /src/bin /opt/ultraprobe/bin
RUN ln -s /opt/ultraprobe/bin/ultraprobe.mjs /usr/local/bin/ultraprobe \
 && chmod 755 /opt/ultraprobe/bin/ultraprobe.mjs

ENV PATH="/opt/scanners/bin:${PATH}" \
    HOME=/home/ultraprobe \
    PYTHONDONTWRITEBYTECODE=1 \
    NODE_ENV=production

USER ultraprobe
WORKDIR /scan
ENTRYPOINT ["ultraprobe"]
CMD ["help"]
