FROM node:24-bookworm-slim@sha256:3638d9a6fe4030bd716be989438248074489337ba3275657f93595428be4fc03 AS build
WORKDIR /build/station
COPY package.json package-lock.json* ./
COPY packages/station-core/package.json packages/station-core/package.json
COPY packages/plugin-cordinary/package.json packages/plugin-cordinary/package.json
COPY apps/station/package.json apps/station/package.json
RUN npm ci --ignore-scripts
COPY . .
RUN npm run build && \
    npx wrangler deploy --dry-run --outdir /tmp/station-dist -c apps/station/wrangler.jsonc && \
    WORKERD_BIN=$(node -e 'import("workerd").then((m) => process.stdout.write(String(m.default?.default ?? m.default)))') && \
    install -m 0755 "$WORKERD_BIN" /tmp/workerd-bin

FROM node:24-bookworm-slim@sha256:3638d9a6fe4030bd716be989438248074489337ba3275657f93595428be4fc03
WORKDIR /app
RUN groupadd -r station && useradd -r -g station station
COPY --from=build /tmp/workerd-bin /usr/local/bin/workerd
COPY --from=build /tmp/station-dist/worker.js /app/dist/worker.js
COPY scripts/container-entrypoint.sh /app/scripts/container-entrypoint.sh
COPY scripts/container-healthcheck.mjs /app/scripts/container-healthcheck.mjs
RUN chmod 0755 /app/scripts/container-entrypoint.sh && \
    mkdir -p /app/data/state/v3/do && \
    chown -R station:station /app/data
USER station
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD node scripts/container-healthcheck.mjs
ENTRYPOINT ["sh", "scripts/container-entrypoint.sh"]
