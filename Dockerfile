FROM node:24-bookworm-slim@sha256:3638d9a6fe4030bd716be989438248074489337ba3275657f93595428be4fc03 AS build
WORKDIR /build/station
COPY --from=pactium . /build/pactium
COPY package.json package-lock.json* ./
COPY packages/station-core/package.json packages/station-core/package.json
COPY packages/plugin-cordinary/package.json packages/plugin-cordinary/package.json
COPY apps/station/package.json apps/station/package.json
RUN node -e ' \
      const fs = require("node:fs"); \
      for (const file of ["package.json", "packages/station-core/package.json", "packages/plugin-cordinary/package.json", "apps/station/package.json"]) { \
        if (!fs.existsSync(file)) continue; \
        const pkg = JSON.parse(fs.readFileSync(file, "utf8")); \
        if (pkg.dependencies && typeof pkg.dependencies.pactium === "string" && pkg.dependencies.pactium.startsWith("file:")) { \
          pkg.dependencies.pactium = "file:/build/pactium"; \
          fs.writeFileSync(file, JSON.stringify(pkg, null, 2) + "\n"); \
        } \
      }' && \
    npm install --no-audit --no-fund --ignore-scripts
COPY . .
RUN if [ -L node_modules/pactium ]; then \
      npm ci --prefix /build/pactium --omit=dev --ignore-scripts && \
      rm node_modules/pactium && \
      mkdir -p node_modules/pactium && \
      cp -r /build/pactium/package.json \
            /build/pactium/dist \
            /build/pactium/node_modules \
            node_modules/pactium/; \
    fi
RUN npx wrangler deploy --dry-run --outdir /tmp/station-dist -c apps/station/wrangler.jsonc && \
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
