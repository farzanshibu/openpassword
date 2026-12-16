# syntax=docker/dockerfile:1
#
# OpenPassword production image: the Next.js web app (standalone output) plus the backup/restore
# scripts. Build from the repository root:  docker build -t openpassword .
# node:sqlite (built into Node ≥ 22.13, no native modules) stores everything in /data — or, with
# DATABASE_URL=postgres://…, the database is PostgreSQL (the pure-JS `pg` driver; compose.ha.yml).

ARG NODE_VERSION=24

# ─── build ───────────────────────────────────────────────────────────────────
FROM node:${NODE_VERSION}-alpine AS build
WORKDIR /src
ENV NEXT_TELEMETRY_DISABLED=1

# Install dependencies first so this layer is cached until a package.json or the lockfile changes.
COPY package.json package-lock.json ./
COPY apps/web/package.json apps/web/
COPY apps/extension/package.json apps/extension/
COPY packages/core/package.json packages/core/
RUN --mount=type=cache,target=/root/.npm \
    npm ci --workspace @openpassword/web --include-workspace-root --no-audit --no-fund

COPY . .
# Route modules open the database while `next build` collects page data: give the build a throwaway
# data dir (nothing from it reaches the runtime image). NEXT_OUTPUT selects the standalone server.
ENV OPENPASSWORD_DATA_DIR=/tmp/build-data \
    NEXT_OUTPUT=standalone
RUN npm run build -w @openpassword/web \
 # Versions the backup scripts record in (and check against) backups.
 && node scripts/backup.mjs build-info > scripts/build-info.json \
 && cat scripts/build-info.json

# ─── runtime ─────────────────────────────────────────────────────────────────
FROM node:${NODE_VERSION}-alpine AS runtime
WORKDIR /app
ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    HOSTNAME=0.0.0.0 \
    PORT=3000 \
    OPENPASSWORD_DATA_DIR=/data \
    BACKUP_DIR=/backups

# Application code stays owned by root (read-only for the app); only .next and /data are writable.
COPY --from=build /src/apps/web/.next/standalone ./
COPY --from=build /src/apps/web/.next/static ./apps/web/.next/static
COPY --from=build /src/apps/web/public ./apps/web/public
COPY --from=build /src/scripts ./scripts
COPY docker/entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN mkdir -p /data /backups \
 && chown -R node:node /data /backups ./apps/web/.next \
 && chmod 700 /data

USER node
EXPOSE 3000
ENTRYPOINT ["docker-entrypoint.sh"]
CMD ["node", "apps/web/server.js"]
