# syntax=docker/dockerfile:1
#
# The opw command-line tool as a service: the SCIM bridge (docs/scim.md) and opw connect (docs/connect.md).
# Build from the repository root:  docker build -f docker/cli.Dockerfile -t openpassword-cli .

ARG NODE_VERSION=24

FROM node:${NODE_VERSION}-alpine AS build
WORKDIR /src
COPY package.json package-lock.json ./
COPY apps/cli/package.json apps/cli/
COPY packages/core/package.json packages/core/
COPY packages/sdk/package.json packages/sdk/
RUN --mount=type=cache,target=/root/.npm \
    npm ci --workspace @openpassword/cli --include-workspace-root --no-audit --no-fund
COPY apps/cli apps/cli
COPY packages packages
RUN node apps/cli/build.mjs

FROM node:${NODE_VERSION}-alpine AS runtime
ENV NODE_ENV=production \
    OPENPASSWORD_CONFIG_DIR=/config
COPY --from=build /src/apps/cli/dist/opw.mjs /usr/local/lib/opw/opw.mjs
# connect keeps its access token hashes here
RUN mkdir -p /config && chown node:node /config && chmod 700 /config
USER node
ENTRYPOINT ["node", "/usr/local/lib/opw/opw.mjs"]
