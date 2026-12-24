#!/usr/bin/env bash
# The CI pipeline, runnable locally. .github/workflows/ci.yml calls the same steps, so a green local run
# means a green CI run (apart from the GitHub-only bits: caching and artifact uploads).
#
#   scripts/ci.sh [steps…]        default: checks e2e docker extension
#
# Steps:
#   install     npm ci (CI only by default: it replaces node_modules)
#   checks      typecheck, lint, unit tests of every workspace
#   build       standalone server → $CI_WORK_DIR/server
#   e2e         build, then on a fresh data dir: API end-to-end test, two server processes on one database,
#               migration tests, small load test, the other end-to-end suites
#   docker      docker build of the production image (+ health check of a throwaway container)
#   extension   Chrome and Firefox builds → apps/extension/dist, dist-firefox
#
# Environment:
#   CI_WORK_DIR   where the server build, data dirs and logs go (default: a new temp dir)
#   CI_PORT       port for the test server (default 3470; a second server process uses CI_PORT+1)
#   CI_MIGRATION_PORT  first of the two ports the migration tests use (default CI_PORT+10)
#   CI_DATABASE_URL    run the test servers on PostgreSQL instead of SQLite: a postgres:// URL (server and a database to
#                 connect to) where the CI may create and drop databases named opw_ci_*; each server gets a fresh one.
#                 The migration tests (SQLite upgrades) run on SQLite either way.
#   CI_IMAGE      tag for the docker step (default openpassword:ci)
#   CI_DOCKER_PREBUILT=1  the docker step only runs the image (CI builds it with buildx and its cache)
#   CI_FIXTURE    optional data dir written by a real v2 server, for the migration tests
set -euo pipefail
cd "$(dirname "$0")/.."

WORK=${CI_WORK_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/opw-ci.XXXXXX")}
mkdir -p "$WORK"
WORK=$(cd "$WORK" && pwd)
PORT=${CI_PORT:-3470}
MIGRATION_PORT=${CI_MIGRATION_PORT:-$((PORT + 10))}
IMAGE=${CI_IMAGE:-openpassword:ci}
export ELECTRON_SKIP_BINARY_DOWNLOAD=1 NEXT_TELEMETRY_DISABLED=1 CI_WORK_DIR=$WORK

step() { printf '\n\033[1;34m▶ %s\033[0m\n' "$*"; }
ok() { printf '\033[1;32m✓ %s\033[0m\n' "$*"; }
SERVER_PID=
SERVER2_PID=
cleanup() {
  local p
  for p in "$SERVER_PID" "$SERVER2_PID"; do
    if [ -n "$p" ] && kill -0 "$p" 2>/dev/null; then kill "$p"; wait "$p" 2>/dev/null || true; fi
  done
}
trap cleanup EXIT

db_kind() { if [ -n "$1" ]; then echo PostgreSQL; else echo SQLite; fi; }

# The database for a test server: empty (SQLite in its data dir), or the URL of a fresh PostgreSQL database.
fresh_database() {
  if [ -n "${CI_DATABASE_URL:-}" ]; then
    node scripts/lib/pg-test-db.mjs "$CI_DATABASE_URL" "opw_ci_$(printf '%s' "$1" | tr -c 'a-z0-9\n' '_')"
  fi
}

node -e 'const [a,b]=process.versions.node.split(".").map(Number); if (a<22||(a===22&&b<13)) { console.error("Node.js 22.13 or newer is required (node:sqlite)"); process.exit(1) }'

do_install() {
  step "npm ci"
  npm ci --no-audit --no-fund
}

do_checks() {
  step "no signing keys in the repository"
  if git ls-files 2>/dev/null | grep -iE '\.(jks|keystore|p12|pfx|p8|key|mobileprovision|provisionprofile)$'; then
    echo "signing material must never be committed (docs/CODE_SIGNING.md)" >&2; return 1
  fi
  step "typecheck (all workspaces)"
  npm run typecheck
  step "lint"
  npm run lint
  step "translations are complete"
  node scripts/i18n-check.mjs apps/extension/src apps/extension/src/locales
  node scripts/i18n-check.mjs apps/desktop/src apps/desktop/src/locales
  step "unit tests (all workspaces)"
  npm test
  step "translations are complete"
  node scripts/i18n-check.mjs packages/core/src packages/core/src/i18n/locales
  node scripts/i18n-check.mjs apps/web/src apps/web/src/locales
  step "CI integrations: types, unit tests, committed GitHub Action dist"
  npx tsc --noEmit -p integrations/github-action
  node --experimental-strip-types --no-warnings --test integrations/github-action/test/*.test.ts integrations/jenkins/test/*.test.ts
  node integrations/github-action/build.mjs --check
  node --experimental-strip-types --no-warnings --test integrations/vscode/test/unit.test.ts
  if python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' 2>/dev/null; then
    step "Python client unit tests"
    (cd integrations/python && PYTHONPATH=src PYTHONPYCACHEPREFIX="$WORK/pycache" python3 -m unittest discover -s tests)
  else
    echo "skipped: the Python client tests need Python 3.10+"
  fi
  if command -v go >/dev/null; then
    step "Go client, Terraform provider and Kubernetes operator"
    local m
    for m in go terraform-provider kubernetes; do
      (cd "integrations/$m" && test -z "$(gofmt -l .)" && go vet ./... && go test ./...)
    done
    if command -v helm >/dev/null; then helm lint integrations/kubernetes/chart/openpassword --set connect.serviceAccount.existingSecret=x; fi
  else
    echo "skipped: Go isn't installed"
  fi
  ok checks
}

do_build() {
  step "build the standalone server → $WORK/server"
  rm -rf "$WORK/build-data" "$WORK/server"
  mkdir -p "$WORK/build-data"
  # Route modules open the database while `next build` collects page data: give it a throwaway data dir.
  (cd apps/web && NEXT_OUTPUT=standalone OPENPASSWORD_DATA_DIR="$WORK/build-data" npx next build)
  mkdir -p "$WORK/server"
  cp -R apps/web/.next/standalone/. "$WORK/server/"
  # Merge (the standalone output may already contain some traced public files).
  mkdir -p "$WORK/server/apps/web/.next/static" "$WORK/server/apps/web/public"
  cp -R apps/web/.next/static/. "$WORK/server/apps/web/.next/static/"
  cp -R apps/web/public/. "$WORK/server/apps/web/public/"
  BUILT=1
  ok "server in $WORK/server"
}

# wait_healthy <log> [port] [pid]
wait_healthy() {
  local port=${2:-$PORT} pid=${3:-$SERVER_PID}
  for _ in $(seq 1 150); do
    if curl -fsS "http://127.0.0.1:$port/api/health" >/dev/null 2>&1; then return 0; fi
    if ! kill -0 "$pid" 2>/dev/null; then echo "server exited:"; cat "$1"; return 1; fi
    sleep 0.2
  done
  echo "server didn't become healthy:"; cat "$1"; return 1
}

do_e2e() {
  [ -n "${BUILT:-}" ] || do_build # always this checkout, never a stale build in a reused CI_WORK_DIR
  local data="$WORK/e2e-data" log="$WORK/e2e-server.log" db
  rm -rf "$data"; mkdir -p "$data"
  db=$(fresh_database e2e)
  step "start the server on :$PORT (data: $data; database: $(db_kind "$db"))"
  # No SMTP_URL: mail goes to $data/outbox, where the tests read sign-up codes.
  DATABASE_URL=$db PORT=$PORT HOSTNAME=127.0.0.1 OPENPASSWORD_DATA_DIR=$data NODE_ENV=production LOG_FORMAT=json METRICS_TOKEN=ci-metrics-token OPENPASSWORD_TEST_DUO_ALLOW_HTTP=1 SECURITY_CONTACT=security@vault.test \
    SMTP_URL='' node "$WORK/server/apps/web/server.js" >"$log" 2>&1 &
  SERVER_PID=$!
  wait_healthy "$log"
  curl -fsS "http://127.0.0.1:$PORT/api/health"; echo

  step "API end-to-end test"
  DATABASE_URL=$db npm run test:e2e -- "http://127.0.0.1:$PORT" "$data"

  step "GitHub Action end-to-end test"
  node --experimental-strip-types --no-warnings integrations/github-action/test/action.e2e.ts --server "http://127.0.0.1:$PORT" --data "$data"

  step "load test (small)"
  node --experimental-strip-types --no-warnings scripts/load-test.ts "http://127.0.0.1:$PORT" --items 300 --data-dir "$data"

  step "static files"
  curl -fsS "http://127.0.0.1:$PORT/.well-known/security.txt" | grep -q '^Contact:'

  step "metrics endpoint"
  test "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/api/metrics")" = 401
  curl -fsS -H "authorization: Bearer ci-metrics-token" "http://127.0.0.1:$PORT/api/metrics" >"$WORK/metrics.txt"
  grep -q '^opw_http_requests_total{route="/api/sync",method="GET",status="200"}' "$WORK/metrics.txt"
  grep -q '^opw_signins_total{method="password"} [1-9]' "$WORK/metrics.txt"
  grep -q '^opw_items [1-9]' "$WORK/metrics.txt"
  ok "metrics look right"

  step "request logs are JSON lines without query strings or secrets"
  node -e '
    const lines = require("fs").readFileSync(process.argv[1], "utf8").split("\n").filter((l) => l.startsWith("{"));
    const reqs = lines.map((l) => JSON.parse(l)).filter((l) => l.msg === "request");
    if (reqs.length < 50) throw new Error("expected request log lines, got " + reqs.length);
    for (const r of reqs) {
      if (!r.requestId || !r.method || !r.path || !r.status || r.durationMs === undefined) throw new Error("incomplete: " + JSON.stringify(r));
      if (r.path.includes("?")) throw new Error("query string logged: " + r.path);
    }
    const text = lines.join("\n");
    for (const bad of [/"token"\s*:\s*"[^[]/, /Bearer /, /"password"\s*:/, /emailToken/]) if (bad.test(text)) throw new Error("secret-looking value in logs: " + bad);
    console.log(reqs.length + " request lines checked");
  ' "$log"

  cleanup; SERVER_PID=
  do_multi_instance
  step "migration tests"
  node --experimental-strip-types --no-warnings scripts/test-migrations.ts "$WORK/server" --port "$MIGRATION_PORT" ${CI_FIXTURE:+--fixture "$CI_FIXTURE"}
  do_suites
  if [ -n "${CI_DATABASE_URL:-}" ]; then node scripts/lib/pg-test-db.mjs "$CI_DATABASE_URL" --drop opw_ci_; fi
  ok e2e
}

# Two server processes on one database (and one data dir), as behind a load balancer: a sign-in whose two steps go
# to different processes, and the other state they must share.
do_multi_instance() {
  local data="$WORK/multi-data" db port2=$((PORT + 1))
  rm -rf "$data"; mkdir -p "$data"
  db=$(fresh_database multi)
  step "two server processes on one database (:$PORT and :$port2; $(db_kind "$db"))"
  local p
  for p in "$PORT" "$port2"; do
    DATABASE_URL=$db PORT=$p HOSTNAME=127.0.0.1 OPENPASSWORD_DATA_DIR=$data NODE_ENV=production SECURITY_CONTACT=security@vault.test SMTP_URL='' \
      node "$WORK/server/apps/web/server.js" >"$WORK/multi-server-$p.log" 2>&1 &
    if [ "$p" = "$PORT" ]; then SERVER_PID=$!; else SERVER2_PID=$!; fi
  done
  wait_healthy "$WORK/multi-server-$PORT.log" "$PORT" "$SERVER_PID"
  wait_healthy "$WORK/multi-server-$port2.log" "$port2" "$SERVER2_PID"
  DATABASE_URL=$db suite apps/web/tests/multi-instance.e2e.ts "http://127.0.0.1:$PORT" "http://127.0.0.1:$port2" "$data"
  cleanup; SERVER_PID=; SERVER2_PID=
}

# The other end-to-end suites, each against a fresh server: they create accounts, and sign-ups are rate-limited.
# with_server <name> <script>: the script sees $URL and $DATA.
with_server() {
  local log="$WORK/server-$1.log"
  DATA="$WORK/data-$1"; URL="http://127.0.0.1:$PORT"
  rm -rf "$DATA"; mkdir -p "$DATA"
  # exported for the script: tests that reach into the database (test-db.ts) use the server's
  DATABASE_URL=$(fresh_database "$1"); export DATABASE_URL
  PORT=$PORT HOSTNAME=127.0.0.1 OPENPASSWORD_DATA_DIR=$DATA NODE_ENV=production SECURITY_CONTACT=security@vault.test SMTP_URL='' \
    node "$WORK/server/apps/web/server.js" >"$log" 2>&1 &
  SERVER_PID=$!
  wait_healthy "$log"
  step "$1${DATABASE_URL:+ (PostgreSQL)}"
  eval "$2"
  cleanup; SERVER_PID=; SERVER2_PID=
  unset DATABASE_URL
}

suite() { node --experimental-strip-types --no-warnings "$@"; }

extension_accounts() {
  local port2=$((PORT + 1)) data2="$WORK/data-extension-accounts-2" db2
  rm -rf "$data2"; mkdir -p "$data2"
  db2=$(fresh_database extension_accounts_2)
  DATABASE_URL=$db2 PORT=$port2 HOSTNAME=127.0.0.1 OPENPASSWORD_DATA_DIR=$data2 NODE_ENV=production SECURITY_CONTACT=security@vault.test SMTP_URL='' \
    node "$WORK/server/apps/web/server.js" >"$WORK/server-extension-accounts-2.log" 2>&1 &
  SERVER2_PID=$!
  wait_healthy "$WORK/server-extension-accounts-2.log" "$port2" "$SERVER2_PID"
  suite apps/extension/tests/accounts.e2e.ts --server "$URL" --data "$DATA" --server2 "http://127.0.0.1:$port2" --data2 "$data2"
}

do_suites() {
  npm run build -w @openpassword/sdk -w @openpassword/cli
  local t
  for t in vault-model recovery scim service-accounts users-api; do
    with_server "web-$t" "suite apps/web/tests/$t.e2e.ts \"\$URL\" \"\$DATA\""
  done
  for t in e2e environments.e2e admin.e2e mcp.e2e workload-usage.e2e provisioning.e2e; do
    with_server "cli-${t%.e2e}" "suite apps/cli/test/$t.ts --server \"\$URL\" --data \"\$DATA\""
  done
  with_server sdk 'suite packages/sdk/test/sdk.e2e.ts --server "$URL" --data "$DATA" --cli apps/cli/dist/opw.mjs'
  if python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' 2>/dev/null; then
    local connect='suite integrations/python/tests/with_connect.ts --server "$URL" --data "$DATA" --tmp "$WORK/connect" --'
    with_server python-client "PYTHONPYCACHEPREFIX=\"$WORK/pycache\" $connect python3 integrations/python/tests/e2e.py"
    if python3 -c 'import cryptography' 2>/dev/null; then
      with_server python-native "PYTHONPYCACHEPREFIX=\"$WORK/pycache\" suite integrations/python/tests/with_server.ts --server \"\$URL\" --data \"\$DATA\" -- python3 integrations/python/tests/e2e_native.py"
    else
      echo "skipped: the native Python SDK e2e needs the cryptography package"
    fi
    if command -v ansible-playbook >/dev/null; then
      with_server ansible "$connect python3 integrations/ansible/tests/run.py"
    fi
  fi
  # Suites that drive a real browser: agent sign-in, the password changer, offline changes in the web app, the extension.
  # They need Playwright's Chromium (npx playwright install chromium).
  if node -e 'process.exit(require("fs").existsSync(require("playwright").chromium.executablePath()) ? 0 : 1)' 2>/dev/null; then
    with_server cli-signin 'suite apps/cli/test/signin.e2e.ts --server "$URL" --data "$DATA" --tmp "$WORK/signin"'
    with_server cli-changepw 'suite apps/cli/test/changepw.e2e.ts --server "$URL" --data "$DATA" --tmp "$WORK/changepw"'
    with_server web-offline 'suite apps/web/tests/offline-browser.e2e.ts "$URL" "$DATA"'
    with_server web-items 'suite apps/web/tests/items-browser.e2e.ts "$URL" "$DATA"'
    npm run build -w @openpassword/extension
    step "extension: fields on test pages"
    suite apps/extension/tests/fields.e2e.ts
    with_server extension 'suite apps/extension/tests/extension.e2e.ts --server "$URL" --data "$DATA"'
    with_server extension-popup 'suite apps/extension/tests/popup.e2e.ts --server "$URL" --data "$DATA"'
    # several accounts: a second server with data of its own
    with_server extension-accounts 'extension_accounts'
  else
    echo "skipped: browser suites (agent sign-in, password changer, offline changes, extension) need Playwright's Chromium"
  fi
  if command -v go >/dev/null; then
    local withgo='suite integrations/go/e2e/with-connect.ts --server "$URL" --data "$DATA" --tmp "$WORK" --'
    with_server go-client "$withgo go test -C integrations/go -count=1 ./..."
    local tf; tf=$(command -v tofu || command -v terraform || true)
    if [ -n "$tf" ]; then
      with_server terraform "TF_BINARY=\"$tf\" $withgo go test -C integrations/terraform-provider -count=1 ./..."
    fi
  fi
}

do_docker() {
  if [ -z "${CI_DOCKER_PREBUILT:-}" ]; then
    step "docker build → $IMAGE"
    docker build -t "$IMAGE" .
  fi
  step "docker run: health check"
  local name="opw-ci-$$"
  docker run -d --rm --name "$name" -e SIGNUP_EMAIL_VERIFICATION=false "$IMAGE" >/dev/null
  local okay=
  for _ in $(seq 1 60); do
    if docker exec "$name" node -e "fetch('http://127.0.0.1:3000/api/health').then(r=>r.json()).then(j=>{console.log(JSON.stringify(j));process.exit(j.status==='ok'?0:1)},()=>process.exit(1))" 2>/dev/null; then okay=1; break; fi
    sleep 1
  done
  docker logs "$name" 2>&1 | tail -5
  docker rm -f "$name" >/dev/null 2>&1 || true
  [ -n "$okay" ] || { echo "container didn't become healthy"; return 1; }
  ok docker
}

do_extension() {
  step "browser extension builds (Chrome, Firefox)"
  npm run build -w @openpassword/extension
  npm run build:firefox -w @openpassword/extension
  ls apps/extension/dist/manifest.json apps/extension/dist-firefox/manifest.json
  ok extension
}

steps=("$@")
[ ${#steps[@]} -gt 0 ] || steps=(checks e2e docker extension)
started=$(date +%s)
for s in "${steps[@]}"; do
  case "$s" in
    install | checks | build | e2e | docker | extension) "do_$s" ;;
    *) echo "unknown step: $s (install checks build e2e docker extension)"; exit 2 ;;
  esac
done
printf '\n\033[1;32mCI passed\033[0m (%s) in %ss; work dir %s\n' "${steps[*]}" "$(($(date +%s) - started))" "$WORK"
