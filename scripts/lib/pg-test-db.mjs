#!/usr/bin/env node
// For scripts/ci.sh with CI_DATABASE_URL: a fresh, empty PostgreSQL database for one test server.
//
//   node scripts/lib/pg-test-db.mjs <postgres://…/db> <name>    drops and creates database <name>, prints its URL
//   node scripts/lib/pg-test-db.mjs <postgres://…/db> --drop <prefix>   drops every database whose name starts with <prefix>
//
// <name> must start with opw_ci_ (so nothing else on that server can be dropped by mistake).
import pg from "pg";

const [base, ...rest] = process.argv.slice(2);
if (!base || !/^postgres(ql)?:\/\//.test(base) || !rest.length) {
  console.error("usage: pg-test-db.mjs <postgres://user:pass@host:port/db> <opw_ci_name> | --drop <opw_ci_prefix>");
  process.exit(2);
}
const drop = rest[0] === "--drop";
const name = drop ? rest[1] : rest[0];
if (!/^opw_ci_[a-z0-9_]*$/.test(name ?? "")) {
  console.error(`refusing: ${JSON.stringify(name)} doesn't start with opw_ci_ (lowercase letters, digits, _)`);
  process.exit(2);
}

const client = new pg.Client({ connectionString: base });
await client.connect();
try {
  if (drop) {
    const { rows } = await client.query("SELECT datname FROM pg_database WHERE starts_with(datname, $1)", [name]);
    for (const r of rows) await client.query(`DROP DATABASE IF EXISTS "${r.datname}" WITH (FORCE)`);
  } else {
    await client.query(`DROP DATABASE IF EXISTS "${name}" WITH (FORCE)`);
    await client.query(`CREATE DATABASE "${name}"`);
    const url = new URL(base);
    url.pathname = `/${name}`;
    console.log(url.toString());
  }
} finally {
  await client.end();
}
