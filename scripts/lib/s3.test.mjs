// Unit tests for the S3 client: node --test scripts/lib/s3.test.mjs
import assert from "node:assert/strict";
import { test } from "node:test";
import { s3ConfigFromEnv, signRequest } from "./s3.mjs";

test("SigV4 matches the AWS documentation's GET Object example", () => {
  const headers = signRequest({
    method: "GET",
    url: new URL("https://examplebucket.s3.amazonaws.com/test.txt"),
    headers: { range: "bytes=0-9" },
    payloadHash: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    accessKeyId: "AKIAIOSFODNN7EXAMPLE",
    secretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    region: "us-east-1",
    date: new Date("2013-05-24T00:00:00Z"),
  });
  assert.match(headers.authorization, /Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41$/);
  assert.equal(headers.host, undefined);
});

test("SigV4 matches the AWS documentation's list example (query parameters)", () => {
  const headers = signRequest({
    method: "GET",
    url: new URL("https://examplebucket.s3.amazonaws.com/?prefix=J&max-keys=2"),
    payloadHash: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    accessKeyId: "AKIAIOSFODNN7EXAMPLE",
    secretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    region: "us-east-1",
    date: new Date("2013-05-24T00:00:00Z"),
  });
  assert.match(headers.authorization, /Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7$/);
});

test("configuration: disk by default, S3 validated", () => {
  assert.equal(s3ConfigFromEnv({}), null);
  assert.equal(s3ConfigFromEnv({ ATTACHMENT_STORAGE: "disk", S3_BUCKET: "ignored" }), null);
  assert.throws(() => s3ConfigFromEnv({ ATTACHMENT_STORAGE: "s3" }), /S3_BUCKET, S3_ACCESS_KEY_ID, S3_SECRET_ACCESS_KEY/);
  assert.throws(() => s3ConfigFromEnv({ ATTACHMENT_STORAGE: "gcs" }), /disk/);
  const env = { ATTACHMENT_STORAGE: "s3", S3_BUCKET: "vault", S3_ACCESS_KEY_ID: "a", S3_SECRET_ACCESS_KEY: "b" };
  const aws = s3ConfigFromEnv({ ...env, S3_REGION: "eu-central-1" });
  assert.equal(aws.endpoint, "https://s3.eu-central-1.amazonaws.com");
  assert.equal(aws.pathStyle, false);
  assert.equal(aws.prefix, "attachments/");
  const minio = s3ConfigFromEnv({ ...env, S3_ENDPOINT: "http://minio:9000/", S3_PREFIX: "a/b" });
  assert.equal(minio.endpoint, "http://minio:9000");
  assert.equal(minio.pathStyle, true);
  assert.equal(minio.prefix, "a/b/");
  assert.equal(s3ConfigFromEnv({ ...env, S3_PREFIX: "" }).prefix, "");
  assert.throws(() => s3ConfigFromEnv({ ...env, S3_PREFIX: "../x" }), /S3_PREFIX/);
  assert.throws(() => s3ConfigFromEnv({ ...env, S3_ENDPOINT: "minio:9000" }), /S3_ENDPOINT/);
});
