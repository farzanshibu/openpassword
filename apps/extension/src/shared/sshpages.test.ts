import assert from "node:assert/strict";
import { test } from "node:test";
import { isSshKeyBox, sshKeyPage } from "./sshpages.ts";

test("the SSH key pages of the code hosts", () => {
  for (const ok of [
    "https://github.com/settings/ssh/new",
    "https://github.com/settings/keys",
    "https://github.com/acme/web/settings/keys/new",
    "https://gitlab.com/-/user_settings/ssh_keys",
    "https://gitlab.com/-/profile/keys",
    "https://gitlab.com/group/sub/project/-/settings/repository#js-deploy-keys",
    "https://bitbucket.org/account/settings/ssh-keys/",
    "https://bitbucket.org/acme/web/admin/access-keys/",
    "https://codeberg.org/user/settings/keys",
    "https://meta.sr.ht/keys",
    "https://dev.azure.com/acme/_usersSettings/keys",
  ])
    assert.ok(sshKeyPage(ok), ok);
});

test("only the exact host, over https, on those pages", () => {
  for (const bad of [
    "http://github.com/settings/keys",
    "https://github.com:8443/settings/keys",
    "https://www.github.com/settings/keys",
    "https://gist.github.com/settings/keys",
    "https://github.com.evil.example/settings/keys",
    "https://evilgithub.com/settings/keys",
    "https://github.com@evil.example/settings/keys",
    "https://github.com/settings/gpg/new",
    "https://github.com/acme/web/issues/new",
    "https://github.com/acme/web/blob/main/settings/keys",
    "https://gitlab.example.com/-/user_settings/ssh_keys",
    "https://constructor/settings/keys",
    "about:blank",
    "",
  ])
    assert.equal(sshKeyPage(bad), false, bad);
});

test("the public key box, not the other ones on the page", () => {
  for (const ok of [
    { name: "ssh_key[key]", placeholder: "Begins with 'ssh-rsa', 'ecdsa-sha2-nistp256', 'ssh-ed25519'…" },
    { name: "public_key[key]", id: "public_key_key" },
    { name: "key[key]", id: "key_key" },
    { name: "content", id: "ssh-key-content" },
    { name: "ssh-key", id: "ssh-key" },
    { ariaLabel: "Public Key Data" },
    { label: "SSH public key" },
  ])
    assert.ok(isSshKeyBox(ok), JSON.stringify(ok));
  for (const bad of [
    { name: "gpg_key[armored_public_key]" },
    { name: "content", id: "gpg-key-content" },
    { name: "pgp-key", label: "PGP public key" },
    { name: "description" },
    { name: "comment[body]", placeholder: "Leave a comment" },
    {},
  ])
    assert.equal(isSshKeyBox(bad), false, JSON.stringify(bad));
});
