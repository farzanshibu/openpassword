"""The native SDK against a whole account made by the TypeScript code (tests/fixtures/account.json and items.json,
from tests/make_fixtures.ts): unlocking the keyset, opening vaults (directly and through a group), decrypting
items, and resolving references, templates and environments to exactly what the TypeScript SDK gave. The client
runs against a fake API that serves the fixture's sync response. No server needed.

    PYTHONPATH=src python3 -m unittest discover -s tests
"""

from __future__ import annotations

import base64
import copy
import io
import json
import logging
import pickle
import traceback
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any
from unittest import mock

try:
    import cryptography  # noqa: F401

    HAVE_CRYPTOGRAPHY = True
except ImportError:  # pragma: no cover
    HAVE_CRYPTOGRAPHY = False

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def load(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text("utf-8"))


class FakeApi:
    """Serves the fixture's records like the server would, and records what was sent."""

    account: dict[str, Any] = {}
    puts: list[tuple[str, dict[str, Any]]] = []
    conflicts = 0

    def __init__(self, base_url: str, token: str | None = None, **_: object) -> None:
        self.base_url = base_url
        self.token = token

    def sync(self, since: int | None = None) -> Any:
        return copy.deepcopy(self.account["sync"])

    def download_file(self, file_id: str) -> bytes:
        return base64.b64decode(self.account["files"][file_id])

    def signout(self) -> None:
        self.token = None

    def put_item(self, item_id: str, body: dict[str, Any]) -> Any:
        from openpassword._api import ApiError

        if FakeApi.conflicts:
            FakeApi.conflicts -= 1
            raise ApiError(409, "conflict", "The item changed")
        FakeApi.puts.append((item_id, copy.deepcopy(body)))
        return {"id": item_id, "vaultId": body["vaultId"], "enc": body["enc"], "state": body["state"], "version": body["baseVersion"] + 1, "updatedAt": 1, "deleted": False}


@unittest.skipUnless(HAVE_CRYPTOGRAPHY, "needs the cryptography package")
class Account(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        from openpassword import _crypto
        from openpassword.client import Client, _Session

        cls.a = load("account.json")
        FakeApi.account = cls.a
        keys = _crypto.derive_keys(cls.a["password"], cls.a["secretKey"], cls.a["email"], cls.a["salt"], cls.a["iterations"])
        from openpassword import _srp

        assert _srp.verifier(keys.auth_key) == cls.a["verifier"]
        cls.unlocked = _crypto.unlock_keyset(keys.enc_key, cls.a["keyset"])
        session = _Session("https://vault.test", "session-token", cls.unlocked, {"id": "user-1", "accountId": "acc", "email": cls.a["email"], "name": "Fixture"}, {"id": "acc", "name": "Fixture"}, "user")
        with mock.patch("openpassword.client.Api", FakeApi):
            cls.client = Client._create(session, timeout=5, cache_ttl=3600, relogin=None, ssl_context=None)
        cls.client._api = FakeApi("https://vault.test", "session-token")

    def test_keyset(self) -> None:
        from openpassword import _crypto

        # the wrong password can't open the keyset (authenticated encryption is the check)
        wrong = _crypto.derive_keys("not it", self.a["secretKey"], self.a["email"], self.a["salt"], self.a["iterations"])
        with self.assertRaises(_crypto.DecryptionError):
            _crypto.unlock_keyset(wrong.enc_key, self.a["keyset"])
        # a public key that isn't the private key's
        other = dict(self.a["keyset"])
        from openpassword import _xwing

        other["publicKey"] = _xwing.public_key_jwk(_xwing.public_key(bytes(32)))
        with self.assertRaises(_crypto.KeyMismatchError):
            _crypto.unlock_keyset_with_sym_key(self.unlocked.sym_key.raw, other)
        self.assertNotIn("raw", repr(self.unlocked))
        with self.assertRaises(TypeError):
            pickle.dumps(self.unlocked)

    def test_vaults_and_items_decrypt_like_typescript(self) -> None:
        data = self.client._data
        self.assertEqual(data.vaults, self.a["expected"]["vaults"])
        self.assertEqual(set(data.items), set(self.a["expected"]["items"]))
        for item_id, want in self.a["expected"]["items"].items():
            self.assertEqual(data.items[item_id], want, want["title"])
        # one vault is opened through a group key
        self.assertTrue(any(v.get("via") for v in self.a["sync"]["vaults"]))
        self.assertEqual(len(self.client._ring.group_private_keys), 2)

    def test_subtitles(self) -> None:
        from openpassword import _items

        for item_id, want in self.a["expected"]["subtitles"].items():
            self.assertEqual(_items.item_subtitle(self.client._data.items[item_id]), want)

    def test_references(self) -> None:
        from openpassword import _refs
        from openpassword.errors import OpenPasswordError

        self.assertGreater(len(self.a["refs"]), 60)
        for case in self.a["refs"]:
            with self.subTest(ref=case["ref"]):
                try:
                    parsed = _refs.parse_ref(case["ref"])
                    got = _refs.resolve_ref(self.client._data, parsed, self.client._download, now_ms=self.a["now"]).value
                except OpenPasswordError as e:
                    self.assertIn("error", case, f"unexpected error {e!r}")
                    self.assertEqual((e.code, e.message, e.hint), (case["error"]["code"], case["error"]["message"], case["error"]["hint"]))
                    continue
                self.assertNotIn("error", case)
                p = case["parsed"]
                self.assertEqual((parsed.vault, parsed.item, parsed.section, parsed.field, parsed.attribute, parsed.raw), (p["vault"], p["item"], p["section"], p["field"], p["attribute"], p["raw"]))
                want = case["value"]
                self.assertEqual(got, base64.b64decode(want["bytes"]) if isinstance(want, dict) else want)

    def test_inject(self) -> None:
        from openpassword import _refs
        from openpassword.errors import OpenPasswordError

        for case in self.a["inject"]:
            with self.subTest(template=case["template"]):

                def resolve(r: str) -> str:
                    v = _refs.resolve_ref(self.client._data, _refs.parse_ref(r), self.client._download, now_ms=self.a["now"]).value
                    return v.decode() if isinstance(v, bytes) else v

                try:
                    out = _refs.inject_template(case["template"], resolve, {"VAULT": "Shared"})
                except OpenPasswordError as e:
                    self.assertEqual((e.code, e.message, e.hint), (case["error"]["code"], case["error"]["message"], case["error"]["hint"]))
                    continue
                self.assertEqual(out, case["output"])

    def test_environments(self) -> None:
        from openpassword import _items, _refs
        from openpassword.errors import OpenPasswordError

        d = self.client._data
        self.assertEqual([i["id"] for i in _refs.list_environments(d)], self.a["expected"]["environmentList"])
        for case in self.a["environments"]:
            with self.subTest(q=case["q"]):
                vault = next(v for v in d.vaults if v["name"] == case["vault"]) if case.get("vault") else None
                try:
                    item = _refs.find_environment(d, case["q"], vault)
                except OpenPasswordError as e:
                    self.assertEqual((e.code, e.message, e.hint), (case["error"]["code"], case["error"]["message"], case["error"]["hint"]))
                    continue
                self.assertEqual(item["id"], case["id"])
                self.assertEqual(_items.environment_variables(item), case["variables"])
                try:
                    self.assertEqual(_items.readable_variables(d.vaults, item), case["readable"])
                except OpenPasswordError as e:
                    self.assertEqual((e.code, e.message), (case["readable"]["code"], case["readable"]["message"]))

    def test_environment_changes(self) -> None:
        """Against what core's setEnvironmentVariables and removeEnvironmentVariables do."""
        from openpassword import _items
        from openpassword.errors import InvalidError

        f = load("environments.json")
        known = {x["id"] for i in f["items"].values() for s in i["sections"] for x in s["fields"]}
        for case in f["cases"]:
            with self.subTest(case=case):
                item = copy.deepcopy(f["items"][case["item"]])
                try:
                    if case["op"] == "set":
                        _items.set_environment_variables(item, [(v["name"], v["value"], v.get("secret")) for v in case["vars"]], case["replace"])
                    else:
                        _items.remove_environment_variables(item, case["names"])
                except InvalidError:
                    self.assertEqual(case.get("error"), "invalid")
                    continue
                self.assertNotIn("error", case)
                for s in item["sections"]:
                    for x in s["fields"]:
                        x["id"] = x["id"] if x["id"] in known else "new"
                self.assertEqual(item["sections"], case["sections"])
                self.assertEqual(_items.environment_variables(item), case["variables"])

    # ── the public API, on the same data ──

    def test_client_reads(self) -> None:
        import openpassword as opw

        c = self.client
        vaults = c.list_vaults()
        self.assertEqual([v.name for v in vaults], [v["name"] for v in self.a["expected"]["vaults"]])
        personal = c.get_vault("personal")
        self.assertEqual(personal.type, "personal")
        self.assertTrue(personal.can("manage_vault"))
        fill = c.get_vault("FillOnly")
        self.assertEqual(fill.permission_names, ("view_items",))
        self.assertFalse(fill.can("view_and_copy_passwords"))
        with self.assertRaises(opw.AmbiguousError):
            c.get_vault("team")

        gh = c.get_item("GitHub")
        self.assertEqual(gh.vault.name, "Personal")
        self.assertEqual(gh.value("password"), "gh-pässword-1")
        self.assertEqual(gh.password, "gh-pässword-1")
        self.assertEqual(gh.username, "octocat")
        self.assertEqual(gh.value("password", section="Extra"), "section-password")
        self.assertEqual(gh.field("recovery").section_id, gh.sections[1].id)  # type: ignore[union-attr]
        self.assertEqual(gh.urls, ("https://www.github.com/login",))
        self.assertTrue(gh.field("password").concealed)  # type: ignore[union-attr]
        self.assertEqual(gh.notes, "line one\nline two")
        self.assertEqual(gh.state, "active")
        self.assertEqual(gh.to_dict(), self.a["expected"]["items"][gh.id])
        with self.assertRaises(opw.NotFoundError):
            gh.value("nope")
        self.assertEqual(c.get_item("github.com").id, gh.id)
        self.assertEqual(c.get_item("Deleted login").state, "deleted")
        self.assertEqual(c.get_item("Old login").state, "archived")
        mail = c.get_item("Mail")
        signin = next(f for f in mail.fields if f.sign_in)
        self.assertEqual((signin.sign_in.provider, signin.sign_in.account, signin.ref), ("google", "me@gmail.com", gh.id))  # type: ignore[union-attr]
        me = c.get_item("Me")
        self.assertEqual(me.field("address").address.city, "Springfield")  # type: ignore[union-attr]

        titles = [s.title for s in c.list_items()]
        self.assertNotIn("Old login", titles)
        self.assertNotIn("Deleted login", titles)
        self.assertIn("Old login", [s.title for s in c.list_items(include_archived=True)])
        self.assertIn("Deleted login", [s.title for s in c.list_items(include_deleted=True)])
        self.assertEqual([s.title for s in c.list_items("Shared", categories="login")], ["twin", "twin"])
        self.assertEqual([s.title for s in c.list_items(tags="dev")], ["GitHub"])
        self.assertEqual([s.title for s in c.list_items(favorite=True)], ["GitHub"])
        self.assertEqual([s.title for s in c.list_items(search="example.com")], ["AWS", "Mail"])
        summary = next(s for s in c.list_items() if s.title == "Visa card")
        self.assertEqual(summary.subtitle, "Visa •••• 1111")
        self.assertEqual(titles, sorted(titles, key=lambda t: t.casefold()))
        with self.assertRaises(opw.InvalidError):
            c.list_items(categories="nope")

        self.assertEqual(c.resolve("opw://Personal/GitHub/password"), "gh-pässword-1")
        self.assertIsInstance(c.resolve("opw://Personal/GitHub/password"), opw.SecretStr)
        self.assertEqual(c.resolve("opw://Personal/Contract/document"), "file contents ✓\n")
        self.assertEqual(c.resolve_bytes("opw://Personal/Contract/document"), "file contents ✓\n".encode())
        self.assertRegex(c.resolve("opw://Personal/GitHub/one-time password?attribute=otp"), r"^\d{6}$")
        self.assertEqual(
            c.resolve_many({"A": "opw://Personal/GitHub/username", "B": "opw://Shared/Production/REGION"}),
            {"A": "octocat", "B": "eu-west-1"},
        )
        with self.assertRaises(opw.NotFoundError) as raised:
            c.resolve_many({"A": "opw://Personal/GitHub/username", "B": "opw://Personal/GitHub/nope"})
        self.assertTrue(str(raised.exception).startswith('B: No field "nope"'))
        with self.assertRaises(opw.ForbiddenError):
            c.resolve("opw://FillOnly/Fill/password")
        self.assertEqual(c.inject("u={{ opw://Personal/GitHub/username }}", env={}), "u=octocat")

        doc = c.get_file("Contract")
        self.assertEqual((doc.name, doc.mime, doc.data), ("contract.txt", "text/plain", "file contents ✓\n".encode()))
        with self.assertRaises(opw.NotFoundError):
            c.get_file("GitHub")

        envs = c.list_environments()
        self.assertEqual([(e.name, e.vault.name, e.variables) for e in envs], [("Hidden env", "FillOnly", ("TOKEN", "PUBLIC")), ("Production", "Shared", ("API_KEY", "REGION"))])
        env = c.get_environment("Production")
        self.assertEqual(env.values, {"API_KEY": "sk_live_123", "REGION": "eu-west-1"})
        self.assertEqual([v.secret for v in env.variables], [True, False])
        with self.assertRaises(opw.ForbiddenError):
            c.get_environment("Hidden env")

    def test_no_secrets_in_reprs_and_errors(self) -> None:
        import openpassword as opw

        c = self.client
        secrets = ["gh-pässword-1", "octocat", "line one", "sk_live_123", self.a["password"], self.a["secretKey"], "session-token", "github.com/login"]
        gh = c.get_item("GitHub")
        text = repr(gh) + repr(gh.fields) + repr(c.list_items()) + repr(c.get_environment("Production")) + repr(c) + repr(c.resolve("opw://Personal/GitHub/password"))
        text += repr(c.resolve_many({"A": "opw://Personal/GitHub/password"})) + repr(c._ring) + repr(c._api) + repr(c.get_file("Contract"))
        for s in secrets:
            self.assertNotIn(s, text)
        with self.assertRaises(TypeError):
            pickle.dumps(c)
        for call in (lambda: c.resolve("opw://FillOnly/Fill/password"), lambda: c.resolve("opw://Personal/GitHub/nope"), lambda: c.get_item("nope")):
            with self.assertRaises(opw.OpenPasswordError) as raised:
                call()
            formatted = "".join(traceback.format_exception(raised.exception))
            for s in secrets[:6]:
                self.assertNotIn(s, formatted)
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err), self.assertNoLogs(level=logging.DEBUG):
            c.resolve("opw://Personal/GitHub/password")
            c.list_items()
        self.assertEqual(out.getvalue() + err.getvalue(), "")

    def test_writes_encrypt_for_the_vault(self) -> None:
        import openpassword as opw
        from openpassword import _crypto

        c = self.client
        FakeApi.puts.clear()
        before = copy.deepcopy(c._data.items)
        try:
            new = c.create_item(
                "Personal",
                "Payments",
                category="api-credential",
                fields=[opw.FieldInput("credential", "s3cret", type="concealed"), opw.FieldInput("port", "443", section="Server"), {"label": "notes", "value": "n"}],
                urls=["api.example.com"],
                tags=["ci", " ci "],
            )
            self.assertEqual(new.value("credential"), "s3cret")
            self.assertEqual(new.urls, ("https://api.example.com",))
            self.assertEqual(new.tags, ("ci",))
            self.assertEqual(new.notes, "n")
            self.assertEqual(new.version, 1)
            item_id, body = FakeApi.puts[-1]
            self.assertEqual((item_id, body["vaultId"], body["state"], body["baseVersion"], body["trashedAt"], body["fileIds"]), (new.id, c.get_vault("Personal").id, "active", 0, None, []))
            stored = _crypto.decrypt_json(c._ring.vault_keys[body["vaultId"]], body["enc"], new.id)
            self.assertNotIn("id", stored)
            self.assertNotIn("version", stored)
            self.assertEqual(stored["title"], "Payments")
            self.assertEqual(stored["createdBy"], "user-1")

            FakeApi.conflicts = 1  # the first save meets a change made elsewhere: sync and apply again
            changed = c.update_item("Payments", fields=[opw.FieldInput("credential", "rotated")], remove_fields=["Server.port"], favorite=True)
            self.assertEqual(changed.value("credential"), "rotated")
            self.assertIsNone(changed.field("port"))
            self.assertTrue(changed.favorite)
            history = changed.to_dict()["history"]
            self.assertEqual(len(history), 1)
            self.assertEqual(next(f for s in history[0]["snapshot"]["sections"] for f in s["fields"] if f["label"] == "credential")["value"], "s3cret")

            c.delete_item("Payments")
            self.assertEqual(FakeApi.puts[-1][1]["state"], "trashed")
            self.assertEqual(c.get_item(new.id).state, "deleted")
            restored = c.restore_item(new.id)
            self.assertEqual(restored.state, "active")
            c.delete_item(new.id, archive=True)
            self.assertEqual(FakeApi.puts[-1][1]["state"], "archived")

            # vault permissions are checked before anything is sent
            with self.assertRaises(opw.ForbiddenError):
                c.create_item("FillOnly", "nope")
            with self.assertRaises(opw.InvalidError):
                c.create_item("Personal", "x", fields=[opw.FieldInput("d", "2020-13-01", type="date")])
            with self.assertRaises(opw.InvalidError):
                c.delete_item("GitHub", archive=True, permanent=True)
        finally:
            c._data.items.clear()
            c._data.items.update(before)
            FakeApi.conflicts = 0

    def test_environment_writes(self) -> None:
        import openpassword as opw
        from openpassword import _crypto

        c = self.client
        FakeApi.puts.clear()
        before = copy.deepcopy(c._data.items)
        try:
            made = c.create_environment(" Staging ", vault="Shared", variables={"KEY": "s3cret", "LEVEL": {"value": "info", "secret": False}}, notes="n", tags=["ci"])
            self.assertEqual((made.name, made.values, [v.secret for v in made.variables]), ("Staging", {"KEY": "s3cret", "LEVEL": "info"}, [True, False]))
            self.assertNotIn("s3cret", repr(made))
            item_id, body = FakeApi.puts[-1]
            stored = _crypto.decrypt_json(c._ring.vault_keys[body["vaultId"]], body["enc"], item_id)
            self.assertEqual((stored["category"], stored["title"], stored["tags"], body["baseVersion"]), ("ENVIRONMENT", "Staging", ["ci"], 0))

            FakeApi.conflicts = 1
            got = c.set_variables("staging", {"KEY": "two", "NEW": "3"})
            self.assertEqual(got.values, {"KEY": "two", "LEVEL": "info", "NEW": "3"})
            history = c.get_item(made.id).to_dict()["history"]
            self.assertEqual([len(history), history[0]["snapshot"]["sections"][0]["fields"][0]["value"]], [1, "s3cret"])
            self.assertEqual(c.unset_variables("Staging", ["LEVEL", "NEW"]).values, {"KEY": "two"})
            self.assertEqual(c.set_variables("Staging", {"ONLY": "1"}, replace=True).values, {"ONLY": "1"})
            self.assertEqual(c.rename_environment("Staging", "STAGING").name, "STAGING")
            self.assertEqual(c.rename_environment("staging", "QA", vault="Shared").name, "QA")

            sent = len(FakeApi.puts)
            for kind, call in (
                (opw.InvalidError, lambda: c.rename_environment("QA", "production")),
                (opw.InvalidError, lambda: c.rename_environment("QA", " ")),
                (opw.InvalidError, lambda: c.create_environment("PRODUCTION", vault="Shared")),
                (opw.InvalidError, lambda: c.set_variables("QA", {"not a name": "x"})),
                (opw.NotFoundError, lambda: c.unset_variables("QA", ["ONLY", "NOPE"])),
                (opw.NotFoundError, lambda: c.set_variables("GitHub", {"A": "1"})),
                (opw.ForbiddenError, lambda: c.create_environment("x", vault="FillOnly")),
                (opw.ForbiddenError, lambda: c.set_variables("Hidden env", {"A": "1"})),
                (TypeError, lambda: c.set_variables("QA", {"A": 1})),  # type: ignore[dict-item]
            ):
                self.assertRaises(kind, call)
            self.assertEqual(len(FakeApi.puts), sent, "nothing is sent")

            c.delete_environment("QA")
            self.assertEqual(FakeApi.puts[-1][1]["state"], "trashed")
            self.assertRaises(opw.NotFoundError, lambda: c.get_environment("QA"))
        finally:
            c._data.items.clear()
            c._data.items.update(before)
            FakeApi.conflicts = 0

    def test_templates_are_left_out(self) -> None:
        import openpassword as opw

        c = self.client
        gh, env = c.get_item("GitHub"), c.get_environment("Production")
        for i in (gh.id, env.id):
            c._data.items[i]["template"] = True
        try:
            self.assertNotIn("GitHub", [s.title for s in c.list_items()])
            self.assertEqual([s.title for s in c.list_items(templates=True)], ["GitHub", "Production"])
            self.assertNotIn("Production", [e.name for e in c.list_environments()])
            self.assertRaises(opw.NotFoundError, lambda: c.get_item("GitHub"))
            self.assertEqual(c.get_item(gh.id).title, "GitHub")
        finally:
            for i in (gh.id, env.id):
                del c._data.items[i]["template"]


@unittest.skipUnless(HAVE_CRYPTOGRAPHY, "needs the cryptography package")
class BuildingItems(unittest.TestCase):
    """newItem + templateAssignments + applyAssignments + tidy, against the TypeScript results."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.f = load("items.json")

    def test_categories(self) -> None:
        from openpassword import _items
        from openpassword.errors import InvalidError

        for case in self.f["categories"]:
            if "error" in case:
                with self.assertRaises(InvalidError) as raised:
                    _items.parse_category(case["input"])
                self.assertEqual((raised.exception.message, raised.exception.hint), (case["error"]["message"], case["error"]["hint"]))
            else:
                self.assertEqual(_items.parse_category(case["input"]), case["id"])

    def test_assignments(self) -> None:
        from openpassword import _items
        from openpassword.errors import OpenPasswordError

        refs = {"github": ("id-github", "GitHub")}

        def resolve_reference(q: str) -> tuple[str, str]:
            return refs[q.lower()]

        def strip(i: dict[str, Any]) -> dict[str, Any]:
            return {
                "title": i["title"],
                "notes": i["notes"],
                "tags": i["tags"],
                "websites": [{"url": w["url"], "label": w["label"], "autofill": w["autofill"]} for w in i["websites"]],
                "sections": [{"main": s["id"] == "main", "title": s["title"], "fields": [{k: v for k, v in f.items() if k != "id"} for f in s["fields"]]} for s in i["sections"]],
            }

        self.assertGreater(len(self.f["built"]), 20)
        for case in self.f["built"]:
            with self.subTest(fields=case["fields"], remove=case.get("remove")):
                item = _items.new_item(case["category"], "vault-1", "user-1")
                try:
                    item["title"] = case.get("title") or ""
                    if case.get("urls"):
                        item["websites"] = [_items.new_website(u) for u in case["urls"]]
                    if case.get("tags"):
                        item["tags"] = case["tags"]
                    assignments = _items.template_assignments(case["fields"]) + _items.removal_assignments(item, case.get("remove") or [])
                    _items.apply_assignments(item, assignments, {"resolve_reference": resolve_reference})
                    _items.tidy(item)
                except OpenPasswordError as e:
                    self.assertIn("error", case, f"unexpected {e!r}")
                    self.assertEqual((e.code, e.message, e.hint), (case["error"]["code"], case["error"]["message"], case["error"]["hint"]))
                    continue
                self.assertNotIn("error", case)
                self.assertEqual(strip(item), case["result"])

    def test_history(self) -> None:
        from openpassword import _items

        h = self.f["history"]
        with mock.patch.object(_items, "now_ms", return_value=h["now"]):
            got = _items.with_history(h["prev"], h["next"], "user-2")
        self.assertEqual(json.loads(json.dumps(got)), h["result"])
        self.assertEqual(len(got["history"]), _items.HISTORY_LIMIT)


if __name__ == "__main__":
    unittest.main()
