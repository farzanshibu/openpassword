"""End-to-end test of the native Python SDK against a real OpenPassword server. Run it through with_server.ts, which
seeds a throwaway account with the TypeScript SDK and afterwards reads back what this test wrote:

    node --experimental-strip-types --no-warnings integrations/python/tests/with_server.ts \\
      --server http://127.0.0.1:3101 --data <server data dir> -- python3 integrations/python/tests/e2e_native.py
"""

from __future__ import annotations

import base64
import json
import os
import sys
import traceback
import unittest
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import openpassword as opw  # noqa: E402
from openpassword import Client, FieldInput, FileInput  # noqa: E402
from openpassword._api import Api, ApiError  # noqa: E402

SEED: dict[str, Any] = json.loads(os.environ["OPW_TEST_SEED"])
SERVER = os.environ["OPW_TEST_SERVER"]
EMAIL = os.environ["OPW_TEST_EMAIL"]
PASSWORD = os.environ["OPW_TEST_PASSWORD"]
SECRET_KEY = os.environ["OPW_TEST_SECRET_KEY"]
TOKEN = os.environ["OPENPASSWORD_SERVICE_ACCOUNT_TOKEN"]
SECRETS = [TOKEN, PASSWORD, SECRET_KEY, SEED["password"], SEED["apiKey"], SEED["hidden"], SEED["viewer"], SEED["team"]]

#: what this test created, for with_server.ts to read back with the TypeScript SDK
CREATED: list[dict[str, Any]] = []
PLAINTEXT: list[str] = []


def expect(item: opw.Item, *, vault: str, file: dict[str, str] | None = None, history: int = 0) -> None:
    CREATED.append(
        {
            "id": item.id,
            "vault": vault,
            "title": item.title,
            "category": item.category,
            "notes": str(item.notes),
            "tags": list(item.tags),
            "urls": list(item.urls),
            "fields": [
                {"section": next(s.title or None for s in item.sections if s.id == f.section_id), "label": f.label, "type": f.type, "value": str(f.value)}
                for f in item.fields
                if f.type not in ("file", "reference")
            ],
            **({"file": file} if file else {}),
            "history": history,
        }
    )


class EndToEnd(unittest.TestCase):
    opw: Client

    @classmethod
    def setUpClass(cls) -> None:
        cls.opw = Client.from_token()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.opw.close()

    def raises(self, kind: type[opw.OpenPasswordError], call: Any) -> opw.OpenPasswordError:
        with self.assertRaises(kind) as raised:
            call()
        text = "".join(traceback.format_exception(raised.exception)) + repr(raised.exception)
        for s in SECRETS:
            self.assertNotIn(s, text)
        return raised.exception

    # ── reading what the TypeScript SDK wrote ──

    def test_sign_in_and_vaults(self) -> None:
        c = self.opw
        self.assertEqual(c.kind, "service")
        self.assertEqual(c.server, SERVER)
        self.assertTrue(c.user.email.startswith("svc-py-"))
        vaults = c.list_vaults()
        self.assertEqual([v.name for v in vaults], ["Automation", "Team", "Viewer"])
        by_name = {v.name: v for v in vaults}
        self.assertEqual(by_name["Viewer"].permission_names, ("view_items",))
        self.assertTrue(by_name["Automation"].can("create_items"))
        self.assertEqual(by_name["Team"].id, SEED["vaults"]["Team"])  # through the group
        self.assertEqual(c.get_vault(SEED["vaults"]["Automation"]).name, "Automation")
        self.raises(opw.NotFoundError, lambda: c.get_vault("Hidden"))
        for s in SECRETS:
            self.assertNotIn(s, repr(c) + repr(vaults))

    def test_items_and_references(self) -> None:
        c = self.opw
        db = c.get_item("db", vault="Automation")
        self.assertEqual(db.id, SEED["ids"]["db"])
        self.assertEqual((db.username, db.password), ("app", SEED["password"]))
        self.assertEqual(db.value("port", section="Server"), "5432")
        self.assertEqual((db.tags, db.urls, str(db.notes)), (("prod/db",), ("https://db.example.com",), SEED["notes"]))
        self.assertEqual(c.get_item("db.example.com").id, db.id)
        for s in SECRETS:
            self.assertNotIn(s, repr(db))

        self.assertEqual(c.resolve("opw://Automation/db/password"), SEED["password"])
        self.assertEqual(c.resolve("opw://automation/DB/Server/port"), "5432")
        self.assertEqual(c.resolve("opw://Automation/db/notesPlain"), SEED["notes"])
        self.assertEqual(c.resolve("opw://Automation/db/website"), "https://db.example.com")
        self.assertRegex(c.resolve("opw://Automation/db/one-time password?attribute=otp"), r"^\d{6}$")
        self.assertEqual(c.resolve("opw://Automation/files/pem"), SEED["pem"])
        self.assertEqual(c.resolve_bytes("opw://Automation/files/blob"), base64.urlsafe_b64decode(SEED["binary"] + "=="))
        self.assertEqual(c.get_file("files", file_name="blob.bin").data, base64.urlsafe_b64decode(SEED["binary"] + "=="))
        self.raises(opw.InvalidError, lambda: c.get_file("files"))
        self.assertEqual(c.resolve("opw://Team/robot/credential"), SEED["team"])
        self.assertEqual(c.resolve("opw://Automation/Production/API_KEY"), SEED["apiKey"])
        self.assertEqual(
            c.resolve_many({"A": "opw://Automation/db/username", "B": "opw://Automation/Production/REGION"}),
            {"A": "app", "B": "eu-west-1"},
        )
        self.assertEqual(c.inject("user={{ opw://Automation/db/username }} region={{ opw://$V/Production/REGION }}", env={"V": "Automation"}), "user=app region=eu-west-1")

        self.assertEqual(c.resolve("opw://Viewer/viewer-login/username"), "viewer-user")
        self.raises(opw.ForbiddenError, lambda: c.resolve("opw://Viewer/viewer-login/password"))
        self.assertEqual(c.resolve("opw://Viewer/viewer-login/password?attribute=type"), "concealed")
        self.raises(opw.NotFoundError, lambda: c.resolve("opw://Hidden/hidden-login/password"))
        e = self.raises(opw.AmbiguousError, lambda: c.resolve("opw://Automation/twin/password"))
        self.assertIn("More than one item", e.message)
        self.raises(opw.InvalidError, lambda: c.resolve("opw://Automation/db"))
        e = self.raises(opw.NotFoundError, lambda: c.resolve_many({"X": "opw://Automation/db/nope"}))
        self.assertTrue(e.message.startswith('X: No field "nope"'))

        seeded = {"db", "files", "Production", "twin"}
        titles = [s.title for s in c.list_items("Automation") if s.title in seeded]
        self.assertEqual(titles, ["db", "files", "Production", "twin", "twin"])
        self.assertEqual([s.title for s in c.list_items(categories="login", tags="prod")], ["db"])

    def test_environments(self) -> None:
        c = self.opw
        envs = c.list_environments()
        self.assertEqual([(e.name, e.vault.name, e.variables) for e in envs], [("Production", "Automation", ("API_KEY", "REGION"))])
        env = c.get_environment("production", vault="Automation")
        self.assertEqual(env.values, {"API_KEY": SEED["apiKey"], "REGION": "eu-west-1"})
        self.assertEqual([v.secret for v in env.variables], [True, False])
        self.assertNotIn(SEED["apiKey"], repr(env))

    # ── writing, for the TypeScript SDK to read back ──

    def test_create_update_and_files(self) -> None:
        c = self.opw
        credential = "pk_py_" + base64.urlsafe_b64encode(os.urandom(12)).decode()
        rotated = "pk_py_rotated_" + base64.urlsafe_b64encode(os.urandom(12)).decode()
        note = "written by Python ✓"
        pem = "-----BEGIN CERTIFICATE-----\nMIIBpython\n-----END CERTIFICATE-----\n"
        PLAINTEXT.extend([credential, rotated, note, "MIIBpython"])
        item = c.create_item(
            "Automation",
            "payments",
            category="api-credential",
            fields=[
                FieldInput("credential", credential, type="concealed"),
                FieldInput("hostname", "api.example.com"),
                FieldInput("port", "443", section="Connection"),
                FieldInput("2fa", "JBSWY3DPEHPK3PXP", type="otp"),
                FieldInput("cert", file=FileInput("cert.pem", pem.encode())),
                {"label": "notes", "value": note},
            ],
            urls=["api.example.com"],
            tags=["python", "ci"],
        )
        self.assertEqual(item.value("credential"), credential)
        self.assertEqual(item.category, "API_CREDENTIAL")
        self.assertEqual(item.value("port", section="Connection"), "443")
        self.assertEqual(item.field("cert").file.name, "cert.pem")  # type: ignore[union-attr]
        self.assertEqual(c.resolve(f"opw://Automation/{item.id}/cert"), pem)

        # another client (a new session) sees the same item
        with Client.from_token() as other:
            again = other.get_item(item.id)
            self.assertEqual(again.to_dict(), item.to_dict())

        updated = c.update_item("payments", vault="Automation", fields=[FieldInput("credential", rotated)], remove_fields=["hostname"], favorite=True, tags=["python"])
        self.assertEqual(updated.value("credential"), rotated)
        self.assertIsNone(updated.field("hostname"))
        self.assertEqual(updated.version, item.version + 1)
        self.assertEqual(len(updated.to_dict()["history"]), 1)
        self.assertEqual(c.resolve(f"opw://Automation/{item.id}/credential"), rotated)
        expect(updated, vault="Automation", file={"label": "cert", "name": "cert.pem", "data": base64.b64encode(pem.encode()).decode()}, history=1)

        # in a vault reached through a group
        team = c.create_item("Team", "python-note", category="secure note", notes="team note", fields=[FieldInput("token", "team-token-py", type="concealed")])
        PLAINTEXT.append("team-token-py")
        self.assertEqual(c.resolve("opw://Team/python-note/token"), "team-token-py")
        expect(team, vault="Team")

        # refused before anything is sent
        self.raises(opw.ForbiddenError, lambda: c.create_item("Viewer", "nope"))
        self.raises(opw.InvalidError, lambda: c.create_item("Automation", "x", fields=[FieldInput("when", "2020-13-01", type="date")]))
        self.raises(opw.InvalidError, lambda: c.create_item("Automation", "x", category="nope"))

    # runs after test_environments, which counts them
    def test_write_environments(self) -> None:
        c = self.opw
        key = "ek_py_" + base64.urlsafe_b64encode(os.urandom(12)).decode()
        PLAINTEXT.append(key)
        env = c.create_environment("python-env", vault="Automation", variables={"KEY": key, "LEVEL": {"value": "info", "secret": False}}, notes="made in Python")
        with Client.from_token() as other:
            self.assertEqual(other.get_environment("python-env").values, {"KEY": key, "LEVEL": "info"})
            other.set_variables("python-env", {"LEVEL": "debug"})
            # c's copy is older now: its save conflicts, and is applied again on the newer version
            got = c.set_variables("python-env", {"MORE": "1"})
        self.assertEqual(got.values, {"KEY": key, "LEVEL": "debug", "MORE": "1"})
        self.raises(opw.InvalidError, lambda: c.rename_environment("python-env", "PRODUCTION"))
        self.assertEqual(c.rename_environment("python-env", "python-env-2").name, "python-env-2")
        self.assertEqual(c.unset_variables("python-env-2", "MORE").values, {"KEY": key, "LEVEL": "debug"})
        self.raises(opw.NotFoundError, lambda: c.unset_variables("python-env-2", "MORE"))
        self.raises(opw.ForbiddenError, lambda: c.create_environment("nope", vault="Viewer"))
        expect(c.get_item(env.id), vault="Automation", history=4)
        gone = c.create_environment("python-gone", vault="Automation")
        c.delete_environment("python-gone")
        self.raises(opw.NotFoundError, lambda: c.get_environment("python-gone"))
        c.restore_item(gone.id)
        c.delete_environment("python-gone", permanent=True)
        self.raises(opw.NotFoundError, lambda: c.get_item(gone.id))

    def test_delete_restore_and_permanent(self) -> None:
        c = self.opw
        item = c.create_item("Automation", "scratch", category="password", fields=[FieldInput("password", "scratch-pw"), FieldInput("f", file=FileInput("a.txt", b"attached"))])
        file_id = item.field("f").file.file_id  # type: ignore[union-attr]
        c.delete_item("scratch", vault="Automation")
        self.assertEqual(c.get_item(item.id).state, "deleted")
        self.assertNotIn("scratch", [s.title for s in c.list_items("Automation")])
        self.assertIn("scratch", [s.title for s in c.list_items("Automation", include_deleted=True)])
        self.assertEqual(c.restore_item(item.id).state, "active")
        c.delete_item(item.id, archive=True)
        self.assertEqual(c.get_item(item.id).state, "archived")
        c.delete_item(item.id, permanent=True)
        self.raises(opw.NotFoundError, lambda: c.get_item(item.id))
        with Client.from_token() as other:
            self.raises(opw.NotFoundError, lambda: other.get_item(item.id))
        with self.assertRaises(ApiError) as gone:
            c._api.download_file(file_id)
        self.assertEqual(gone.exception.status, 404)

    def test_conflict_is_applied_again(self) -> None:
        a = self.opw
        item = a.create_item("Automation", "shared-edit", category="login", fields=[FieldInput("username", "u0")])
        with Client.from_token(cache_ttl=3600) as b:
            b.get_item(item.id)  # b now holds version 1 and won't sync on its own
            a.update_item(item.id, fields=[FieldInput("from a", "A")])
            changed = b.update_item(item.id, fields=[FieldInput("from b", "B")])  # 409 → sync → applied again
            self.assertEqual((changed.value("from a"), changed.value("from b")), ("A", "B"))
            self.assertEqual(changed.version, 3)
        final = a.get_item(item.id)
        self.assertEqual((final.value("from a"), final.value("from b")), ("A", "B"))
        expect(final, vault="Automation", history=2)

    def test_session_renewal(self) -> None:
        with Client.from_token() as c:
            old = c._api.token
            c._api.signout()  # the session ends behind the client's back (expiry, an admin)
            self.assertEqual([v.name for v in c.list_vaults()], ["Automation", "Team", "Viewer"])
            self.assertNotEqual(c._api.token, old)
        # renewed in the middle of a download (no sync first): the vault keys already opened still work
        with Client.from_token(cache_ttl=3600) as c:
            c._api.signout()
            self.assertEqual(c.get_file("files", file_name="key.pem").data, SEED["pem"].encode())

    # ── a person's credentials, and failures ──

    def test_credentials(self) -> None:
        c = Client.from_credentials(SERVER + "/", EMAIL.upper(), SECRET_KEY.lower(), PASSWORD)
        try:
            self.assertEqual(c.kind, "user")
            self.assertEqual(c.user.email, EMAIL)
            names = [v.name for v in c.list_vaults()]
            self.assertEqual(names[0], "Personal")
            self.assertEqual(set(names), {"Personal", "Automation", "Hidden", "Viewer", "Team"})
            self.assertEqual(c.resolve("opw://Hidden/hidden-login/password"), SEED["hidden"])
            self.assertEqual(c.resolve("opw://Viewer/viewer-login/password"), SEED["viewer"])
            token = c._api.token
        finally:
            c.close()
        self.raises(opw.AuthError, lambda: c.list_vaults())
        with self.assertRaises(ApiError) as signed_out:
            Api(SERVER, token).sync()
        self.assertEqual(signed_out.exception.status, 401)
        # a session that ends isn't renewed for a person: that needs the password again
        with Client.from_credentials(SERVER, EMAIL, SECRET_KEY, PASSWORD) as p:
            p._api.signout()
            self.raises(opw.AuthError, lambda: p.list_vaults())

    def test_sign_in_failures(self) -> None:
        e = self.raises(opw.AuthError, lambda: Client.from_credentials(SERVER, EMAIL, SECRET_KEY, PASSWORD + "x"))
        self.assertEqual(e.status, 401)
        self.raises(opw.AuthError, lambda: Client.from_credentials(SERVER, "nobody-" + EMAIL, SECRET_KEY, PASSWORD))
        e = self.raises(opw.AuthError, lambda: Client.from_token("opw_sa_nope"))
        self.assertEqual(e.server_code, "bad_token")
        raw = json.loads(base64.urlsafe_b64decode(TOKEN[len("opw_sa_") :] + "=="))
        wrong = "opw_sa_" + base64.urlsafe_b64encode(json.dumps({**raw, "password": "wrong"}).encode()).decode().rstrip("=")
        e = self.raises(opw.AuthError, lambda: Client.from_token(wrong))
        self.assertIn("token was rejected", e.message)
        e = self.raises(opw.OfflineError, lambda: Client.from_credentials("http://127.0.0.1:9", EMAIL, SECRET_KEY, PASSWORD, timeout=3))
        self.assertIn("Can't reach the server", e.message)
        env = os.environ.pop("OPENPASSWORD_SERVICE_ACCOUNT_TOKEN")
        try:
            self.raises(opw.AuthError, lambda: Client.from_token())
        finally:
            os.environ["OPENPASSWORD_SERVICE_ACCOUNT_TOKEN"] = env


def write_out() -> None:
    Path(os.environ["OPW_TEST_OUT"]).write_text(json.dumps({"items": CREATED, "plaintext": PLAINTEXT}), "utf-8")


if __name__ == "__main__":
    result = unittest.main(exit=False, verbosity=2).result
    write_out()
    sys.exit(0 if result.wasSuccessful() else 1)
