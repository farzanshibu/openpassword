"""End-to-end test of the Python client against a real ``opw connect serve``. Run through with_connect.ts:

    node --experimental-strip-types --no-warnings integrations/python/tests/with_connect.ts \\
      --server http://127.0.0.1:3621 --data <server data dir> -- python3 integrations/python/tests/e2e.py
"""

from __future__ import annotations

import json
import os
import re
import sys
import traceback
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import openpassword_connect as opw  # noqa: E402
from openpassword_connect import ConnectClient, FieldInput  # noqa: E402

SEED = json.loads(os.environ["OPW_TEST_SEED"])


class EndToEnd(unittest.TestCase):
    def setUp(self) -> None:
        self.client = ConnectClient()
        self.readonly = ConnectClient(token=os.environ["OPW_TEST_READONLY_TOKEN"])

    def raises(self, kind: type[opw.ConnectError], status: int, call: object) -> opw.ConnectError:
        with self.assertRaises(kind) as raised:
            call()  # type: ignore[operator]
        error = raised.exception
        self.assertEqual(error.status, status, error)
        text = "".join(traceback.format_exception(error))
        for value in SEED.values():
            self.assertNotIn(value, text)
        return error

    def test_health_and_vaults(self) -> None:
        self.assertEqual(self.client.health(), opw.Health("ok", False))
        vaults = self.client.list_vaults()
        self.assertEqual([v.name for v in vaults], ["Automation"])
        self.assertIn("view_and_copy_passwords", vaults[0].permissions)
        self.assertEqual(self.client.get_vault("automation").id, vaults[0].id)
        self.assertEqual(self.client.get_vault(vaults[0].id).name, "Automation")
        self.raises(opw.ForbiddenError, 403, lambda: self.client.get_vault("Hidden"))
        self.raises(opw.NotFoundError, 404, lambda: self.client.get_vault("Nope"))

    def test_secrets(self) -> None:
        password = self.client.resolve("opw://Automation/db/password")
        self.assertEqual(password, SEED["password"])
        self.assertNotIn(SEED["password"], repr(password))
        self.assertRegex(self.client.resolve("opw://Automation/db/one-time password?attribute=otp"), r"^\d{6}$")
        self.assertEqual(self.client.resolve("opw://Automation/files/pem"), SEED["pem"])
        values = self.client.resolve_many(
            {"DB": "opw://Automation/db/password", "KEY": "opw://Automation/Production/API_KEY"}
        )
        self.assertEqual(values, {"DB": SEED["password"], "KEY": SEED["apiKey"]})
        self.assertEqual(self.client.resolve_many({}), {})
        e = self.raises(opw.NotFoundError, 404, lambda: self.client.resolve_many({"X": "opw://Automation/db/nope"}))
        self.assertRegex(e.message, r'^X: No field "nope"')
        self.raises(opw.ForbiddenError, 403, lambda: self.client.resolve("opw://Hidden/other/password"))
        self.raises(opw.BadRequestError, 400, lambda: self.client.resolve("opw://Automation/db"))
        self.raises(opw.AmbiguousError, 404, lambda: self.client.resolve("opw://Automation/twin/password"))

    def test_environments(self) -> None:
        envs = self.client.list_environments()
        self.assertEqual([(e.name, e.vault.name) for e in envs], [("Production", "Automation")])
        self.assertEqual(envs[0].variables, ("API_KEY", "TEMPLATE", "REGION"))
        self.assertEqual(self.client.list_environments("Automation"), envs)
        env = self.client.get_environment("Production", vault="Automation")
        self.assertEqual(env.values, {"API_KEY": SEED["apiKey"], "TEMPLATE": SEED["template"], "REGION": "eu-west-1"})
        self.assertEqual([v.secret for v in env.variables], [True, True, False])
        self.assertNotIn(SEED["apiKey"], repr(env) + repr(env.values))
        self.assertEqual(self.client.get_environment(env.id).name, "Production")
        self.raises(opw.NotFoundError, 404, lambda: self.client.get_environment("Secret"))
        self.raises(opw.ForbiddenError, 403, lambda: self.client.list_environments("Hidden"))

    def test_items_read(self) -> None:
        titles = [i.title for i in self.client.list_items()]
        self.assertEqual(titles, sorted(titles, key=str.casefold))
        self.assertNotIn("other", titles)
        self.assertEqual([i.title for i in self.client.list_items(category="login")], ["db"])
        self.assertEqual([i.title for i in self.client.list_items(category=["login", "server"])], ["db", "files"])
        self.assertEqual([i.title for i in self.client.list_items(tag="prod")], ["db"])
        self.assertEqual([i.title for i in self.client.list_items("Automation", search="FIL")], ["files"])
        self.assertEqual(len(self.client.find_items(" Twin ")), 2)
        item = self.client.get_item("db", vault="Automation")
        self.assertEqual(item.value("password"), SEED["password"])
        self.assertEqual(item.value("username"), "app")
        otp = item.field("one-time password")
        assert otp is not None and otp.totp is not None
        self.assertTrue(re.fullmatch(r"\d{6}", otp.totp))
        self.assertEqual(item.field("password").reference, "opw://Automation/db/password")  # type: ignore[union-attr]
        self.assertEqual([u.url for u in item.urls], ["https://db.example.com"])
        self.assertNotIn(SEED["password"], repr(item))
        files = self.client.get_item("files")
        self.assertEqual([f.name for f in files.files], ["key.pem"])
        self.raises(opw.AmbiguousError, 404, lambda: self.client.get_item("twin"))
        self.raises(opw.NotFoundError, 404, lambda: self.client.get_item("other"))

    def test_item_lifecycle(self) -> None:
        secret = "s3cret-" + os.urandom(8).hex()
        made = self.client.create_item(
            "Automation",
            "py / client ?#%ü",
            category="api-credential",
            fields=[
                FieldInput("credential", secret),
                FieldInput("port", "5432", section="Server"),
                FieldInput("note to self", "plain"),
            ],
            tags=["py"],
            notes="line one\nline two",
            urls=["example.org", {"url": "https://example.com/x", "label": "docs"}],
            favorite=True,
        )
        self.assertEqual((made.category, made.version, made.favorite), ("API_CREDENTIAL", 1, True))
        self.assertEqual(made.value("credential"), secret)
        self.assertEqual(made.value("port", section="Server"), "5432")
        self.assertEqual(made.notes, "line one\nline two")
        # by name, with every character that needs encoding, straight after the write
        self.assertEqual(self.client.get_item("py / client ?#%ü").id, made.id)
        self.assertEqual(self.client.resolve(made.field("credential").reference), secret)  # type: ignore[union-attr, arg-type]

        changed = self.client.update_item(
            made.id,
            title="py client",
            tags=[],
            notes="",
            favorite=False,
            urls=[],
            fields=[FieldInput("credential", secret + "-2"), FieldInput("note to self", delete=True)],
        )
        self.assertEqual((changed.title, changed.tags, changed.notes, changed.favorite, changed.urls), ("py client", (), "", False, ()))
        self.assertEqual(changed.value("credential"), secret + "-2")
        self.assertIsNone(changed.field("note to self"))
        self.assertEqual(changed.value("port"), "5432")
        self.assertGreater(changed.version, made.version)

        # read-only token, other vaults, values quoted back by the server
        self.assertEqual(self.readonly.get_item(made.id).value("credential"), secret + "-2")
        for call in (
            lambda: self.readonly.create_item("Automation", "x"),
            lambda: self.readonly.update_item(made.id, title="x"),
            lambda: self.readonly.delete_item(made.id),
        ):
            self.raises(opw.ForbiddenError, 403, call)
        self.raises(opw.ForbiddenError, 403, lambda: self.client.create_item("Hidden", "x"))
        bad = "not-a-date-" + secret
        e = self.raises(
            opw.BadRequestError, 400, lambda: self.client.update_item(made.id, fields=[FieldInput("until", bad, type="date")])
        )
        self.assertNotIn(bad, e.message)
        self.assertIn('Invalid date for', e.message)

        self.client.delete_item(made.id)
        self.assertEqual(self.client.find_items("py client"), [])
        self.assertEqual(self.client.get_item(made.id).state, "deleted")

    def test_bad_token(self) -> None:
        bad = ConnectClient(token="opwc_" + "0" * 43)
        e = self.raises(opw.AuthError, 401, bad.list_vaults)
        self.assertNotIn("0" * 43, str(e))


if __name__ == "__main__":
    unittest.main()
