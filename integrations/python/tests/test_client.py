"""Unit tests against a small fake Connect server (no OpenPassword server needed).

    PYTHONPATH=src python3 -m unittest discover -s tests
"""

from __future__ import annotations

import io
import json
import logging
import os
import threading
import traceback
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

import openpassword_connect as opw
from openpassword_connect import ConnectClient, FieldInput, SecretStr

TOKEN = "opwc_unit-test-token_0123456789"
SECRET = "hunter2-very-secret-value"


class Fake(BaseHTTPRequestHandler):
    #: (status, headers, body) of the next answers
    replies: list[tuple[int, dict[str, str], bytes]] = []
    seen: list[tuple[str, str, dict[str, str], bytes]] = []

    def _serve(self) -> None:
        body = self.rfile.read(int(self.headers.get("content-length") or 0))
        type(self).seen.append((self.command, self.path, dict(self.headers), body))
        status, headers, data = type(self).replies.pop(0)
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_PATCH = do_DELETE = _serve

    def log_message(self, *args: object) -> None:
        pass


def item_json(**over: object) -> dict[str, object]:
    base = {
        "id": "it1",
        "title": "db",
        "category": "LOGIN",
        "vault": {"id": "v1", "name": "Prod"},
        "state": "active",
        "favorite": False,
        "tags": [],
        "version": 1,
        "createdAt": None,
        "updatedAt": None,
        "urls": [{"label": "website", "url": f"https://u:{SECRET}@x.test", "primary": True}],
        "sections": [{"id": "main", "label": ""}],
        "fields": [
            {"id": "f1", "section": {"id": "main", "label": ""}, "label": "password", "type": "concealed", "value": SECRET},
            {"id": "f2", "section": {"id": "main", "label": ""}, "label": "otp", "type": "otp", "value": SECRET, "totp": "123456"},
        ],
        "notes": SECRET,
        "files": [],
    }
    base.update(over)
    return base


class ClientTest(unittest.TestCase):
    server: ThreadingHTTPServer
    url: str

    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Fake)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self) -> None:
        Fake.replies, Fake.seen = [], []
        self.client = ConnectClient(self.url, TOKEN)

    def reply(self, body: object, status: int = 200, **headers: str) -> None:
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        Fake.replies.append((status, headers, data))

    def assert_clean(self, error: BaseException) -> None:
        """Nothing secret in what a traceback or a log of this exception would show, chained exceptions included."""
        text = "".join(traceback.format_exception(error)) + repr(error) + repr(error.args)
        self.assertNotIn(SECRET, text)
        self.assertNotIn(TOKEN, text)
        self.assertIsNone(error.__cause__)
        self.assertIsNone(error.__context__)

    # ── secrets don't show ──

    def test_reprs_hide_values(self) -> None:
        self.reply(item_json())
        item = self.client.get_item("db")
        self.assertEqual(item.value("password"), SECRET)
        self.assertEqual(item.value("PASSWORD"), SECRET)
        self.assertEqual(item.notes, SECRET)
        for text in (repr(item), str(item), repr(item.fields), repr(item.urls), repr(item.value("password"))):
            self.assertNotIn(SECRET, text)
            self.assertNotIn("123456", text)
        self.assertNotIn(SECRET, repr({"a": item.value("password")}))
        self.assertEqual(f"{item.value('password')}", SECRET)
        self.assertNotIn(TOKEN, repr(self.client))
        self.assertEqual(asdict(item)["notes"], SECRET)

    def test_environment_and_resolve_reprs(self) -> None:
        self.reply(
            {
                "id": "e",
                "name": "Prod",
                "vault": {"id": "v", "name": "V"},
                "updatedAt": None,
                "variables": [{"name": "A", "value": SECRET, "secret": True}],
                "values": {"A": SECRET},
            }
        )
        env = self.client.get_environment("Prod", vault="V")
        self.assertEqual(env.values["A"], SECRET)
        self.assertNotIn(SECRET, repr(env) + repr(env.values) + repr(env.variables))
        self.reply({"values": {"A": SECRET}})
        values = self.client.resolve_many({"A": "opw://V/i/f"})
        self.assertIsInstance(values["A"], SecretStr)
        self.assertNotIn(SECRET, repr(values))

    def test_nothing_is_printed_or_logged(self) -> None:
        out, err, log = io.StringIO(), io.StringIO(), io.StringIO()
        handler = logging.StreamHandler(log)
        root = logging.getLogger()
        root.addHandler(handler)
        level = root.level
        root.setLevel(logging.DEBUG)
        try:
            with redirect_stdout(out), redirect_stderr(err):
                self.reply({"reference": "opw://V/i/f", "value": SECRET})
                self.client.resolve("opw://V/i/f")
        finally:
            root.removeHandler(handler)
            root.setLevel(level)
        self.assertEqual(out.getvalue() + err.getvalue() + log.getvalue(), "")

    # ── errors ──

    def test_error_classes(self) -> None:
        for status, code, kind in [
            (400, "usage", opw.BadRequestError),
            (401, "expired", opw.AuthError),
            (403, "read_only", opw.ForbiddenError),
            (404, "not_found", opw.NotFoundError),
            (404, "ambiguous", opw.AmbiguousError),
            (409, "conflict", opw.ConflictError),
            (503, "offline", opw.UnavailableError),
            (500, "error", opw.ConnectError),
        ]:
            self.reply({"error": {"code": code, "message": "nope"}}, status)
            with self.assertRaises(kind) as raised:
                self.client.list_vaults()
            self.assertIs(type(raised.exception), kind)
            self.assertEqual((raised.exception.status, raised.exception.code), (status, code))
            self.assert_clean(raised.exception)

    def test_server_messages_that_quote_sent_values_are_redacted(self) -> None:
        self.reply({"error": {"code": "usage", "message": f'Invalid date "{SECRET}" for "d"; "7" too; {TOKEN}'}}, 400)
        with self.assertRaises(opw.BadRequestError) as raised:
            self.client.create_item("V", "t", fields=[FieldInput("d", SECRET, type="date"), FieldInput("e", "7")])
        self.assert_clean(raised.exception)
        self.assertEqual(str(raised.exception), 'Invalid date "***" for "d"; "***" too; ***')

    def test_broken_responses_keep_the_body_out_of_the_exception(self) -> None:
        for body in (b'{"value": "' + SECRET.encode(), b"\xff" + SECRET.encode(), b"<html>" + SECRET.encode()):
            self.reply(body)
            with self.assertRaises(opw.ConnectError) as raised:
                self.client.resolve("opw://V/i/f")
            self.assertEqual(raised.exception.code, "invalid_response")
            self.assert_clean(raised.exception)
        self.reply({"unexpected": SECRET})
        with self.assertRaises(opw.ConnectError) as raised:
            self.client.resolve("opw://V/i/f")
        self.assert_clean(raised.exception)

    def test_unreachable(self) -> None:
        with self.assertRaises(opw.UnavailableError) as raised:
            ConnectClient("http://127.0.0.1:1", TOKEN, timeout=2).list_vaults()
        self.assertEqual(raised.exception.code, "unreachable")
        self.assert_clean(raised.exception)

    def test_redirects_are_not_followed(self) -> None:
        self.reply(b"", 302, location=f"{self.url}/elsewhere")
        with self.assertRaises(opw.ConnectError) as raised:
            self.client.list_vaults()
        self.assertEqual(raised.exception.status, 302)
        self.assertEqual(len(Fake.seen), 1)

    def test_a_proxy_never_sees_a_plain_http_request(self) -> None:
        with mock.patch.dict(os.environ, {"http_proxy": "http://127.0.0.1:1", "HTTP_PROXY": "http://127.0.0.1:1"}):
            self.reply([])
            self.assertEqual(ConnectClient(self.url, TOKEN).list_vaults(), [])

    # ── input checks ──

    def test_tokens_are_checked_without_echoing(self) -> None:
        for bad in (f"opwc_abc\r\nX-Evil: {SECRET}", "opw_sa_" + SECRET, SECRET):
            with self.assertRaises(ValueError) as raised:
                ConnectClient(self.url, bad)
            self.assert_clean(raised.exception)

    def test_an_oidc_id_token_is_sent_as_it_is(self) -> None:
        jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJjaSJ9.c2ln-bmF_0dXJl"
        self.reply([])
        ConnectClient(self.url, jwt).list_vaults()
        self.assertEqual(Fake.seen[0][2]["Authorization"], f"Bearer {jwt}")

    def test_urls(self) -> None:
        for bad in ("http://connect.example.com", f"https://u:{SECRET}@host", "ftp://x", f"nonsense {SECRET}"):
            with self.assertRaises(ValueError) as raised:
                ConnectClient(bad, TOKEN)
            self.assertNotIn(SECRET, str(raised.exception))
        ConnectClient("http://connect:8484", TOKEN, allow_insecure_http=True)
        ConnectClient("https://connect.example.com/opw/", TOKEN)
        ConnectClient("http://[::1]:8484", TOKEN)
        ConnectClient("http://localhost:8484", TOKEN)

    def test_environment_variables(self) -> None:
        with mock.patch.dict(os.environ, {opw.client.URL_ENV: self.url, opw.client.TOKEN_ENV: TOKEN + "\n"}):
            self.reply([])
            ConnectClient().list_vaults()
        self.assertEqual(Fake.seen[0][2]["Authorization"], f"Bearer {TOKEN}")

    def test_health_sends_no_token_and_others_need_one(self) -> None:
        self.reply({"status": "ok", "offline": False})
        self.assertEqual(self.client.health(), opw.Health("ok", False))
        self.assertNotIn("Authorization", Fake.seen[0][2])
        with mock.patch.dict(os.environ, {opw.client.TOKEN_ENV: ""}), self.assertRaises(opw.AuthError):
            ConnectClient(self.url).list_vaults()

    def test_names_are_encoded(self) -> None:
        self.reply(item_json())
        self.client.get_item("a/b ?#%", vault="x&y z")
        self.assertEqual(Fake.seen[0][1], "/v1/items/a%2Fb%20%3F%23%25?vault=x%26y%20z")
        for bad in ("", ".", ".."):
            with self.assertRaises(ValueError):
                self.client.get_item(bad)

    def test_references_and_fields_are_checked_without_echoing(self) -> None:
        for call in (lambda: self.client.resolve(SECRET), lambda: self.client.resolve_many({"a": SECRET})):
            with self.assertRaises(ValueError) as raised:
                call()
            self.assert_clean(raised.exception)
        with self.assertRaises(TypeError):
            self.client.create_item("V", "t", fields=[{"label": "n", "value": 5}])
        with self.assertRaises(ValueError):
            self.client.update_item("t", fields=[{"label": "n"}])
        self.assertEqual(Fake.seen, [])
        self.assertNotIn(SECRET, repr(FieldInput("a", SECRET)))

    def test_wire_format(self) -> None:
        self.reply(item_json())
        self.client.update_item("it1", tags=[], notes="", fields=[FieldInput("old", delete=True), FieldInput("a", "")])
        method, path, _, body = Fake.seen[0]
        self.assertEqual((method, path), ("PATCH", "/v1/items/it1"))
        self.assertEqual(
            json.loads(body),
            {"tags": [], "notes": "", "fields": [{"label": "old", "type": "delete"}, {"label": "a", "value": ""}]},
        )
        self.reply(b"", 204)
        self.client.delete_item("it1", vault="V")
        self.assertEqual(Fake.seen[1][0:2], ("DELETE", "/v1/items/it1?vault=V"))


class VendoredCopyTest(unittest.TestCase):
    def test_the_ansible_collection_has_the_same_client(self) -> None:
        integrations = Path(__file__).resolve().parents[2]
        copy = integrations / "ansible/ansible_collections/openpassword/connect/plugins/module_utils/client.py"
        source = integrations / "python/src/openpassword_connect/client.py"
        if not copy.exists():
            self.skipTest("Ansible collection not present")
        self.assertEqual(copy.read_bytes(), source.read_bytes(), f"run: cp {source} {copy}")


if __name__ == "__main__":
    unittest.main()
