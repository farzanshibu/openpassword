"""The client: an account unlocked in memory, kept up to date with delta syncs.

Everything is decrypted and encrypted here with the account's keys; the server only ever sees ciphertext. The
same protocol and rules as the TypeScript SDK (packages/sdk/src/client.ts), so items written by one read the
same in the other and in the apps.
"""

from __future__ import annotations

import copy
import functools
import json
import os
import re
import ssl
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal, NoReturn

from . import _crypto, _items, _refs, _srp
from ._api import Api, ApiError, NetworkError, to_error
from ._encoding import _JS_SPACE, from_b64, from_utf8, js_trim
from .errors import (
    AuthError,
    ConflictError,
    ForbiddenError,
    InvalidError,
    NotFoundError,
    OpenPasswordError,
)
from .models import (
    Account,
    Document,
    Environment,
    EnvironmentSummary,
    FieldInput,
    FileInput,
    Item,
    ItemSummary,
    SecretStr,
    User,
    Variable,
    Vault,
    VaultRef,
    _when,
)

__all__ = ["Client", "ServiceToken", "parse_service_token"]

TOKEN_ENV = "OPENPASSWORD_SERVICE_ACCOUNT_TOKEN"
DEFAULT_DEVICE_NAME = "OpenPassword Python SDK"
MAX_FILE = 50 * 1024 * 1024
_MIME = {
    "pdf": "application/pdf",
    "txt": "text/plain",
    "json": "application/json",
    "png": "image/png",
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
    "csv": "text/csv",
    "zip": "application/zip",
    "pem": "application/x-pem-file",
}

FieldLike = FieldInput | Mapping[str, Any]
#: a variable's value, or {"value": …, "secret": bool}
VariableLike = str | Mapping[str, Any]


# ───────────────────────────── signing in ─────────────────────────────


@dataclass(frozen=True)
class ServiceToken:
    """What a service account token holds: ``opw_sa_`` + base64url(JSON {v: 1, url, email, secretKey, password})."""

    url: str
    email: str
    secret_key: str
    password: str

    def __repr__(self) -> str:
        return f"ServiceToken(url={self.url!r}, email={self.email!r})"


def parse_service_token(token: str) -> ServiceToken:
    bad = AuthError(
        "That isn't a valid OpenPassword service account token.",
        hint="Tokens start with opw_sa_. Create one in the admin console under Developer.",
        server_code="bad_token",
    )
    t0 = js_trim(token) if isinstance(token, str) else ""
    if not t0.startswith("opw_sa_"):
        raise bad
    try:
        t = json.loads(from_utf8(from_b64(t0[len("opw_sa_") :])))
    except ValueError:
        raise bad from None
    if not isinstance(t, dict) or isinstance(t.get("v"), bool) or t.get("v") != 1:
        raise bad
    if not all(isinstance(t.get(k), str) for k in ("url", "email", "secretKey", "password")):
        raise bad
    return ServiceToken(t["url"], t["email"], t["secretKey"], t["password"])


@dataclass(frozen=True)
class _Session:
    server: str
    token: str
    keys: _crypto.UnlockedKeyset
    user: dict[str, Any]
    account: dict[str, Any]
    kind: Literal["service", "user"]

    def __repr__(self) -> str:
        return f"_Session(server={self.server!r}, kind={self.kind!r})"


class _MfaRequired(Exception):
    def __init__(self, finish: Callable[[dict[str, Any]], _Session]) -> None:
        super().__init__("Two-factor authentication required")
        self.finish = finish


def _login(api: Api, server: str, email: str, secret_key: str, password: str, device_name: str, kind: Literal["service", "user"]) -> _Session:
    """SRP-6a sign-in and keyset unlock (session.ts login). Raises _MfaRequired when a second factor is needed."""
    email = js_trim(email).lower()
    st = api.srp_start(email)
    if not isinstance(st, dict):
        raise OpenPasswordError("The server sent an unexpected answer.")
    if st.get("authMethod") == "sso":
        raise AuthError("This account signs in with single sign-on, which isn't supported here.", hint="For automation, use a service account token.")
    iterations = st.get("iterations")
    if not all(isinstance(st.get(k), str) for k in ("salt", "B", "handshakeId")) or not isinstance(iterations, int) or iterations < 1:
        raise OpenPasswordError("The server sent an unexpected answer.")
    try:
        keys = _crypto.derive_keys(password, secret_key, email, st["salt"], iterations)
        proof = _srp.client_proof(keys.auth_key, st["B"])
    except ValueError as e:  # SrpError, or a salt that isn't base64
        raise OpenPasswordError(f"The server sent an unexpected answer ({e}).") from None
    r = api.srp_verify({"handshakeId": st["handshakeId"], "A": proof.A, "M1": proof.M1, "deviceName": device_name})
    if not isinstance(r, dict) or not _srp.same_proof(proof.M2, r.get("M2")):
        raise AuthError("The server couldn't prove it knows your account. Don't continue signing in.", server_code="server_proof")

    def finish(session: dict[str, Any]) -> _Session:
        try:
            unlocked = _crypto.unlock_keyset(keys.enc_key, session["keyset"])
        except (_crypto.DecryptionError, _crypto.KeyMismatchError, ValueError, KeyError) as e:
            raise OpenPasswordError(f"Couldn't open the account's keys: {e}") from None
        return _Session(server, session["token"], unlocked, session.get("user") or {}, session.get("account") or {}, kind)

    if r.get("mfaRequired"):
        token = r["mfaToken"]
        raise _MfaRequired(lambda factor: finish(api.mfa_verify({"mfaToken": token, **factor})))
    return finish(r)


def _sign_in_with_token(token: str, device_name: str, timeout: float, ssl_context: ssl.SSLContext | None) -> _Session:
    t = parse_service_token(token)
    server = t.url.rstrip("/")
    api = Api(server, timeout=timeout, ssl_context=ssl_context)
    try:
        return _login(api, server, t.email, t.secret_key, t.password, device_name, "service")
    except _MfaRequired:
        raise AuthError("This service account asks for two-factor authentication, which service accounts can't use.") from None
    except ApiError as e:
        if e.status == 401:
            raise AuthError(
                "The service account token was rejected: the service account may have been deleted, or its token rotated or expired.",
                status=401,
                server_code="bad_token",
            ) from None
        raise to_error(e, server) from None
    except NetworkError as e:
        raise to_error(e, server) from None


def _sign_in_with_credentials(
    server: str,
    email: str,
    secret_key: str,
    password: str,
    two_factor: Callable[[], str] | None,
    device_name: str,
    timeout: float,
    ssl_context: ssl.SSLContext | None,
) -> _Session:
    server = server.rstrip("/")
    api = Api(server, timeout=timeout, ssl_context=ssl_context)
    try:
        try:
            return _login(api, server, email, secret_key, password, device_name, "user")
        except _MfaRequired as m:
            if two_factor is None:
                raise AuthError("This account uses two-factor authentication: pass two_factor, a function that returns the code.") from None
            code = js_trim(str(two_factor()))
            ws = re.escape(_JS_SPACE)
            factor = {"code": re.sub(f"[{ws}]", "", code)} if re.fullmatch(f"[0-9][0-9{ws}]{{5,7}}", code) else {"recoveryCode": code}
            return m.finish(factor)
    except ApiError as e:
        if e.status == 401:
            raise AuthError(e.message or "Incorrect email address, Secret Key or password.", status=401, server_code=e.code) from None
        raise to_error(e, server) from None
    except NetworkError as e:
        raise to_error(e, server) from None


# ───────────────────────────── the client ─────────────────────────────


class Client:
    """A signed-in OpenPassword account. Create one with :meth:`from_token` or :meth:`from_credentials`, and
    :meth:`close` it when done (or use it as a context manager)::

        with Client.from_token() as opw:      # OPENPASSWORD_SERVICE_ACCOUNT_TOKEN
            password = opw.resolve("opw://Production/db/password")

    Not thread-safe: use one client per thread.
    """

    server: str
    #: "service" (a service account token) or "user" (a person's credentials)
    kind: Literal["service", "user"]
    user: User
    account: Account

    _api: Api
    _ring: _crypto.KeyRing
    _relogin: Callable[[], _Session] | None
    _ttl: float
    _records: dict[str, Any] | None
    _data: _refs.Data
    #: item id → (version, iv + state, decrypted item), so a sync decrypts only what changed
    _decrypted: dict[str, tuple[int, str, dict[str, Any]]]
    _synced_at: float
    _closed: bool

    def __init__(self, *_: object, **__: object) -> None:
        raise TypeError("Use Client.from_token() or Client.from_credentials().")

    @classmethod
    def _create(
        cls,
        session: _Session,
        *,
        timeout: float,
        cache_ttl: float,
        relogin: Callable[[], _Session] | None,
        ssl_context: ssl.SSLContext | None,
    ) -> Client:
        self = object.__new__(cls)
        self.server = session.server
        self.kind = session.kind
        self.user = User._from(session.user)
        self.account = Account._from(session.account)
        self._api = Api(session.server, session.token, timeout=timeout, ssl_context=ssl_context)
        self._ring = _crypto.KeyRing(session.keys)
        self._relogin = relogin
        self._ttl = cache_ttl
        self._records = None
        self._data = _refs.Data([], {})
        self._decrypted = {}
        self._synced_at = 0.0
        self._closed = False
        try:
            self.sync()
        except BaseException:
            self.close()
            raise
        return self

    @classmethod
    def from_token(
        cls,
        token: str | None = None,
        *,
        device_name: str = DEFAULT_DEVICE_NAME,
        timeout: float = 15.0,
        cache_ttl: float = 0.0,
        ssl_context: ssl.SSLContext | None = None,
    ) -> Client:
        """Signs in with a service account token (default: the OPENPASSWORD_SERVICE_ACCOUNT_TOKEN environment
        variable). An expired session is renewed with the token when needed.

        ``cache_ttl``: seconds to reuse synced data before the next (delta) sync; 0 syncs before each call.
        ``timeout``: seconds to wait for the server. ``ssl_context``: for a server with a private CA, say.
        """
        tok = token if token is not None else os.environ.get(TOKEN_ENV)
        if not tok:
            raise AuthError(f"No credentials: pass a service account token or set {TOKEN_ENV}.")

        def relogin() -> _Session:
            return _sign_in_with_token(tok, device_name, timeout, ssl_context)

        return cls._create(relogin(), timeout=timeout, cache_ttl=cache_ttl, relogin=relogin, ssl_context=ssl_context)

    @classmethod
    def from_credentials(
        cls,
        server: str,
        email: str,
        secret_key: str,
        password: str,
        *,
        two_factor: Callable[[], str] | None = None,
        device_name: str = DEFAULT_DEVICE_NAME,
        timeout: float = 15.0,
        cache_ttl: float = 0.0,
        ssl_context: ssl.SSLContext | None = None,
    ) -> Client:
        """Signs in as a person: server address, email, Secret Key and account password. ``two_factor`` is called
        for the code (or a two-factor recovery code) when the account has two-factor authentication."""
        s = _sign_in_with_credentials(server, email, secret_key, password, two_factor, device_name, timeout, ssl_context)
        return cls._create(s, timeout=timeout, cache_ttl=cache_ttl, relogin=None, ssl_context=ssl_context)

    def __repr__(self) -> str:
        state = "closed" if self._closed else f"{len(self._data.vaults)} vaults"
        return f"<openpassword.Client {self.kind} {self.server} ({state})>"

    def __reduce__(self) -> NoReturn:
        raise TypeError("A client holds the account's keys and can't be pickled.")

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # ───────────────────────────── plumbing ─────────────────────────────

    def _call(self, fn: Callable[[Api], Any]) -> Any:
        if self._closed:
            raise AuthError("This client was closed.")
        try:
            return fn(self._api)
        except (ApiError, NetworkError) as e:
            if isinstance(e, ApiError) and e.status == 401 and self._relogin is not None:
                # service account sessions are renewed transparently; vault keys never change, so the ones already
                # opened stay (the next sync drops those of vaults that are no longer shared)
                s = self._relogin()
                self._api.token = s.token
                self._ring.keys = s.keys
                try:
                    return fn(self._api)
                except (ApiError, NetworkError) as e2:
                    raise to_error(e2, self.server) from None
            raise to_error(e, self.server) from None

    def sync(self, full: bool = False) -> None:
        """Fetches what changed since the last sync (everything with ``full``)."""
        first = full or self._records is None
        since = None if first else (self._records or {}).get("serverTime") or None
        r = self._call(lambda api: api.sync(since))
        self._records = self._merge(None if first else self._records, r)
        self._apply()
        self._synced_at = time.monotonic()

    @staticmethod
    def _merge(prev: dict[str, Any] | None, r: Mapping[str, Any]) -> dict[str, Any]:
        """offline.ts mergeSyncRecords: every vault each time, the items that changed since the last sync."""
        items: dict[str, dict[str, Any]] = dict((it["id"], it) for it in prev["items"]) if prev else {}
        for rec in r.get("items") or []:
            if rec.get("deleted"):
                items.pop(rec["id"], None)
                continue
            have = items.get(rec["id"])
            if not have or have["version"] <= rec["version"]:
                items[rec["id"]] = rec
        vault_ids = {v["id"] for v in r.get("vaults") or []}
        return {
            "serverTime": r.get("serverTime"),
            "vaults": list(r.get("vaults") or []),
            "items": [it for it in items.values() if it["vaultId"] in vault_ids],
            "travelMode": bool(r.get("travelMode")),
        }

    def _apply(self) -> None:
        """session.ts applySync: opens vaults, decrypts items; what can't be opened is left out."""
        assert self._records is not None
        ring = self._ring
        vaults: list[dict[str, Any]] = []
        for rec in self._records["vaults"]:
            try:
                key = ring.vault_key(rec)
                attrs = _crypto.decrypt_json(key, rec["encAttrs"], _crypto.vault_aad(rec["id"]))
                if not isinstance(attrs, dict):
                    continue
                vaults.append(
                    {
                        **attrs,
                        "id": rec["id"],
                        "type": rec.get("type"),
                        "permission": rec.get("permission"),
                        "permissions": _items.vault_permissions(rec),
                        "createdAt": rec.get("createdAt"),
                        "updatedAt": rec.get("updatedAt"),
                        "memberCount": rec.get("memberCount"),
                        "travelSafe": rec.get("travelSafe"),
                    }
                )
            except (_crypto.DecryptionError, ValueError, KeyError, TypeError):
                continue
        ids = {v["id"] for v in vaults}
        for vid in list(ring.vault_keys):
            if vid not in ids:
                del ring.vault_keys[vid]
        records = {v["id"]: v for v in self._records["vaults"]}
        items: dict[str, dict[str, Any]] = {}
        seen: set[str] = set()
        for rec in self._records["items"]:
            if rec["vaultId"] not in ids:
                continue
            seen.add(rec["id"])
            cache_key = str(rec["enc"].get("iv", "")) + str(rec.get("state"))
            hit = self._decrypted.get(rec["id"])
            if hit and hit[0] == rec["version"] and hit[1] == cache_key and hit[2]["vaultId"] == rec["vaultId"]:
                items[rec["id"]] = hit[2]
                continue
            try:
                data = _crypto.decrypt_json(ring.vault_key(records[rec["vaultId"]]), rec["enc"], rec["id"])
                if not isinstance(data, dict):
                    continue
            except (_crypto.DecryptionError, ValueError, KeyError, TypeError):
                continue
            item = {**data, **self._state_from_server(data, rec), "history": data.get("history") or [], "id": rec["id"], "vaultId": rec["vaultId"], "version": rec["version"]}
            self._decrypted[rec["id"]] = (rec["version"], cache_key, item)
            items[rec["id"]] = item
        for gone in set(self._decrypted) - seen:
            del self._decrypted[gone]
        vaults.sort(key=lambda v: (v.get("type") != "personal", _items.collation_key(str(v.get("name", ""))), str(v.get("name", "")).swapcase()))
        self._data = _refs.Data(vaults, items)

    @staticmethod
    def _state_from_server(data: Mapping[str, Any], rec: Mapping[str, Any]) -> dict[str, Any]:
        """The server's record of active / archived / deleted wins over the copy inside the encrypted item."""
        archived = data.get("archivedAt")
        trashed = data.get("trashedAt")
        state = rec.get("state")
        if state == "active":
            return {"archivedAt": None, "trashedAt": None}
        if state == "archived":
            return {"archivedAt": archived if archived is not None else rec.get("updatedAt"), "trashedAt": None}
        if state == "trashed":
            return {"archivedAt": archived, "trashedAt": trashed if trashed is not None else rec.get("updatedAt")}
        return {"archivedAt": archived, "trashedAt": trashed}

    def _fresh(self) -> _refs.Data:
        if self._closed:
            raise AuthError("This client was closed.")
        if not self._synced_at or time.monotonic() - self._synced_at > self._ttl:
            self.sync()
        return self._data

    def _vault_key(self, vault_id: str) -> _crypto.AesKey:
        k = self._ring.vault_keys.get(vault_id)
        if k is None:
            raise ForbiddenError("You don't have access to that vault.")
        return k

    def _vault_name(self, vault_id: str) -> str | None:
        return next((v["name"] for v in self._data.vaults if v["id"] == vault_id), None)

    def _item(self, d: Mapping[str, Any]) -> Item:
        return Item._from(d, self._vault_name(d["vaultId"]))

    def _remember(self, rec: Mapping[str, Any]) -> None:
        if self._records is None:
            return
        self._records["items"] = [i for i in self._records["items"] if i["id"] != rec["id"]] + ([] if rec.get("deleted") else [dict(rec)])

    def _put(self, item: dict[str, Any], base_version: int) -> dict[str, Any]:
        # the vault permissions the server checks (create, edit, archive, delete, move), explained up front
        prev = self._data.items.get(item["id"]) if base_version else None
        missing = _items.missing_permission(
            self._data.vaults,
            _items.permissions_for_save(
                {"vaultId": prev["vaultId"], "state": _items.item_state(prev)} if prev else None,
                {"vaultId": item["vaultId"], "state": _items.item_state(item)},
            ),
        )
        if missing:
            raise ForbiddenError(f'You don\'t have permission to do that in "{missing[0]}" (needs "{missing[1]}").')
        enc = _crypto.encrypt_json(self._vault_key(item["vaultId"]), _items.item_payload(item), item["id"])
        body = {
            "vaultId": item["vaultId"],
            "enc": enc,
            "state": _items.item_state(item),
            "trashedAt": item.get("trashedAt"),
            "baseVersion": base_version,
            "fileIds": _items.item_file_ids(item),
        }
        rec = self._call(lambda api: api.put_item(item["id"], body))
        self._remember(rec)
        saved = {**item, "version": rec["version"]}
        self._decrypted[item["id"]] = (rec["version"], str(rec["enc"].get("iv", "")) + str(rec.get("state")), saved)
        self._data.items[item["id"]] = saved
        return saved

    def _change(self, item_id: str, mutate: Callable[[dict[str, Any]], dict[str, Any]]) -> dict[str, Any]:
        """Changes an item; when it changed elsewhere meanwhile, syncs and applies the change again (twice at most)."""
        attempt = 0
        while True:
            cur = self._data.items.get(item_id)
            if cur is None:
                raise NotFoundError("That item no longer exists.")
            try:
                return self._put(mutate(copy.deepcopy(cur)), cur["version"])
            except ConflictError as e:
                if e.status == 409 and attempt < 2:
                    attempt += 1
                    self.sync()
                    continue
                raise

    def _upload(self, vault_id: str, name: str, data: bytes, mime: str | None) -> dict[str, Any]:
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise InvalidError(f'The data of "{name}" must be bytes.')
        raw = bytes(data)
        if len(raw) > MAX_FILE:
            raise InvalidError("Files can be up to 50 MB.")
        if not raw:
            raise InvalidError("The file is empty.")
        enc = _crypto.encrypt_file(self._vault_key(vault_id), raw)
        out = self._call(lambda api: api.upload_file(vault_id, enc))
        ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
        return {"fileId": out["id"], "name": name, "size": len(raw), "mime": mime or _MIME.get(ext, "application/octet-stream"), "sha256": _crypto.file_digest(raw)}

    def _download(self, item: Mapping[str, Any], fld: Mapping[str, Any]) -> bytes:
        ref = fld.get("file")
        if not ref:
            raise NotFoundError(f'"{fld.get("label")}" has no file attached.')
        enc = self._call(lambda api: api.download_file(ref["fileId"]))
        try:
            return _crypto.decrypt_file(self._vault_key(item["vaultId"]), enc, ref.get("sha256"))
        except _crypto.DecryptionError:
            raise OpenPasswordError(
                "This file failed its integrity check: what the server sent isn't the file that was attached. Nothing was opened."
            ) from None

    def _item_for(self, d: _refs.Data, item: str, vault: str | None, include_trashed: bool = False) -> dict[str, Any]:
        return _refs.find_item(d, item, vault=_refs.find_vault(d, vault) if vault else None, include_archived=True, include_trashed=include_trashed)

    def _apply_fields(self, item: dict[str, Any], fields: Iterable[FieldLike], removals: Iterable[str] = ()) -> None:
        uploads: dict[str, FileInput] = {}
        templates: list[dict[str, Any]] = []
        for f in fields:
            if isinstance(f, FieldInput):
                t = f._template()
                if f.file is not None:
                    key = f"upload:{len(uploads)}"
                    uploads[key] = f.file
                    t.update(type="file", value=key)
                templates.append(t)
            elif isinstance(f, Mapping):
                templates.append(dict(f))
            else:
                raise TypeError("Fields are FieldInput objects or dicts like a JSON template's fields.")
        assignments = _items.template_assignments(templates) + _items.removal_assignments(item, removals)

        def upload_file(key: str) -> dict[str, Any]:
            u = uploads.get(key)
            if u is None:
                raise InvalidError("Give file fields as FieldInput(label, file=FileInput(name, data)).")
            return self._upload(item["vaultId"], u.name, u.data, u.mime)

        def resolve_reference(q: str) -> tuple[str, str]:
            t = _refs.find_item(self._data, q, include_archived=True)
            return t["id"], t["title"]

        _items.apply_assignments(item, assignments, {"upload_file": upload_file, "resolve_reference": resolve_reference})

    @staticmethod
    def _websites(urls: Sequence[str | Mapping[str, str]]) -> list[dict[str, Any]]:
        if isinstance(urls, str):
            raise TypeError("urls must be a list.")
        out = []
        for u in urls:
            if isinstance(u, str):
                out.append(_items.new_website(u))
            else:
                out.append({**_items.new_website(str(u["url"])), "label": u.get("label") or "website"})
        return out

    # ───────────────────────────── vaults ─────────────────────────────

    def list_vaults(self) -> list[Vault]:
        """The vaults you can open: Personal first, then by name."""
        return [Vault._from(v) for v in self._fresh().vaults]

    def get_vault(self, vault: str) -> Vault:
        """A vault by name (ignoring case) or id."""
        return Vault._from(_refs.find_vault(self._fresh(), vault))

    # ───────────────────────────── items ─────────────────────────────

    def list_items(
        self,
        vault: str | None = None,
        *,
        categories: str | Sequence[str] | None = None,
        tags: str | Sequence[str] | None = None,
        favorite: bool | None = None,
        search: str | None = None,
        include_archived: bool = False,
        include_deleted: bool = False,
        templates: bool = False,
    ) -> list[ItemSummary]:
        """Item summaries (no values), by title. ``categories`` like "login" or ["login", "api-credential"]; ``tags``
        matches nested tags too; ``search`` looks in titles, websites, tags and subtitles; ``templates`` lists item
        templates (starting points for new items) instead of items."""
        d = self._fresh()
        v = _refs.find_vault(d, vault) if vault else None
        cats = [_items.parse_category(c) for c in ([categories] if isinstance(categories, str) else categories or [])]
        tag_list = [tags] if isinstance(tags, str) else list(tags or [])
        needle = search.lower() if search else None
        out = []
        for i in d.items.values():
            if v and i["vaultId"] != v["id"]:
                continue
            if (i.get("template") is True) != templates:
                continue
            if i.get("trashedAt") and not include_deleted:
                continue
            if not i.get("trashedAt") and i.get("archivedAt") and not include_archived:
                continue
            if cats and i.get("category") not in cats:
                continue
            if tag_list and not any(_items.item_has_tag(i, t) for t in tag_list):
                continue
            if favorite and not i.get("favorite"):
                continue
            if needle:
                text = "\n".join([str(i.get("title", "")), "\n".join(w.get("url", "") for w in i.get("websites") or []), "\n".join(i.get("tags") or []), _items.item_subtitle(i)])
                if needle not in text.lower():
                    continue
            out.append(i)
        out.sort(key=lambda i: (_items.collation_key(str(i.get("title", ""))), i["id"]))
        return [self._summary(i) for i in out]

    def _summary(self, i: Mapping[str, Any]) -> ItemSummary:
        return ItemSummary(
            id=i["id"],
            title=str(i.get("title", "")),
            category=str(i.get("category", "")),
            vault=VaultRef(i["vaultId"], self._vault_name(i["vaultId"])),
            state="deleted" if i.get("trashedAt") else "archived" if i.get("archivedAt") else "active",
            favorite=bool(i.get("favorite")),
            tags=tuple(i.get("tags") or ()),
            version=int(i.get("version") or 0),
            created_at=_when(i.get("createdAt")),
            updated_at=_when(i.get("updatedAt")),
            subtitle=_items.item_subtitle(i),
            urls=tuple(w["url"] for w in i.get("websites") or [] if w.get("url")),
        )

    def get_item(self, item: str, vault: str | None = None) -> Item:
        """A decrypted item by id, title or website host ("github.com"); ``vault`` narrows the search. Archived and
        deleted items are found too (active ones first)."""
        return self._item(self._item_for(self._fresh(), item, vault, include_trashed=True))

    def create_item(
        self,
        vault: str | None,
        title: str = "",
        *,
        category: str = "login",
        fields: Iterable[FieldLike] = (),
        urls: Sequence[str | Mapping[str, str]] | None = None,
        tags: Sequence[str] | None = None,
        notes: str | None = None,
        favorite: bool = False,
    ) -> Item:
        """Creates an item from its category's template (as the apps do). ``vault`` None: the Personal vault, or the
        only vault you can edit. ``urls`` are the item's websites (strings or {"url", "label"})."""
        d = self._fresh()
        v = _refs.default_vault(d, vault)
        if not _items.vault_can(v, "create_items"):
            raise ForbiddenError(f'You can\'t add items to "{v["name"]}" (needs "Create items").')
        item = _items.new_item(_items.parse_category(category), v["id"], self.user.id)
        item["title"] = title
        if urls:
            item["websites"] = self._websites(urls)
        if tags is not None:
            if isinstance(tags, str):
                raise TypeError("tags must be a list of strings.")
            item["tags"] = list(tags)
        item["notes"] = notes if notes is not None else ""
        item["favorite"] = bool(favorite)
        self._apply_fields(item, fields)
        _items.tidy(item)
        item["createdAt"] = item["updatedAt"] = _items.now_ms()
        return self._item(self._put(item, 0))

    def update_item(
        self,
        item: str,
        *,
        vault: str | None = None,
        title: str | None = None,
        fields: Iterable[FieldLike] = (),
        remove_fields: Iterable[str] = (),
        urls: Sequence[str | Mapping[str, str]] | None = None,
        tags: Sequence[str] | None = None,
        notes: str | None = None,
        favorite: bool | None = None,
    ) -> Item:
        """Changes what you pass; ``urls`` and ``tags`` replace the lists. ``remove_fields``: labels, ids or
        "Section.label". The previous version goes into the item's history, as in the apps. ``vault`` only narrows
        the lookup (items aren't moved)."""
        if isinstance(remove_fields, str):
            raise TypeError("remove_fields must be a list of labels.")
        target = self._item_for(self._fresh(), item, vault)
        field_list = list(fields)
        removals = list(remove_fields)

        def mutate(cur: dict[str, Any]) -> dict[str, Any]:
            nxt = copy.deepcopy(cur)
            if title is not None:
                nxt["title"] = title
            if urls is not None:
                nxt["websites"] = self._websites(urls)
            if tags is not None:
                if isinstance(tags, str):
                    raise TypeError("tags must be a list of strings.")
                nxt["tags"] = list(tags)
            if notes is not None:
                nxt["notes"] = notes
            if favorite is not None:
                nxt["favorite"] = favorite
            self._apply_fields(nxt, field_list, removals)
            _items.tidy(nxt)
            return _items.with_history(cur, {**nxt, "updatedBy": self.user.id}, self.user.id)

        return self._item(self._change(target["id"], mutate))

    def delete_item(self, item: str, *, vault: str | None = None, archive: bool = False, permanent: bool = False) -> None:
        """Moves the item to Recently Deleted; ``archive=True`` archives it instead; ``permanent=True`` deletes it
        and its files for good."""
        if archive and permanent:
            raise InvalidError("Use either archive or permanent.")
        d = self._fresh()
        target = self._item_for(d, item, vault, include_trashed=permanent)
        if permanent:
            files = {
                f["file"]["fileId"]
                for f in _items.all_fields(target) + [x for h in target.get("history") or [] for x in _items.all_fields(h.get("snapshot") or {})]
                if (f.get("file") or {}).get("fileId")
            }
            self._call(lambda api: api.delete_item(target["id"]))
            for fid in files:
                try:
                    self._call(functools.partial(Api.delete_file, file_id=fid))
                except OpenPasswordError:
                    pass  # it may be gone with the item already
            self._data.items.pop(target["id"], None)
            self._decrypted.pop(target["id"], None)
            if self._records is not None:
                self._records["items"] = [i for i in self._records["items"] if i["id"] != target["id"]]
            return
        now = _items.now_ms()

        def mutate(cur: dict[str, Any]) -> dict[str, Any]:
            return {**cur, "archivedAt": now, "trashedAt": None} if archive else {**cur, "trashedAt": now}

        self._change(target["id"], mutate)

    def restore_item(self, item: str, *, vault: str | None = None) -> Item:
        """Brings an archived or deleted item back."""
        target = self._item_for(self._fresh(), item, vault, include_trashed=True)
        return self._item(self._change(target["id"], lambda cur: {**cur, "trashedAt": None, "archivedAt": None}))

    def get_file(self, item: str, *, vault: str | None = None, file_name: str | None = None) -> Document:
        """Downloads and decrypts an item's attachment (``file_name``: the file's name or its field's label, needed
        when the item has more than one). The contents are checked against the digest the item holds."""
        target = self._item_for(self._fresh(), item, vault)
        files = [f for f in _items.all_fields(target) if f.get("file")]
        if file_name:
            want = file_name.lower()
            f = next((x for x in files if str(x["file"].get("name", "")).lower() == want or str(x.get("label", "")).lower() == want), None)
        else:
            f = files[0] if len(files) == 1 else None
        if f is None:
            if files:
                raise InvalidError(f'"{target["title"]}" has {len(files)} files: pass file_name.', hint=", ".join(x["file"]["name"] for x in files))
            raise NotFoundError(f'"{target["title"]}" has no files.')
        data = self._download(target, f)
        return Document(str(f["file"].get("name", "")), str(f["file"].get("mime", "")), int(f["file"].get("size") or 0), data)

    # ───────────────────────────── secrets ─────────────────────────────

    def resolve_bytes(self, reference: str) -> SecretStr | bytes:
        """Like :meth:`resolve`, but a file field's contents come back as bytes."""
        parsed = _refs.parse_ref(reference)
        v = _refs.resolve_ref(self._fresh(), parsed, self._download).value
        return v if isinstance(v, bytes) else SecretStr(v)

    def resolve(self, reference: str) -> SecretStr:
        """The value ``opw://vault/item/[section/]field[?attribute=…]`` points to (a file field: its contents as
        UTF-8 text)."""
        v = self.resolve_bytes(reference)
        return SecretStr(from_utf8(v)) if isinstance(v, bytes) else v

    def resolve_many(self, references: Mapping[str, str]) -> dict[str, SecretStr]:
        """``{name: reference}`` → ``{name: value}``, with one sync for all of them. An error names the key."""
        self._fresh()
        ttl = self._ttl
        self._ttl = float("inf")
        out: dict[str, SecretStr] = {}
        try:
            for k, r in references.items():
                try:
                    out[k] = self.resolve(r)
                except OpenPasswordError as e:
                    e.message = f"{k}: {e.message}"
                    e.args = (e.message,)
                    raise
        finally:
            self._ttl = ttl
        return out

    def inject(self, template: str, env: Mapping[str, str] | None = None) -> str:
        """Replaces every ``{{ opw://… }}`` in a template. ``$VAR`` / ``${VAR}`` inside a reference come from ``env``
        (default: the process environment)."""
        d = self._fresh()

        def resolve(r: str) -> str:
            v = _refs.resolve_ref(d, _refs.parse_ref(r), self._download).value
            return from_utf8(v) if isinstance(v, bytes) else v

        return _refs.inject_template(template, resolve, env)

    # ───────────────────────────── environments ─────────────────────────────

    def list_environments(self, vault: str | None = None) -> list[EnvironmentSummary]:
        """Environments with their variable names (no values)."""
        d = self._fresh()
        v = _refs.find_vault(d, vault) if vault else None
        return [self._env_summary(i) for i in _refs.list_environments(d, v)]

    def _env_summary(self, i: Mapping[str, Any]) -> EnvironmentSummary:
        return EnvironmentSummary(
            id=i["id"],
            name=str(i.get("title", "")),
            vault=VaultRef(i["vaultId"], self._vault_name(i["vaultId"])),
            variables=tuple(v["name"] for v in _items.environment_variables(i)),
            created_at=_when(i.get("createdAt")),
            updated_at=_when(i.get("updatedAt")),
        )

    def get_environment(self, environment: str, vault: str | None = None) -> Environment:
        """An environment by name or id, with its values (values are used as stored: references in them aren't
        followed)."""
        d = self._fresh()
        item = _refs.find_environment(d, environment, _refs.find_vault(d, vault) if vault else None)
        _items.readable_variables(d.vaults, item)
        return self._environment(item)

    def _environment(self, item: Mapping[str, Any]) -> Environment:
        """Without the permission check: for values the caller could read, or gave."""
        variables = _items.environment_variables(item)
        return Environment(
            id=item["id"],
            name=str(item.get("title", "")),
            vault=VaultRef(item["vaultId"], self._vault_name(item["vaultId"])),
            notes=SecretStr(item.get("notes") or ""),
            variables=tuple(Variable(v["name"], v["secret"], SecretStr(v["value"])) for v in variables),
            values={v["name"]: SecretStr(v["value"]) for v in variables},
            created_at=_when(item.get("createdAt")),
            updated_at=_when(item.get("updatedAt")),
        )

    @staticmethod
    def _variables(variables: Mapping[str, VariableLike]) -> list[tuple[str, str, bool | None]]:
        out: list[tuple[str, str, bool | None]] = []
        for name, v in variables.items():
            value, secret = (v, None) if isinstance(v, str) else (v["value"], v.get("secret"))
            if not isinstance(value, str) or not (secret is None or isinstance(secret, bool)):
                raise TypeError('A variable is a string, or {"value": str, "secret": bool}.')
            out.append((name, value, secret))
        return out

    def create_environment(
        self,
        name: str,
        *,
        vault: str | None = None,
        variables: Mapping[str, VariableLike] | None = None,
        notes: str = "",
        tags: Sequence[str] = (),
    ) -> Environment:
        """Creates an environment; its name must be free in the vault. ``variables``: {"NAME": "value"}, or
        {"NAME": {"value": "info", "secret": False}} for one that isn't secret. ``vault`` None: the Personal vault, or
        the only vault you can edit."""
        if isinstance(tags, str):
            raise TypeError("tags must be a list of strings.")
        given = self._variables(variables or {})
        d = self._fresh()
        v = _refs.default_vault(d, vault)
        if not _items.vault_can(v, "create_items"):
            raise ForbiddenError(f'You can\'t add items to "{v["name"]}" (needs "Create items").')
        name = js_trim(name)
        if not name:
            raise InvalidError("The environment needs a name.")
        _refs.require_free_environment_name(d, v, name)
        item = _items.new_item("ENVIRONMENT", v["id"], self.user.id)
        _items.set_environment_variables(item, given)
        item.update(title=name, notes=notes, tags=list(tags))
        return self._environment(self._put(item, 0))

    def _change_environment(self, environment: str, vault: str | None, edit: Callable[[dict[str, Any]], None]) -> Environment:
        d = self._fresh()
        target = _refs.find_environment(d, environment, _refs.find_vault(d, vault) if vault else None)

        def mutate(cur: dict[str, Any]) -> dict[str, Any]:
            # the result has every value: refuse before saving, not after
            _items.readable_variables(self._data.vaults, cur)
            nxt = copy.deepcopy(cur)
            edit(nxt)
            return _items.with_history(cur, nxt, self.user.id)

        return self._environment(self._change(target["id"], mutate))

    def rename_environment(self, environment: str, new_name: str, *, vault: str | None = None) -> Environment:
        """Renames an environment; the name must be free in its vault."""
        name = js_trim(new_name)
        if not name:
            raise InvalidError("The environment needs a name.")

        def edit(item: dict[str, Any]) -> None:
            _refs.require_free_environment_name(self._data, _refs.find_vault(self._data, item["vaultId"]), name, item["id"])
            item["title"] = name

        return self._change_environment(environment, vault, edit)

    def set_variables(self, environment: str, variables: Mapping[str, VariableLike], *, vault: str | None = None, replace: bool = False) -> Environment:
        """Sets variables (see create_environment); the others stay, unless ``replace``. A plain string keeps whether
        an existing variable is secret. The previous version goes into the item's history."""
        given = self._variables(variables)
        return self._change_environment(environment, vault, lambda item: _items.set_environment_variables(item, given, replace))

    def unset_variables(self, environment: str, names: str | Sequence[str], *, vault: str | None = None) -> Environment:
        """Removes variables. All of them must exist, or nothing is changed."""
        wanted = [names] if isinstance(names, str) else list(names)

        def edit(item: dict[str, Any]) -> None:
            have = {v["name"] for v in _items.environment_variables(item)}
            missing = [n for n in wanted if n not in have]
            if missing:
                raise NotFoundError(f'"{item["title"]}" has no variable {", ".join(missing)}.')
            _items.remove_environment_variables(item, wanted)

        return self._change_environment(environment, vault, edit)

    def delete_environment(self, environment: str, *, vault: str | None = None, permanent: bool = False) -> None:
        """Moves an environment to Recently Deleted; ``permanent=True`` deletes it for good."""
        d = self._fresh()
        target = _refs.find_environment(d, environment, _refs.find_vault(d, vault) if vault else None)
        self.delete_item(target["id"], permanent=permanent)

    # ───────────────────────────── the end ─────────────────────────────

    def close(self) -> None:
        """Ends the server session and forgets the keys and data. Safe to call twice."""
        if getattr(self, "_closed", True):
            return
        self._closed = True
        try:
            self._api.signout()
        except (ApiError, NetworkError):
            pass
        self._api.token = None
        self._data = _refs.Data([], {})
        self._records = None
        self._decrypted = {}
        self._ring.forget()
        self._relogin = None
