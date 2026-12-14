"""Client for the OpenPassword Connect API (``opw connect serve``). Standard library only.

The client does no cryptography: the Connect server decrypts and encrypts on the machine it runs on, and this
module sends and receives JSON. Whoever can read the traffic or the access token can read the secrets, so use
HTTPS for anything but a loopback address.

Secrets are returned as :class:`SecretStr`, a ``str`` whose ``repr`` is redacted. The client logs nothing, and its
exception messages never contain the access token or the values you sent.

This file is self-contained on purpose: the Ansible collection ships an identical copy of it
(integrations/ansible/.../plugins/module_utils/client.py).
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import os
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, NoReturn, TypeVar, Union

__version__ = "0.1.0"
_T = TypeVar("_T")

URL_ENV = "OPENPASSWORD_CONNECT_URL"
TOKEN_ENV = "OPENPASSWORD_CONNECT_TOKEN"
ALLOW_HTTP_ENV = "OPENPASSWORD_CONNECT_ALLOW_HTTP"
DEFAULT_URL = "http://127.0.0.1:8484"

# a Connect access token, or an OIDC ID token (JWT) for a server with a trust rule
_TOKEN_RE = re.compile(r"opwc_[A-Za-z0-9_-]+|[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
_REF_PREFIX = "opw://"

__all__ = [
    "AmbiguousError",
    "AuthError",
    "BadRequestError",
    "ConflictError",
    "ConnectClient",
    "ConnectError",
    "Environment",
    "EnvironmentSummary",
    "Field",
    "FieldInput",
    "FileInfo",
    "ForbiddenError",
    "Health",
    "Item",
    "ItemSummary",
    "NotFoundError",
    "SecretStr",
    "Section",
    "UnavailableError",
    "Url",
    "Variable",
    "Vault",
    "VaultRef",
]


class SecretStr(str):
    """A secret value. Behaves like ``str``, but ``repr()`` (and so containers, debuggers and ``%r``) hides it.

    ``str()``, ``format()`` and ``print()`` give the value: that is what it is for.
    """

    __slots__ = ()

    def __repr__(self) -> str:
        return "SecretStr('**********')"


# ───────────────────────────── errors ─────────────────────────────


class ConnectError(Exception):
    """A request failed. ``status`` is the HTTP status (0: no response), ``code`` the server's error code."""

    def __init__(self, message: str, *, status: int = 0, code: str = "error") -> None:
        super().__init__(message)
        self.message = message
        self.status = status
        self.code = code


class BadRequestError(ConnectError):
    """The request isn't valid (400, 413)."""


class AuthError(ConnectError):
    """No, unknown, expired or revoked access token (401)."""


class ForbiddenError(ConnectError):
    """Outside the token's vaults, a read-only token, or the account isn't allowed (403)."""


class NotFoundError(ConnectError):
    """No such vault, item, field or environment (404)."""


class AmbiguousError(ConnectError):
    """A name matches more than one vault or item: use the id (code ``ambiguous``)."""


class ConflictError(ConnectError):
    """The item changed elsewhere while saving (409)."""


class UnavailableError(ConnectError):
    """Connect, or the OpenPassword server behind it, can't be reached (503 or no response)."""


_BY_STATUS: dict[int, type[ConnectError]] = {
    400: BadRequestError,
    401: AuthError,
    403: ForbiddenError,
    404: NotFoundError,
    409: ConflictError,
    413: BadRequestError,
    503: UnavailableError,
}


# ───────────────────────────── models ─────────────────────────────


@dataclass(frozen=True)
class Health:
    status: str
    offline: bool


@dataclass(frozen=True)
class VaultRef:
    id: str
    name: str | None


@dataclass(frozen=True)
class Vault:
    id: str
    name: str
    description: str
    type: str
    permission: str
    permissions: tuple[str, ...]
    items: int
    members: int | None
    travel_safe: bool
    created_at: str | None
    updated_at: str | None


@dataclass(frozen=True)
class ItemSummary:
    id: str
    title: str
    category: str
    vault: VaultRef
    state: str
    favorite: bool
    tags: tuple[str, ...]
    version: int
    created_at: str | None
    updated_at: str | None
    # can hold the first line of a note, or credentials in a URL
    subtitle: str = field(default="", repr=False)
    urls: tuple[str, ...] = field(default=(), repr=False)


@dataclass(frozen=True)
class Section:
    id: str
    label: str


@dataclass(frozen=True)
class FileInfo:
    id: str
    name: str
    size: int
    mime: str | None


@dataclass(frozen=True)
class Url:
    label: str
    url: str = field(repr=False)
    primary: bool = False


@dataclass(frozen=True)
class Field:
    id: str
    label: str
    type: str
    section: Section
    value: SecretStr | None = field(default=None, repr=False)
    purpose: str | None = None
    #: the ``opw://`` reference of this field (none for passkeys)
    reference: str | None = None
    #: current one-time code, for ``otp`` fields
    totp: SecretStr | None = field(default=None, repr=False)
    totp_remaining: int | None = None
    options: tuple[str, ...] = ()
    address: Mapping[str, str] | None = field(default=None, repr=False)
    file: FileInfo | None = None


@dataclass(frozen=True)
class Item:
    id: str
    title: str
    category: str
    vault: VaultRef
    state: str
    favorite: bool
    tags: tuple[str, ...]
    version: int
    created_at: str | None
    updated_at: str | None
    sections: tuple[Section, ...]
    fields: tuple[Field, ...]
    urls: tuple[Url, ...] = ()
    notes: SecretStr = field(default=SecretStr(""), repr=False)
    files: tuple[FileInfo, ...] = ()

    def field(self, label: str, section: str | None = None) -> Field | None:
        """The first field with this label or id (case-insensitive), optionally in a section (label or id)."""
        want = label.strip().casefold()
        for f in self.fields:
            if f.id != label and f.label.strip().casefold() != want:
                continue
            if section is None or f.section.id == section or f.section.label.casefold() == section.casefold():
                return f
        return None

    def value(self, label: str, section: str | None = None) -> SecretStr:
        """The value of a field; :class:`NotFoundError` when there is no such field or it has no text value."""
        f = self.field(label, section)
        if f is None or f.value is None:
            raise NotFoundError(f'No value for field "{label}" in "{self.title}"', status=404, code="not_found")
        return f.value


@dataclass(frozen=True)
class EnvironmentSummary:
    id: str
    name: str
    vault: VaultRef
    updated_at: str | None
    #: variable names (no values)
    variables: tuple[str, ...]


@dataclass(frozen=True)
class Variable:
    name: str
    secret: bool
    value: SecretStr = field(repr=False, default=SecretStr(""))


@dataclass(frozen=True)
class Environment:
    id: str
    name: str
    vault: VaultRef
    updated_at: str | None
    variables: tuple[Variable, ...]
    #: name → value
    values: dict[str, SecretStr] = field(default_factory=dict, repr=False)


@dataclass(frozen=True)
class FieldInput:
    """A field to set when creating or updating an item.

    ``type`` is ``text``, ``concealed`` (or ``password``), ``otp``, ``url``, ``email``… A new field without a type
    is plain text (unless it's called "password"), so give ``concealed`` for secrets. ``delete=True`` removes it.
    """

    label: str
    value: str | None = field(default=None, repr=False)
    type: str | None = None
    section: str | None = None
    options: Sequence[str] | None = None
    address: Mapping[str, str] | None = field(default=None, repr=False)
    delete: bool = False


# Union, not "|": ansible-test's pylint rejects the operator on collections.abc types
FieldLike = Union[FieldInput, Mapping[str, Any]]


def _field_wire(f: FieldLike, sent: list[str]) -> dict[str, Any]:
    if isinstance(f, FieldInput):
        d: dict[str, Any] = {"label": f.label, "type": "delete" if f.delete else f.type, "value": f.value}
        d.update(section=f.section, options=None if f.options is None else list(f.options))
        d["address"] = None if f.address is None else dict(f.address)
    else:
        d = dict(f)
    out = {k: v for k, v in d.items() if v is not None}
    if not isinstance(out.get("label"), str) or not out["label"].strip():
        raise ValueError("Every field needs a label.")
    value = out.get("value")
    if value is not None:
        if not isinstance(value, str):
            raise TypeError(f'The value of field "{out["label"]}" must be a string.')
        sent.append(value)
    elif "address" not in out and out.get("type") != "delete":
        # the server ignores fields without a value: say so instead of silently doing nothing
        raise ValueError(f'Field "{out["label"]}" has no value.')
    sent.extend(str(v) for v in out.get("address", {}).values())
    return out


# ───────────────────────────── parsing ─────────────────────────────


def _vault_ref(d: Mapping[str, Any]) -> VaultRef:
    return VaultRef(d["id"], d.get("name"))


def _secret(v: Any) -> SecretStr | None:
    return None if v is None else SecretStr(v)


def _vault(d: Mapping[str, Any]) -> Vault:
    return Vault(
        id=d["id"],
        name=d["name"],
        description=d.get("description") or "",
        type=d.get("type") or "",
        permission=d.get("permission") or "",
        permissions=tuple(d.get("permissions") or ()),
        items=d.get("items", 0),
        members=d.get("members"),
        travel_safe=bool(d.get("travelSafe")),
        created_at=d.get("createdAt"),
        updated_at=d.get("updatedAt"),
    )


def _summary(d: Mapping[str, Any]) -> ItemSummary:
    return ItemSummary(
        id=d["id"],
        title=d["title"],
        category=d["category"],
        vault=_vault_ref(d["vault"]),
        state=d.get("state", "active"),
        favorite=bool(d.get("favorite")),
        tags=tuple(d.get("tags") or ()),
        version=d.get("version", 0),
        created_at=d.get("createdAt"),
        updated_at=d.get("updatedAt"),
        subtitle=d.get("subtitle") or "",
        urls=tuple(d.get("urls") or ()),
    )


def _file(d: Mapping[str, Any]) -> FileInfo:
    return FileInfo(d["id"], d["name"], d.get("size", 0), d.get("mime"))


def _field(d: Mapping[str, Any]) -> Field:
    section = d.get("section") or {}
    return Field(
        id=d["id"],
        label=d.get("label") or "",
        type=d["type"],
        section=Section(section.get("id") or "", section.get("label") or ""),
        value=_secret(d.get("value")),
        purpose=d.get("purpose"),
        reference=d.get("reference"),
        totp=_secret(d.get("totp")),
        totp_remaining=d.get("totpRemaining"),
        options=tuple(d.get("options") or ()),
        address=d.get("address"),
        file=_file(d["file"]) if d.get("file") else None,
    )


def _item(d: Mapping[str, Any]) -> Item:
    return Item(
        id=d["id"],
        title=d["title"],
        category=d["category"],
        vault=_vault_ref(d["vault"]),
        state=d.get("state", "active"),
        favorite=bool(d.get("favorite")),
        tags=tuple(d.get("tags") or ()),
        version=d.get("version", 0),
        created_at=d.get("createdAt"),
        updated_at=d.get("updatedAt"),
        sections=tuple(Section(s["id"], s.get("label") or "") for s in d.get("sections") or ()),
        fields=tuple(_field(f) for f in d.get("fields") or ()),
        urls=tuple(Url(u.get("label") or "", u["url"], bool(u.get("primary"))) for u in d.get("urls") or ()),
        notes=SecretStr(d.get("notes") or ""),
        files=tuple(_file(f) for f in d.get("files") or ()),
    )


def _env_summary(d: Mapping[str, Any]) -> EnvironmentSummary:
    return EnvironmentSummary(d["id"], d["name"], _vault_ref(d["vault"]), d.get("updatedAt"), tuple(d["variables"]))


def _environment(d: Mapping[str, Any]) -> Environment:
    return Environment(
        id=d["id"],
        name=d["name"],
        vault=_vault_ref(d["vault"]),
        updated_at=d.get("updatedAt"),
        variables=tuple(Variable(v["name"], bool(v["secret"]), SecretStr(v["value"])) for v in d["variables"]),
        values={k: SecretStr(v) for k, v in d["values"].items()},
    )


# ───────────────────────────── client ─────────────────────────────


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would carry the access token to wherever the response says."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def _is_loopback(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _check_url(url: str, allow_insecure_http: bool) -> tuple[str, str, str]:
    """(base url, scheme, host). Errors don't echo the URL: it could contain credentials."""
    try:
        p = urllib.parse.urlsplit(url.strip())
        host = p.hostname
        p.port  # noqa: B018 - raises on a bad port
    except ValueError:
        host, p = None, None
    if p is None or p.scheme not in ("http", "https") or not host:
        raise ValueError("The Connect URL must look like http://127.0.0.1:8484 or https://connect.example.com")
    if p.username is not None or p.password is not None or p.query or p.fragment:
        raise ValueError("The Connect URL can't contain credentials, a query or a fragment.")
    if p.scheme == "http" and not allow_insecure_http and not _is_loopback(host):
        raise ValueError(
            f"Refusing to send the access token to {host} over plain HTTP. Use https, or allow_insecure_http=True "
            f"({ALLOW_HTTP_ENV}=1) on a network you trust."
        )
    return f"{p.scheme}://{p.netloc}{p.path.rstrip('/')}", p.scheme, host


def _redact(message: str, secrets: Iterable[str]) -> str:
    """Some server messages quote what was sent (an invalid date, say): take those values out."""
    forms = {form for value in secrets for form in (value, value.strip()) if form}
    for s in sorted(forms, key=len, reverse=True):
        message = message.replace(s, "***") if len(s) >= 4 else message.replace(f'"{s}"', '"***"')
    return message


def _segment(value: str) -> str:
    # "." and ".." would be resolved away as path segments
    if value in ("", ".", ".."):
        raise ValueError("That name can't be used in a URL: use the id.")
    return urllib.parse.quote(value, safe="")


def _check_ref(reference: str) -> str:
    # not echoed: passing a value instead of a reference is an easy mistake
    if not isinstance(reference, str) or not reference.strip().startswith(_REF_PREFIX):
        raise ValueError("Secret references look like opw://vault/item/field")
    return reference


class ConnectClient:
    """A Connect server, with one access token.

    ``token`` is an ``opwc_…`` access token, or an OIDC ID token when the server trusts your workload's issuer.

    ``url`` and ``token`` default to ``OPENPASSWORD_CONNECT_URL`` (else ``http://127.0.0.1:8484``) and
    ``OPENPASSWORD_CONNECT_TOKEN``. Plain HTTP to another machine is refused unless ``allow_insecure_http``.
    ``health()`` needs no token.
    """

    def __init__(
        self,
        url: str | None = None,
        token: str | None = None,
        *,
        timeout: float = 30.0,
        allow_insecure_http: bool | None = None,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        if allow_insecure_http is None:
            allow_insecure_http = os.environ.get(ALLOW_HTTP_ENV, "").lower() in ("1", "true", "yes", "on")
        self.url, scheme, host = _check_url(url or os.environ.get(URL_ENV) or DEFAULT_URL, allow_insecure_http)
        token = (token or os.environ.get(TOKEN_ENV) or "").strip()
        # checked here: an invalid header value would otherwise be quoted in http.client's exception
        if token and not _TOKEN_RE.fullmatch(token):
            raise ValueError("That isn't a Connect access token (opwc_…) or an OIDC ID token.")
        self._token = SecretStr(token)
        self._timeout = timeout
        handlers: list[urllib.request.BaseHandler] = [_NoRedirect()]
        # a proxy would see a plain-HTTP request whole, token included
        if scheme == "http" or _is_loopback(host):
            handlers.append(urllib.request.ProxyHandler({}))
        if ssl_context is not None:
            handlers.append(urllib.request.HTTPSHandler(context=ssl_context))
        self._opener = urllib.request.build_opener(*handlers)

    def __repr__(self) -> str:
        return f"ConnectClient(url={self.url!r})"

    # ── requests ──

    def _request(
        self,
        method: str,
        path: Sequence[str],
        *,
        query: Mapping[str, str | None] | None = None,
        body: Mapping[str, Any] | None = None,
        sent: Sequence[str] = (),
        auth: bool = True,
    ) -> Any:
        url = self.url + "/v1/" + "/".join(_segment(p) for p in path)
        params = {k: v for k, v in (query or {}).items() if v is not None}
        if params:
            url += "?" + urllib.parse.urlencode(params, quote_via=urllib.parse.quote)
        headers = {"Accept": "application/json", "User-Agent": f"openpassword-connect-python/{__version__}"}
        if auth:
            if not self._token:
                raise AuthError(f"No access token: pass token= or set {TOKEN_ENV}.", status=401, code="unauthorized")
            headers["Authorization"] = SecretStr(f"Bearer {self._token}")
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(url, data=data, headers=headers, method=method)

        # Exceptions are raised outside the except blocks, so none of them carries the request or response along.
        status, raw, failure = 0, b"", ""
        try:
            with self._opener.open(request, timeout=self._timeout) as response:
                status, raw = response.status, response.read()
        except urllib.error.HTTPError as e:
            status = e.code
            try:
                raw = e.read()
            except (OSError, http.client.HTTPException):
                raw = b""
            finally:
                e.close()
        except urllib.error.URLError as e:
            failure = str(e.reason)
        except (OSError, http.client.HTTPException) as e:
            failure = type(e).__name__
        if failure:
            raise UnavailableError(f"Can't reach Connect at {self.url}: {failure}", code="unreachable")
        if status == 204:
            return None
        parsed: Any = None
        ok = True
        try:
            parsed = json.loads(raw)
        except ValueError:
            ok = False
        if 200 <= status < 300:
            if not ok:
                self._bad_response(status)
            return parsed
        error = parsed.get("error") if isinstance(parsed, dict) else None
        if not isinstance(error, dict):
            error = {}
        code = str(error.get("code") or "error")
        message = _redact(str(error.get("message") or f"Request failed with HTTP {status}"), [*sent, self._token])
        kind = AmbiguousError if code == "ambiguous" else _BY_STATUS.get(status, ConnectError)
        raise kind(message, status=status, code=code)

    def _bad_response(self, status: int) -> NoReturn:
        raise ConnectError(
            f"{self.url} didn't answer like a Connect server (HTTP {status}).", status=status, code="invalid_response"
        )

    def _parse(self, parser: Callable[[Any], _T], data: Any) -> _T:
        try:
            return parser(data)
        except (KeyError, TypeError, AttributeError, ValueError):
            pass
        self._bad_response(200)

    def _get(self, parser: Callable[[Any], _T], method: str, path: Sequence[str], **kw: Any) -> _T:
        return self._parse(parser, self._request(method, path, **kw))

    def _list(self, parser: Callable[[Any], _T], path: Sequence[str], **kw: Any) -> list[_T]:
        return self._parse(lambda data: [parser(d) for d in data], self._request("GET", path, **kw))

    # ── health and secrets ──

    def health(self) -> Health:
        return self._get(lambda d: Health(d["status"], bool(d["offline"])), "GET", ["health"], auth=False)

    def resolve(self, reference: str) -> SecretStr:
        """The value of ``opw://vault/item/[section/]field[?attribute=otp]``."""
        return self._get(
            lambda d: SecretStr(d["value"]), "GET", ["secrets"], query={"ref": _check_ref(reference)}
        )

    def resolve_many(self, references: Mapping[str, str]) -> dict[str, SecretStr]:
        """``{name: reference}`` → ``{name: value}`` in one request; fails as a whole if one can't be resolved."""
        refs = {name: _check_ref(r) for name, r in references.items()}
        if not refs:
            return {}
        return self._get(
            lambda d: {k: SecretStr(d["values"][k]) for k in refs}, "POST", ["secrets"], body={"references": refs}
        )

    # ── vaults and environments ──

    def list_vaults(self) -> list[Vault]:
        return self._list(_vault, ["vaults"])

    def get_vault(self, vault: str) -> Vault:
        return self._get(_vault, "GET", ["vaults", vault])

    def list_environments(self, vault: str | None = None) -> list[EnvironmentSummary]:
        return self._list(_env_summary, ["environments"], query={"vault": vault})

    def get_environment(self, environment: str, vault: str | None = None) -> Environment:
        """One environment by name or id, with its values."""
        return self._get(_environment, "GET", ["environments", environment], query={"vault": vault})

    # ── items ──

    def list_items(
        self,
        vault: str | None = None,
        *,
        category: str | Sequence[str] | None = None,
        tag: str | None = None,
        search: str | None = None,
    ) -> list[ItemSummary]:
        """Item summaries (no values). Archived and deleted items aren't listed."""
        if category is not None and not isinstance(category, str):
            category = ",".join(category) or None
        query = {"vault": vault, "category": category, "tag": tag, "search": search}
        return self._list(_summary, ["items"], query=query)

    def find_items(self, title: str, vault: str | None = None) -> list[ItemSummary]:
        """Items with exactly this title (ignoring case and surrounding spaces)."""
        want = title.strip().casefold()
        return [i for i in self.list_items(vault, search=title.strip()) if i.title.strip().casefold() == want]

    def get_item(self, item: str, vault: str | None = None) -> Item:
        """One item by id or name, values included. ``vault`` settles names used in several vaults."""
        return self._get(_item, "GET", ["items", item], query={"vault": vault})

    def create_item(
        self,
        vault: str,
        title: str,
        *,
        category: str = "login",
        fields: Iterable[FieldLike] = (),
        tags: Sequence[str] | None = None,
        notes: str | None = None,
        urls: Sequence[str | Mapping[str, str]] | None = None,
        favorite: bool | None = None,
    ) -> Item:
        body, sent = self._item_body(fields, title=title, tags=tags, notes=notes, urls=urls, favorite=favorite)
        body.update(vault=vault, category=category)
        return self._get(_item, "POST", ["items"], body=body, sent=sent)

    def update_item(
        self,
        item: str,
        *,
        vault: str | None = None,
        title: str | None = None,
        fields: Iterable[FieldLike] | None = None,
        tags: Sequence[str] | None = None,
        notes: str | None = None,
        urls: Sequence[str | Mapping[str, str]] | None = None,
        favorite: bool | None = None,
    ) -> Item:
        """Changes what you pass; ``tags`` and ``urls`` replace the lists. ``vault`` only narrows the lookup."""
        body, sent = self._item_body(fields, title=title, tags=tags, notes=notes, urls=urls, favorite=favorite)
        return self._get(_item, "PATCH", ["items", item], query={"vault": vault}, body=body, sent=sent)

    def delete_item(self, item: str, vault: str | None = None) -> None:
        """Moves the item to Recently Deleted."""
        self._request("DELETE", ["items", item], query={"vault": vault})

    @staticmethod
    def _item_body(
        fields: Iterable[FieldLike] | None,
        *,
        title: str | None,
        tags: Sequence[str] | None,
        notes: str | None,
        urls: Sequence[str | Mapping[str, str]] | None,
        favorite: bool | None,
    ) -> tuple[dict[str, Any], list[str]]:
        sent: list[str] = []
        body: dict[str, Any] = {}
        if title is not None:
            body["title"] = title
        if tags is not None:
            if isinstance(tags, str):
                raise TypeError("tags must be a list of strings.")
            body["tags"] = list(tags)
        if notes is not None:
            body["notes"] = notes
            sent.append(notes)
        if urls is not None:
            if isinstance(urls, str):
                raise TypeError("urls must be a list.")
            body["urls"] = [u if isinstance(u, str) else dict(u) for u in urls]
        if favorite is not None:
            body["favorite"] = favorite
        if fields is not None:
            body["fields"] = [_field_wire(f, sent) for f in fields]
        return body, sent
