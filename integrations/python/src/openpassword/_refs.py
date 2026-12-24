"""Secret references, finding vaults and items, and ``{{ opw://… }}`` templates.

Ported from packages/sdk/src (refs.ts, lookup.ts, inject.ts, environments.ts) so a reference resolves to the same
value, or fails with the same message, as with ``opw read`` and the TypeScript SDK::

    opw://<vault>/<item>/[<section>/]<field>[?attribute=<attribute> or ?ssh-format=<format>]

vault, item: name (ignoring case) or id. section, field: label or id; without a section the primary section is
searched first, then the others; also "username"/"password" (the sign-in fields), "notesPlain"/"notes", "title",
"website"/"url". attribute: value (default), otp/totp, type, id, label, public-key/fingerprint (SSH keys).
ssh-format: openssh or pkcs8, an SSH private key in that format whatever format it was saved in.
Segments may be percent-encoded (``%2F`` for a "/" in a name).
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl

from ._encoding import js_trim
from ._items import (
    all_fields,
    eq,
    field_by_purpose,
    hostname,
    is_concealed_field,
    primary_url,
    vault_can,
)
from ._otp import decode_uri_component, parse_otp, totp
from ._ssh import SSH_KEY_FORMATS, convert_ssh_key, inspect_ssh_key
from .errors import AmbiguousError, ForbiddenError, InvalidError, NotFoundError

REF_SCHEME = "opw://"
REF_ATTRIBUTES = ("value", "otp", "totp", "type", "id", "label", "public-key", "fingerprint")


@dataclass
class Data:
    """Opened vaults (dicts like openVault's) and decrypted items (id → dict), in sync order."""

    vaults: list[dict[str, Any]]
    items: dict[str, dict[str, Any]]


# ───────────────────────────── lookups (lookup.ts) ─────────────────────────────


def _ambiguous(kind: str, q: str, lines: Sequence[str]) -> AmbiguousError:
    more = ", or name the vault" if kind == "item" else ""
    body = "\n  ".join(lines)
    return AmbiguousError(f'More than one {kind} matches "{q}":\n  {body}', hint=f"Use the {kind} id instead{more}.")


def find_vault(d: Data, q: str) -> dict[str, Any]:
    by_id = next((v for v in d.vaults if v["id"] == q), None)
    if by_id:
        return by_id
    hits = [v for v in d.vaults if eq(v["name"], q)]
    if len(hits) == 1:
        return hits[0]
    if hits:
        raise _ambiguous("vault", q, [f"{v['id']}  {v['name']}" for v in hits])
    names = ", ".join(v["name"] for v in d.vaults) or "none"
    raise NotFoundError(f'No vault "{q}"', hint=f"Vaults: {names}")


def _describe(d: Data, i: Mapping[str, Any]) -> str:
    v = next((x for x in d.vaults if x["id"] == i["vaultId"]), None)
    url = primary_url(i)
    where = v["name"] if v else i["vaultId"]
    host = f", {hostname(url)}" if url else ""
    state = ", deleted" if i.get("trashedAt") else ", archived" if i.get("archivedAt") else ""
    return f"{i['id']}  {i['title']}  (vault {where}{host}{state})"


def find_item(
    d: Data,
    q: str,
    *,
    vault: Mapping[str, Any] | None = None,
    include_archived: bool = True,
    include_trashed: bool = False,
) -> dict[str, Any]:
    """By id, then by title (active items first, then archived), then by website host ("github.com")."""

    def in_scope(i: Mapping[str, Any]) -> bool:
        return vault is None or i["vaultId"] == vault["id"]

    by_id = d.items.get(q)
    if by_id and in_scope(by_id):
        return by_id
    # item templates are found by id only
    visible = [i for i in d.items.values() if in_scope(i) and i.get("template") is not True and (include_trashed or not i.get("trashedAt"))]
    tiers = [
        [i for i in visible if not i.get("trashedAt") and not i.get("archivedAt")],
        [i for i in visible if (not i.get("trashedAt") and i.get("archivedAt")) or (include_trashed and i.get("trashedAt"))],
    ]
    if not include_archived:
        tiers.pop()
    for tier in tiers:
        hits = [i for i in tier if eq(str(i.get("title", "")), q)]
        if len(hits) == 1:
            return hits[0]
        if hits:
            raise _ambiguous("item", q, [_describe(d, i) for i in hits])
    for tier in tiers:
        hits = [i for i in tier if any(w.get("url") and eq(hostname(w["url"]), q) for w in i.get("websites") or [])]
        if len(hits) == 1:
            return hits[0]
        if hits:
            raise _ambiguous("item", q, [_describe(d, i) for i in hits])
    where = f' in vault "{vault["name"]}"' if vault is not None else ""
    raise NotFoundError(f'No item "{q}"{where}', hint="Use the item's name or id.")


def default_vault(d: Data, q: str | None, how: str = "pass `vault`") -> dict[str, Any]:
    """The vault a new item goes into: the one asked for, else the Personal vault, else the only one that can be edited."""
    if q:
        return find_vault(d, q)
    personal = next((v for v in d.vaults if v.get("type") == "personal"), None)
    if personal:
        return personal
    editable = [v for v in d.vaults if vault_can(v, "create_items")]
    if len(editable) == 1:
        return editable[0]
    if editable:
        raise InvalidError(f"Choose a vault: {how}.", hint=f"Vaults you can edit: {', '.join(v['name'] for v in editable)}")
    raise ForbiddenError("You can't add items to any vault.")


# ───────────────────────────── environments (environments.ts) ─────────────────────────────


def _env_sort_key(i: Mapping[str, Any]) -> tuple[Any, ...]:
    from ._items import collation_key

    return (collation_key(str(i.get("title", ""))), i["id"])


def list_environments(d: Data, vault: Mapping[str, Any] | None = None) -> list[dict[str, Any]]:
    """Environments (not archived, not deleted, not templates), by name."""
    envs = [
        i
        for i in d.items.values()
        if i.get("category") == "ENVIRONMENT"
        and not i.get("trashedAt")
        and not i.get("archivedAt")
        and i.get("template") is not True
        and (vault is None or i["vaultId"] == vault["id"])
    ]
    return sorted(envs, key=_env_sort_key)


def require_free_environment_name(d: Data, vault: Mapping[str, Any], name: str, self_id: str | None = None) -> None:
    """Refuses a name another environment of the vault has (names are compared without case)."""
    if any(i["id"] != self_id and eq(str(i.get("title", "")), name) for i in list_environments(d, vault)):
        raise InvalidError(f'There\'s already an environment "{name}" in "{vault["name"]}".')


def find_environment(d: Data, q: str, vault: Mapping[str, Any] | None = None) -> dict[str, Any]:
    items = {k: i for k, i in d.items.items() if i.get("category") == "ENVIRONMENT" and not i.get("trashedAt")}
    try:
        return find_item(Data(d.vaults, items), q, vault=vault, include_archived=True)
    except NotFoundError:
        names = [i["title"] for i in list_environments(d, vault)]
        where = f' in vault "{vault["name"]}"' if vault is not None else ""
        hint = f"Environments: {', '.join(names)}" if names else "There are no environments yet."
        raise NotFoundError(f'No environment "{q}"{where}', hint=hint) from None


# ───────────────────────────── references (refs.ts) ─────────────────────────────


@dataclass(frozen=True)
class SecretRef:
    vault: str
    item: str
    section: str | None
    field: str
    attribute: str
    raw: str
    #: "openssh" or "pkcs8"; None: as it was saved
    ssh_format: str | None = None


def parse_ref(ref: str) -> SecretRef:
    raw = js_trim(ref)
    if not raw.startswith(REF_SCHEME):
        raise InvalidError(f'"{raw}" isn\'t a secret reference', hint="References look like opw://<vault>/<item>/[<section>/]<field>")
    body = raw[len(REF_SCHEME) :]
    q = body.find("?")
    path_part = body if q == -1 else body[:q]
    query = parse_qsl("" if q == -1 else body[q + 1 :], keep_blank_values=True)
    try:
        segs = [decode_uri_component(s) for s in path_part.split("/")]
    except ValueError:
        raise InvalidError(f'Invalid percent-encoding in "{raw}"') from None
    if len(segs) < 3 or len(segs) > 4 or any(not js_trim(s) for s in segs):
        raise InvalidError(f'Invalid secret reference "{raw}"', hint="Use opw://<vault>/<item>/<field> or opw://<vault>/<item>/<section>/<field>")
    for k, _ in query:
        if k not in ("attribute", "ssh-format"):
            raise InvalidError(f'Unknown parameter "{k}" in "{raw}"', hint=f"Supported: ?attribute={'|'.join(REF_ATTRIBUTES)}, ?ssh-format={'|'.join(SSH_KEY_FORMATS)}")
    attribute = next((v for k, v in query if k == "attribute"), "value").lower()
    if attribute not in REF_ATTRIBUTES:
        raise InvalidError(f'Unknown attribute "{attribute}" in "{raw}"', hint=f"Use one of: {', '.join(REF_ATTRIBUTES)}")
    ssh_format = next((v.lower() for k, v in query if k == "ssh-format"), None)
    if ssh_format is not None and ssh_format not in SSH_KEY_FORMATS:
        raise InvalidError(f'Unknown SSH key format "{ssh_format}" in "{raw}"', hint=f"Use one of: {', '.join(SSH_KEY_FORMATS)}")
    if ssh_format and attribute != "value":
        raise InvalidError(f'"ssh-format" can\'t be combined with "attribute={attribute}" in "{raw}"')
    if len(segs) == 4:
        return SecretRef(segs[0], segs[1], segs[2], segs[3], attribute, raw, ssh_format)
    return SecretRef(segs[0], segs[1], None, segs[2], attribute, raw, ssh_format)


def expand_env(s: str, env: Mapping[str, str] | None = None) -> str:
    """Replaces $VAR and ${VAR} with environment variables (an unset one is an error)."""
    environ = os.environ if env is None else env

    def sub(m: re.Match[str]) -> str:
        name = m[1] or m[2]
        v = environ.get(name)
        if v is None:
            raise InvalidError(f"The environment variable {name} (used in a secret reference) isn't set.")
        return v

    return re.sub(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))", sub, s)


def format_address(f: Mapping[str, Any]) -> str:
    a = f.get("address")
    if not a:
        return str(f.get("value", ""))
    return ", ".join(x for x in (a.get("street"), a.get("city"), a.get("state"), a.get("zip"), a.get("country")) if x)


def sign_in_text(f: Mapping[str, Any]) -> str:
    """"google" or "google:me@gmail.com" for a "Sign in with" field."""
    s = f.get("signIn")
    if not s:
        return ""
    provider = js_trim(str(s.get("provider", ""))).lower() or "another account"
    return f"{provider}:{s['account']}" if s.get("account") else provider


def _pick(item: Mapping[str, Any], ref: SecretRef) -> dict[str, Any] | None:
    def find(fields: Sequence[dict[str, Any]]) -> dict[str, Any] | None:
        return next((f for f in fields if eq(str(f.get("label", "")), ref.field) or f.get("id") == ref.field), None)

    if ref.section is not None:
        s = next((x for x in item["sections"] if eq(str(x.get("title", "")), ref.section) or x.get("id") == ref.section), None)
        if s is None:
            raise NotFoundError(f'No section "{ref.section}" in "{item["title"]}" ({ref.raw})')
        return find(s["fields"])
    for s in item["sections"]:
        f = find(s["fields"])
        if f:
            return f
    if eq(ref.field, "username"):
        return field_by_purpose(item, "USERNAME")
    if eq(ref.field, "password"):
        return field_by_purpose(item, "PASSWORD")
    return None


@dataclass(frozen=True)
class Resolved:
    item: dict[str, Any]
    field: dict[str, Any] | None
    #: text, or bytes for file fields
    value: str | bytes


ReadFile = Callable[[Mapping[str, Any], Mapping[str, Any]], bytes]


def resolve_ref(d: Data, ref: SecretRef, read_file: ReadFile | None = None, now_ms: int | None = None) -> Resolved:
    vault = find_vault(d, ref.vault)
    item = find_item(d, ref.item, vault=vault, include_archived=True)
    fld = _pick(item, ref)
    if fld is None:
        if ref.section is None:
            pseudo: dict[str, Callable[[], str]] = {
                "notesplain": lambda: str(item.get("notes", "")),
                "notes": lambda: str(item.get("notes", "")),
                "title": lambda: str(item.get("title", "")),
                "website": lambda: primary_url(item),
                "url": lambda: primary_url(item),
            }
            k = ref.field.lower()
            if k in pseudo and ref.attribute in ("value", "label"):
                return Resolved(item, None, ref.field if ref.attribute == "label" else pseudo[k]())
        labels = ", ".join(str(f.get("label")) for f in all_fields(item) if f.get("label")) or "none"
        raise NotFoundError(f'No field "{ref.field}" in "{item["title"]}" ({ref.raw})', hint=f"Fields: {labels}")
    # "View and copy passwords" (honoured by the apps): concealed values and codes
    metadata = ref.attribute in ("type", "id", "label", "public-key", "fingerprint")
    if not metadata and is_concealed_field(fld) and not vault_can(vault, "view_and_copy_passwords"):
        raise ForbiddenError(f'Your permissions in "{vault["name"]}" don\'t include viewing and copying passwords ({ref.raw})')
    label = str(fld.get("label", ""))
    if ref.attribute == "type":
        return Resolved(item, fld, str(fld.get("type")))
    if ref.attribute == "id":
        return Resolved(item, fld, str(fld.get("id")))
    if ref.attribute == "label":
        return Resolved(item, fld, label)
    if ref.attribute in ("otp", "totp"):
        params = parse_otp(str(fld.get("value", ""))) if fld.get("type") == "otp" or parse_otp(str(fld.get("value", ""))) else None
        if not params:
            raise NotFoundError(f'"{label}" in "{item["title"]}" isn\'t a one-time password field ({ref.raw})')
        return Resolved(item, fld, totp(params, now_ms)[0])
    if ref.attribute in ("public-key", "fingerprint"):
        info = inspect_ssh_key(str(fld.get("value", ""))) if fld.get("type") == "sshKey" else None
        if not info:
            raise NotFoundError(f'"{label}" in "{item["title"]}" isn\'t an SSH key ({ref.raw})')
        return Resolved(item, fld, info.public_key if ref.attribute == "public-key" else info.fingerprint)
    t = fld.get("type")
    if ref.ssh_format:
        if t != "sshKey" or not fld.get("value"):
            raise NotFoundError(f'"{label}" in "{item["title"]}" isn\'t an SSH key ({ref.raw})')
        try:
            return Resolved(item, fld, convert_ssh_key(str(fld["value"]), ref.ssh_format))
        except ValueError as e:
            raise InvalidError(f"{e} ({ref.raw})") from None
    if t == "passkey":
        raise InvalidError(f'"{label}" is a passkey: its private key never leaves OpenPassword ({ref.raw})')
    if t == "file":
        if not fld.get("file") or read_file is None:
            raise NotFoundError(f'"{label}" in "{item["title"]}" has no file attached ({ref.raw})')
        return Resolved(item, fld, read_file(item, fld))
    if t == "address":
        return Resolved(item, fld, format_address(fld))
    if t == "reference":
        return Resolved(item, fld, sign_in_text(fld) if fld.get("signIn") else str(fld.get("ref") or ""))
    return Resolved(item, fld, str(fld.get("value", "")))


# ───────────────────────────── templates (inject.ts) ─────────────────────────────

_TEMPLATE = re.compile(r"\{\{[" + "\t\n\v\f\r    -     　﻿" + r"]*(opw://[^\r\n]*?)[" + "\t\n\v\f\r    -     　﻿" + r"]*\}\}")


def find_references(text: str) -> list[str]:
    """The references of every ``{{ opw://… }}`` in a text."""
    return [m[1] for m in _TEMPLATE.finditer(text)]


def inject_template(text: str, resolve: Callable[[str], str], env: Mapping[str, str] | None = None) -> str:
    """Replaces each ``{{ opw://… }}``; each distinct reference is resolved once. Errors start with the reference."""
    values: dict[str, str] = {}
    for r in dict.fromkeys(find_references(text)):
        try:
            values[r] = resolve(expand_env(r, env))
        except Exception as e:
            from .errors import OpenPasswordError

            if isinstance(e, OpenPasswordError) and r not in e.message:
                e.message = f"{r}: {e.message}"
                e.args = (e.message,)
            raise
    return _TEMPLATE.sub(lambda m: values.get(m[1], ""), text)
