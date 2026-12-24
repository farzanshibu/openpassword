"""Items as the apps store them (plain dicts of the decrypted JSON), and the rules for building and changing them.

Ported from packages/core/src (items.ts, categories.ts, permissions.ts, environments.ts) and packages/sdk/src
(item-input.ts, categories.ts, client.ts). Working on the decrypted JSON itself, not on a model of it, keeps
everything an app stored (shares, passkeys, generator recipes, fields this SDK doesn't know) when an item is saved.
"""

from __future__ import annotations

import copy
import json
import re
import time
import unicodedata
from collections.abc import Callable, Iterable, Mapping, Sequence
from importlib import resources
from typing import Any
from urllib.parse import urlsplit

from ._crypto import new_id
from ._encoding import _JS_SPACE, js_trim
from ._otp import parse_otp
from .errors import ForbiddenError, InvalidError, NotFoundError

Item = dict[str, Any]
Field = dict[str, Any]
Section = dict[str, Any]
Vault = dict[str, Any]

HISTORY_LIMIT = 30
_WS = "[" + re.escape(_JS_SPACE) + "]"


def now_ms() -> int:
    return int(time.time() * 1000)


def eq(a: str, b: str) -> bool:
    """Same text ignoring case and surrounding white space (the apps' name matching)."""
    return js_trim(a).lower() == js_trim(b).lower()


# ───────────────────────────── categories ─────────────────────────────

CATEGORIES: list[dict[str, Any]] = json.loads(resources.files(__package__).joinpath("_categories.json").read_text("utf-8"))
CATEGORY_MAP: dict[str, dict[str, Any]] = {c["id"]: c for c in CATEGORIES}


def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


def category_slug(category_id: str) -> str:
    return category_id.lower().replace("_", "-")


def parse_category(text: str) -> str:
    """"login", "Secure Note", "secure-note", "SECURE_NOTE", "API Credentials"… → the category id."""
    n = _norm(text)
    for c in CATEGORIES:
        if any(_norm(x) == n for x in (c["id"], c["name"], c["plural"])):
            return str(c["id"])
    alias = {"note": "SECURE_NOTE", "ssn": "SOCIAL_SECURITY_NUMBER", "wifi": "WIRELESS_ROUTER"}.get(n)
    if alias:
        return alias
    raise InvalidError(f'Unknown category "{text}"', hint=f"Categories: {', '.join(category_slug(c['id']) for c in CATEGORIES)}")


def _spec_to_field(spec: Mapping[str, Any]) -> Field:
    f: Field = {"id": new_id(), "type": spec["type"], "label": spec["label"], "value": ""}
    if spec.get("purpose"):
        f["purpose"] = spec["purpose"]
    if spec.get("options"):
        f["options"] = list(spec["options"])
    if spec["type"] == "address":
        f["address"] = {"street": "", "city": "", "state": "", "zip": "", "country": ""}
    return f


def template_sections(category: str) -> list[Section]:
    d = CATEGORY_MAP[category]
    return [
        {"id": "main", "title": "", "fields": [_spec_to_field(s) for s in d["fields"]]},
        *({"id": new_id(), "title": s["title"], "fields": [_spec_to_field(f) for f in s["fields"]]} for s in d["sections"]),
    ]


def new_website(url: str = "") -> dict[str, Any]:
    return {"id": new_id(), "url": url, "label": "website", "autofill": "default"}


def new_item(category: str, vault_id: str, user_id: str | None = None) -> Item:
    now = now_ms()
    item: Item = {
        "id": new_id(),
        "vaultId": vault_id,
        "version": 0,
        "title": "",
        "category": category,
        "sections": template_sections(category),
        "websites": [new_website()] if CATEGORY_MAP[category]["website"] else [],
        "notes": "",
        "tags": [],
        "favorite": False,
        "createdAt": now,
        "updatedAt": now,
        "archivedAt": None,
        "trashedAt": None,
        "history": [],
    }
    if user_id is not None:
        item["createdBy"] = user_id
        item["updatedBy"] = user_id
    return item


# ───────────────────────────── reading items ─────────────────────────────


def all_fields(item: Mapping[str, Any]) -> list[Field]:
    return [f for s in item.get("sections") or [] for f in s.get("fields") or []]


def field_by_purpose(item: Mapping[str, Any], purpose: str) -> Field | None:
    return next((f for f in all_fields(item) if f.get("purpose") == purpose), None)


def field_by_label(item: Mapping[str, Any], label: str) -> Field | None:
    want = label.lower()
    return next((f for f in all_fields(item) if str(f.get("label", "")).lower() == want), None)


def primary_url(item: Mapping[str, Any]) -> str:
    return next((w["url"] for w in item.get("websites") or [] if w.get("url")), "")


_SPECIAL_SCHEMES = {"http", "https", "ftp", "ws", "wss", "file"}


def hostname(url: str) -> str:
    """The host of a website address without "www." (items.ts hostname; IDN hosts as Python's idna codec has them)."""
    u = url if re.match(r"[a-z][a-z0-9+.-]*://", url, re.I) else f"https://{url}"
    try:
        parts = urlsplit(js_trim(u))
        host = parts.hostname
    except ValueError:
        return url
    if not host:
        return "" if parts.scheme.lower() not in _SPECIAL_SCHEMES else url
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            return url
    return re.sub(r"^www\.", "", host)


def normalize_url(url: str) -> str:
    u = js_trim(url)
    if not u:
        return u
    return u if re.match(r"[a-z][a-z0-9+.-]*:", u, re.I) else f"https://{u}"


def item_state(item: Mapping[str, Any]) -> str:
    """"active", "archived" or "trashed", as the server records it."""
    return "trashed" if item.get("trashedAt") else "archived" if item.get("archivedAt") else "active"


def item_file_ids(item: Mapping[str, Any]) -> list[str]:
    ids: dict[str, None] = {}
    for f in all_fields(item):
        if (f.get("file") or {}).get("fileId"):
            ids[f["file"]["fileId"]] = None
    for h in item.get("history") or []:
        for f in all_fields(h.get("snapshot") or {}):
            if (f.get("file") or {}).get("fileId"):
                ids[f["file"]["fileId"]] = None
    return list(ids)


def _js_slice(s: str, units: int) -> str:
    """s.slice(0, units) counted in UTF-16 code units, as JavaScript does (without splitting a pair)."""
    out = []
    n = 0
    for ch in s:
        n += 2 if ord(ch) > 0xFFFF else 1
        if n > units:
            break
        out.append(ch)
    return "".join(out)


def card_last4(num: str) -> str:
    return re.sub(r"[^0-9]", "", num)[-4:]


def detect_card_type(num: str) -> str | None:
    d = re.sub(r"[^0-9]", "", num)
    for pattern, name in (
        (r"4", "Visa"),
        (r"(5[1-5]|2[2-7])", "Mastercard"),
        (r"3[47]", "American Express"),
        (r"(6011|65|64[4-9])", "Discover"),
        (r"3(0[0-5]|[68])", "Diners Club"),
        (r"35", "JCB"),
        (r"62", "UnionPay"),
        (r"(50|5[6-9]|6)", "Maestro"),
    ):
        if re.match(pattern, d):
            return name
    return None


def item_subtitle(item: Mapping[str, Any]) -> str:
    """The line under an item's title in the apps' lists (itemSubtitle)."""
    cat = item.get("category")
    d = CATEGORY_MAP.get(str(cat))
    if cat == "CREDIT_CARD":
        n = (field_by_label(item, "number") or {}).get("value")
        typ = (field_by_label(item, "type") or {}).get("value") or (detect_card_type(n) if n else None)
        if n:
            return f"{typ + ' ' if typ else ''}•••• {card_last4(n)}"
    if cat == "IDENTITY":
        name = " ".join(x for x in ((field_by_label(item, "first name") or {}).get("value"), (field_by_label(item, "last name") or {}).get("value")) if x)
        if name:
            return name
    if cat in ("DOCUMENT", "SSH_KEY"):
        fields = all_fields(item)
        f = fields[0] if fields else None
        if f and f.get("file"):
            return str(f["file"].get("name", ""))
        if f and f.get("type") == "sshKey" and f.get("value"):
            return "SSH key"
    for label in (d or {}).get("subtitle") or []:
        v = (field_by_label(item, label) or {}).get("value")
        if v:
            return str(v)
    if cat == "SECURE_NOTE" and item.get("notes"):
        return _js_slice(str(item["notes"]).split("\n")[0], 80)
    if cat in ("LOGIN", "PASSWORD"):
        url = primary_url(item)
        if url:
            return hostname(url)
    return ""


def item_has_tag(item: Mapping[str, Any], path: str) -> bool:
    return any(t == path or t.startswith(path + "/") for t in item.get("tags") or [])


def collation_key(s: str) -> tuple[Any, ...]:
    """Approximates localeCompare(…, {sensitivity: "base", numeric: true}): accents and case ignored, digit runs as
    numbers. The same order as the apps for ASCII titles; other scripts may sort slightly differently."""
    base = "".join(c for c in unicodedata.normalize("NFD", s) if not unicodedata.combining(c)).casefold()
    return tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in re.split(r"([0-9]+)", base) if p)


# ───────────────────────────── vault permissions (permissions.ts) ─────────────────────────────

PERMISSIONS: list[tuple[str, int, str]] = [
    ("view_items", 1, "View items"),
    ("create_items", 2, "Create items"),
    ("edit_items", 4, "Edit items"),
    ("archive_items", 8, "Archive items"),
    ("delete_items", 16, "Delete items"),
    ("view_and_copy_passwords", 32, "View and copy passwords"),
    ("view_item_history", 64, "View item history"),
    ("import_items", 128, "Import items"),
    ("export_items", 256, "Export items"),
    ("copy_and_share_items", 512, "Copy and share items"),
    ("print_items", 1024, "Print items"),
    ("manage_vault", 2048, "Manage vault"),
]
_BIT = {name: bit for name, bit, _ in PERMISSIONS}
_LABEL = {name: label for name, _, label in PERMISSIONS}
_LEGACY = {"manage": 4095, "edit": 2047}


def vault_permissions(v: Mapping[str, Any]) -> int:
    """The vault's permission bitmask (older servers send only the view/edit/manage level)."""
    p = v.get("permissions")
    if isinstance(p, int) and not isinstance(p, bool):
        return p
    return _LEGACY.get(str(v.get("permission")), 1 | 32 | 64)


def permission_names(mask: int) -> tuple[str, ...]:
    return tuple(name for name, bit, _ in PERMISSIONS if mask & bit)


def vault_can(v: Mapping[str, Any] | None, name: str) -> bool:
    return bool(v) and bool(vault_permissions(v) & _BIT[name])  # type: ignore[arg-type]


def _for_change(change: str) -> list[str]:
    return {
        "create": ["create_items"],
        "move_in": ["create_items"],
        "import": ["create_items", "import_items"],
        "edit": ["edit_items"],
        "archive": ["edit_items", "archive_items"],
        "unarchive": ["edit_items", "archive_items"],
    }.get(change, ["edit_items", "delete_items"])


def _state_change(a: str, b: str) -> str:
    if a == b:
        return "edit"
    if b == "trashed" or a == "trashed":
        return "trash" if b == "trashed" else "restore"
    return "archive" if b == "archived" else "unarchive"


def permissions_for_save(prev: Mapping[str, str] | None, nxt: Mapping[str, str]) -> list[tuple[str, list[str]]]:
    if not prev:
        need = _for_change("create")
        if nxt["state"] != "active":
            need = [*need, "archive_items" if nxt["state"] == "archived" else "delete_items"]
        return [(nxt["vaultId"], need)]
    if prev["vaultId"] != nxt["vaultId"]:
        return [(prev["vaultId"], _for_change("move_out")), (nxt["vaultId"], _for_change("move_in"))]
    return [(nxt["vaultId"], _for_change(_state_change(prev["state"], nxt["state"])))]


def missing_permission(vaults: Sequence[Mapping[str, Any]], checks: list[tuple[str, list[str]]]) -> tuple[str, str] | None:
    """(vault name, permission label) of the first permission missing, or None."""
    for vault_id, need in checks:
        v = next((x for x in vaults if x["id"] == vault_id), None)
        for n in need:
            if not vault_can(v, n):
                return (str(v["name"]) if v else "that vault", _LABEL[n])
    return None


def is_concealed_field(f: Mapping[str, Any]) -> bool:
    """Fields whose values "View and copy passwords" governs."""
    return f.get("type") in ("concealed", "otp", "sshKey", "creditCardNumber") or f.get("purpose") == "PASSWORD"


# ───────────────────────────── changing items (item-input.ts) ─────────────────────────────

_TYPE_ALIASES = {
    "text": "text",
    "string": "text",
    "password": "concealed",
    "concealed": "concealed",
    "secret": "concealed",
    "email": "email",
    "url": "url",
    "link": "url",
    "phone": "phone",
    "date": "date",
    "monthyear": "monthYear",
    "month": "monthYear",
    "otp": "otp",
    "totp": "otp",
    "address": "address",
    "menu": "menu",
    "multiline": "multiline",
    "sshkey": "sshKey",
    "ssh": "sshKey",
    "creditcardnumber": "creditCardNumber",
    "ccnum": "creditCardNumber",
    "creditcardtype": "creditCardType",
    "cctype": "creditCardType",
    "reference": "reference",
    "file": "file",
    "delete": "delete",
    "passkey": "passkey",
}


def field_type_of(name: str) -> str:
    t = _TYPE_ALIASES.get(re.sub(r"[^a-z]", "", name.lower()))
    if not t:
        types = ", ".join(dict.fromkeys(x for x in _TYPE_ALIASES.values() if x != "passkey"))
        raise InvalidError(f'Unknown field type "{name}"', hint=f"Types: {types}")
    if t == "passkey":
        raise InvalidError("Passkeys can't be created or changed here.", hint="Save passkeys with the browser extension or the apps.")
    return t


def parse_address(v: str) -> dict[str, str]:
    p = [js_trim(x) for x in v.split(",")]
    if len(p) > 5:
        raise InvalidError("Invalid address", hint='Use "street, city, state, zip, country"')
    p += [""] * (5 - len(p))
    return {"street": p[0], "city": p[1], "state": p[2], "zip": p[3], "country": p[4]}


def normalize_month_year(v: str) -> str:
    t = js_trim(v)
    if not t:
        return ""
    m = re.fullmatch(r"([0-9]{4})-([0-9]{1,2})", t)
    if m:
        return f"{m[1]}-{m[2].rjust(2, '0')}"
    m = re.fullmatch(rf"([0-9]{{1,2}}){_WS}*/{_WS}*([0-9]{{2}}|[0-9]{{4}})", t)
    if m:
        return f"{'20' + m[2] if len(m[2]) == 2 else m[2]}-{m[1].rjust(2, '0')}"
    raise InvalidError("Invalid month", hint="Use YYYY-MM or MM/YYYY.")


def _valid_iso_date(s: str) -> bool:
    # what Date.parse accepts for YYYY-MM-DD: month 1–12 and day 1–31 (V8 rolls 2021-02-30 over into March)
    _, m, d = (int(x) for x in s.split("-"))
    return 1 <= m <= 12 and 1 <= d <= 31


def _check_value(type_: str, value: str, label: str) -> str:
    if not value:
        return value
    if type_ == "otp":
        if not parse_otp(value):
            raise InvalidError(f'"{label}" needs an otpauth://totp/… URI or a base32 secret.')
        return js_trim(value)
    if type_ == "date":
        t = js_trim(value)
        if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", t) or not _valid_iso_date(t):
            raise InvalidError(f'Invalid date for "{label}"', hint="Use YYYY-MM-DD.")
        return t
    if type_ == "monthYear":
        return normalize_month_year(value)
    if type_ == "email":
        if not re.fullmatch(rf"[^@{re.escape(_JS_SPACE)}]+@[^@{re.escape(_JS_SPACE)}]+", js_trim(value)):
            raise InvalidError(f'Invalid email address for "{label}"')
        return js_trim(value)
    if type_ == "creditCardNumber":
        return re.sub(rf"(?:{_WS}|-)", "", value)
    return value


# An assignment, as item-input.ts has it: {section, label, type, value, address?, options?, purpose?, raw}
Assignment = dict[str, Any]


def template_assignments(fields: Iterable[Mapping[str, Any]]) -> list[Assignment]:
    """Template fields ({section?, label, type?, value?, purpose?, options?, address?}) as assignments."""
    out: list[Assignment] = []
    for f in fields:
        label = f.get("label") if isinstance(f, Mapping) else None
        if not isinstance(label, str) or not js_trim(label):
            raise InvalidError('Every template field needs a "label".')
        if f.get("type") == "passkey":
            continue  # shown in item JSON, never written
        if f.get("signIn"):
            raise InvalidError(f'"{label}": "Sign in with …" fields can\'t be set with the Python SDK.', hint="Use the apps or opw.")
        s = f.get("section")
        section = None if s is None else (s or None) if isinstance(s, str) else (s.get("label") or s.get("title") or None)
        if f.get("value") is None and not f.get("address") and f.get("type") != "delete":
            continue  # nothing to set
        out.append(
            {
                "section": section,
                "label": label,
                "type": f.get("type"),
                "value": f.get("value") if f.get("value") is not None else "",
                "address": f.get("address"),
                "options": f.get("options"),
                "purpose": f.get("purpose"),
            }
        )
    return out


def removal_assignments(item: Item, removals: Iterable[str]) -> list[Assignment]:
    """"label", "id" or "Section.label" of fields to remove, as client.ts applyFields reads them."""
    out = []
    for r in removals:
        dot = r.find(".")
        in_section = dot > 0 and any(str(s.get("title", "")).lower() == r[:dot].lower() for s in item["sections"])
        out.append({"section": r[:dot] if in_section else None, "label": r[dot + 1 :] if in_section else r, "type": "delete", "value": ""})
    return out


def find_field(item: Mapping[str, Any], section: Section | None, label: str) -> tuple[Section, Field] | None:
    """By label or id: in the given section, else the primary section first, then the others."""
    for s in [section] if section is not None else item["sections"]:
        for f in s["fields"]:
            if eq(str(f.get("label", "")), label) or f.get("id") == label:
                return s, f
    return None


Hooks = Mapping[str, Callable[..., Any]]


def apply_assignments(item: Item, assignments: Iterable[Assignment], hooks: Hooks | None = None) -> None:
    """Applies assignments in order (applyAssignments). Hooks: ``upload_file(key) -> FileRef dict`` and
    ``resolve_reference(query) -> (id, title)``."""
    for a in assignments:
        _apply_one(item, a, hooks or {})


def _apply_one(item: Item, a: Assignment, hooks: Hooks) -> None:
    label: str = a["label"]
    if a["section"] is None and re.fullmatch(r"notes(plain)?", label, re.I) and not find_field(item, None, label):
        item["notes"] = "" if a.get("type") and field_type_of(a["type"]) == "delete" else a["value"]
        return
    type_ = field_type_of(a["type"]) if a.get("type") else None
    section: Section | None = None
    if a["section"]:
        section = next((s for s in item["sections"] if eq(str(s.get("title", "")), a["section"]) or s.get("id") == a["section"]), None)
        if section is None:
            if type_ == "delete":
                raise InvalidError(f'No section "{a["section"]}" in "{item.get("title") or "this item"}"')
            section = {"id": new_id(), "title": a["section"], "fields": []}
            item["sections"].append(section)
    found = find_field(item, section, label)
    if type_ == "delete":
        if not found:
            raise InvalidError(f'No field "{label}" to delete in "{item.get("title") or "this item"}"')
        sec, fld = found
        if fld.get("type") == "passkey":
            raise InvalidError("Passkeys can't be removed here.", hint="Remove passkeys in the browser extension or the apps.")
        sec["fields"] = [f for f in sec["fields"] if f is not fld]
        if sec is not item["sections"][0] and not sec["fields"]:
            item["sections"] = [s for s in item["sections"] if s is not sec]
        return
    if found:
        fld = found[1]
        if fld.get("type") == "passkey":
            raise InvalidError(f'"{fld.get("label")}" is a passkey: passkeys can\'t be changed here.')
        if type_ and type_ != fld.get("type"):
            fld["type"] = type_
            if type_ != "address":
                fld.pop("address", None)
            if type_ != "file":
                fld.pop("file", None)
            if type_ != "reference":
                fld.pop("ref", None)
                fld.pop("signIn", None)
    else:
        t = type_ or ("concealed" if re.fullmatch(r"password", label, re.I) else "text")
        fld = {"id": new_id(), "type": t, "label": label, "value": ""}
        (section if section is not None else item["sections"][0])["fields"].append(fld)
    if a.get("purpose") and not fld.get("purpose"):
        fld["purpose"] = a["purpose"]
    if a.get("options"):
        fld["options"] = list(a["options"])
    _set_value(fld, a, hooks)


def _set_value(fld: Field, a: Assignment, hooks: Hooks) -> None:
    t = fld.get("type")
    value: str = a["value"]
    if t == "address":
        fld["address"] = {"street": "", "city": "", "state": "", "zip": "", "country": "", **a["address"]} if a.get("address") else parse_address(value)
        fld["value"] = ""
    elif t == "file":
        if not value:
            fld.pop("file", None)
            fld["value"] = ""
            return
        upload = hooks.get("upload_file")
        if upload is None:
            raise InvalidError(f'Can\'t attach files here ("{a["label"]}")')
        fld["file"] = upload(value)
        fld["value"] = fld["file"]["name"]
    elif t == "reference":
        if not value:
            fld.pop("ref", None)
            if not fld.get("signIn"):
                fld["value"] = ""
            return
        resolve = hooks.get("resolve_reference")
        if resolve is None:
            raise InvalidError(f'Can\'t link items here ("{a["label"]}")')
        ref_id, ref_title = resolve(value)
        fld["ref"] = ref_id
        if not fld.get("signIn"):
            fld["value"] = ref_title
    elif t == "menu":
        options = fld.get("options") or []
        if options and value and not any(eq(o, value) for o in options):
            raise InvalidError(f'That isn\'t an option for "{fld.get("label")}"', hint=f"Options: {', '.join(o for o in options if o)}")
        fld["value"] = next((o for o in options if eq(o, value)), value)
    else:
        fld["value"] = _check_value(str(t), value, str(fld.get("label", "")))


def tidy(item: Item) -> None:
    """What items.create/update do before saving (Client.tidy)."""
    item["websites"] = [{**w, "url": normalize_url(w["url"])} for w in item.get("websites") or [] if js_trim(w.get("url", ""))]
    item["sections"] = [s for i, s in enumerate(item["sections"]) if i == 0 or s["fields"] or js_trim(s.get("title", ""))]
    item["tags"] = list(dict.fromkeys(t for t in (js_trim(x) for x in item.get("tags") or []) if t))
    first = item["websites"][0]["url"] if item["websites"] else ""
    item["title"] = js_trim(item.get("title") or "") or (hostname(first) if first else "") or f"Untitled {CATEGORY_MAP[item['category']]['name']}"


def item_payload(item: Mapping[str, Any]) -> dict[str, Any]:
    """What gets encrypted: the item without id, vaultId and version."""
    return {k: v for k, v in item.items() if k not in ("id", "vaultId", "version")}


def with_history(prev: Mapping[str, Any], nxt: Item, user_id: str | None) -> Item:
    """The new version with the previous one pushed onto its history (items.ts withHistory)."""
    snapshot = {k: copy.deepcopy(v) for k, v in prev.items() if k not in ("history", "shares", "id", "vaultId", "version")}
    entry: dict[str, Any] = {"savedAt": prev.get("updatedAt")}
    if "updatedBy" in prev:
        entry["savedBy"] = prev["updatedBy"]
    entry["snapshot"] = snapshot
    out = {**nxt, "updatedAt": now_ms(), "history": [entry, *(prev.get("history") or [])][:HISTORY_LIMIT]}
    if user_id is None:
        out.pop("updatedBy", None)
    else:
        out["updatedBy"] = user_id
    return out


# ───────────────────────────── environments (environments.ts) ─────────────────────────────

ENV_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]*")
_VARIABLE_TYPES = {"text", "concealed", "multiline", "url", "email", "phone", "menu", "date", "monthYear", "otp", "sshKey"}
_PUBLIC_TYPES = {"text", "url", "email", "phone", "menu", "date", "monthYear"}


def _is_variable(f: Mapping[str, Any]) -> bool:
    return f.get("type") in _VARIABLE_TYPES and bool(ENV_NAME_RE.fullmatch(str(f.get("label", ""))))


def environment_variables(item: Mapping[str, Any]) -> list[dict[str, Any]]:
    """[{name, value, secret}] in the order the apps show them; a name used twice counts once (the first)."""
    seen: set[str] = set()
    out = []
    for f in all_fields(item):
        label = str(f.get("label", ""))
        if not _is_variable(f) or label in seen:
            continue
        seen.add(label)
        out.append({"name": label, "value": f.get("value", ""), "secret": f.get("type") not in _PUBLIC_TYPES})
    return out


def readable_variables(vaults: Sequence[Vault], item: Mapping[str, Any]) -> list[dict[str, Any]]:
    variables = environment_variables(item)
    vault = next((v for v in vaults if v["id"] == item["vaultId"]), None)
    if any(v["secret"] for v in variables) and not vault_can(vault, "view_and_copy_passwords"):
        name = vault["name"] if vault else item["vaultId"]
        raise ForbiddenError(
            f'Your permissions in "{name}" don\'t include viewing and copying passwords, which the secret variables of "{item["title"]}" need.'
        )
    return variables


def set_environment_variables(item: Item, variables: Iterable[tuple[str, str, bool | None]], replace: bool = False) -> None:
    """Sets (name, value, secret) variables: existing names change where they are, new ones go at the end of the first
    section. ``secret`` None keeps what the variable was; a new one is secret. ``replace`` also removes every variable
    not listed (other fields stay)."""
    pending = {name: (value, secret) for name, value, secret in variables}
    for name in pending:
        if not ENV_NAME_RE.fullmatch(name):
            # not quoted: it may be a value in the wrong place
            raise InvalidError("Invalid variable name.", hint="Letters, digits, _ . and -, not starting with a digit, . or -.")
    done: set[str] = set()
    for section in item["sections"]:
        fields = []
        for f in section["fields"]:
            label = str(f.get("label", ""))
            if not _is_variable(f):
                fields.append(f)
            elif label in done:
                pass  # a second field with a name already set would be ignored anyway
            elif label in pending:
                done.add(label)
                value, secret = pending[label]
                fields.append({**f, "type": f["type"] if secret is None else "concealed" if secret else "text", "value": value})
            elif not replace:
                fields.append(f)
        section["fields"] = fields
    if not item["sections"]:
        item["sections"].append({"id": "main", "title": "", "fields": []})
    item["sections"][0]["fields"] += [
        {"id": new_id(), "type": "text" if secret is False else "concealed", "label": name, "value": value} for name, (value, secret) in pending.items() if name not in done
    ]


def remove_environment_variables(item: Item, names: Iterable[str]) -> None:
    gone = set(names)
    for section in item["sections"]:
        section["fields"] = [f for f in section["fields"] if not (_is_variable(f) and f["label"] in gone)]


__all__ = ["NotFoundError"]  # re-exported for callers that catch lookups made here
