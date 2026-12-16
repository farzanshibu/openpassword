"""What the client returns: frozen dataclasses built from the decrypted data.

Secret values are :class:`SecretStr` (a ``str`` whose ``repr`` is redacted), and the dataclasses leave values, notes,
addresses and website addresses out of their ``repr``, so printing an item, a list of them or an exception that holds
one doesn't show a secret. ``str()``, f-strings and ``print(field.value)`` still give the value: that's what it's for.
"""

from __future__ import annotations

import copy
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal

from ._encoding import js_trim
from ._items import is_concealed_field, permission_names, vault_permissions
from .errors import NotFoundError

__all__ = [
    "Account",
    "Address",
    "Document",
    "Environment",
    "EnvironmentSummary",
    "Field",
    "FieldInput",
    "FileInput",
    "FileRef",
    "Item",
    "ItemSummary",
    "SecretStr",
    "Section",
    "SignIn",
    "User",
    "Variable",
    "Vault",
    "VaultRef",
    "Website",
]

ItemState = Literal["active", "archived", "deleted"]


class SecretStr(str):
    """A secret value. Behaves like ``str``, but ``repr()`` (and so containers, debuggers and ``%r``) hides it."""

    __slots__ = ()

    def __repr__(self) -> str:
        return "SecretStr('**********')"


def _when(ms: Any) -> datetime | None:
    if ms is None or isinstance(ms, bool) or not isinstance(ms, (int, float)):
        return None
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc)


def _eq(a: str, b: str) -> bool:
    return js_trim(a).lower() == js_trim(b).lower()


# ───────────────────────────── account ─────────────────────────────


@dataclass(frozen=True)
class User:
    """The signed-in user (a person or a service account)."""

    id: str
    account_id: str
    email: str
    name: str
    role: str | None = None
    state: str | None = None

    @classmethod
    def _from(cls, d: Mapping[str, Any]) -> User:
        return cls(str(d.get("id", "")), str(d.get("accountId", "")), str(d.get("email", "")), str(d.get("name", "")), d.get("role"), d.get("state"))


@dataclass(frozen=True)
class Account:
    id: str
    name: str
    type: str | None = None
    domain: str | None = None

    @classmethod
    def _from(cls, d: Mapping[str, Any]) -> Account:
        return cls(str(d.get("id", "")), str(d.get("name", "")), d.get("type"), d.get("domain"))


# ───────────────────────────── vaults ─────────────────────────────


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
    icon: str
    color: str
    #: the closest of the earlier three levels: "view", "edit" or "manage"
    permission: str
    #: the effective permissions, a bitmask (see :attr:`permission_names` and :meth:`can`)
    permissions: int
    member_count: int
    travel_safe: bool
    created_at: datetime | None
    updated_at: datetime | None

    @property
    def permission_names(self) -> tuple[str, ...]:
        """e.g. ("view_items", "create_items", …), in the order the apps list them."""
        return permission_names(self.permissions)

    def can(self, permission: str) -> bool:
        """``vault.can("view_and_copy_passwords")``"""
        return permission in self.permission_names

    @classmethod
    def _from(cls, v: Mapping[str, Any]) -> Vault:
        return cls(
            id=v["id"],
            name=str(v.get("name", "")),
            description=str(v.get("description") or ""),
            type=str(v.get("type", "")),
            icon=str(v.get("icon") or ""),
            color=str(v.get("color") or ""),
            permission=str(v.get("permission") or ""),
            permissions=vault_permissions(v),
            member_count=int(v.get("memberCount") or 0),
            travel_safe=bool(v.get("travelSafe")),
            created_at=_when(v.get("createdAt")),
            updated_at=_when(v.get("updatedAt")),
        )


# ───────────────────────────── items ─────────────────────────────


@dataclass(frozen=True)
class Address:
    street: str = ""
    city: str = ""
    state: str = ""
    zip: str = ""
    country: str = ""


@dataclass(frozen=True)
class FileRef:
    """An attachment as the item describes it. Download it with :meth:`Client.get_file`."""

    file_id: str
    name: str
    size: int
    mime: str
    #: base64 SHA-256 of the contents, checked on every download
    sha256: str


@dataclass(frozen=True)
class SignIn:
    """A "Sign in with …" method: the provider (e.g. "google") and the account used there."""

    provider: str
    account: str | None = None


@dataclass(frozen=True)
class Field:
    id: str
    label: str
    #: text, concealed, email, url, phone, date, monthYear, otp, address, menu, file, reference, multiline,
    #: sshKey, creditCardNumber, creditCardType or passkey
    type: str
    section_id: str
    value: SecretStr = field(repr=False)
    #: "USERNAME" or "PASSWORD" for the item's sign-in fields
    purpose: str | None = None
    options: tuple[str, ...] = ()
    address: Address | None = field(default=None, repr=False)
    file: FileRef | None = None
    #: the id of the item a reference field links to
    ref: str | None = None
    sign_in: SignIn | None = None

    @property
    def concealed(self) -> bool:
        """A field the apps hide (and only show with "View and copy passwords")."""
        return is_concealed_field({"type": self.type, "purpose": self.purpose})


@dataclass(frozen=True)
class Section:
    id: str
    #: "" for the item's primary (untitled) section
    title: str
    fields: tuple[Field, ...]


@dataclass(frozen=True)
class Website:
    id: str
    # can hold credentials (https://user:pass@host)
    url: str = field(repr=False)
    label: str = "website"
    autofill: str = "default"


def _field(d: Mapping[str, Any], section_id: str) -> Field:
    a = d.get("address")
    f = d.get("file")
    s = d.get("signIn")
    return Field(
        id=str(d.get("id", "")),
        label=str(d.get("label", "")),
        type=str(d.get("type", "")),
        section_id=section_id,
        value=SecretStr(d.get("value") or ""),
        purpose=d.get("purpose"),
        options=tuple(d.get("options") or ()),
        address=Address(**{k: str(a.get(k) or "") for k in ("street", "city", "state", "zip", "country")}) if isinstance(a, Mapping) else None,
        file=FileRef(str(f.get("fileId", "")), str(f.get("name", "")), int(f.get("size") or 0), str(f.get("mime") or ""), str(f.get("sha256") or "")) if isinstance(f, Mapping) else None,
        ref=d.get("ref"),
        sign_in=SignIn(str(s.get("provider", "")), s.get("account")) if isinstance(s, Mapping) else None,
    )


@dataclass(frozen=True)
class Item:
    """A decrypted item. :meth:`field` and :meth:`value` find fields as ``opw://`` references do."""

    id: str
    vault: VaultRef
    version: int
    title: str
    #: e.g. "LOGIN", "API_CREDENTIAL", "ENVIRONMENT"
    category: str
    sections: tuple[Section, ...]
    websites: tuple[Website, ...]
    notes: SecretStr = field(repr=False)
    tags: tuple[str, ...] = ()
    favorite: bool = False
    created_at: datetime | None = None
    updated_at: datetime | None = None
    archived_at: datetime | None = None
    trashed_at: datetime | None = None
    _data: Mapping[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @property
    def vault_id(self) -> str:
        return self.vault.id

    @property
    def state(self) -> ItemState:
        return "deleted" if self.trashed_at else "archived" if self.archived_at else "active"

    @property
    def fields(self) -> tuple[Field, ...]:
        """Every field, primary section first."""
        return tuple(f for s in self.sections for f in s.fields)

    @property
    def urls(self) -> tuple[str, ...]:
        return tuple(w.url for w in self.websites if w.url)

    def field(self, label: str, section: str | None = None) -> Field | None:
        """A field by label or id (labels ignore case). Without ``section`` the primary section is searched first,
        then the others; "username" and "password" also find the item's sign-in fields by purpose."""
        def match(f: Field) -> bool:
            return _eq(f.label, label) or f.id == label

        if section is not None:
            s = next((x for x in self.sections if _eq(x.title, section) or x.id == section), None)
            return next((f for f in s.fields if match(f)), None) if s else None
        for s in self.sections:
            hit = next((f for f in s.fields if match(f)), None)
            if hit:
                return hit
        for name, purpose in (("username", "USERNAME"), ("password", "PASSWORD")):
            if _eq(label, name):
                return next((f for f in self.fields if f.purpose == purpose), None)
        return None

    def value(self, label: str, section: str | None = None) -> SecretStr:
        """A field's value; :class:`NotFoundError` when there's no such field."""
        f = self.field(label, section)
        if f is None:
            where = f' in section "{section}"' if section is not None else ""
            raise NotFoundError(f'No field "{label}"{where} in "{self.title}"')
        return f.value

    @property
    def username(self) -> SecretStr | None:
        f = next((f for f in self.fields if f.purpose == "USERNAME"), None)
        return f.value if f else None

    @property
    def password(self) -> SecretStr | None:
        f = next((f for f in self.fields if f.purpose == "PASSWORD"), None)
        return f.value if f else None

    def to_dict(self) -> dict[str, Any]:
        """A copy of the item exactly as stored (the decrypted JSON, with ``id``, ``vaultId`` and ``version``),
        including what the models leave out: history, share links, passkeys, generator recipes. It holds every
        secret in plain text."""
        return copy.deepcopy(dict(self._data))

    @classmethod
    def _from(cls, d: Mapping[str, Any], vault_name: str | None) -> Item:
        return cls(
            id=d["id"],
            vault=VaultRef(d["vaultId"], vault_name),
            version=int(d.get("version") or 0),
            title=str(d.get("title", "")),
            category=str(d.get("category", "")),
            sections=tuple(
                Section(str(s.get("id", "")), str(s.get("title", "")), tuple(_field(f, str(s.get("id", ""))) for f in s.get("fields") or []))
                for s in d.get("sections") or []
            ),
            websites=tuple(
                Website(str(w.get("id", "")), str(w.get("url", "")), str(w.get("label") or "website"), str(w.get("autofill") or "default"))
                for w in d.get("websites") or []
            ),
            notes=SecretStr(d.get("notes") or ""),
            tags=tuple(d.get("tags") or ()),
            favorite=bool(d.get("favorite")),
            created_at=_when(d.get("createdAt")),
            updated_at=_when(d.get("updatedAt")),
            archived_at=_when(d.get("archivedAt")),
            trashed_at=_when(d.get("trashedAt")),
            _data=copy.deepcopy(dict(d)),
        )


@dataclass(frozen=True)
class ItemSummary:
    """An item without its values, as :meth:`Client.list_items` returns it."""

    id: str
    title: str
    category: str
    vault: VaultRef
    state: ItemState
    favorite: bool
    tags: tuple[str, ...]
    version: int
    created_at: datetime | None
    updated_at: datetime | None
    # can hold the first line of a note, or credentials in a URL
    subtitle: str = field(default="", repr=False)
    urls: tuple[str, ...] = field(default=(), repr=False)


@dataclass(frozen=True)
class Document:
    """A downloaded and decrypted attachment."""

    name: str
    mime: str
    size: int
    data: bytes = field(repr=False)


# ───────────────────────────── environments ─────────────────────────────


@dataclass(frozen=True)
class Variable:
    name: str
    #: hidden in the apps unless revealed
    secret: bool
    value: SecretStr = field(repr=False, default=SecretStr(""))


@dataclass(frozen=True)
class EnvironmentSummary:
    id: str
    name: str
    vault: VaultRef
    #: variable names (no values)
    variables: tuple[str, ...]
    created_at: datetime | None
    updated_at: datetime | None


@dataclass(frozen=True)
class Environment:
    id: str
    name: str
    vault: VaultRef
    notes: SecretStr = field(repr=False)
    variables: tuple[Variable, ...]
    #: NAME → value, ready for ``os.environ.update(…)`` or a child process's ``env``
    values: dict[str, SecretStr] = field(repr=False)
    created_at: datetime | None = None
    updated_at: datetime | None = None


# ───────────────────────────── input ─────────────────────────────


@dataclass(frozen=True)
class FileInput:
    """A file to attach (encrypted on this machine before it's uploaded; up to 50 MB)."""

    name: str
    data: bytes = field(repr=False)
    #: default: from the file name's extension
    mime: str | None = None


@dataclass(frozen=True)
class FieldInput:
    """A field to set when creating or updating an item, like a field of ``opw item create``'s JSON template.

    Fields are matched by label (ignoring case) or id: in ``section`` when given (a section title or id, created when
    missing), else the primary section first, then the others. A new field without ``type`` is plain text unless
    it's called "password", so give ``type="concealed"`` for secrets. ``type`` is text, concealed (or password,
    secret), email, url, phone, date (YYYY-MM-DD), monthYear (YYYY-MM or MM/YYYY), otp (an otpauth:// URI or a base32
    secret), address, menu, multiline, sshKey, creditCardNumber, creditCardType or reference (``value`` is the
    linked item's name or id). ``delete=True`` removes the field, ``file`` attaches a file. A field without a value
    (and without address, file or delete) is left as it is. The label "notes" (or "notesPlain") sets the item's
    notes when the item has no field with that label.
    """

    label: str
    value: str | None = field(default=None, repr=False)
    type: str | None = None
    section: str | None = None
    #: "USERNAME" or "PASSWORD" (only set on a field that has no purpose yet)
    purpose: str | None = None
    options: tuple[str, ...] | list[str] | None = None
    address: Mapping[str, str] | None = field(default=None, repr=False)
    file: FileInput | None = None
    delete: bool = False

    def _template(self) -> dict[str, Any]:
        d: dict[str, Any] = {"label": self.label, "section": self.section}
        if self.delete:
            d["type"] = "delete"
        elif self.type is not None:
            d["type"] = self.type
        if self.value is not None:
            d["value"] = self.value
        if self.purpose is not None:
            d["purpose"] = self.purpose
        if self.options is not None:
            d["options"] = list(self.options)
        if self.address is not None:
            d["address"] = dict(self.address)
        return d
