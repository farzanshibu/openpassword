"""OpenPassword for Python: talks to an OpenPassword server directly and decrypts on this machine.

No ``opw connect serve`` in between: the client signs in with SRP (the password and Secret Key never leave this
process), unlocks the account's keys and decrypts vaults and items itself, like the apps and the TypeScript SDK::

    from openpassword import Client

    with Client.from_token() as opw:                     # OPENPASSWORD_SERVICE_ACCOUNT_TOKEN
        password = opw.resolve("opw://Production/db/password")
        item = opw.get_item("db", vault="Production")

Needs the ``cryptography`` package (``pip install "./integrations/python[sdk]"``).
"""

from __future__ import annotations

try:
    import cryptography  # noqa: F401
except ImportError as e:  # pragma: no cover - depends on the environment
    raise ImportError(
        'The openpassword package needs the "cryptography" package. Install it with: pip install "cryptography>=42" '
        '(or pip install "./integrations/python[sdk]" from an OpenPassword checkout).'
    ) from e

from ._refs import SecretRef, find_references, parse_ref
from .client import Client, ServiceToken, parse_service_token
from .errors import (
    AmbiguousError,
    AuthError,
    ConflictError,
    ErrorCode,
    ForbiddenError,
    InvalidError,
    NotFoundError,
    OfflineError,
    OpenPasswordError,
)
from .models import (
    Account,
    Address,
    Document,
    Environment,
    EnvironmentSummary,
    Field,
    FieldInput,
    FileInput,
    FileRef,
    Item,
    ItemSummary,
    SecretStr,
    Section,
    SignIn,
    User,
    Variable,
    Vault,
    VaultRef,
    Website,
)

__version__ = "0.1.0"

__all__ = [
    "Account",
    "Address",
    "AmbiguousError",
    "AuthError",
    "Client",
    "ConflictError",
    "Document",
    "Environment",
    "EnvironmentSummary",
    "ErrorCode",
    "Field",
    "FieldInput",
    "FileInput",
    "FileRef",
    "ForbiddenError",
    "InvalidError",
    "Item",
    "ItemSummary",
    "NotFoundError",
    "OfflineError",
    "OpenPasswordError",
    "SecretRef",
    "SecretStr",
    "Section",
    "ServiceToken",
    "SignIn",
    "User",
    "Variable",
    "Vault",
    "VaultRef",
    "Website",
    "find_references",
    "parse_ref",
    "parse_service_token",
]
