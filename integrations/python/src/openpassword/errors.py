"""Errors the SDK raises on purpose. Each has a stable ``code``, the same codes as the TypeScript SDK's errors:

==============  ===============================================================================================
``invalid``     bad input: a malformed secret reference, field, category or option
``not_found``   no such vault, item, field or file
``ambiguous``   a name matches more than one vault or item (use the id)
``auth``        the token was rejected, wrong password or two-factor code, the session ended, the client is closed
``offline``     the server can't be reached (nothing was saved)
``forbidden``   not allowed: vault permissions, an account policy
``conflict``    the item changed elsewhere and the change couldn't be applied again
``error``       anything else (the server refused something, data that couldn't be decrypted)
==============  ===============================================================================================

Messages never contain secret values, tokens, passwords or keys.
"""

from __future__ import annotations

from typing import Literal

ErrorCode = Literal["invalid", "not_found", "ambiguous", "auth", "offline", "forbidden", "conflict", "error"]

__all__ = [
    "AmbiguousError",
    "AuthError",
    "ConflictError",
    "ErrorCode",
    "ForbiddenError",
    "InvalidError",
    "NotFoundError",
    "OfflineError",
    "OpenPasswordError",
]


class OpenPasswordError(Exception):
    """Base class. ``code`` is one of :data:`ErrorCode`; ``hint`` says what to do about it, when there's something
    useful to say; ``status`` is the HTTP status and ``server_code`` the server's own error code, for errors from the
    server."""

    code: ErrorCode = "error"

    def __init__(
        self,
        message: str,
        *,
        hint: str | None = None,
        status: int | None = None,
        server_code: str | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.hint = hint
        self.status = status
        self.server_code = server_code

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self.message!r}, code={self.code!r})"


class InvalidError(OpenPasswordError, ValueError):
    code: ErrorCode = "invalid"


class NotFoundError(OpenPasswordError, LookupError):
    code: ErrorCode = "not_found"


class AmbiguousError(OpenPasswordError, LookupError):
    code: ErrorCode = "ambiguous"


class AuthError(OpenPasswordError):
    code: ErrorCode = "auth"


class OfflineError(OpenPasswordError, ConnectionError):
    code: ErrorCode = "offline"


class ForbiddenError(OpenPasswordError, PermissionError):
    code: ErrorCode = "forbidden"


class ConflictError(OpenPasswordError):
    code: ErrorCode = "conflict"


_BY_CODE: dict[str, type[OpenPasswordError]] = {
    "invalid": InvalidError,
    "not_found": NotFoundError,
    "ambiguous": AmbiguousError,
    "auth": AuthError,
    "offline": OfflineError,
    "forbidden": ForbiddenError,
    "conflict": ConflictError,
    "error": OpenPasswordError,
}


def error(code: str, message: str, **kw: object) -> OpenPasswordError:
    """An error of the class for ``code``."""
    return _BY_CODE.get(code, OpenPasswordError)(message, **kw)  # type: ignore[arg-type]
