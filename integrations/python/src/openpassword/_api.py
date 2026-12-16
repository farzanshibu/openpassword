"""The OpenPassword server API (the parts the SDK uses), over the standard library's HTTP client.

Only ciphertext, SRP values and the session token travel: items, vault names and keys are encrypted and decrypted
on this machine. Redirects aren't followed, so the session token can't be forwarded somewhere else.
"""

from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, NoReturn

from .errors import (
    AuthError,
    ConflictError,
    ForbiddenError,
    InvalidError,
    NotFoundError,
    OfflineError,
    OpenPasswordError,
)

USER_AGENT = "opw-python-sdk/0.1.0"


class ApiError(Exception):
    """The server answered with an error status."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


class NetworkError(Exception):
    """No answer: connection refused or reset, DNS, TLS, timeout."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


class Api:
    def __init__(self, base_url: str, token: str | None = None, *, timeout: float = 15.0, ssl_context: ssl.SSLContext | None = None) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout
        handlers: list[urllib.request.BaseHandler] = [_NoRedirect()]
        if ssl_context is not None:
            handlers.append(urllib.request.HTTPSHandler(context=ssl_context))
        self._opener = urllib.request.build_opener(*handlers)

    def __repr__(self) -> str:
        return f"Api({self.base_url!r})"

    def __reduce__(self) -> NoReturn:
        raise TypeError("API clients can't be pickled")

    def request(self, method: str, path: str, body: Any = None, *, raw: bytes | None = None) -> Any:
        headers = {"x-opw-client": "1", "user-agent": USER_AGENT, "accept": "application/json"}
        if self.token:
            headers["authorization"] = f"Bearer {self.token}"
        data: bytes | None = None
        if raw is not None:
            headers["content-type"] = "application/octet-stream"
            data = raw
        elif body is not None:
            headers["content-type"] = "application/json"
            data = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(self.base_url + path, data=data, method=method, headers=headers)
        try:
            with self._opener.open(req, timeout=self.timeout) as res:
                return self._body(res.headers.get("content-type") or "", res.read())
        except urllib.error.HTTPError as e:
            payload: Any = {}
            try:
                payload = json.loads(e.read().decode("utf-8"))
            except Exception:  # noqa: BLE001 - not JSON
                payload = {}
            finally:
                e.close()
            if not isinstance(payload, dict):
                payload = {}
            message = payload.get("error") if isinstance(payload.get("error"), str) else (e.reason if isinstance(e.reason, str) else "")
            code = payload.get("code") if isinstance(payload.get("code"), str) else "error"
            raise ApiError(e.code, code, message or "") from None
        except (urllib.error.URLError, TimeoutError, ConnectionError, ssl.SSLError, OSError) as e:
            reason = getattr(e, "reason", e)
            raise NetworkError(str(reason) or type(reason).__name__) from None

    @staticmethod
    def _body(content_type: str, data: bytes) -> Any:
        if "application/json" in content_type:
            return json.loads(data.decode("utf-8")) if data else None
        if "application/octet-stream" in content_type:
            return data
        return None

    # ── the requests (api.ts) ──

    def srp_start(self, email: str) -> Any:
        return self.request("POST", "/api/auth/srp/start", {"email": email})

    def srp_verify(self, body: dict[str, Any]) -> Any:
        return self.request("POST", "/api/auth/srp/verify", body)

    def mfa_verify(self, body: dict[str, Any]) -> Any:
        return self.request("POST", "/api/auth/mfa", body)

    def signout(self) -> None:
        self.request("POST", "/api/auth/signout")

    def sync(self, since: int | None = None) -> Any:
        return self.request("GET", f"/api/sync?since={since}" if since else "/api/sync")

    def put_item(self, item_id: str, body: dict[str, Any]) -> Any:
        return self.request("PUT", f"/api/items/{urllib.parse.quote(item_id, safe='')}", body)

    def delete_item(self, item_id: str) -> None:
        self.request("DELETE", f"/api/items/{urllib.parse.quote(item_id, safe='')}")

    def upload_file(self, vault_id: str, data: bytes) -> Any:
        return self.request("POST", f"/api/files?vaultId={urllib.parse.quote(vault_id, safe='')}", raw=data)

    def download_file(self, file_id: str) -> bytes:
        out = self.request("GET", f"/api/files/{urllib.parse.quote(file_id, safe='')}")
        if not isinstance(out, (bytes, bytearray)):
            raise ApiError(500, "error", "The server didn't send the file.")
        return bytes(out)

    def delete_file(self, file_id: str) -> None:
        self.request("DELETE", f"/api/files/{urllib.parse.quote(file_id, safe='')}")


def unreachable(e: BaseException) -> bool:
    return isinstance(e, NetworkError) or (isinstance(e, ApiError) and e.status in (502, 503, 504))


def to_error(e: BaseException, server: str) -> OpenPasswordError:
    """An API or network error as an OpenPasswordError (net.ts toOpenPasswordError). Never includes secrets."""
    if isinstance(e, OpenPasswordError):
        return e
    if unreachable(e):
        detail = f" ({e.status} {e.message})" if isinstance(e, ApiError) else ""
        return OfflineError(f"Can't reach the server at {server}{detail}.", hint="Check the address and your connection, then try again.")
    if isinstance(e, ApiError):
        kw: dict[str, Any] = {"status": e.status, "server_code": e.code}
        if e.status == 401:
            return AuthError(e.message or "Sign in required", **kw)
        if e.status == 403:
            return ForbiddenError(e.message or "Not allowed", **kw)
        if e.status == 404:
            return NotFoundError(e.message or "Not found", **kw)
        if e.status in (409, 410):
            return ConflictError(e.message or "Conflict", **kw)
        if e.status in (400, 413, 422):
            return InvalidError(e.message or "Invalid request", **kw)
        return OpenPasswordError(e.message or f"Server error ({e.status})", **kw)
    return OpenPasswordError(str(e) or type(e).__name__)
