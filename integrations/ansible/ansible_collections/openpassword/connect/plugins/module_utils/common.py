"""Connection options shared by the plugins."""

from __future__ import annotations

from ansible_collections.openpassword.connect.plugins.module_utils.client import ConnectClient


def make_client(get):
    """A client from a plugin's options; ``get(name)`` returns None for options that aren't set."""
    timeout = get("timeout")
    return ConnectClient(
        get("url"),
        get("token"),
        allow_insecure_http=get("allow_insecure_http"),
        timeout=30.0 if timeout is None else float(timeout),
    )
