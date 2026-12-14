from __future__ import annotations


class ModuleDocFragment:
    # connection options shared by the module
    DOCUMENTATION = r"""
options:
  url:
    description:
      - Address of the Connect server. Default C(http://127.0.0.1:8484).
      - Can be set with E(OPENPASSWORD_CONNECT_URL).
    type: str
  token:
    description:
      - Connect access token (C(opwc_…)) or an OIDC ID token the server trusts.
      - Can be set with E(OPENPASSWORD_CONNECT_TOKEN).
    type: str
  allow_insecure_http:
    description:
      - Allow plain HTTP to an address other than loopback. The token and secrets then cross the network unencrypted.
      - Can be set with E(OPENPASSWORD_CONNECT_ALLOW_HTTP).
    type: bool
  timeout:
    description: Seconds to wait for Connect.
    type: float
    default: 30
requirements:
  - Python 3.10 or newer where the module runs
"""
