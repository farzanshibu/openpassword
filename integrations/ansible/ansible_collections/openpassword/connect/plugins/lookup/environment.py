from __future__ import annotations

DOCUMENTATION = r"""
name: environment
short_description: Read an environment's variables through OpenPassword Connect
description:
  - For each environment name or id, returns a dictionary of variable names and values.
  - Ansible prints lookup results like any other value. Set C(no_log=true) on every task that uses them.
  - Whoever can edit a shared environment chooses the variable names. Don't pass the whole dictionary to a task's
    C(environment) unless you trust them with that host (think C(PATH) or C(LD_PRELOAD)).
options:
  _terms:
    description: Environment names or ids.
    required: true
    type: list
    elements: str
  vault:
    description: Vault name or id, to settle names used in several vaults.
    type: str
  url:
    description: Address of the Connect server. Default C(http://127.0.0.1:8484).
    type: str
    env:
      - name: OPENPASSWORD_CONNECT_URL
    vars:
      - name: openpassword_connect_url
  token:
    description: Connect access token (C(opwc_…)) or an OIDC ID token the server trusts.
    type: str
    env:
      - name: OPENPASSWORD_CONNECT_TOKEN
    vars:
      - name: openpassword_connect_token
  allow_insecure_http:
    description: Allow plain HTTP to an address other than loopback.
    type: bool
    env:
      - name: OPENPASSWORD_CONNECT_ALLOW_HTTP
    vars:
      - name: openpassword_connect_allow_insecure_http
  timeout:
    description: Seconds to wait for Connect.
    type: float
    default: 30
"""

EXAMPLES = r"""
- name: Run a migration with the application's settings
  ansible.builtin.command: /opt/app/bin/migrate
  environment:
    DATABASE_URL: "{{ app.DATABASE_URL }}"
  vars:
    app: "{{ lookup('openpassword.connect.environment', 'Production', vault='Apps') }}"
  no_log: true
"""

RETURN = r"""
_raw:
  description: One dictionary per environment.
  type: list
  elements: dict
"""

from ansible.errors import AnsibleError
from ansible.plugins.lookup import LookupBase

from ansible_collections.openpassword.connect.plugins.module_utils.client import ConnectError
from ansible_collections.openpassword.connect.plugins.module_utils.common import make_client

_VARS = ("openpassword_connect_url", "openpassword_connect_token", "openpassword_connect_allow_insecure_http")


class LookupModule(LookupBase):
    def _client(self, variables, kwargs):
        # older ansible-core hands variables over untemplated (token: "{{ vault_token }}")
        found = {}
        for name in _VARS:
            if variables and name in variables:
                found[name] = self._templar.template(variables[name])
        self.set_options(var_options=found, direct=kwargs)
        return make_client(self.get_option)

    def run(self, terms, variables=None, **kwargs):
        try:
            client = self._client(variables, kwargs)
            vault = self.get_option("vault")
            out = []
            for term in terms:
                values = client.get_environment(str(term), vault=vault).values
                out.append({name: str(value) for name, value in values.items()})
            return out
        except (ConnectError, ValueError) as e:
            raise AnsibleError(f"openpassword.connect.environment: {e}") from None
