from __future__ import annotations

DOCUMENTATION = r"""
name: secret
short_description: Read secrets through OpenPassword Connect
description:
  - Returns the value of each C(opw://vault/item/[section/]field[?attribute=otp]) reference.
  - Several references in one call are read in one request.
  - Ansible prints lookup results like any other value. Set C(no_log=true) on every task that uses them.
options:
  _terms:
    description: Secret references.
    required: true
    type: list
    elements: str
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
- name: Write a config file with a database password
  ansible.builtin.template:
    src: app.conf.j2
    dest: /etc/app.conf
    mode: "0600"
  vars:
    db_password: "{{ lookup('openpassword.connect.secret', 'opw://Production/db/password') }}"
  no_log: true
"""

RETURN = r"""
_raw:
  description: The values, in the order of the references.
  type: list
  elements: str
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
            refs = {str(i): str(term) for i, term in enumerate(terms)}
            if len(refs) == 1:
                # str() gives a plain string: ansible doesn't store subclasses
                return [str(client.resolve(refs["0"]))]
            values = client.resolve_many(refs)
            return [str(values[i]) for i in refs]
        except (ConnectError, ValueError) as e:
            raise AnsibleError(f"openpassword.connect.secret: {e}") from None
