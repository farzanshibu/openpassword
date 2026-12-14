# openpassword.connect

Ansible lookups (`openpassword.connect.secret`, `openpassword.connect.environment`) and a module
(`openpassword.connect.item`) for [OpenPassword Connect](../../../../../docs/connect.md).
Not published to Galaxy.

```sh
export ANSIBLE_COLLECTIONS_PATH=/path/to/openpassword/integrations/ansible
export OPENPASSWORD_CONNECT_TOKEN=opwc_…
ansible-doc openpassword.connect.item
```

Set `no_log: true` on every task that uses a looked-up value. Full guide:
[docs/automation-python.md](../../../../../docs/automation-python.md).

`plugins/module_utils/client.py` is a copy of `integrations/python/src/openpassword_connect/client.py`; the Python
unit tests fail when they differ.
