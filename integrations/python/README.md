# openpassword-connect (Python)

Typed, standard-library-only client for [OpenPassword Connect](../../docs/connect.md). Python 3.10+.
Not published to PyPI: `pip install ./integrations/python` from a checkout.

```python
from openpassword_connect import ConnectClient

opw = ConnectClient()  # OPENPASSWORD_CONNECT_URL, OPENPASSWORD_CONNECT_TOKEN
password = opw.resolve("opw://Production/db/password")
```

Full guide and tests: [docs/automation-python.md](../../docs/automation-python.md).
