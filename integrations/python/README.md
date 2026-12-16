# OpenPassword for Python

Two typed packages, Python 3.10+. Not published to PyPI: install from a checkout.

| Package | What it talks to | Cryptography | Install |
| --- | --- | --- | --- |
| `openpassword` | the OpenPassword server, directly | on this machine (needs `cryptography`) | `pip install "./integrations/python[sdk]"` |
| `openpassword_connect` | [OpenPassword Connect](../../docs/connect.md) (`opw connect serve`) | none: Connect decrypts | `pip install ./integrations/python` (standard library only) |

```python
from openpassword import Client

with Client.from_token() as opw:  # OPENPASSWORD_SERVICE_ACCOUNT_TOKEN
    password = opw.resolve("opw://Production/db/password")
```

```python
from openpassword_connect import ConnectClient

opw = ConnectClient()  # OPENPASSWORD_CONNECT_URL, OPENPASSWORD_CONNECT_TOKEN
password = opw.resolve("opw://Production/db/password")
```

`openpassword` signs in with SRP and decrypts like the apps and the TypeScript SDK (X-Wing key wraps, with ML-KEM-768
implemented in pure Python, since `cryptography` has none yet). Its known-answer fixtures in `tests/fixtures` come
from the TypeScript code: regenerate them with `node --experimental-strip-types --no-warnings
integrations/python/tests/make_fixtures.ts`.

Full guide and tests: [docs/automation-python.md](../../docs/automation-python.md).
