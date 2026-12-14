"""Runs tests/playbook.yml with -vvv and checks that no secret shows up in the output. Use through with_connect.ts:

    node --experimental-strip-types --no-warnings integrations/python/tests/with_connect.ts \\
      --server http://127.0.0.1:3621 --data <server data dir> -- python3 integrations/ansible/tests/run.py
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parents[1]

with tempfile.TemporaryDirectory(prefix="opw-ansible-") as tmp:
    new_secret = "s3cret-" + os.urandom(12).hex()
    out_file = Path(tmp) / "password"
    env = {
        **os.environ,
        "ANSIBLE_COLLECTIONS_PATH": str(root),
        "ANSIBLE_HOME": tmp,
        "ANSIBLE_LOCAL_TEMP": f"{tmp}/local",
        "ANSIBLE_REMOTE_TEMP": f"{tmp}/remote",
        "PYTHONPYCACHEPREFIX": f"{tmp}/pycache",
        "OPW_TEST_NEW_SECRET": new_secret,
        "OPW_TEST_OUT": str(out_file),
    }
    run = subprocess.run(
        ["ansible-playbook", "-vvv", "-i", "localhost,", "-e", f"ansible_python_interpreter={sys.executable}", str(root / "tests" / "playbook.yml")],
        env=env,
        capture_output=True,
        text=True,
        cwd=tmp,
    )
    output = run.stdout + run.stderr
    seed = json.loads(os.environ["OPW_TEST_SEED"])
    secrets = [seed["password"], seed["apiKey"], seed["hidden"], new_secret, "4111111111111111", "4111 1111 1111 1111"]
    secrets += [os.environ["OPENPASSWORD_CONNECT_TOKEN"], os.environ["OPW_TEST_READONLY_TOKEN"]]
    leaked = [i for i, s in enumerate(secrets) if s in output]
    for s in secrets:
        output = output.replace(s, "<LEAKED>")
    if run.returncode != 0 or leaked or "[WARNING]" in output:
        print(output[-12000:])
    else:
        print(output[output.index("PLAY RECAP") :])
    assert run.returncode == 0, "playbook failed"
    assert not leaked, f"secrets #{leaked} are in the -vvv output"
    assert out_file.read_text() == seed["password"]
    assert out_file.stat().st_mode & 0o777 == 0o600
    print("Ansible: playbook passed; no secrets or tokens in the -vvv output")
