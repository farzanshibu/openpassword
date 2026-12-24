"""Known-answer tests of the native SDK's cryptography against fixtures made by the TypeScript code
(tests/make_fixtures.ts) and the X-Wing draft's own test vectors. No server needed.

    PYTHONPATH=src python3 -m unittest discover -s tests
"""

from __future__ import annotations

import base64
import json
import unittest
from pathlib import Path

try:
    import cryptography  # noqa: F401

    HAVE_CRYPTOGRAPHY = True
except ImportError:  # pragma: no cover
    HAVE_CRYPTOGRAPHY = False

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text("utf-8"))


h = bytes.fromhex


@unittest.skipUnless(HAVE_CRYPTOGRAPHY, "needs the cryptography package")
class Primitives(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.f = load("primitives.json")

    def test_mlkem768_matches_noble(self) -> None:
        from openpassword import _mlkem

        self.assertEqual(len(self.f["mlkem"]), 3)
        for v in self.f["mlkem"]:
            ek, dk = _mlkem.keygen(h(v["seed"]))
            self.assertEqual(ek.hex(), v["ek"])
            self.assertEqual(dk.hex(), v["dk"])
            ct, ss = _mlkem.encaps(ek, h(v["m"]))
            self.assertEqual(ct.hex(), v["ct"])
            self.assertEqual(ss.hex(), v["ss"])
            self.assertEqual(_mlkem.decaps(dk, h(v["ct"])).hex(), v["ss"])
            # implicit rejection: a changed ciphertext gives J(z || c), not an error
            self.assertEqual(_mlkem.decaps(dk, h(v["tampered"])).hex(), v["tamperedSs"])
            self.assertNotEqual(v["tamperedSs"], v["ss"])

    def test_mlkem768_input_checks(self) -> None:
        from openpassword import _mlkem

        v = self.f["mlkem"][0]
        ek, dk = h(v["ek"]), h(v["dk"])
        with self.assertRaises(ValueError):
            _mlkem.keygen(b"\0" * 32)
        with self.assertRaises(ValueError):
            _mlkem.encaps(ek[:-1], b"\0" * 32)
        # a coefficient >= q: FIPS 203's modulus check
        bad = b"\xff\xff" + ek[2:]
        with self.assertRaises(ValueError):
            _mlkem.encaps(bad, b"\0" * 32)
        with self.assertRaises(ValueError):
            _mlkem.decaps(dk, h(v["ct"])[:-1])
        # the hash of the encapsulation key inside the decapsulation key must match
        broken = bytearray(dk)
        broken[2400 - 64] ^= 1
        with self.assertRaises(ValueError):
            _mlkem.decaps(bytes(broken), h(v["ct"]))

    def test_xwing_draft_vectors(self) -> None:
        from openpassword import _xwing

        self.assertEqual(len(self.f["xwingOfficial"]), 3)
        for v in self.f["xwingOfficial"] + self.f["xwing"]:
            seed = h(v["seed"])
            self.assertEqual(_xwing.public_key(seed).hex(), v["pk"])
            ct, ss = _xwing.encapsulate(h(v["pk"]), h(v["eseed"]))
            self.assertEqual(ct.hex(), v["ct"])
            self.assertEqual(ss.hex(), v["ss"])
            self.assertEqual(_xwing.decapsulate(h(v["ct"]), seed).hex(), v["ss"])

    def test_key_wraps(self) -> None:
        from openpassword import _xwing

        for v in self.f["wraps"]:
            key = _xwing.PrivateKey.from_seed(h(v["seed"]))
            self.assertEqual(_xwing.unwrap(v["wrapped"], key, v["purpose"]).hex(), v["data"])
            # the same randomness gives the very same wrap as kem.ts
            again = _xwing.wrap(h(v["data"]), key.public, v["purpose"], eseed=h(v["eseed"]), iv=h(v["iv"]))
            self.assertEqual(again, v["wrapped"])
            other = "account-key" if v["purpose"] == "key" else "key"
            with self.assertRaises(ValueError):
                _xwing.unwrap(v["wrapped"], key, other)
            raw = bytearray(base64.b64decode(v["wrapped"]))
            raw[-1] ^= 1
            with self.assertRaises(ValueError):
                _xwing.unwrap(base64.b64encode(bytes(raw)).decode(), key, v["purpose"])
            stranger = _xwing.PrivateKey.from_seed(bytes(32))
            with self.assertRaises(ValueError):
                _xwing.unwrap(v["wrapped"], stranger, v["purpose"])
            # round trip with fresh randomness
            fresh = _xwing.wrap(b"k" * 32, key.public, v["purpose"])
            self.assertEqual(_xwing.unwrap(fresh, key, v["purpose"]), b"k" * 32)
        with self.assertRaises(ValueError):
            _xwing.unwrap(base64.b64encode(b"\x02" + bytes(1200)).decode(), key, "key")

    def test_public_key_jwk(self) -> None:
        from openpassword import _xwing

        pk = _xwing.public_key(bytes(range(32)))
        jwk = _xwing.public_key_jwk(pk)
        self.assertEqual(_xwing.public_key_bytes(jwk), pk)
        for bad in ({**jwk, "alg": "RSA"}, {**jwk, "pub": jwk["pub"][:-1]}, {**jwk, "pub": jwk["pub"][:-1] + "+"}, "x", None):
            with self.assertRaises(ValueError):
                _xwing.public_key_bytes(bad)

    def test_aes_gcm_blobs(self) -> None:
        from openpassword import _crypto

        for v in self.f["aes"]:
            key = _crypto.AesKey(h(v["key"]))
            self.assertEqual(_crypto.decrypt_bytes(key, v["blob"], v["aad"] or None).decode(), v["plaintext"])
            if v["aad"]:
                with self.assertRaises(_crypto.DecryptionError):
                    _crypto.decrypt_bytes(key, v["blob"], v["aad"] + "x")
            blob = _crypto.encrypt_bytes(key, v["plaintext"].encode(), v["aad"] or None)
            self.assertEqual(_crypto.decrypt_bytes(key, blob, v["aad"] or None).decode(), v["plaintext"])
        last = self.f["aes"][3]
        self.assertEqual(_crypto.decrypt_json(_crypto.AesKey(h(last["key"])), last["blob"], last["aad"]), json.loads(last["plaintext"]))

    def test_key_derivation(self) -> None:
        from openpassword import _crypto, _srp

        self.assertEqual(len(self.f["kdf"]), 3)
        for v in self.f["kdf"]:
            keys = _crypto.derive_keys(v["password"], v["secretKey"], v["email"], v["salt"], v["iterations"])
            self.assertEqual(keys.auth_key, v["authKey"])
            self.assertEqual(_crypto.decrypt_bytes(keys.enc_key, v["probe"], "OPW-SYM-KEY"), b"probe")
            self.assertEqual(_srp.verifier(keys.auth_key), v["verifier"])
            self.assertNotIn(v["authKey"], repr(keys))
        wrong = _crypto.derive_keys("wrong", self.f["kdf"][0]["secretKey"], self.f["kdf"][0]["email"], self.f["kdf"][0]["salt"], 1000)
        with self.assertRaises(_crypto.DecryptionError):
            _crypto.decrypt_bytes(wrong.enc_key, self.f["kdf"][0]["probe"], "OPW-SYM-KEY")

    def test_secret_keys(self) -> None:
        from openpassword import _crypto

        self.assertTrue(_crypto.is_valid_secret_key("K2-FXTRE2-345678-9ABCD-EFGHJ-KLMNP-QRSTU"))
        self.assertTrue(_crypto.is_valid_secret_key("k2fxtre23456789abcdefghjklmnpqrstu"))
        self.assertFalse(_crypto.is_valid_secret_key("K2-FXTRE2-345678-9ABCD-EFGHJ-KLMNP-QRST0"))
        self.assertFalse(_crypto.is_valid_secret_key("K3-FXTRE2-345678-9ABCD-EFGHJ-KLMNP-QRSTU"))
        self.assertEqual(_crypto.normalize_secret_key(" k2-ab cd "), "K2ABCD")

    def test_srp_client(self) -> None:
        from openpassword import _srp

        for v in self.f["srp"]:
            self.assertEqual(_srp.verifier(v["authKey"]), v["verifier"])
            p = _srp.client_proof(v["authKey"], v["B"], a=int(v["a"], 16))
            self.assertEqual((p.A, p.M1, p.M2, p.K), (v["A"], v["M1"], v["M2"], v["K"]))
            self.assertTrue(_srp.same_proof(p.M2, v["M2"]))
            self.assertFalse(_srp.same_proof(p.M2, v["M1"]))
            self.assertFalse(_srp.same_proof(p.M2, None))
            self.assertNotIn(v["M2"], repr(p))
            fresh = _srp.client_proof(v["authKey"], v["B"])
            self.assertNotEqual(fresh.A, v["A"])
        for bad in ("0", _srp.N_HEX, "zz", "", "1" * 1101):
            with self.assertRaises(_srp.SrpError):
                _srp.client_proof(self.f["srp"][0]["authKey"], bad)

    def test_files(self) -> None:
        from openpassword import _crypto

        for v in self.f["files"]:
            key = _crypto.AesKey(h(v["key"]))
            data = base64.b64decode(v["data"])
            self.assertEqual(_crypto.file_digest(data), v["sha256"])
            self.assertEqual(_crypto.decrypt_file(key, base64.b64decode(v["enc"]), v["sha256"]), data)
            other = _crypto.file_digest(data + b"x")
            for digest in (other, None, ""):
                with self.assertRaises(_crypto.DecryptionError):
                    _crypto.decrypt_file(key, base64.b64decode(v["enc"]), digest)
            again = _crypto.encrypt_file(key, data)
            self.assertEqual(_crypto.decrypt_file(key, again, v["sha256"]), data)

    def test_totp(self) -> None:
        from openpassword import _otp

        for v in self.f["totp"]:
            p = _otp.parse_otp(v["input"])
            if v["params"] is None:
                self.assertIsNone(p, v["input"])
                continue
            assert p is not None
            got = {"secret": p.secret, "algorithm": p.algorithm, "digits": p.digits, "period": p.period}
            if p.issuer is not None:
                got["issuer"] = p.issuer
            if p.account is not None:
                got["account"] = p.account
            if p.steam:
                got["steam"] = True
            self.assertEqual(got, v["params"], v["input"])
            self.assertNotIn(p.secret, repr(p))
            for c in v["codes"]:
                self.assertEqual(_otp.totp(p, c["now"]), (c["code"], c["remaining"]))

    def test_ssh_keys(self) -> None:
        from openpassword import _ssh

        for v in self.f["ssh"]:
            info = _ssh.inspect_ssh_key(v["text"])
            if v["info"] is None:
                self.assertIsNone(info)
                continue
            assert info is not None
            self.assertEqual(
                {"keyType": info.key_type, "publicKey": info.public_key, "fingerprint": info.fingerprint, "encrypted": info.encrypted},
                v["info"],
            )

    def test_ssh_formats(self) -> None:
        from openpassword import _ssh

        for v in self.f["sshFormats"]:
            for fmt in _ssh.SSH_KEY_FORMATS:
                if v[fmt] is None:
                    self.assertRaises(ValueError, _ssh.convert_ssh_key, v["text"], fmt)
                else:
                    self.assertEqual(_ssh.convert_ssh_key(v["text"], fmt), v[fmt])

    def test_base64(self) -> None:
        from openpassword._encoding import b64url, from_b64, from_base32

        for raw in (b"", b"\x00", b"\xfb\xff", bytes(range(256))):
            enc = base64.b64encode(raw).decode()
            self.assertEqual(from_b64(enc), raw)
            self.assertEqual(from_b64(b64url(raw)), raw)
            self.assertEqual(from_b64(" ".join(enc)), raw)
        for bad in ("a", "ab$c", "abcde"):
            with self.assertRaises(ValueError):
                from_b64(bad)
        self.assertEqual(from_base32("jbsw y3dp-ehpk 3pxp=="), base64.b32decode("JBSWY3DPEHPK3PXP"))
        with self.assertRaises(ValueError):
            from_base32("0")


if __name__ == "__main__":
    unittest.main()
