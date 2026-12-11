import base64
import json
import unittest

from vaultcli import crypto
from vaultcli.crypto import CorruptVaultError, WrongPasswordError

N = 1024  # tiny cost factor: keeps the tests fast


def tamper(blob: bytes, mutate) -> bytes:
    data = json.loads(blob)
    mutate(data)
    return json.dumps(data).encode()


class CryptoTests(unittest.TestCase):
    def test_roundtrip(self):
        blob = crypto.encrypt(b"top secret", "pass-phrase-1", n=N)
        self.assertEqual(crypto.decrypt(blob, "pass-phrase-1"), b"top secret")

    def test_wrong_password(self):
        blob = crypto.encrypt(b"x", "right", n=N)
        with self.assertRaises(WrongPasswordError):
            crypto.decrypt(blob, "wrong")

    def test_plaintext_is_not_visible(self):
        blob = crypto.encrypt(b"super-visible-marker", "pw", n=N)
        self.assertNotIn(b"super-visible-marker", blob)

    def test_fresh_salt_and_nonce_every_time(self):
        a = json.loads(crypto.encrypt(b"same", "pw", n=N))
        b = json.loads(crypto.encrypt(b"same", "pw", n=N))
        self.assertNotEqual(a["header"]["salt"], b["header"]["salt"])
        self.assertNotEqual(a["nonce"], b["nonce"])
        self.assertNotEqual(a["ciphertext"], b["ciphertext"])

    def test_flipped_ciphertext_bit_is_detected(self):
        def flip(d):
            raw = bytearray(base64.b64decode(d["ciphertext"]))
            raw[0] ^= 1
            d["ciphertext"] = base64.b64encode(bytes(raw)).decode()
        with self.assertRaises(WrongPasswordError):
            crypto.decrypt(tamper(crypto.encrypt(b"data", "pw", n=N), flip), "pw")

    def test_header_is_authenticated(self):
        blob = crypto.encrypt(b"data", "pw", n=N)
        with self.assertRaises(WrongPasswordError):
            crypto.decrypt(tamper(blob, lambda d: d["header"].update(n=2048)), "pw")

    def test_salt_swap_is_detected(self):
        blob = crypto.encrypt(b"data", "pw", n=N)
        other = base64.b64encode(b"A" * 16).decode()
        with self.assertRaises(WrongPasswordError):
            crypto.decrypt(tamper(blob, lambda d: d["header"].update(salt=other)), "pw")

    def test_unsafe_kdf_settings_are_refused_before_any_work(self):
        blob = crypto.encrypt(b"data", "pw", n=N)
        for patch in ({"n": 2 ** 30}, {"n": 1000}, {"r": 999}, {"p": 99}, {"n": "big"}):
            with self.assertRaises(CorruptVaultError, msg=str(patch)):
                crypto.decrypt(tamper(blob, lambda d, p=patch: d["header"].update(p)), "pw")
        with self.assertRaises(CorruptVaultError):
            crypto.encrypt(b"x", "pw", n=2 ** 30)

    def test_not_a_vault(self):
        for junk in (b"", b"hello", b"[]", b'{"header": 5}', b'{"header": {"format": "other"}}',
                     bytes([0xff, 0xfe])):
            with self.assertRaises(CorruptVaultError, msg=repr(junk)):
                crypto.decrypt(junk, "pw")

    def test_bad_base64_and_sizes(self):
        blob = crypto.encrypt(b"data", "pw", n=N)
        with self.assertRaises(CorruptVaultError):
            crypto.decrypt(tamper(blob, lambda d: d.update(nonce="!!!")), "pw")
        with self.assertRaises(CorruptVaultError):
            crypto.decrypt(tamper(blob, lambda d: d.update(nonce=base64.b64encode(b"short").decode())), "pw")
        with self.assertRaises(CorruptVaultError):
            crypto.decrypt(tamper(blob, lambda d: d.update(ciphertext="")), "pw")

    def test_unicode_normalization(self):
        composed, decomposed = "café-parola", "café-parola"
        blob = crypto.encrypt(b"data", composed, n=N)
        self.assertEqual(crypto.decrypt(blob, decomposed), b"data")

    def test_unsupported_version(self):
        blob = crypto.encrypt(b"data", "pw", n=N)
        with self.assertRaises(CorruptVaultError):
            crypto.decrypt(tamper(blob, lambda d: d["header"].update(version=99)), "pw")


if __name__ == "__main__":
    unittest.main()
