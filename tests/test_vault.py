import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from vaultcli import crypto
from vaultcli.crypto import CorruptVaultError, VaultError, WrongPasswordError
from vaultcli.vault import EntryExistsError, EntryNotFoundError, Vault

PW = "correct horse battery"
N = 1024


class VaultTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.path = Path(self._tmp.name) / "sub" / "t.vault"

    def tearDown(self):
        self._tmp.cleanup()

    def make(self):
        return Vault.create(self.path, PW, kdf_n=N)

    def test_create_open_roundtrip(self):
        v = self.make()
        v.add("github", "aliw", "s3cret!", "https://github.com", "my notes")
        v.save()
        again = Vault.open(self.path, PW)
        e = again.find("github")
        self.assertEqual((e.username, e.password, e.url, e.notes), ("aliw", "s3cret!", "https://github.com", "my notes"))
        self.assertTrue(e.created and e.updated)

    def test_create_refuses_to_overwrite(self):
        self.make()
        with self.assertRaises(VaultError):
            self.make()

    def test_file_is_private_and_unreadable(self):
        v = self.make()
        v.add("bank", "me", "hunter2-marker")
        v.save()
        raw = self.path.read_bytes()
        for marker in (b"bank", b"hunter2-marker", b"me"):
            if marker != b"me":  # "me" can appear inside base64 by chance
                self.assertNotIn(marker, raw)
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(self.path.parent.stat().st_mode), 0o700)

    def test_wrong_password_and_missing_file(self):
        self.make()
        with self.assertRaises(WrongPasswordError):
            Vault.open(self.path, "nope")
        with self.assertRaises(VaultError):
            Vault.open(self.path.with_name("missing.vault"), PW)

    def test_duplicate_and_overwrite_keeps_created(self):
        v = self.make()
        first = v.add("a", password="1")
        created = first.created
        with self.assertRaises(EntryExistsError):
            v.add("a", password="2")
        again = v.add("a", password="2", overwrite=True)
        self.assertEqual(again.created, created)
        self.assertEqual(v.find("a").password, "2")

    def test_empty_name_rejected(self):
        with self.assertRaises(VaultError):
            self.make().add("   ")

    def test_find_is_case_insensitive_but_not_ambiguous(self):
        v = self.make()
        v.add("GitHub", password="1")
        self.assertEqual(v.find("github").name, "GitHub")
        v.add("Ab", password="1")
        v.add("aB", password="2")
        self.assertEqual(v.find("Ab").password, "1")  # exact match wins
        with self.assertRaises(EntryNotFoundError):
            v.find("AB")  # two case-insensitive matches: refuse to guess
        with self.assertRaises(EntryNotFoundError):
            v.find("missing")

    def test_update_delete_search(self):
        v = self.make()
        v.add("work mail", "ann@corp.com", "1", "https://mail.corp.com")
        v.add("home wifi", "", "2")
        self.assertEqual([e.name for e in v.search("CORP")], ["work mail"])
        v.update("work mail", password="new", notes="n")
        self.assertEqual(v.find("work mail").password, "new")
        with self.assertRaises(VaultError):
            v.update("work mail", created="x")
        v.delete("home wifi")
        self.assertEqual(v.names(), ["work mail"])
        with self.assertRaises(EntryNotFoundError):
            v.delete("home wifi")

    def test_import_entries_counts(self):
        v = self.make()
        v.add("a", password="old")
        added, over, skipped = v.import_entries(
            [{"name": "a", "password": "new"}, {"name": "b", "password": "2"}, {"nope": 1}, "junk"])
        self.assertEqual((added, over, skipped), (1, 0, 3))
        self.assertEqual(v.find("a").password, "old")
        added, over, skipped = v.import_entries([{"name": "a", "password": "new"}], overwrite=True)
        self.assertEqual((added, over, skipped), (0, 1, 0))
        self.assertEqual(v.find("a").password, "new")
        with self.assertRaises(VaultError):
            v.import_entries({"not": "a list"})

    def test_change_password(self):
        v = self.make()
        v.add("a", password="1")
        v.save()
        v.change_password("a brand new master")
        with self.assertRaises(WrongPasswordError):
            Vault.open(self.path, PW)
        self.assertEqual(Vault.open(self.path, "a brand new master").find("a").password, "1")

    def test_failed_save_keeps_old_vault_and_leaves_no_temp_files(self):
        v = self.make()
        v.add("a", password="1")
        v.save()
        before = self.path.read_bytes()
        v.add("b", password="2")
        with mock.patch("vaultcli.vault.crypto.encrypt", side_effect=RuntimeError("boom")):
            with self.assertRaises(RuntimeError):
                v.save()
        with mock.patch("vaultcli.vault.os.replace", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                v.save()
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual([p.name for p in self.path.parent.iterdir()], ["t.vault"])

    def test_malformed_contents_are_reported_not_crashed(self):
        for payload in (b'{"entries": "x"}', b'{"entries": [5]}', b'{"entries": [{"name": ""}]}', b"not json", b"{}"):
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_bytes(crypto.encrypt(payload, PW, n=N))
            with self.assertRaises(CorruptVaultError, msg=payload):
                Vault.open(self.path, PW)

    def test_reopen_keeps_kdf_settings(self):
        self.make()
        v = Vault.open(self.path, PW)
        v.save()
        self.assertEqual(json.loads(self.path.read_bytes())["header"]["n"], N)


if __name__ == "__main__":
    unittest.main()
