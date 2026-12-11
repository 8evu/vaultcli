import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from vaultcli.cli import main

MASTER = "correct horse battery"


def run(*argv, passwords=(), stdin=None):
    """Run the CLI with scripted password prompts. Returns (exit_code, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    prompts = []

    def fake_getpass(prompt=""):
        prompts.append(prompt)
        return next(queue)

    queue = iter(passwords)
    patches = [mock.patch("vaultcli.cli.getpass.getpass", side_effect=fake_getpass)]
    if stdin is not None:
        patches.append(mock.patch("builtins.input", return_value=stdin))
    with contextlib.ExitStack() as stack:
        for p in patches:
            stack.enter_context(p)
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.vault = str(self.dir / "v.vault")
        code, _, _ = run("init", "--vault", self.vault, passwords=[MASTER, MASTER])
        self.assertEqual(code, 0)

    def tearDown(self):
        self._tmp.cleanup()

    def cmd(self, *argv, passwords=(MASTER,), **kw):
        return run(*argv, "--vault", self.vault, passwords=passwords, **kw)

    # ---- init ----------------------------------------------------------

    def test_init_rejects_weak_mismatch_and_existing(self):
        other = str(self.dir / "o.vault")
        code, _, err = run("init", "--vault", other, passwords=["short", "short"])
        self.assertEqual(code, 1)
        self.assertIn("too weak", err)
        code, _, err = run("init", "--vault", other, passwords=[MASTER, "different master pw"])
        self.assertEqual(code, 1)
        self.assertIn("do not match", err)
        self.assertFalse(Path(other).exists())
        code, _, err = run("init", "--vault", self.vault, passwords=[MASTER, MASTER])
        self.assertEqual(code, 1)
        self.assertIn("already exists", err)

    # ---- add / get / list ---------------------------------------------

    def test_add_get_masks_password_by_default(self):
        code, out, _ = self.cmd("add", "github", "-u", "aliw", "--url", "https://github.com",
                                passwords=[MASTER, "my-entry-password"])
        self.assertEqual(code, 0)
        self.assertNotIn("my-entry-password", out)
        code, out, _ = self.cmd("get", "github")
        self.assertIn("aliw", out)
        self.assertIn("********", out)
        self.assertNotIn("my-entry-password", out)
        code, out, _ = self.cmd("get", "GITHUB", "--show")
        self.assertIn("my-entry-password", out)

    def test_add_generates_when_password_left_empty(self):
        code, out, _ = self.cmd("add", "site", "--length", "24", passwords=[MASTER, ""])
        self.assertEqual(code, 0)
        self.assertIn("24-character password was generated", out)
        _, shown, _ = self.cmd("get", "site", "--show")
        pw = [l for l in shown.splitlines() if l.startswith("Password:")][0].split(None, 1)[1].strip()
        self.assertEqual(len(pw), 24)

    def test_add_duplicate_fails_without_losing_data(self):
        self.cmd("add", "a", passwords=[MASTER, "one-password"])
        code, _, err = self.cmd("add", "a", passwords=[MASTER, "two-password"])
        self.assertEqual(code, 1)
        self.assertIn("already exists", err)
        self.assertIn("one-password", self.cmd("get", "a", "--show")[1])

    def test_list_and_search(self):
        self.assertIn("No entries.", self.cmd("list")[1])
        self.cmd("add", "work mail", "-u", "ann@corp.com", passwords=[MASTER, "x-password-1"])
        self.cmd("add", "home wifi", passwords=[MASTER, "x-password-2"])
        _, out, _ = self.cmd("list")
        self.assertIn("work mail", out)
        self.assertIn("home wifi", out)
        self.assertIn("2 entries", out)
        _, out, _ = self.cmd("list", "corp")
        self.assertIn("work mail", out)
        self.assertNotIn("home wifi", out)
        self.assertIn("No entries match", self.cmd("list", "zzz")[1])
        self.assertNotIn("x-password", out)  # list never shows passwords

    def test_wrong_master_password(self):
        code, out, err = run("list", "--vault", self.vault, passwords=["not the master pw"])
        self.assertEqual(code, 1)
        self.assertIn("wrong master password", err)
        self.assertEqual(out, "")

    def test_missing_vault_message(self):
        code, _, err = run("list", "--vault", str(self.dir / "nope.vault"), passwords=[MASTER])
        self.assertEqual(code, 1)
        self.assertIn("vaultcli init", err)

    def test_unknown_entry(self):
        code, _, err = self.cmd("get", "ghost")
        self.assertEqual(code, 1)
        self.assertIn("no entry named 'ghost'", err)

    # ---- edit / delete -------------------------------------------------

    def test_edit_fields_and_generate(self):
        self.cmd("add", "a", passwords=[MASTER, "old-password-1"])
        code, out, _ = self.cmd("edit", "a", "-u", "newuser", "--notes", "hello")
        self.assertEqual(code, 0)
        _, shown, _ = self.cmd("get", "a", "--show")
        self.assertIn("newuser", shown)
        self.assertIn("hello", shown)
        self.assertIn("old-password-1", shown)  # untouched
        self.cmd("edit", "a", "--password", passwords=[MASTER, "typed-new-password"])
        self.assertIn("typed-new-password", self.cmd("get", "a", "--show")[1])
        self.cmd("edit", "a", "--generate", "--length", "30")
        pw = [l for l in self.cmd("get", "a", "--show")[1].splitlines() if l.startswith("Password:")][0].split()[1]
        self.assertEqual(len(pw), 30)

    def test_edit_needs_something_to_change(self):
        code, _, err = self.cmd("edit", "a")
        self.assertEqual(code, 1)
        self.assertIn("nothing to change", err)
        code, _, err = self.cmd("edit", "a", "--password", "--generate")
        self.assertEqual(code, 1)

    def test_delete_confirmation(self):
        self.cmd("add", "a", passwords=[MASTER, "pw-for-entry-a"])
        code, out, _ = self.cmd("delete", "a", stdin="n")
        self.assertIn("Cancelled", out)
        self.assertIn("a", self.cmd("list")[1])
        code, out, _ = self.cmd("delete", "a", stdin="y")
        self.assertIn("Deleted 'a'", out)
        self.assertIn("No entries.", self.cmd("list")[1])
        self.cmd("add", "b", passwords=[MASTER, "pw-for-entry-b"])
        self.assertEqual(self.cmd("delete", "b", "--yes")[0], 0)

    # ---- generate ------------------------------------------------------

    def test_generate_needs_no_vault_and_prints_only_passwords_on_stdout(self):
        code, out, err = run("generate", "--count", "3", "--length", "16", "--no-symbols")
        self.assertEqual(code, 0)
        lines = out.splitlines()
        self.assertEqual(len(lines), 3)
        self.assertTrue(all(len(l) == 16 and l.isalnum() for l in lines))
        self.assertIn("bits of entropy", err)

    def test_generate_bad_arguments(self):
        self.assertEqual(run("generate", "--length", "3")[0], 1)
        self.assertEqual(run("generate", "--count", "0")[0], 1)

    # ---- clipboard -----------------------------------------------------

    def test_copy_copies_waits_then_clears(self):
        self.cmd("add", "a", passwords=[MASTER, "copy-me-please"])
        calls = []
        with mock.patch("vaultcli.cli.clipboard.copy", side_effect=lambda t: calls.append(("copy", t)) or True), \
             mock.patch("vaultcli.cli.clipboard.clear", side_effect=lambda: calls.append(("clear", None))), \
             mock.patch("vaultcli.cli._sleep", side_effect=lambda s: calls.append(("sleep", s))):
            code, out, _ = self.cmd("get", "a", "--copy", "--clear-after", "7")
        self.assertEqual(code, 0)
        self.assertEqual(calls, [("copy", "copy-me-please"), ("sleep", 7), ("clear", None)])
        self.assertNotIn("copy-me-please", out)

    def test_ctrl_c_during_wait_still_clears(self):
        self.cmd("add", "a", passwords=[MASTER, "copy-me-please"])
        cleared = []
        with mock.patch("vaultcli.cli.clipboard.copy", return_value=True), \
             mock.patch("vaultcli.cli.clipboard.clear", side_effect=lambda: cleared.append(1)), \
             mock.patch("vaultcli.cli._sleep", side_effect=KeyboardInterrupt):
            code, _, _ = self.cmd("get", "a", "--copy")
        self.assertEqual(code, 0)
        self.assertEqual(cleared, [1])

    def test_copy_without_clipboard_tool(self):
        self.cmd("add", "a", passwords=[MASTER, "copy-me-please"])
        with mock.patch("vaultcli.cli.clipboard.copy", return_value=False):
            code, out, err = self.cmd("get", "a", "--copy")
        self.assertEqual(code, 1)
        self.assertIn("--show", err)
        self.assertNotIn("copy-me-please", out + err)

    # ---- export / import / passwd -------------------------------------

    def test_export_import_roundtrip(self):
        self.cmd("add", "a", "-u", "u1", passwords=[MASTER, "pw-a-12345"])
        self.cmd("add", "b", "--url", "https://b.example", passwords=[MASTER, "pw-b-12345"])
        dump = str(self.dir / "dump.json")
        code, out, err = self.cmd("export", dump)
        self.assertEqual(code, 0)
        self.assertIn("NOT encrypted", err)
        if os.name == "posix":
            self.assertEqual(os.stat(dump).st_mode & 0o777, 0o600)
        with open(dump, encoding="utf-8") as fh:
            self.assertEqual({e["name"] for e in json.load(fh)}, {"a", "b"})
        self.assertEqual(self.cmd("export", dump)[0], 1)           # exists: refused
        self.assertEqual(self.cmd("export", dump, "--force")[0], 0)  # --force allowed

        fresh = str(self.dir / "fresh.vault")
        run("init", "--vault", fresh, passwords=[MASTER, MASTER])
        code, out, _ = run("import", dump, "--vault", fresh, passwords=[MASTER])
        self.assertIn("2 added", out)
        _, shown, _ = run("get", "a", "--show", "--vault", fresh, passwords=[MASTER])
        self.assertIn("pw-a-12345", shown)
        code, out, _ = run("import", dump, "--vault", fresh, passwords=[MASTER])
        self.assertIn("2 skipped", out)

    def test_import_errors(self):
        bad = self.dir / "bad.json"
        bad.write_text("{not json")
        self.assertIn("not valid JSON", self.cmd("import", str(bad))[2])
        self.assertIn("cannot read", self.cmd("import", str(self.dir / "none.json"))[2])
        bad.write_text('{"a": 1}')
        self.assertEqual(self.cmd("import", str(bad))[0], 1)

    def test_change_master_password(self):
        self.cmd("add", "a", passwords=[MASTER, "pw-a-12345"])
        new = "an entirely new master"
        code, out, _ = self.cmd("passwd", passwords=[MASTER, new, new])
        self.assertEqual(code, 0)
        self.assertEqual(self.cmd("list")[0], 1)  # old master no longer works
        self.assertIn("pw-a-12345", run("get", "a", "--show", "--vault", self.vault, passwords=[new])[1])

    def test_vault_option_works_before_or_after_the_command(self):
        self.cmd("add", "a", passwords=[MASTER, "pw-for-entry-a"])
        code, out, _ = run("--vault", self.vault, "list", passwords=[MASTER])
        self.assertEqual(code, 0)
        self.assertIn("a", out)
        code, out, _ = run("list", "--vault", self.vault, passwords=[MASTER])
        self.assertEqual(code, 0)

    def test_env_var_selects_default_vault(self):
        other = str(self.dir / "env.vault")
        with mock.patch.dict(os.environ, {"VAULTCLI_PATH": other}):
            self.assertEqual(run("init", passwords=[MASTER, MASTER])[0], 0)
        self.assertTrue(Path(other).exists())


if __name__ == "__main__":
    unittest.main()
