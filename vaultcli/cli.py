"""Command-line interface for VaultCLI."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
import time
from pathlib import Path
from typing import List, Optional

from . import __version__, clipboard, generator
from .crypto import DEFAULT_N, VaultError
from .vault import Vault, default_vault_path

_sleep = time.sleep  # patched in tests


# --------------------------------------------------------------------------
# argument parsing
# --------------------------------------------------------------------------

def _common() -> argparse.ArgumentParser:
    parent = argparse.ArgumentParser(add_help=False)
    parent.add_argument("--vault", metavar="FILE",
                        help="vault file (default: $VAULTCLI_PATH or ~/.vaultcli/default.vault)")
    return parent


def _add_generator_options(p: argparse.ArgumentParser) -> None:
    p.add_argument("--length", type=int, default=20, help="password length (default: 20)")
    p.add_argument("--no-upper", action="store_true", help="no uppercase letters")
    p.add_argument("--no-digits", action="store_true", help="no digits")
    p.add_argument("--no-symbols", action="store_true", help="no symbols")
    p.add_argument("--avoid-ambiguous", action="store_true", help="skip look-alike characters (I l 1 O 0 o)")


def build_parser() -> argparse.ArgumentParser:
    common = _common()
    p = argparse.ArgumentParser(
        prog="vaultcli",
        description="A small, local, encrypted password manager. "
                    "Scrypt + AES-256-GCM; your passwords never leave this machine.",
    )
    p.add_argument("--version", action="version", version=f"vaultcli {__version__}")
    # Accept --vault before the command too ("vaultcli --vault X list"); separate dest so the
    # subcommand's own --vault default cannot overwrite it.
    p.add_argument("--vault", dest="vault_global", metavar="FILE", help=argparse.SUPPRESS)
    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser("init", parents=[common], help="create a new vault")

    a = sub.add_parser("add", parents=[common], help="add an entry")
    a.add_argument("name")
    a.add_argument("-u", "--username", default="")
    a.add_argument("--url", default="")
    a.add_argument("--notes", default="")
    _add_generator_options(a)

    g = sub.add_parser("get", parents=[common], help="show an entry")
    g.add_argument("name")
    g.add_argument("--show", action="store_true", help="print the password")
    g.add_argument("--copy", action="store_true", help="copy the password to the clipboard, then clear it")
    g.add_argument("--clear-after", type=int, default=20, metavar="SECONDS",
                   help="seconds before the clipboard is cleared (default: 20)")

    ls = sub.add_parser("list", parents=[common], help="list entries (optionally filtered)")
    ls.add_argument("query", nargs="?", default="")

    e = sub.add_parser("edit", parents=[common], help="change an entry")
    e.add_argument("name")
    e.add_argument("-u", "--username")
    e.add_argument("--url")
    e.add_argument("--notes")
    e.add_argument("--password", action="store_true", help="prompt for a new password")
    e.add_argument("--generate", action="store_true", help="replace the password with a generated one")
    _add_generator_options(e)

    d = sub.add_parser("delete", parents=[common], help="delete an entry")
    d.add_argument("name")
    d.add_argument("--yes", action="store_true", help="do not ask for confirmation")

    gen = sub.add_parser("generate", help="print random passwords (no vault needed)")
    _add_generator_options(gen)
    gen.add_argument("--count", type=int, default=1)

    ex = sub.add_parser("export", parents=[common], help="write all entries to a PLAINTEXT JSON file")
    ex.add_argument("file")
    ex.add_argument("--force", action="store_true", help="overwrite the file if it exists")

    im = sub.add_parser("import", parents=[common], help="merge entries from a JSON file")
    im.add_argument("file")
    im.add_argument("--overwrite", action="store_true", help="replace entries that already exist")

    sub.add_parser("passwd", parents=[common], help="change the master password")
    return p


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

def _vault_path(args: argparse.Namespace) -> Path:
    chosen = getattr(args, "vault", None) or getattr(args, "vault_global", None)
    return Path(chosen).expanduser() if chosen else default_vault_path()


def _unlock(args: argparse.Namespace) -> Vault:
    path = _vault_path(args)
    if not path.exists():
        raise VaultError(f"no vault found at {path}; create one with 'vaultcli init'")
    return Vault.open(path, getpass.getpass("Master password: "))


def _new_master_password() -> str:
    first = getpass.getpass("New master password: ")
    problems = generator.master_password_problems(first)
    if problems:
        raise VaultError("master password too weak: " + "; ".join(problems))
    if getpass.getpass("Repeat master password: ") != first:
        raise VaultError("the two passwords do not match")
    return first


def _generate(args: argparse.Namespace) -> str:
    return generator.generate(
        args.length, upper=not args.no_upper, digits=not args.no_digits,
        symbols=not args.no_symbols, avoid_ambiguous=args.avoid_ambiguous,
    )


def _short(text: str, width: int) -> str:
    return text if len(text) <= width else text[: width - 1] + "…"


# --------------------------------------------------------------------------
# commands
# --------------------------------------------------------------------------

def cmd_init(args: argparse.Namespace) -> int:
    path = _vault_path(args)
    if path.exists():
        raise VaultError(f"a vault already exists at {path}")
    Vault.create(path, _new_master_password(), kdf_n=DEFAULT_N)
    print(f"Vault created at {path}")
    print("There is NO way to recover it if you forget the master password.")
    return 0


def cmd_add(args: argparse.Namespace) -> int:
    vault = _unlock(args)
    password = getpass.getpass("Password for this entry (leave empty to generate one): ")
    generated = not password
    if generated:
        password = _generate(args)
    vault.add(args.name, args.username, password, args.url, args.notes)
    vault.save()
    print(f"Added '{args.name.strip()}'.")
    if generated:
        print(f"A {len(password)}-character password was generated. View it with: vaultcli get \"{args.name}\" --copy")
    return 0


def cmd_get(args: argparse.Namespace) -> int:
    entry = _unlock(args).find(args.name)
    print(f"Name:     {entry.name}")
    print(f"Username: {entry.username}")
    print(f"URL:      {entry.url}")
    print(f"Password: {entry.password if args.show else '********'}" + ("" if args.show or args.copy else "   (use --show or --copy)"))
    if entry.notes:
        print(f"Notes:    {entry.notes}")
    print(f"Updated:  {entry.updated}")

    if args.copy:
        if not clipboard.copy(entry.password):
            print("vaultcli: no working clipboard tool found; use --show instead", file=sys.stderr)
            return 1
        wait = max(1, args.clear_after)
        print(f"\nPassword copied. Clearing the clipboard in {wait}s (Ctrl+C clears it now)...")
        try:
            _sleep(wait)
        except KeyboardInterrupt:
            pass
        clipboard.clear()
        print("Clipboard cleared.")
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    vault = _unlock(args)
    entries = vault.search(args.query) if args.query else vault.all_entries()
    if not entries:
        print("No entries." if not args.query else f"No entries match '{args.query}'.")
        return 0
    width = min(max(len(e.name) for e in entries), 32)
    for e in entries:
        print(f"{_short(e.name, 32):<{width}}  {_short(e.username, 28):<28}  {_short(e.url, 40)}")
    print(f"\n{len(entries)} entr{'y' if len(entries) == 1 else 'ies'}")
    return 0


def cmd_edit(args: argparse.Namespace) -> int:
    changes = {}
    for field in ("username", "url", "notes"):
        value = getattr(args, field)
        if value is not None:
            changes[field] = value
    if args.password and args.generate:
        raise VaultError("choose either --password or --generate, not both")
    if not changes and not args.password and not args.generate:
        raise VaultError("nothing to change; use --username, --url, --notes, --password or --generate")
    vault = _unlock(args)
    if args.password:
        new = getpass.getpass("New password for this entry: ")
        if not new:
            raise VaultError("empty password; nothing changed")
        changes["password"] = new
    elif args.generate:
        changes["password"] = _generate(args)
    entry = vault.update(args.name, **changes)
    vault.save()
    print(f"Updated '{entry.name}' ({', '.join(sorted(changes))}).")
    return 0


def cmd_delete(args: argparse.Namespace) -> int:
    vault = _unlock(args)
    entry = vault.find(args.name)
    if not args.yes:
        answer = input(f"Delete '{entry.name}' permanently? [y/N] ").strip().lower()
        if answer not in ("y", "yes"):
            print("Cancelled.")
            return 0
    vault.delete(entry.name)
    vault.save()
    print(f"Deleted '{entry.name}'.")
    return 0


def cmd_generate(args: argparse.Namespace) -> int:
    if args.count < 1:
        raise VaultError("--count must be at least 1")
    for _ in range(args.count):
        print(_generate(args))
    size = generator.pool_size(upper=not args.no_upper, digits=not args.no_digits,
                               symbols=not args.no_symbols, avoid_ambiguous=args.avoid_ambiguous)
    bits = generator.entropy_bits(args.length, size)
    print(f"~{bits:.0f} bits of entropy ({generator.strength_label(bits)})", file=sys.stderr)
    return 0


def cmd_export(args: argparse.Namespace) -> int:
    target = Path(args.file).expanduser()
    if target.exists() and not args.force:
        raise VaultError(f"{target} already exists (use --force to overwrite)")
    vault = _unlock(args)
    data = json.dumps(vault.export_list(), indent=2).encode("utf-8")
    fd = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    print(f"Exported {len(vault)} entries to {target}")
    print("WARNING: this file is NOT encrypted. Delete it as soon as you are done with it.", file=sys.stderr)
    return 0


def cmd_import(args: argparse.Namespace) -> int:
    source = Path(args.file).expanduser()
    try:
        raw = json.loads(source.read_text(encoding="utf-8"))
    except OSError as exc:
        raise VaultError(f"cannot read {source}: {exc.strerror or exc}") from None
    except ValueError:
        raise VaultError(f"{source} is not valid JSON") from None
    if isinstance(raw, dict) and "entries" in raw:
        raw = raw["entries"]
    vault = _unlock(args)
    added, overwritten, skipped = vault.import_entries(raw, args.overwrite)
    vault.save()
    print(f"Imported: {added} added, {overwritten} overwritten, {skipped} skipped.")
    if skipped and not args.overwrite:
        print("(skipped entries already exist or are invalid; use --overwrite to replace existing ones)")
    return 0


def cmd_passwd(args: argparse.Namespace) -> int:
    vault = _unlock(args)
    vault.change_password(_new_master_password())
    print("Master password changed.")
    return 0


COMMANDS = {
    "init": cmd_init, "add": cmd_add, "get": cmd_get, "list": cmd_list, "edit": cmd_edit,
    "delete": cmd_delete, "generate": cmd_generate, "export": cmd_export, "import": cmd_import,
    "passwd": cmd_passwd,
}


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return COMMANDS[args.command](args)
    except VaultError as exc:
        print(f"vaultcli: {exc}", file=sys.stderr)
        return 1
    except ValueError as exc:  # e.g. bad --length from the generator
        print(f"vaultcli: {exc}", file=sys.stderr)
        return 1
    except (KeyboardInterrupt, EOFError):
        print("\nvaultcli: cancelled", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
