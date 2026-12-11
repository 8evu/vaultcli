"""The vault: a set of named entries stored in one encrypted file."""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import crypto
from .crypto import CorruptVaultError, VaultError

EDITABLE_FIELDS = ("username", "password", "url", "notes")


class EntryNotFoundError(VaultError):
    pass


class EntryExistsError(VaultError):
    pass


def default_vault_path() -> Path:
    override = os.environ.get("VAULTCLI_PATH")
    return Path(override).expanduser() if override else Path.home() / ".vaultcli" / "default.vault"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class Entry:
    name: str
    username: str = ""
    password: str = ""
    url: str = ""
    notes: str = ""
    created: str = ""
    updated: str = ""

    @classmethod
    def from_dict(cls, data: Any) -> "Entry":
        if not isinstance(data, dict):
            raise CorruptVaultError("an entry in the vault is malformed")
        name = data.get("name")
        if not isinstance(name, str) or not name.strip():
            raise CorruptVaultError("an entry in the vault has no name")
        values: Dict[str, str] = {"name": name.strip()}
        for key in EDITABLE_FIELDS + ("created", "updated"):
            value = data.get(key, "")
            values[key] = value if isinstance(value, str) else str(value)
        return cls(**values)


def atomic_write(path: Path, data: bytes) -> None:
    """Write via a temp file in the same folder, then rename. A crash never leaves half a vault.

    mkstemp creates the file with mode 0600, so the vault is private to the current user.
    """
    if not path.parent.exists():
        path.parent.mkdir(parents=True, mode=0o700)  # only a folder we create gets restricted
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".vault-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


class Vault:
    def __init__(self, path: Path, password: str, entries: Optional[Dict[str, Entry]] = None,
                 kdf: Tuple[int, int, int] = (crypto.DEFAULT_N, crypto.DEFAULT_R, crypto.DEFAULT_P)):
        self.path = Path(path)
        self._password = password
        self._entries: Dict[str, Entry] = entries or {}
        self._kdf = kdf

    # ---- lifecycle ------------------------------------------------------

    @classmethod
    def create(cls, path: Path, password: str, kdf_n: int = crypto.DEFAULT_N) -> "Vault":
        path = Path(path)
        if path.exists():
            raise VaultError(f"a vault already exists at {path}")
        vault = cls(path, password, kdf=(kdf_n, crypto.DEFAULT_R, crypto.DEFAULT_P))
        vault.save()
        return vault

    @classmethod
    def open(cls, path: Path, password: str) -> "Vault":
        path = Path(path)
        try:
            blob = path.read_bytes()
        except FileNotFoundError:
            raise VaultError(f"no vault found at {path}; create one with 'vaultcli init'") from None
        except OSError as exc:
            raise VaultError(f"cannot read {path}: {exc.strerror or exc}") from None

        plaintext = crypto.decrypt(blob, password)  # raises on wrong password / damage
        header = json.loads(blob.decode("utf-8"))["header"]
        try:
            payload = json.loads(plaintext.decode("utf-8"))
            raw_entries = payload["entries"]
            if not isinstance(raw_entries, list):
                raise TypeError
            entries = {}
            for raw in raw_entries:
                entry = Entry.from_dict(raw)
                entries[entry.name] = entry
        except (UnicodeDecodeError, ValueError, KeyError, TypeError):
            raise CorruptVaultError("vault contents are malformed") from None
        return cls(path, password, entries, (header["n"], header["r"], header["p"]))

    def save(self) -> None:
        payload = {"entries": [asdict(e) for e in sorted(self._entries.values(), key=lambda e: e.name.lower())]}
        blob = crypto.encrypt(json.dumps(payload).encode("utf-8"), self._password, *self._kdf)
        atomic_write(self.path, blob)

    def change_password(self, new_password: str) -> None:
        self._password = new_password
        self.save()

    # ---- entries --------------------------------------------------------

    def names(self) -> List[str]:
        return sorted(self._entries, key=str.lower)

    def __len__(self) -> int:
        return len(self._entries)

    def all_entries(self) -> List[Entry]:
        return [self._entries[n] for n in self.names()]

    def find(self, name: str) -> Entry:
        """Exact name first, then a unique case-insensitive match."""
        name = name.strip()
        if name in self._entries:
            return self._entries[name]
        matches = [e for key, e in self._entries.items() if key.lower() == name.lower()]
        if len(matches) == 1:
            return matches[0]
        raise EntryNotFoundError(f"no entry named '{name}'")

    def add(self, name: str, username: str = "", password: str = "", url: str = "", notes: str = "",
            overwrite: bool = False) -> Entry:
        name = name.strip()
        if not name:
            raise VaultError("entry name cannot be empty")
        existing = self._entries.get(name)
        if existing and not overwrite:
            raise EntryExistsError(f"'{name}' already exists (use 'edit' to change it)")
        stamp = _now()
        entry = Entry(name, username, password, url, notes,
                      created=existing.created if existing else stamp, updated=stamp)
        self._entries[name] = entry
        return entry

    def update(self, name: str, **fields: str) -> Entry:
        entry = self.find(name)
        for key, value in fields.items():
            if key not in EDITABLE_FIELDS:
                raise VaultError(f"cannot edit field '{key}'")
            setattr(entry, key, value)
        entry.updated = _now()
        return entry

    def delete(self, name: str) -> Entry:
        entry = self.find(name)
        del self._entries[entry.name]
        return entry

    def search(self, query: str) -> List[Entry]:
        q = query.lower().strip()
        hits = [e for e in self._entries.values()
                if q in e.name.lower() or q in e.username.lower() or q in e.url.lower()]
        return sorted(hits, key=lambda e: e.name.lower())

    # ---- import / export ------------------------------------------------

    def export_list(self) -> List[Dict[str, str]]:
        return [asdict(self._entries[n]) for n in self.names()]

    def import_entries(self, items: Any, overwrite: bool = False) -> Tuple[int, int, int]:
        """Merge entries; returns (added, overwritten, skipped)."""
        if not isinstance(items, list):
            raise VaultError("import file must contain a JSON list of entries")
        added = overwritten = skipped = 0
        for raw in items:
            try:
                entry = Entry.from_dict(raw)
            except CorruptVaultError:
                skipped += 1
                continue
            if entry.name in self._entries:
                if not overwrite:
                    skipped += 1
                    continue
                overwritten += 1
            else:
                added += 1
            entry.created = entry.created or _now()
            entry.updated = entry.updated or entry.created
            self._entries[entry.name] = entry
        return added, overwritten, skipped
