# VaultCLI

A small, local, **encrypted password manager for the terminal**. Your passwords live in one encrypted file on your own machine. No account, no cloud, no telemetry.

- **Strong encryption:** AES-256-GCM, with the key derived from your master password by scrypt. All cryptography comes from the well-reviewed [`cryptography`](https://cryptography.io) package; nothing is home-made.
- **Tamper-evident:** any change to the vault file (even to its settings) makes decryption fail instead of silently weakening it.
- **Clipboard that cleans up:** copy a password and the clipboard is wiped automatically after 20 seconds.
- **Password generator** built on the OS's secure random source.
- **Safe writes:** the vault is saved atomically, so a crash can never leave half a file.

```
$ vaultcli init
New master password:
Repeat master password:
Vault created at /home/me/.vaultcli/default.vault

$ vaultcli add github -u aliw --url https://github.com
Master password:
Password for this entry (leave empty to generate one):
Added 'github'.
A 20-character password was generated. View it with: vaultcli get "github" --copy

$ vaultcli get github --copy
Name:     github
Username: aliw
URL:      https://github.com
Password: ********
Updated:  2026-12-11T09:30:12+00:00

Password copied. Clearing the clipboard in 20s (Ctrl+C clears it now)...
Clipboard cleared.
```

## Install

Requires Python 3.9+. The only dependency is `cryptography`.

```bash
git clone https://github.com/<you>/vaultcli.git
cd vaultcli
pip install .
```

This gives you the `vaultcli` command. Without installing, you can also run `pip install cryptography` and then `python -m vaultcli ...` from the project folder.

## Commands

| Command | What it does |
| --- | --- |
| `vaultcli init` | Create a new vault and choose the master password |
| `vaultcli add NAME [-u USER] [--url URL] [--notes TEXT]` | Add an entry. Leave the password empty to generate one |
| `vaultcli get NAME [--show] [--copy] [--clear-after SECONDS]` | Show an entry. The password is hidden unless you use `--show` or `--copy` |
| `vaultcli list [QUERY]` | List entries, or search by name, username or URL |
| `vaultcli edit NAME [-u ..] [--url ..] [--notes ..] [--password] [--generate]` | Change an entry |
| `vaultcli delete NAME [--yes]` | Delete an entry (asks first) |
| `vaultcli generate [--length N] [--count N] [--no-symbols] [--no-digits] [--no-upper] [--avoid-ambiguous]` | Print random passwords. Needs no vault |
| `vaultcli export FILE [--force]` | Write all entries to a **plaintext** JSON file (for backups or moving between tools) |
| `vaultcli import FILE [--overwrite]` | Merge entries from a JSON file |
| `vaultcli passwd` | Change the master password |

Entry names are matched case-insensitively (`github` finds `GitHub`).

Use a different vault file with `--vault FILE` or the `VAULTCLI_PATH` environment variable. The default is `~/.vaultcli/default.vault`.

Exit codes: `0` ok, `1` error (wrong password, unknown entry, ...), `130` cancelled.

## How it protects you

| Threat | Defense |
| --- | --- |
| Someone copies your vault file | AES-256-GCM encryption. Without the master password it is unreadable, and entry names are encrypted too |
| Guessing the master password offline | scrypt (32 MiB, ~0.1 s per guess) makes each attempt expensive. New vaults require 10+ characters |
| Editing the file to weaken it | Header and settings are authenticated; a changed file fails to open |
| Hostile file that tries to exhaust memory | Key-derivation settings are bounds-checked before any work is done |
| Crash or power loss while saving | Atomic write: temp file, then rename |
| Other users on the same computer | Vault is created with `0600` permissions inside a `0700` folder (Linux/macOS) |
| Password left in the clipboard | Cleared automatically after `--clear-after` seconds |
| Password shown over your shoulder | Hidden by default; the generator prints nothing but the password on stdout |

### File format

```json
{
  "header":     { "format": "vaultcli", "version": 1, "kdf": "scrypt", "n": 32768, "r": 8, "p": 1, "salt": "..." },
  "nonce":      "...",
  "ciphertext": "..."
}
```

A fresh random salt and nonce are generated on every save. The header is bound to the ciphertext as AES-GCM associated data.

## Honest limitations

VaultCLI is a learning-grade, well-tested tool, not a replacement for audited managers like Bitwarden or KeePassXC if you protect high-value accounts.

- **If you forget the master password, the data is gone.** There is no recovery by design.
- **Python cannot reliably erase secrets from memory.** While a command runs, decrypted data sits in RAM. Malware on your machine (keyloggers, memory scrapers) can defeat any password manager.
- **`export` writes plaintext.** Delete the file as soon as you are done. It is created with `0600` permissions, but it is not encrypted.
- The clipboard can be read by other programs while it holds the password. The auto-clear shortens that window; it does not eliminate it.
- On Windows, file permissions are not restricted the way they are on Linux/macOS.
- Only single-user, single-device use is supported. If you sync the vault file between devices, avoid editing it on two devices at once.
- Clipboard support uses the OS's own tools: `pbcopy` (macOS), `clip` (Windows), `wl-copy`, `xclip` or `xsel` (Linux). Without one, use `--show`.

## Project layout

```
vaultcli/
  crypto.py      scrypt + AES-256-GCM container format
  vault.py       entries, atomic saving, import/export
  generator.py   password generator and strength helpers
  clipboard.py   copy/clear via OS tools
  cli.py         command-line interface
tests/           unittest suite (53 tests)
```

## Tests

```bash
pip install cryptography
python -m unittest discover -s tests -v
```

The tests cover wrong passwords, tampered files, unsafe settings, crash-safe saving, clipboard clearing, export/import and every command.

## Contact

Made by **8evu**. Questions, bugs or ideas: sunpains@proton.me

## License

MIT. See [LICENSE](LICENSE).
