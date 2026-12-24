# Threat model

**What we protect:** the stored passwords first, then the list of sites and usernames.

**What we trust:** your device, your browser, and the files the app is served from. Everything else, including the saved vault and backup files, is treated as untrusted.

## Protected

| Attacker | Defence |
| --- | --- |
| Steals the vault from browser storage, or a backup file | Entries are encrypted with AES-256-GCM. Each guess at the master password costs 600,000 PBKDF2 iterations, and the random salt rules out precomputed tables. |
| Reads the file to learn which sites you use | Names are encrypted, and entries are indexed by a keyed HMAC. Entries are padded in 256-byte steps, so their size reveals only a rough length. |
| Edits the file: swaps, changes or deletes entries, or weakens the settings | An HMAC covers every field. Each ciphertext is also bound to its own entry. |
| Walks up to your unlocked computer later | Auto-lock drops the keys and clears the page. |
| Reads the clipboard later | It is cleared after 20 seconds and on lock. |
| Runs or watches the breach service | It sees the first 5 of 40 hash characters, a prefix shared by many other passwords. Responses are padded so their size says little. |
| Injects HTML or script through a site name | Text is never parsed as HTML. The Content Security Policy blocks outside scripts and unexpected connections. |
| Is on the same network | The server listens on `127.0.0.1` only and never handles secrets. |

## Not protected

- **A weak master password.** PBKDF2 slows guessing but can't save `password1234`. It is also not memory-hard, so GPUs guess faster than they could against Argon2id. I chose PBKDF2 because it is built into browsers and Argon2 would need a third-party WebAssembly library. Moving to Argon2id is the most valuable upgrade.
- **Malware, a keylogger or a malicious browser extension.** Anything that controls the browser can read the vault while it is open.
- **Whoever serves the code.** A web app downloads its code on each visit, so a compromised host could send a version that steals the master password.
- **Other apps on the same origin.** On `username.github.io`, every project site shares one browser storage and could replace or delete the vault, though not read it without the master password.
- **Rollback.** Someone who can write to browser storage can put back an older, genuine copy of the vault. `Keychain.load()` detects this if given the latest checksum, but the app has nowhere more trustworthy to keep one.
- **Data loss.** Clearing browser data deletes the vault. Export backups.
- **Leftovers in memory.** JavaScript strings can't be erased on demand, so traces may remain after locking until the browser reuses the memory.
- **Clipboard history.** Windows, macOS and some keyboards can keep copies the app can't delete. Clearing also waits until the page has focus, and doesn't happen if the tab is closed first.
- **What the file still reveals.** The number of entries, and that it is a password vault.
- **Phishing.** There is no autofill, so nothing checks that you are on the right site before you paste.
