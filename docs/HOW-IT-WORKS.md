# How it works

## From master password to encrypted entry

```
master password + random salt
        │  PBKDF2, 600,000 iterations   (slow on purpose)
        ▼
   256-bit secret
        │  HKDF, one label per key
        ├──► nameKey   HMAC: turns "github.com" into an entry id
        ├──► encKey    AES-GCM: encrypts each entry
        └──► fileKey   HMAC: seals the whole vault
```

**Why a salt?** Without one, the same password always gives the same key, so an attacker could compute a big table once and use it on every vault. The salt isn't secret; it only has to be unique.

**Why so slow?** You derive the key once per unlock and barely notice. An attacker guessing a billion passwords pays the cost a billion times.

**Why three keys?** If one key did several jobs, output from one job might be usable in another. Version 1 had this problem (see below).

**Where is the password checked?** It isn't stored, not even as a hash. A wrong password derives a wrong `fileKey`, so the vault's HMAC doesn't match. That is also why the app can't tell a wrong password from a modified file.

## What is saved

```json
{
  "version": 2,
  "iterations": 600000,
  "salt": "…",
  "kvs": { "HMAC(name)": { "iv": "…", "ciphertext": "…" } },
  "checksum": "HMAC over all of the above"
}
```

- **HMAC instead of a plain hash for names:** anyone can compute `SHA-256("github.com")` and look for it. Without `nameKey`, nobody can compute the HMAC.
- **A new IV on every write:** reusing an IV with the same AES-GCM key can reveal the contents and allow forgeries.
- **Padding:** ciphertext is as long as its plaintext, so entries are padded to multiples of 256 bytes.

## Two vulnerabilities in version 1

I kept both attacks as regression tests in `test/test-password-manager.js`.

### 1. Swapping passwords between sites

An attacker who could edit the vault file could make `evil.com` return the password for `bank.com`. When you then "logged in" to `evil.com`, you would send it your bank password. Two protections should have stopped this, and both failed.

**The checksum covered almost nothing.** The code was:

```js
JSON.stringify(this.kvs, Object.keys(this.kvs).sort())
```

It looks like it sorts the keys. But an array in that position is an *allowlist of property names at every level*. `iv`, `ciphertext` and `mac` weren't on the list, so the checksum was computed over `{"id1":{},"id2":{}}`.

**The swap check compared a value with itself.** Each entry stored `mac = HMAC(name)`, the same value as its own id. It proved nothing about the ciphertext beside it, so the attacker moved `iv` and `ciphertext` and left `mac` alone.

**The fix:** the checksum now covers an explicit list of every field, and the entry id is passed to AES-GCM as *additional authenticated data*. A ciphertext moved to another entry no longer decrypts.

### 2. Deleting the checksum

If the file had no checksum, `load()` skipped the check. An attacker could delete one field to turn tamper detection off, and a wrong master password was accepted too.

**The fix:** a missing checksum is an error. A security check that the attacker can opt out of isn't a check.

### Other problems

- The master password was hardcoded in `server.js`.
- Anyone who could reach the server could read every password through `/get`, with no login, and it accepted connections from the local network.
- Passwords crossed HTTP in plain text, and were lost on restart.
- PBKDF2 used 100,000 iterations, below today's guidance of 600,000.

Moving the encryption into the browser removed the first three together: the server no longer has anything worth stealing.

## Breach checks without revealing the password

1. Hash the password with SHA-1 and split the 40 characters: `5BAA6` + `1E4C9B…`.
2. Send only `5BAA6`.
3. The service returns every known suffix that starts with that prefix.
4. Look for our suffix in that list, locally.

The service learns only that the password is one of a large group. This is called *k-anonymity*.

## Auto-lock

The app stores a deadline and compares it with the clock, rather than counting down. Browsers slow timers in background tabs and stop them during sleep, so a countdown would leave the vault open on a laptop that was closed all night.

## Exercises

1. **Password generator.** Use `crypto.getRandomValues`, and find out why `randomByte % 62` is slightly unfair.
2. **Change master password.** What has to be re-encrypted? What happens to old backups?
3. **Argon2id.** Which library would you trust, and how would existing vaults migrate?
