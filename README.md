# Password Manager

A password manager that runs entirely in the browser. Your master password, your stored passwords and even the encrypted vault never reach the server.

![The open vault: a sidebar, the password list, and a password flagged as breached](docs/vault.png)

## Features

- **Key derivation:** PBKDF2-HMAC-SHA256 with 600,000 iterations and a random salt, then HKDF to split the result into three separate keys
- **Encryption:** AES-256-GCM for each entry; site names and usernames are encrypted too, and padding obscures password lengths
- **Tamper detection:** an HMAC over the whole vault, checked before anything is decrypted
- **Auto-lock** after 1, 5 or 15 minutes without activity, including time spent asleep
- **Clipboard clearing** 20 seconds after copying a password
- **Breach checks** against [Have I Been Pwned](https://haveibeenpwned.com/Passwords), sending only 5 characters of a hash
- **Encrypted export and import**, with merging
- **Strict Content Security Policy** with Trusted Types, and no runtime libraries in the browser

## Run it

Needs Node.js 20.19 or newer.

```bash
npm install
npm start
```

Then open http://localhost:3000. Run the tests with `npm test`.

## Read more

- [How it works](docs/HOW-IT-WORKS.md): the design, and two vulnerabilities I found in version 1
- [Threat model](docs/THREAT-MODEL.md): what it protects against, and what it doesn't

## Project layout

| File | Purpose |
| --- | --- |
| `public/password-manager.js` | `Keychain`: all key derivation, encryption and tamper detection |
| `public/breach.js` | Have I Been Pwned lookup |
| `public/app.js` | User interface, auto-lock, clipboard, import and export |
| `server.js` | Serves the static files, on this computer only |
| `test/` | Unit tests, including the attacks that worked on version 1 |

## Credits

The `Keychain` interface and the first 11 tests come from a Stanford CS255 course project. The [Atkinson Hyperlegible](https://www.brailleinstitute.org/freefont/) fonts are used under the SIL Open Font License.

This is a learning project and has not been independently audited. For your real passwords, use an established password manager.
