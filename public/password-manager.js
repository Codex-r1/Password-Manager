import {
    stringToBytes, bytesToString,
    encodeBase64, decodeBase64,
    getRandomBytes
} from "./lib.js";

const { subtle } = globalThis.crypto;

const VERSION = 2;
const PBKDF2_ITERATIONS = 600_000; // OWASP recommendation for PBKDF2-HMAC-SHA256
const MAX_ITERATIONS = 10_000_000; // stops a hostile file from freezing the page
const PAD_BLOCK = 256;

const HMAC = { name: "HMAC", hash: "SHA-256" };

// Master password -> PBKDF2 (slow on purpose) -> HKDF -> three separate keys.
// One key per job means a value made for one purpose is useless for another.
async function deriveKeys(password, salt, iterations) {
    const passwordKey = await subtle.importKey(
        "raw", stringToBytes(password.normalize("NFKC")), "PBKDF2", false, ["deriveBits"]
    );
    const masterBits = new Uint8Array(await subtle.deriveBits(
        { name: "PBKDF2", hash: "SHA-256", salt, iterations }, passwordKey, 256
    ));
    const masterKey = await subtle.importKey("raw", masterBits, "HKDF", false, ["deriveKey"]);
    masterBits.fill(0);

    // `false` = non-extractable: JavaScript can use these keys but not read them.
    const derive = (label, algorithm, usages) => subtle.deriveKey(
        { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(), info: stringToBytes(label) },
        masterKey, algorithm, false, usages
    );
    const hmac = { ...HMAC, length: 256 };
    return {
        nameKey: await derive("entry-name", hmac, ["sign"]),
        fileKey: await derive("vault-file", hmac, ["sign", "verify"]),
        encKey: await derive("entry-encryption", { name: "AES-GCM", length: 256 }, ["encrypt", "decrypt"])
    };
}

// The exact bytes the vault's MAC covers: every field, in a fixed order.
function bytesToAuthenticate({ version, iterations, salt, kvs }) {
    const entries = Object.keys(kvs).sort().map((id) => [id, kvs[id].iv, kvs[id].ciphertext]);
    return stringToBytes(JSON.stringify([version, iterations, salt, entries]));
}

// Pad to a multiple of 256 bytes so ciphertext length doesn't reveal the
// password's length. The first 4 bytes store the real length.
function pad(bytes) {
    const padded = new Uint8Array(Math.ceil((bytes.length + 4) / PAD_BLOCK) * PAD_BLOCK);
    new DataView(padded.buffer).setUint32(0, bytes.length);
    padded.set(bytes, 4);
    return padded;
}

function unpad(padded) {
    const length = new DataView(padded.buffer).getUint32(0);
    return padded.subarray(4, 4 + length);
}

export class Keychain {
    // Use Keychain.init() or Keychain.load() instead of calling this directly.
    constructor(salt, iterations, keys, kvs = {}) {
        this.salt = salt;
        this.iterations = iterations;
        this.keys = keys;
        this.kvs = kvs;
    }

    // Create an empty vault with a fresh random salt.
    static async init(password) {
        const salt = getRandomBytes(16);
        return new Keychain(salt, PBKDF2_ITERATIONS, await deriveKeys(password, salt, PBKDF2_ITERATIONS));
    }

    // Serialize the vault. Returns [contents, checksum]. The checksum is also
    // inside contents; keep a copy somewhere trusted to detect rollbacks.
    async dump() {
        const vault = {
            version: VERSION,
            iterations: this.iterations,
            salt: encodeBase64(this.salt),
            kvs: { ...this.kvs } // snapshot, in case set() runs while we await
        };
        const checksum = encodeBase64(
            await subtle.sign("HMAC", this.keys.fileKey, bytesToAuthenticate(vault))
        );
        return [JSON.stringify({ ...vault, checksum }), checksum];
    }

    // Rejects if the password is wrong or if any part of the vault was changed.
    static async load(password, contents, expectedChecksum) {
        const vault = JSON.parse(contents);
        if (vault?.version !== VERSION || typeof vault.salt !== "string"
            || typeof vault.checksum !== "string" || !vault.kvs || typeof vault.kvs !== "object") {
            throw new Error("This is not a valid vault file");
        }
        // The file is untrusted until its MAC is verified, so bound the work.
        if (!Number.isInteger(vault.iterations)
            || vault.iterations < PBKDF2_ITERATIONS || vault.iterations > MAX_ITERATIONS) {
            throw new Error("This vault uses unsupported key derivation settings");
        }

        const salt = decodeBase64(vault.salt);
        const keys = await deriveKeys(password, salt, vault.iterations);
        // subtle.verify compares in constant time.
        const valid = await subtle.verify(
            "HMAC", keys.fileKey, decodeBase64(vault.checksum), bytesToAuthenticate(vault)
        );
        if (!valid) {
            throw new Error("Wrong master password, or the vault file was modified");
        }
        if (expectedChecksum !== undefined && expectedChecksum !== vault.checksum) {
            throw new Error("This is not the version of the vault that was expected");
        }
        return new Keychain(salt, vault.iterations, keys, vault.kvs);
    }

    async set(name, value) {
        const id = await this.#entryId(name);
        const iv = getRandomBytes(12); // must never repeat under the same key
        const ciphertext = await subtle.encrypt(
            // The id is authenticated with the ciphertext, so moving this
            // ciphertext to a different entry makes decryption fail.
            { name: "AES-GCM", iv, additionalData: stringToBytes(id) },
            this.keys.encKey,
            pad(stringToBytes(JSON.stringify({ name, value })))
        );
        this.kvs[id] = { iv: encodeBase64(iv), ciphertext: encodeBase64(ciphertext) };
    }

    async get(name) {
        const id = await this.#entryId(name);
        return this.kvs[id] ? (await this.#decrypt(id)).value : null;
    }

    async remove(name) {
        const id = await this.#entryId(name);
        return this.kvs[id] ? delete this.kvs[id] : false;
    }

    // Decrypt every entry: [{ name, value }, ...]
    async entries() {
        return Promise.all(Object.keys(this.kvs).map((id) => this.#decrypt(id)));
    }

    // Entries are stored under HMAC(name), so the file doesn't reveal which
    // sites you use. A plain hash would not work: site names are guessable.
    async #entryId(name) {
        return encodeBase64(await subtle.sign("HMAC", this.keys.nameKey, stringToBytes(name)));
    }

    async #decrypt(id) {
        const { iv, ciphertext } = this.kvs[id];
        const padded = await subtle.decrypt(
            { name: "AES-GCM", iv: decodeBase64(iv), additionalData: stringToBytes(id) },
            this.keys.encKey,
            decodeBase64(ciphertext)
        );
        return JSON.parse(bytesToString(unpad(new Uint8Array(padded))));
    }
}
