// Small helpers. They use only web-standard APIs, so the same file runs in
// the browser and in Node (for the tests).

export function stringToBytes(str) {
    return new TextEncoder().encode(str);
}

export function bytesToString(bytes) {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
}

export function encodeBase64(bytes) {
    let binary = "";
    for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
    return btoa(binary);
}

export function decodeBase64(b64) {
    return Uint8Array.from(atob(b64), (char) => char.charCodeAt(0));
}

// Cryptographically secure randomness. Never use Math.random() for this.
export function getRandomBytes(length) {
    return crypto.getRandomValues(new Uint8Array(length));
}
