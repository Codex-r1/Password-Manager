import { stringToBytes } from "./lib.js";

// How many times a password appears in known breaches (0 = not found).
//
// k-anonymity: we send only the first 5 of 40 hex characters of the SHA-1 hash.
// The API returns every suffix in that range and we look for ours locally, so
// the service never learns the password or its full hash. SHA-1 is broken for
// signatures, but here it is only a lookup index chosen by the API.
export async function breachCount(password, fetchFn = (...args) => fetch(...args)) {
    const digest = await crypto.subtle.digest("SHA-1", stringToBytes(password));
    const hash = [...new Uint8Array(digest)]
        .map((byte) => byte.toString(16).padStart(2, "0")).join("").toUpperCase();
    const prefix = hash.slice(0, 5);
    const suffix = hash.slice(5);

    const response = await fetchFn(`https://api.pwnedpasswords.com/range/${prefix}`, {
        // Pads the response with fake rows (count 0) so its size reveals nothing.
        headers: { "Add-Padding": "true" },
        referrerPolicy: "no-referrer"
    });
    if (!response.ok) throw new Error(`Breach service answered ${response.status}`);

    for (const line of (await response.text()).split("\n")) {
        const [candidate, count] = line.trim().split(":");
        if (candidate === suffix) return Number(count);
    }
    return 0;
}
