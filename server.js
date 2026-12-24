// Serves the static files and nothing else. The server never receives the
// master password, any stored password, or even the encrypted vault.
import express from "express";
import { fileURLToPath } from "node:url";

const PORT = process.env.PORT || 3000;
const app = express();
app.disable("x-powered-by");

app.use((req, res, next) => {
    // The main policy is in index.html, so it also applies on static hosts.
    // frame-ancestors (anti-clickjacking) only works as a real header.
    res.set({
        "Content-Security-Policy": "frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer"
    });
    next();
});
app.use(express.static(fileURLToPath(new URL("public", import.meta.url))));

// 127.0.0.1: reachable from this computer only, not from the local network.
app.listen(PORT, "127.0.0.1", () => console.log(`Open http://localhost:${PORT}`));
