import { Keychain } from "./password-manager.js";
import { breachCount } from "./breach.js";

const STORAGE_KEY = "password-manager:vault"; // holds only the encrypted vault
const LOCK_SETTING_KEY = "password-manager:lock-minutes";
const CLIPBOARD_SECONDS = 20;
const MIN_MASTER_LENGTH = 12;
const MASK = "••••••••••••";

const $ = (id) => document.getElementById(id);

let keychain = null;      // the open vault, or null while locked
let editingName = null;   // entry being edited, or null when adding
let importContents = null;
let lockAt = 0;
const breaches = new Map(); // entry name -> text to show and whether it was found

// An entry's name combines site and username, so one site can have several
// accounts. Its value holds the password and when it last changed.
const entryName = (site, username) => JSON.stringify([site, username]);
const parseName = (name) => {
    const [site, username] = JSON.parse(name);
    return { site, username };
};

async function save(vault) {
    const [contents] = await vault.dump();
    localStorage.setItem(STORAGE_KEY, contents);
}

// ---------- Create / unlock ----------

function showGate(message = "") {
    const exists = localStorage.getItem(STORAGE_KEY) !== null;
    $("gateTitle").textContent = exists ? "Unlock your vault" : "Create your vault";
    $("gateIntro").textContent = exists
        ? "Your passwords are encrypted on this device."
        : `Choose a master password of at least ${MIN_MASTER_LENGTH} characters. A few random words work well. It can’t be recovered if you forget it.`;
    $("gateSubmit").textContent = exists ? "Unlock" : "Create vault";
    $("confirmField").hidden = exists;
    $("masterConfirm").required = !exists;
    $("gateImport").hidden = exists;
    $("gateDelete").hidden = !exists;
    $("gateError").textContent = message;
    $("vault").hidden = true;
    $("gate").hidden = false;
    $("master").focus();
}

$("gateForm").addEventListener("submit", async (event) => {
    event.preventDefault();
    const password = $("master").value;
    const stored = localStorage.getItem(STORAGE_KEY);
    $("gateError").textContent = "";

    if (stored === null) {
        if (password.length < MIN_MASTER_LENGTH) {
            $("gateError").textContent = `Use at least ${MIN_MASTER_LENGTH} characters.`;
            return;
        }
        if (password !== $("masterConfirm").value) {
            $("gateError").textContent = "The two passwords don’t match.";
            return;
        }
    }

    $("gateSubmit").disabled = true;
    $("gateDial").classList.add("turning");
    try {
        const opened = stored === null
            ? await Keychain.init(password)
            : await Keychain.load(password, stored);
        if (stored === null) await save(opened);
        await openVault(opened);
    } catch (error) {
        $("gateError").textContent = `${error.message}.`;
        $("master").select();
    } finally {
        $("gateSubmit").disabled = false;
        $("gateDial").classList.remove("turning");
    }
});

$("gateDelete").addEventListener("click", () => {
    if (!confirm("Delete this vault and every password in it? This can’t be undone.")) return;
    localStorage.removeItem(STORAGE_KEY);
    showGate();
});

async function openVault(opened) {
    keychain = opened;
    $("gateForm").reset();
    $("gate").hidden = true;
    $("vault").hidden = false;
    resetLockTimer();
    updateTimer();
    await renderList();
    $("search").focus();
}

// ---------- Locking ----------

function lock(message) {
    if (!keychain) return;
    keychain = null; // drops the only reference to the keys
    editingName = null;
    importContents = null;
    breaches.clear();
    $("list").replaceChildren();
    $("search").value = "";
    for (const dialog of document.querySelectorAll("dialog")) dialog.close();
    for (const form of document.forms) form.reset();
    toast("");
    clearClipboard();
    showGate(message);
}

const lockMinutes = () => Number($("lockAfter").value);

function resetLockTimer() {
    lockAt = Date.now() + lockMinutes() * 60_000;
}

// Compare against the clock instead of counting ticks: browsers slow timers in
// background tabs and stop them while the computer sleeps.
function lockIfExpired() {
    if (keychain && Date.now() >= lockAt) lock("Locked after a period without activity.");
}

function updateTimer() {
    lockIfExpired();
    if (!keychain) return;
    const seconds = Math.ceil((lockAt - Date.now()) / 1000);
    $("timeLeft").textContent = `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, "0")}`;
    const spent = 1 - seconds / (lockMinutes() * 60);
    $("timerDial").style.transform = `rotate(${-360 * spent}deg)`;
}

setInterval(updateTimer, 1000);
document.addEventListener("visibilitychange", updateTimer);
for (const type of ["pointerdown", "keydown"]) {
    document.addEventListener(type, () => {
        lockIfExpired(); // activity after the deadline must not extend it
        if (keychain) resetLockTimer();
    }, true);
}

$("lockAfter").value = localStorage.getItem(LOCK_SETTING_KEY) ?? "5";
if (!$("lockAfter").value) $("lockAfter").value = "5";
$("lockAfter").addEventListener("change", () => {
    localStorage.setItem(LOCK_SETTING_KEY, $("lockAfter").value);
    resetLockTimer();
    updateTimer();
});
$("lockNow").addEventListener("click", () => lock());

// Another tab saved the vault. Lock, so this tab can't overwrite it with old data.
window.addEventListener("storage", (event) => {
    if (event.key !== STORAGE_KEY && event.key !== null) return;
    if (keychain) lock("The vault changed in another tab. Unlock to load the latest version.");
    else showGate();
});

// ---------- Clipboard ----------

let clipboardTimer = null;
let clipboardDirty = false;

async function copyPassword(password) {
    await navigator.clipboard.writeText(password);
    clipboardDirty = true;
    clearTimeout(clipboardTimer);
    clipboardTimer = setTimeout(clearClipboard, CLIPBOARD_SECONDS * 1000);
    toast(`Password copied. The clipboard clears in ${CLIPBOARD_SECONDS} seconds.`);
}

async function clearClipboard() {
    if (!clipboardDirty) return;
    clearTimeout(clipboardTimer);
    try {
        await navigator.clipboard.writeText("");
        clipboardDirty = false;
    } catch {
        // Browsers refuse while the page is unfocused; the focus handler retries.
        clipboardTimer = null;
    }
}
window.addEventListener("focus", () => {
    if (clipboardDirty && clipboardTimer === null) clearClipboard();
});

// ---------- Password list ----------

async function renderList() {
    const vault = keychain;
    const names = (await vault.entries()).map((entry) => entry.name);
    if (vault !== keychain) return; // locked while decrypting

    const query = $("search").value.trim().toLowerCase();
    const rows = names
        .map((name) => ({ name, ...parseName(name) }))
        .filter(({ site, username }) => `${site} ${username}`.toLowerCase().includes(query))
        .sort((a, b) => a.site.localeCompare(b.site) || a.username.localeCompare(b.username))
        .map(createRow);

    $("list").replaceChildren(...rows);
    $("empty").hidden = rows.length > 0;
    $("empty").textContent = names.length
        ? "No passwords match your search."
        : "Your vault is empty. Add your first password, or import a backup.";
    $("checkBreaches").disabled = $("export").disabled = names.length === 0;
}

// textContent, never innerHTML: a site name must not be able to run as code.
function createRow({ name, site, username }) {
    const row = $("row").content.firstElementChild.cloneNode(true);
    row.dataset.name = name;
    row.querySelector(".site").textContent = site;
    row.querySelector(".username").textContent = username;
    row.querySelector(".password").textContent = MASK;
    const breach = breaches.get(name);
    if (breach) {
        row.querySelector(".breach").textContent = breach.text;
        row.querySelector(".breach").classList.toggle("found", breach.found);
    }
    for (const button of row.querySelectorAll("button")) {
        button.setAttribute("aria-label", `${button.textContent} ${site} ${username}`.trim());
    }
    return row;
}

const getPassword = async (vault, name) => JSON.parse(await vault.get(name)).password;

$("list").addEventListener("click", async (event) => {
    const button = event.target.closest("button");
    if (!button) return;
    const row = button.closest("li");
    const name = row.dataset.name;
    const { site, username } = parseName(name);
    const vault = keychain;

    if (button.dataset.action === "remove") {
        if (!confirm(`Delete the password for ${site}?`)) return;
        if (vault !== keychain) return;
        await vault.remove(name);
        await saveAndRender(vault, name, `Password for ${site} deleted.`);
        return;
    }

    const password = await getPassword(vault, name);
    if (vault !== keychain) return;

    if (button.dataset.action === "copy") {
        await copyPassword(password).catch(() => toast("The browser blocked clipboard access."));
    } else if (button.dataset.action === "reveal") {
        const show = button.textContent === "Show";
        row.querySelector(".password").textContent = show ? password : MASK;
        button.textContent = show ? "Hide" : "Show";
        button.setAttribute("aria-label", `${button.textContent} ${site} ${username}`.trim());
    } else {
        openEntryDialog(name, password);
    }
});
$("search").addEventListener("input", renderList);

async function saveAndRender(vault, changedName, message) {
    breaches.delete(changedName);
    try {
        await save(vault);
    } catch {
        toast("The browser couldn’t save this change. Export a backup now.");
        return;
    }
    if (vault !== keychain) return;
    await renderList();
    toast(message);
}

// ---------- Add / edit ----------

function openEntryDialog(name = null, password = "") {
    const { site, username } = name ? parseName(name) : { site: "", username: "" };
    editingName = name;
    $("entryTitle").textContent = name ? "Edit password" : "Add password";
    $("site").value = site;
    $("username").value = username;
    $("password").value = password;
    $("showPassword").checked = false;
    $("password").type = "password";
    $("entryError").textContent = "";
    $("entryDialog").showModal();
}
$("add").addEventListener("click", () => openEntryDialog());
$("showPassword").addEventListener("change", () => {
    $("password").type = $("showPassword").checked ? "text" : "password";
});

$("entryForm").addEventListener("submit", async (event) => {
    event.preventDefault();
    const vault = keychain;
    const oldName = editingName;
    const site = $("site").value.trim();
    const name = entryName(site, $("username").value.trim());
    const value = JSON.stringify({ password: $("password").value, updatedAt: Date.now() });

    if (!site) {
        $("entryError").textContent = "Enter a site.";
        return;
    }
    if (name !== oldName && await vault.get(name) !== null) {
        $("entryError").textContent = "This site and username are already saved. Edit that entry instead.";
        return;
    }
    await vault.set(name, value);
    if (oldName !== null && oldName !== name) await vault.remove(oldName);
    $("entryDialog").close();
    await saveAndRender(vault, name, `Password for ${site} saved.`);
});

for (const dialog of document.querySelectorAll("dialog")) {
    dialog.querySelector("[data-close]").addEventListener("click", () => dialog.close());
    // Don't leave a password sitting in a hidden form.
    dialog.addEventListener("close", () => dialog.querySelector("form").reset());
}

// ---------- Breach check ----------

$("checkBreaches").addEventListener("click", async () => {
    const vault = keychain;
    const button = $("checkBreaches");
    button.disabled = true;
    button.textContent = "Checking…";
    let found = 0;
    let failed = 0;
    for (const { name, value } of await vault.entries()) {
        if (vault !== keychain) break;
        try {
            const count = await breachCount(JSON.parse(value).password);
            if (vault !== keychain) break;
            if (count > 0) found++;
            breaches.set(name, count > 0
                ? { found: true, text: `Seen ${count.toLocaleString("en")} times in breaches. Change it.` }
                : { found: false, text: "Not found in known breaches" });
        } catch {
            failed++;
            breaches.delete(name);
        }
    }
    button.textContent = "Check for breaches";
    button.disabled = false;
    if (vault !== keychain) return;
    await renderList();
    if (failed) toast(`${failed} could not be checked. Check your connection and try again.`);
    else toast(found ? `${found} found in known breaches.` : "None found in known breaches.");
});

// ---------- Encrypted export / import ----------

$("export").addEventListener("click", async () => {
    const [contents] = await keychain.dump(); // already encrypted and authenticated
    const link = document.createElement("a");
    link.href = URL.createObjectURL(new Blob([contents], { type: "application/json" }));
    link.download = `vault-backup-${new Date().toISOString().slice(0, 10)}.json`;
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 10_000);
    toast("Encrypted backup exported.");
});

for (const id of ["import", "gateImport"]) {
    $(id).addEventListener("click", () => $("importFile").click());
}
$("importFile").addEventListener("change", async () => {
    const [file] = $("importFile").files;
    if (!file) return;
    importContents = await file.text();
    $("importFile").value = ""; // so choosing the same file again fires "change"
    $("importError").textContent = "";
    $("importDialog").showModal();
});

$("importForm").addEventListener("submit", async (event) => {
    event.preventDefault();
    const vault = keychain;
    const contents = importContents;
    const submit = $("importForm").querySelector(".primary");
    $("importError").textContent = "";
    submit.disabled = true;
    try {
        const backup = await Keychain.load($("importPassword").value, contents);
        if (vault !== keychain) return;
        if (vault === null) {
            await save(backup);
            $("importDialog").close();
            await openVault(backup);
            toast("Vault restored from backup.");
        } else {
            const count = await merge(vault, backup);
            $("importDialog").close();
            breaches.clear();
            await saveAndRender(vault, null, `Imported ${count} new or newer passwords.`);
        }
    } catch (error) {
        $("importError").textContent = error instanceof SyntaxError
            ? "This is not a valid vault file."
            : `${error.message}.`;
    } finally {
        submit.disabled = false;
    }
});

// Copy entries from the backup, keeping whichever version changed last.
async function merge(vault, backup) {
    let count = 0;
    for (const { name, value } of await backup.entries()) {
        const current = await vault.get(name);
        if (current !== null && JSON.parse(current).updatedAt >= JSON.parse(value).updatedAt) continue;
        await vault.set(name, value);
        count++;
    }
    return count;
}

// ---------- Messages ----------

let toastTimer = null;
function toast(message) {
    clearTimeout(toastTimer);
    $("toast").textContent = message;
    toastTimer = setTimeout(() => { $("toast").textContent = ""; }, 5000);
}

showGate();
