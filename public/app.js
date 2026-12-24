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
let selectedName = null; // entry open in the details pane
let filter = "all";       // or "breached"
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
    $("gateSubmit").textContent = stored === null ? "Creating…" : "Unlocking…";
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
        $("gateSubmit").textContent = localStorage.getItem(STORAGE_KEY) === null ? "Create vault" : "Unlock";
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
    selectedName = null;
    filter = "all";
    breaches.clear();
    $("list").replaceChildren();
    $("detail").replaceChildren();
    showDetailPane(false);
    toggleMenu(false);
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
    $("timerBar").style.transform = `scaleX(${seconds / (lockMinutes() * 60)})`;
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

// Usernames aren't secret. Copying one replaces any password we put there.
async function copyUsername(username) {
    await navigator.clipboard.writeText(username);
    clipboardDirty = false;
    clearTimeout(clipboardTimer);
    toast("Username copied.");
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
    const all = (await vault.entries()).map(({ name, value }) => ({
        name, ...parseName(name), updatedAt: JSON.parse(value).updatedAt
    }));
    if (vault !== keychain) return; // locked while decrypting

    const isBreached = ({ name }) => breaches.get(name)?.found === true;
    const query = $("search").value.trim().toLowerCase();
    const bySite = (a, b) => a.site.localeCompare(b.site) || a.username.localeCompare(b.username);
    const recent = $("sort").value === "recent";
    const items = all
        .filter((item) => filter === "all" || isBreached(item))
        .filter(({ site, username }) => `${site} ${username}`.toLowerCase().includes(query))
        .sort(recent ? (a, b) => b.updatedAt - a.updatedAt || bySite(a, b) : bySite);

    $("allCount").textContent = all.length;
    $("breachedCount").textContent = breaches.size ? all.filter(isBreached).length : "";
    for (const button of document.querySelectorAll("[data-filter]")) {
        button.setAttribute("aria-pressed", button.dataset.filter === filter);
    }

    const nodes = [];
    let lastHeading = null;
    for (const item of items) {
        const heading = recent ? dayGroup(item.updatedAt) : null;
        if (heading !== lastHeading) {
            const h3 = document.createElement("h3");
            h3.textContent = lastHeading = heading;
            nodes.push(h3);
        }
        nodes.push(createItem(item));
    }
    $("list").replaceChildren(...nodes);

    $("empty").hidden = items.length > 0;
    $("empty").textContent = emptyMessage(all.length, query);
    $("checkBreaches").disabled = $("export").disabled = all.length === 0;

    const selected = items.find(({ name }) => name === selectedName) ?? items[0];
    if (selected?.name !== selectedName) showDetailPane(false);
    select(selected);
}

function emptyMessage(total, query) {
    if (total === 0) return "Your vault is empty. Add your first password, or import a backup.";
    if (query) return "No passwords match your search.";
    return breaches.size
        ? "None of your checked passwords were found in known breaches."
        : "Nothing checked yet. Choose “Check for breaches”.";
}

function dayGroup(time) {
    const startOfToday = new Date().setHours(0, 0, 0, 0);
    const days = Math.ceil((startOfToday - time) / 86_400_000);
    if (days <= 0) return "Today";
    if (days === 1) return "Yesterday";
    return days < 7 ? "This week" : "Earlier";
}

// A letter tile instead of the site's logo: downloading logos would tell
// another server which sites are in the vault.
function fillTile(tile, site) {
    const letters = [...site.replace(/^(https?:\/\/)?(www\.)?/i, "")];
    tile.textContent = (letters[0] ?? "?").toUpperCase();
    const hash = letters.reduce((total, char) => (total * 31 + char.codePointAt(0)) % 9973, 0);
    tile.dataset.color = hash % 6;
}

// textContent, never innerHTML: a site name must not be able to run as code.
function createItem(item) {
    const node = $("itemTemplate").content.firstElementChild.cloneNode(true);
    fillTile(node.querySelector(".tile"), item.site);
    node.querySelector(".site").textContent = item.site;
    node.querySelector(".username").textContent = item.username;
    node.querySelector(".flag").hidden = !breaches.get(item.name)?.found;
    node.dataset.name = item.name;
    node.addEventListener("click", () => {
        select(item);
        showDetailPane(true);
    });
    return node;
}

function select(item) {
    selectedName = item?.name ?? null;
    for (const node of $("list").querySelectorAll(".item")) {
        node.setAttribute("aria-current", node.dataset.name === selectedName);
    }
    $("detail").replaceChildren(...(item ? [createDetail(item)] : []));
}

function createDetail({ name, site, username, updatedAt }) {
    const node = $("detailTemplate").content.firstElementChild.cloneNode(true);
    fillTile(node.querySelector(".tile"), site);
    for (const element of node.querySelectorAll(".site")) element.textContent = site;
    node.querySelector(".username").textContent = username;
    node.querySelector(".username-field").hidden = !username;
    node.querySelector(".password").textContent = MASK;
    node.querySelector(".changed").textContent =
        `Last changed ${new Date(updatedAt).toLocaleDateString("en", { dateStyle: "long" })}`;
    const breach = breaches.get(name);
    if (breach) {
        const element = node.querySelector(".breach");
        element.hidden = false;
        element.textContent = breach.text;
        element.classList.toggle("found", breach.found);
    }
    return node;
}

// On phones the list and the details take turns filling the screen.
function showDetailPane(show) {
    $("vault").classList.toggle("showing-detail", show);
}

function toggleMenu(open) {
    $("sidebar").classList.toggle("open", open);
    $("menu").setAttribute("aria-expanded", open);
}
$("menu").addEventListener("click", () => toggleMenu(!$("sidebar").classList.contains("open")));
document.addEventListener("click", (event) => {
    const keepOpen = event.target.closest("#menu, .timer");
    if (!keepOpen) toggleMenu(false);
});

for (const button of document.querySelectorAll("[data-filter]")) {
    button.addEventListener("click", () => {
        filter = button.dataset.filter;
        renderList();
    });
}

const getPassword = async (vault, name) => JSON.parse(await vault.get(name)).password;

$("detail").addEventListener("click", async (event) => {
    const button = event.target.closest("button");
    if (!button) return;
    const name = selectedName;
    const { site, username } = parseName(name);
    const vault = keychain;
    const blocked = () => toast("The browser blocked clipboard access.");

    switch (button.dataset.action) {
    case "back":
        showDetailPane(false);
        return;
    case "copy-username":
        await copyUsername(username).catch(blocked);
        return;
    case "remove":
        if (!confirm(`Delete the password for ${site}?`)) return;
        if (vault !== keychain) return;
        await vault.remove(name);
        await saveAndRender(vault, name, `Password for ${site} deleted.`);
        return;
    }

    const password = await getPassword(vault, name);
    if (vault !== keychain || name !== selectedName) return;

    switch (button.dataset.action) {
    case "copy":
        await copyPassword(password).catch(blocked);
        break;
    case "reveal": {
        const show = button.getAttribute("aria-pressed") === "false";
        $("detail").querySelector(".password").textContent = show ? password : MASK;
        button.setAttribute("aria-pressed", show);
        break;
    }
    case "edit":
        openEntryDialog(name, password);
    }
});
$("search").addEventListener("input", renderList);
$("sort").addEventListener("change", renderList);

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
    selectedName = name;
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
    $("checkLabel").textContent = "Checking…";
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
    $("checkLabel").textContent = "Check for breaches";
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
