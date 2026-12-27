const ITER = 200000;                      
const $ = (id) => document.getElementById(id);
const te = new TextEncoder();
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");

const sha256 = async (buf) => hex(await crypto.subtle.digest("SHA-256", buf));

async function deriveKey(password, salt) {
  const base = await crypto.subtle.importKey("raw", te.encode(password), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "PBKDF2", salt, iterations: ITER, hash: "SHA-256" },
    base, { name: "AES-CBC", length: 256 }, false, ["encrypt", "decrypt"]);
}

async function encryptBytes(plain, password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(16));
  const key = await deriveKey(password, salt);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-CBC", iv }, key, plain));
  const out = new Uint8Array(32 + ct.length);
  out.set(salt, 0); out.set(iv, 16); out.set(ct, 32);
  return out;
}

async function decryptBytes(blob, password) {
  const salt = blob.slice(0, 16), iv = blob.slice(16, 32), ct = blob.slice(32);
  const key = await deriveKey(password, salt);
  return crypto.subtle.decrypt({ name: "AES-CBC", iv }, key, ct);  
}

function download(name, data, type = "application/octet-stream") {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([data], { type }));
  a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 4000);
}
const show = (id, html) => {
  const o = $(id); o.innerHTML = html; o.hidden = false;
  o.scrollIntoView({ behavior: "smooth", block: "nearest" });
};
const esc = (s) => s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const status = (cls, icon, text) => `<div class="status ${cls}">${icon} ${text}</div>`;
const parseHash = (t) => (t.match(/[0-9a-f]{64}/i) || [""])[0].toLowerCase();
async function busy(btn, label, fn) {
  const old = btn.textContent; btn.disabled = true; btn.textContent = label;
  try { await fn(); } finally { btn.disabled = false; btn.textContent = old; }
}


function openTab(id, scroll = true) {
  document.querySelectorAll(".tab").forEach((x) => x.classList.toggle("on", x.dataset.tab === id));
  ["enc", "dec", "hash"].forEach((s) => {
    const el = $(s); el.hidden = s !== id;
    if (s === id) { el.classList.remove("enter"); void el.offsetWidth; el.classList.add("enter"); }
  });
  if (scroll) $(id).scrollIntoView({ behavior: "smooth", block: "start" });
  try { history.replaceState(null, "", "#" + id); } catch (e) { }
}
document.querySelectorAll(".tab").forEach((t) => t.addEventListener("click", () => openTab(t.dataset.tab)));
if (["enc", "dec", "hash"].includes(location.hash.slice(1))) openTab(location.hash.slice(1), false);

document.querySelectorAll("[data-eye]").forEach((b) => b.addEventListener("click", () => {
  const i = $(b.dataset.eye); i.type = i.type === "password" ? "text" : "password";
  b.textContent = i.type === "password" ? "Show" : "Hide";
}));

const fmt = (n) => (n < 1024 ? n + " B" : n < 1048576 ? (n / 1024).toFixed(1) + " KB" : (n / 1048576).toFixed(1) + " MB");
[["enc-file", "enc-name", "enc-title"], ["dec-file", "dec-name", "dec-title"], ["hash-file", "hash-name", "hash-title"]].forEach(([inp, lbl, ttl]) => {
  const input = $(inp), drop = input.parentElement, title = $(ttl), sub = $(lbl);
  const t0 = title.textContent, s0 = sub.textContent;
  input.addEventListener("change", () => {
    const f = input.files[0];
    drop.classList.toggle("has-file", !!f);
    title.textContent = f ? "File selected" : t0;
    sub.textContent = f ? f.name + " \u00b7 " + fmt(f.size) + " (click to change)" : s0;
    const out = $(inp.split("-")[0] + "-out"); if (out) out.hidden = true; 
  });
  drop.addEventListener("dragover", (e) => { e.preventDefault(); drop.classList.add("over"); });
  drop.addEventListener("dragleave", () => drop.classList.remove("over"));
  drop.addEventListener("drop", (e) => {
    e.preventDefault(); drop.classList.remove("over");
    input.files = e.dataTransfer.files; input.dispatchEvent(new Event("change"));
  });
});
$("dec-hashfile").addEventListener("change", async (e) => {
  if (!e.target.files[0]) return;
  const h = parseHash(await e.target.files[0].text());
  $("dec-hash").value = h;
  $("dec-hash").placeholder = h ? "" : "No valid SHA-256 digest found in that file";
});


$("enc-go").addEventListener("click", (ev) => {
  const f = $("enc-file").files[0], pw = $("enc-pw").value;
  if (!f || !pw) return show("enc-out", status("warn", "⚠", "Choose a file and enter a password."));
  busy(ev.target, "Encrypting…", async () => {
    const plain = await f.arrayBuffer();
    const digest = await sha256(plain);                     
    const blob = await encryptBytes(plain, pw);
    show("enc-out", `${status("ok", "✔", "File encrypted with AES-256-CBC")}
      <div>SHA-256 of the original file</div><code>${digest}</code>
      <div>${f.size.toLocaleString()} B in → ${blob.length.toLocaleString()} B out (salt + IV + ciphertext)</div>
      <div class="row"><button id="d-enc"> Download encrypted file </button><button id="d-sha"> Download ${esc(f.name)}.sha256</button></div>`);
    $("d-enc").onclick = () => download(f.name + ".enc", blob);
    $("d-sha").onclick = () => download(f.name + ".sha256", digest + "\n", "text/plain");
  });
});

$("dec-go").addEventListener("click", (ev) => {
  const f = $("dec-file").files[0], pw = $("dec-pw").value;
  if (!f || !pw) return show("dec-out", status("warn", "⚠", "Choose an encrypted file and enter the password."));
  busy(ev.target, "Decrypting…", async () => {
    const blob = new Uint8Array(await f.arrayBuffer());
    if (blob.length < 48) return show("dec-out", status("bad", "✖", "This does not look like a file produced by AES Vault."));
    let note = "";
    if ($("dec-tamper").checked) {                            // attacker simulation: flip 1 bit mid-ciphertext
      const pos = 32 + Math.floor((blob.length - 32) / 2); blob[pos] ^= 1;
      note = `<div class="warn">Simulated tampering: one bit flipped at byte ${pos}.</div>`;
    }
    let plain;
    try { plain = await decryptBytes(blob, pw); }
    catch { return show("dec-out", `${status("bad", "✖", "Decryption failed")}<div>Wrong password, or the file has been corrupted or altered.</div>${note}`); }
    const actual = await sha256(plain), expected = parseHash($("dec-hash").value);
    const name = f.name.replace(/\.enc$/i, "") || "decrypted";
    let verdict;
    if (!expected) verdict = status("warn", "⚠", "Decrypted, but not verified (no reference hash supplied)");
    else if (actual === expected) verdict = status("ok", "✔", "Integrity verified: hashes match");
    else verdict = status("bad", "✖", "Integrity violation: hashes differ, the file was modified");
    show("dec-out", `${verdict}${note}
      <div>Hash of decrypted data</div><code>${actual}</code>
      ${expected ? `<div>Reference hash</div><code>${expected}</code>` : ""}
      <div class="row"><button id="d-plain">⬇ Download ${esc(name)}</button></div>`);
    $("d-plain").onclick = () => download(name, plain);
  });
});


$("hash-go").addEventListener("click", (ev) => {
  const f = $("hash-file").files[0];
  if (!f) return show("hash-out", status("warn", "⚠", "Choose a file first."));
  busy(ev.target, "Hashing…", async () => {
    const digest = await sha256(await f.arrayBuffer()), exp = parseHash($("hash-exp").value);
    const verdict = !exp ? "" : digest === exp ? status("ok", "✔", "Match: the file is unchanged")
                                               : status("bad", "✖", "Mismatch: the file differs from the reference");
    show("hash-out", `${verdict}<div>SHA-256 · ${esc(f.name)} (${f.size.toLocaleString()} B)</div><code>${digest}</code>`);
  });
});
