import {
  createVaultHeader,
  decryptSecretPayload,
  encryptSecretPayload,
  rewrapDekWithPassphrase,
  unlockVaultWithPassphrase,
  unlockVaultWithRecovery,
} from "/static/crypto.js";
import { DEMO_ALIASES, DEMO_PASSPHRASE, SAMPLE_AI_DRAFT, SAMPLE_RAW_EMAIL } from "/static/demo.js";
import { computeSafeRatio, lintSafeNote, scrubText, unmaskText } from "/static/privacy.js";
import { assessExposure, findRealValuesInAudit, inspectAlias, passphraseStrength, tokenLeaks, tokensInPayload } from "/static/exposure.js";

// The DEK and every decrypted value live only in this object, in memory.
const state = {
  meta: null,
  dek: null,
  aliases: [],
  packs: [],
  tokens: [],
  audit: [],
  auditSig: "",
  proposals: [],
  mcp: null,
  view: "overview",
  packFilter: "all",
  search: "",
  blur: false,
  editing: null,
  tempMap: {},
  scrubbed: "",
  unmask: null,
  client: "claude",
  issuedToken: "",
  pendingDraft: "",
  recoveryKey: "",
  timers: [],
  lastActivity: Date.now(),
};

const STANDARD_PACKS = ["work", "housing", "family", "job-hunt", "health"];
const VIEW_TITLES = {
  overview: "Privacy",
  vault: "Vault",
  scrub: "Paste & Scrub",
  unmask: "Paste & Unmask",
  audit: "What the AI saw",
  security: "Security & MCP",
};

const $ = (id) => document.getElementById(id);
const esc = (v) =>
  String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const icon = (name) => `<svg class="i" aria-hidden="true"><use href="#i-${name}"/></svg>`;
const bare = (tok) => tok.replace(/^\[\[|\]\]$/g, "");

function toast(msg, isError = false) {
  const el = $("toast");
  el.textContent = msg;
  el.classList.toggle("error", isError);
  el.hidden = false;
  clearTimeout(toast.t);
  toast.t = setTimeout(() => (el.hidden = true), 3200);
}

async function api(path, options = {}) {
  const res = await fetch(path, {
    ...options,
    // X-Maskbox makes every write a CORS "non-simple" request; the server rejects writes without it (CSRF guard)
    headers: { "Content-Type": "application/json", "X-Maskbox": "1", ...(options.headers || {}) },
  });
  const text = await res.text();
  let data = {};
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = { detail: text };
  }
  if (!res.ok) {
    // Hosted mode: the owner session expired, so go sign in again.
    if (res.status === 401 && data.login_required) location.href = "/owner/login";
    const d = data.detail;
    throw new Error(Array.isArray(d) ? d.map((x) => x.msg).join("; ") : d || `Request failed (${res.status})`);
  }
  return data;
}

async function copyText(text, okMsg) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    // Clipboard API needs a secure context; fall back for plain-http LAN use.
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand("copy");
    ta.remove();
    if (!ok) return toast("Couldn't copy. Select the text and copy it yourself.", true);
  }
  toast(okMsg);
}

async function readClipboard() {
  try {
    return await navigator.clipboard.readText();
  } catch {
    return null;
  }
}

function download(filename, blob) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** Accessible replacement for confirm(). Resolves true when confirmed. */
function confirmDialog({ title, body, ok = "Confirm", danger = true, typeWord = "" }) {
  const dlg = $("confirm-dialog");
  $("confirm-title").textContent = title;
  $("confirm-body").textContent = body;
  const okBtn = $("confirm-ok");
  okBtn.textContent = ok;
  okBtn.className = `btn ${danger ? "danger" : "primary"}`;
  const input = $("confirm-type");
  $("confirm-type-wrap").hidden = !typeWord;
  input.value = "";
  if (typeWord) {
    $("confirm-type-label").textContent = `Type "${typeWord}" to confirm`;
    okBtn.disabled = true;
    input.oninput = () => (okBtn.disabled = input.value.trim().toLowerCase() !== typeWord);
  } else {
    okBtn.disabled = false;
  }
  dlg.returnValue = "";
  dlg.showModal();
  (typeWord ? input : okBtn).focus();
  return new Promise((resolve) => {
    dlg.addEventListener("close", () => resolve(dlg.returnValue === "ok"), { once: true });
  });
}

// ---------------------------------------------------------------------------
// Theme
// ---------------------------------------------------------------------------
function applyTheme(theme) {
  document.documentElement.dataset.theme = theme;
  $("theme-icon").setAttribute("href", theme === "dark" ? "#i-sun" : "#i-moon");
  document.querySelector('meta[name="theme-color"]').content = theme === "dark" ? "#0d1413" : "#0f766e";
}
function initTheme() {
  const saved = localStorage.getItem("maskbox-theme");
  const media = matchMedia("(prefers-color-scheme: dark)");
  applyTheme(saved || (media.matches ? "dark" : "light"));
  media.addEventListener("change", (e) => {
    if (!localStorage.getItem("maskbox-theme")) applyTheme(e.matches ? "dark" : "light");
  });
}

// ---------------------------------------------------------------------------
// Gate: onboarding, unlock, recovery
// ---------------------------------------------------------------------------
function showStep(name) {
  document.querySelectorAll(".step").forEach((s) => (s.hidden = s.dataset.step !== name));
  const onboarding = ["welcome", "honest", "passphrase", "recovery"];
  document.querySelector(".dots").hidden = !onboarding.includes(name);
  document.querySelectorAll(".dots li").forEach((d) => d.classList.toggle("on", d.dataset.dot === name));
  gateError("");
  document.querySelector(`.step[data-step="${name}"] input`)?.focus();
}

function gateError(msg) {
  const el = $("gate-error");
  el.textContent = msg || "";
  el.hidden = !msg;
}

function showGate() {
  $("app").hidden = true;
  $("gate").hidden = false;
  $("gate-draft-note").hidden = !state.pendingDraft;
  $("demo-badge").hidden = !state.meta?.is_demo;
  $("fill-demo-pass-btn").hidden = !state.meta?.is_demo;
  showStep(state.meta?.initialized ? "unlock" : "welcome");
}

function readDraftFragment() {
  // Text after # is never sent to the server. Read it once, then drop it from the URL and history.
  const m = (location.hash || "").match(/[#&]draft=([^&]*)/);
  if (!m) return;
  try {
    state.pendingDraft = decodeURIComponent(m[1].replace(/\+/g, " "));
  } catch {
    state.pendingDraft = "";
  }
  history.replaceState(null, "", location.pathname + location.search);
}

async function loadMeta() {
  try {
    state.meta = await api("/api/vault/meta");
    showGate();
  } catch (err) {
    $("gate").hidden = false;
    gateError(`Can't reach the vault service: ${err.message}`);
  }
}

async function handleSetup(e) {
  e.preventDefault();
  const pass = $("setup-pass").value;
  if (pass.length < 8) return gateError("Use at least 8 characters.");
  if (pass !== $("setup-pass-confirm").value) return gateError("The two passphrases don't match.");
  const btn = $("setup-submit-btn");
  btn.disabled = true;
  btn.textContent = "Creating vault…";
  try {
    const { dek, recoveryKey, meta } = await createVaultHeader(pass, false);
    await api("/api/vault/setup", { method: "POST", body: JSON.stringify(meta) });
    state.dek = dek;
    state.meta = { initialized: true, ...meta };
    state.recoveryKey = recoveryKey;
    $("setup-pass").value = $("setup-pass-confirm").value = "";
    $("recovery-key-display").textContent = recoveryKey;
    $("recovery-ack").checked = false;
    $("recovery-done-btn").disabled = true;
    showStep("recovery");
  } catch (err) {
    gateError(err.message);
  } finally {
    btn.disabled = false;
    btn.textContent = "Create encrypted vault";
  }
}

function updateStrength() {
  const s = passphraseStrength($("setup-pass").value);
  const bar = $("pass-strength-bar");
  bar.style.width = `${s.pct}%`;
  bar.style.background = s.bits < 40 ? "var(--danger)" : s.bits < 60 ? "var(--warn)" : "var(--accent)";
  $("pass-strength-label").textContent = s.label
    ? `${s.label}, about ${s.bits} bits.${s.bits < 60 ? " Add another word or two." : ""}`
    : "At least 8 characters.";
}

async function handleUnlock(e) {
  e.preventDefault();
  const btn = $("unlock-submit-btn");
  btn.disabled = true;
  btn.textContent = "Unlocking…";
  try {
    const { dek, upgrade } = await unlockVaultWithPassphrase(state.meta, $("unlock-pass").value);
    state.dek = dek;
    $("unlock-pass").value = "";
    await enterApp();
    if (await saveUpgrade("/api/vault/passphrase", upgrade)) toast("Upgraded this vault's key protection to Argon2id.");
  } catch (err) {
    gateError(err.kdfUnavailable ? err.message : "That passphrase didn't work. Try again or use your recovery key.");
  } finally {
    btn.disabled = false;
    btn.textContent = "Unlock";
  }
}

async function handleRecoveryUnlock(e) {
  e.preventDefault();
  try {
    const { dek, upgrade } = await unlockVaultWithRecovery(state.meta, $("recovery-input").value);
    state.dek = dek;
    $("recovery-input").value = "";
    await enterApp();
    const upgraded = await saveUpgrade("/api/vault/recovery", upgrade);
    toast(`Unlocked with recovery key${upgraded ? " and upgraded it to Argon2id" : ""}. Consider setting a new passphrase in Security.`);
  } catch (err) {
    gateError(err.kdfUnavailable ? err.message : "That recovery key didn't work. Check for typos; dashes don't matter.");
  }
}

// A legacy PBKDF2 wrap was re-wrapped under Argon2id during unlock; store it. Same DEK, so
// no alias is re-encrypted. A failed save is harmless: the old wrap still works and the
// upgrade is tried again next unlock.
async function saveUpgrade(path, upgrade) {
  if (!upgrade) return false;
  try {
    await api(path, { method: "PUT", body: JSON.stringify(upgrade) });
    state.meta = await api("/api/vault/meta");
    return true;
  } catch {
    return false;
  }
}

async function loadDemo() {
  // The old dashboard wiped a real vault on one click here. Ask first.
  if (state.meta?.initialized && !state.meta?.is_demo) {
    const ok = await confirmDialog({
      title: "Replace your vault with the decoy?",
      body: "This deletes every alias on this device and revokes all tokens. Export a backup first if you want to keep them.",
      ok: "Replace with decoy",
      typeWord: "replace",
    });
    if (!ok) return;
  }
  const buttons = document.querySelectorAll('[data-action="demo"]');
  buttons.forEach((b) => (b.disabled = true));
  try {
    await api("/api/vault/reset", { method: "POST" });
    const { dek, meta } = await createVaultHeader(DEMO_PASSPHRASE, true);
    await api("/api/vault/setup", { method: "POST", body: JSON.stringify(meta) });
    state.dek = dek;
    state.meta = { initialized: true, ...meta };
    for (const item of DEMO_ALIASES) {
      const enc = await encryptSecretPayload(dek, item.token, item.secret, "secret");
      const { secret, ...pub } = item;
      await api("/api/aliases", { method: "POST", body: JSON.stringify({ ...pub, ...enc }) });
    }
    await api("/api/audit/preview", { method: "POST", body: JSON.stringify({ tool: "get_alias", token: "[[LANDLORD]]" }) });
    state.auditSig = "";
    await enterApp();
    toast(`Decoy vault ready. Its passphrase is "${DEMO_PASSPHRASE}".`);
  } catch (err) {
    if (!$("gate").hidden) gateError(err.message);
    else toast(err.message, true);
  } finally {
    buttons.forEach((b) => (b.disabled = false));
  }
}

function lock(reason = "Locked. Keys cleared from memory.") {
  state.dek = null;
  state.aliases = [];
  state.tempMap = {};
  state.unmask = null;
  state.scrubbed = "";
  state.timers.forEach(clearInterval);
  state.timers = [];
  document.querySelectorAll("dialog[open]").forEach((d) => d.close());
  ["scrub-input", "unmask-input"].forEach((id) => ($(id).value = ""));
  renderScrub();
  renderUnmask();
  $("alias-list").innerHTML = "";
  showGate();
  toast(reason);
}

// ---------------------------------------------------------------------------
// App shell
// ---------------------------------------------------------------------------
async function enterApp() {
  $("gate").hidden = true;
  $("app").hidden = false;
  $("demo-pill").hidden = !state.meta?.is_demo;
  state.auditSig = "";
  await Promise.all([refreshAliases(), refreshAudit(), refreshTokens(), refreshProposals(), refreshMcp()]);
  if (state.pendingDraft) {
    $("unmask-input").value = state.pendingDraft;
    state.pendingDraft = "";
    switchView("unmask");
    renderUnmask();
  } else {
    switchView(state.view);
  }
  state.timers.forEach(clearInterval);
  state.timers = [setInterval(tick, 20000), setInterval(pollAudit, 4000)];
  state.lastActivity = Date.now();
}

function switchView(name) {
  state.view = name;
  document.querySelectorAll(".view").forEach((v) => (v.hidden = v.id !== `view-${name}`));
  document.querySelectorAll(".nav-btn").forEach((b) => {
    if (b.dataset.view === name) b.setAttribute("aria-current", "page");
    else b.removeAttribute("aria-current");
  });
  $("view-title").textContent = VIEW_TITLES[name];
  document.title = `${VIEW_TITLES[name]} · maskbox`;
  if (name === "audit") renderAudit();
  if (name === "security") renderSecurity();
  if (name === "overview") renderOverview();
  if (name === "vault") renderAliases();
  window.scrollTo(0, 0);
}

function tick() {
  // Burner countdowns and auto-lock
  if (state.view === "vault") renderAliases();
  const mins = Number(localStorage.getItem("maskbox-autolock") ?? "15");
  if (mins > 0 && Date.now() - state.lastActivity > mins * 60 * 1000) lock("Locked after inactivity.");
}

async function pollAudit() {
  if (document.hidden || !state.dek) return;
  if (state.view === "audit" && !$("audit-live").checked) return;
  try {
    await refreshAudit();
  } catch {
    // Server briefly unavailable; try again next tick
  }
}

// ---------------------------------------------------------------------------
// Data
// ---------------------------------------------------------------------------
async function refreshAliases() {
  const data = await api("/api/aliases");
  const out = [];
  for (const row of data.aliases) {
    let secret = { full: "", first: "", phone: "", email: "", extra: "" };
    if (row.ciphertext_b64 && state.dek) {
      try {
        // Rebuild the AAD here instead of trusting row.aad, so a tampered server cannot
        // swap two aliases' ciphertexts. Same "[[TOKEN]]:secret" format the vault always used.
        secret = await decryptSecretPayload(state.dek, row.ciphertext_b64, row.iv_b64, `${row.token}:secret`);
      } catch {
        // AAD mismatch or wrong key: show it rather than hide it
        secret = { ...secret, error: true };
      }
    }
    out.push({ ...row, secret });
  }
  state.aliases = out;
  state.packs = data.packs || [];
  renderAliases();
  renderPackFilter();
  renderPackGuard();
  renderOverview();
  if (data.swept_expired) toast(`${data.swept_expired} expired burner context(s) deleted.`);
}

async function refreshAudit() {
  const data = await api("/api/audit?limit=200");
  const sig = `${data.entries.length}|${data.entries[0]?.timestamp || ""}`;
  if (sig === state.auditSig) return;
  state.auditSig = sig;
  state.audit = data.entries;
  if (state.view === "audit") renderAudit();
  renderOverview();
}

async function refreshTokens() {
  state.tokens = (await api("/api/tokens")).tokens;
  renderOauthClients((await api("/api/oauth/clients")).clients);
  renderTokens();
  renderOverview();
}

async function refreshProposals() {
  state.proposals = (await api("/api/proposed?status=pending")).items;
  renderProposals();
}

async function refreshMcp() {
  state.mcp = await api("/api/mcp/config");
  renderClientConfig();
}

// ---------------------------------------------------------------------------
// Overview
// ---------------------------------------------------------------------------
function renderOverview() {
  if (!state.dek) return;
  const { score, level, findings } = assessExposure({ aliases: state.aliases, tokens: state.tokens, audit: state.audit });
  const words = { minimal: "Very little", low: "Low", moderate: "Some exposure", high: "Needs attention" };
  const summaries = {
    minimal: state.aliases.length
      ? "Your AI sees roles and tone, nothing that points to a real person."
      : "Add your first alias to start keeping real names out of chats.",
    low: "A few details are worth tidying. Nothing urgent.",
    moderate: "Some notes are specific enough to narrow down who someone is.",
    high: "Your AI can read details that identify people. Start at the top of the list.",
  };
  const lvl = $("score-level");
  lvl.textContent = words[level];
  lvl.className = `score-level ${level}`;
  $("score-summary").textContent = summaries[level];
  $("score-num").textContent = String(score);
  $("gauge").className = `gauge ${level}`;
  $("gauge").setAttribute("aria-label", `Exposure score ${score} out of 100: ${words[level]}`);
  $("gauge-fill").setAttribute("stroke-dasharray", `${Math.max(score, 1)} 100`);

  const list = $("findings");
  const main = findings.filter((f) => f.severity !== "info");
  const info = findings.filter((f) => f.severity === "info");
  const shown = [...main.slice(0, 8), ...info.slice(0, 2)];
  if (!shown.length) {
    list.innerHTML = `<li class="finding-empty">Nothing to flag. Your notes stick to tone and context.</li>`;
  } else {
    list.innerHTML = shown
      .map(
        (f) => `<li class="finding ${f.severity}">
          <span class="sev" aria-hidden="true"></span>
          <div><strong>${f.token ? `<span class="tok">${esc(f.token)}</span>` : ""}${esc(f.title)}</strong><p>${esc(f.detail)}</p>
          <span class="sr-only">Severity: ${f.severity}</span></div>
          ${f.fix === "edit" && f.token ? `<button class="btn sm" data-fix-edit="${esc(f.token)}">Edit</button>` : ""}
          ${f.fix === "security" ? `<button class="btn sm" data-goto-view="security">Review</button>` : ""}
        </li>`
      )
      .join("");
    if (findings.length > shown.length) {
      list.insertAdjacentHTML("beforeend", `<li class="fine">Plus ${findings.length - shown.length} smaller notes.</li>`);
    }
  }

  const dayAgo = Date.now() - 24 * 3600 * 1000;
  const recent = state.audit.filter((e) => new Date(e.timestamp).getTime() >= dayAgo);
  const seen = new Set(recent.flatMap((e) => tokensInPayload(e.payload)));
  const leaks = findRealValuesInAudit(recent, state.aliases);
  $("act-calls").textContent = String(recent.length);
  $("act-aliases").textContent = String(seen.size);
  $("act-leaks").textContent = String(leaks.length);
  $("act-leaks").style.color = leaks.length ? "var(--danger)" : "";
  const live = recent.filter((e) => e.source === "mcp").length;
  $("act-note").textContent = recent.length
    ? `${live} from connected AI apps, ${recent.length - live} previews you ran. Each response was checked against your vault in this browser.`
    : "No AI app has looked anything up today.";
}

function renderProposals() {
  $("proposals-card").hidden = !state.proposals.length;
  $("proposed-list").innerHTML = state.proposals
    .map((p) => {
      const lint = lintSafeNote(p.proposed_note, state.aliases);
      const blocked = lint.some((f) => f.severity === "critical");
      return `<li>
        <div><span class="tok">${esc(p.token)}</span> ${esc(p.proposed_note)}</div>
        ${p.reason ? `<p class="fine">Why: ${esc(p.reason)}</p>` : ""}
        ${lint.length ? `<p class="fine danger-text">${esc(lint[0].message)}</p>` : ""}
        <div class="row gap" style="margin-top:8px">
          <button class="btn sm primary" data-approve="${p.id}" ${blocked ? "disabled" : ""}>Approve</button>
          <button class="btn sm" data-reject="${p.id}">Dismiss</button>
        </div></li>`;
    })
    .join("");
}

// ---------------------------------------------------------------------------
// Vault
// ---------------------------------------------------------------------------
function ttlText(expiresAt) {
  const ms = new Date(expiresAt).getTime() - Date.now();
  if (ms <= 0) return "Expired";
  const h = Math.floor(ms / 3600000);
  const m = Math.floor((ms % 3600000) / 60000);
  if (h >= 48) return `${Math.floor(h / 24)}d ${h % 24}h left`;
  if (h >= 1) return `${h}h ${m}m left`;
  return `${Math.max(m, 1)}m left`;
}

function renderPackFilter() {
  const counts = {};
  state.aliases.forEach((a) => (counts[a.pack] = (counts[a.pack] || 0) + 1));
  const packs = [...new Set([...STANDARD_PACKS.filter((p) => counts[p]), ...state.packs])];
  if (state.packFilter !== "all" && state.packFilter !== "__ttl" && !packs.includes(state.packFilter)) state.packFilter = "all";
  const chip = (value, label, n) =>
    `<button class="filter-chip" data-pack="${esc(value)}" aria-pressed="${state.packFilter === value}">${esc(label)} <span class="n">${n}</span></button>`;
  const burners = state.aliases.filter((a) => a.expires_at).length;
  $("pack-filter").innerHTML =
    chip("all", "All", state.aliases.length) +
    packs.map((p) => chip(p, p, counts[p] || 0)).join("") +
    (burners ? chip("__ttl", "Self-destructing", burners) : "");
}

function renderPackGuard() {
  const sel = $("unmask-pack-guard");
  const cur = sel.value;
  sel.innerHTML = `<option value="all">any pack</option>` + state.packs.map((p) => `<option value="${esc(p)}">${esc(p)} only</option>`).join("");
  if ([...sel.options].some((o) => o.value === cur)) sel.value = cur;
}

function renderAliases() {
  const list = $("alias-list");
  if (!state.dek) return;
  const q = state.search.trim().toLowerCase();
  const items = state.aliases.filter((a) => {
    if (state.packFilter === "__ttl" && !a.expires_at) return false;
    if (state.packFilter !== "all" && state.packFilter !== "__ttl" && a.pack !== state.packFilter) return false;
    if (!q) return true;
    const s = a.secret || {};
    return [a.token, a.safe_note, a.pack, a.ratio_label, a.pronouns, ...(a.tags || []), s.full, s.first]
      .filter(Boolean)
      .some((v) => v.toLowerCase().includes(q));
  });
  $("vault-count").textContent = state.aliases.length
    ? `${items.length} of ${state.aliases.length} alias${state.aliases.length === 1 ? "" : "es"}`
    : "";

  if (!state.aliases.length) {
    list.innerHTML = `<div class="empty"><strong>Your vault is empty</strong>
      <span>Add the people, places and numbers you talk to AI about. Start with one: a landlord, a manager, a clinic.</span>
      <button class="btn primary" data-action="new-alias">${icon("plus")}Add your first alias</button></div>`;
    return;
  }
  if (!items.length) {
    list.innerHTML = `<div class="empty"><strong>No matches</strong><span>Try another search or pack.</span></div>`;
    return;
  }
  list.innerHTML = items
    .map((a) => {
      const s = a.secret || {};
      const meta = [s.first && `Short: ${s.first}`, s.phone && `Phone: ${s.phone}`, s.email && `Email: ${s.email}`, s.extra && `Private: ${s.extra}`].filter(Boolean);
      const ttl = a.expires_at ? ttlText(a.expires_at) : "";
      const soon = a.expires_at && new Date(a.expires_at).getTime() - Date.now() < 24 * 3600 * 1000;
      return `<article class="card alias ${state.blur ? "blur" : ""}">
        <div class="alias-top">
          <div class="alias-head">
            <button class="token-btn" data-copy-token="${esc(a.token)}" aria-label="Copy ${esc(a.token)}" title="Copy alias">${esc(a.token)}${icon("copy")}</button>
            <span class="chip">${esc(a.pack)}</span>
          </div>
          <div class="real">
            <span class="real-label">${icon("lock")}Only you see</span>
            <span class="real-value">${s.error ? '<span class="danger-text">Could not decrypt this entry</span>' : esc(s.full || "—")}</span>
            ${meta.length ? `<span class="real-meta">${meta.map(esc).join(" · ")}</span>` : ""}
          </div>
          <div class="ai-sees">
            <span class="real-label">${icon("shield")}AI sees</span>
            <p>${a.safe_note ? esc(a.safe_note) : '<span class="muted">No note. The AI gets only the alias.</span>'}</p>
          </div>
          <div class="alias-meta">
            <span class="chip">${esc(a.style)}</span>
            ${a.pronouns ? `<span class="chip">${esc(a.pronouns)}</span>` : ""}
            ${a.ratio_label ? `<span class="chip accent">${esc(a.ratio_label)}</span>` : ""}
            ${(a.variants || []).filter((v) => v !== "full").map((v) => `<span class="chip">:${esc(v)}</span>`).join("")}
            ${(a.tags || []).map((t) => `<span class="chip">#${esc(t)}</span>`).join("")}
          </div>
        </div>
        <div class="alias-foot">
          ${ttl ? `<span class="chip ${soon ? "warn" : ""} ttl" title="Deleted from both databases at ${esc(new Date(a.expires_at).toLocaleString())}">${icon("clock")}${esc(ttl)}</span>` : '<span class="fine">Permanent</span>'}
          <div class="row gap">
            <button class="btn ghost sm" data-edit="${esc(a.token)}" aria-label="Edit ${esc(a.token)}">Edit</button>
            <button class="btn ghost sm danger-text" data-delete="${esc(a.token)}" aria-label="Delete ${esc(a.token)}">Delete</button>
          </div>
        </div>
      </article>`;
    })
    .join("");
}

// ---------------------------------------------------------------------------
// Alias editor
// ---------------------------------------------------------------------------
function openAlias(entry = null, prefill = {}) {
  state.editing = entry ? entry.token : null;
  $("alias-dialog-title").textContent = entry ? `Edit ${entry.token}` : "Add alias";
  const s = entry?.secret || {};
  const filterPack = state.packFilter !== "all" && state.packFilter !== "__ttl" ? state.packFilter : "general";
  const vals = {
    "f-token": entry ? bare(entry.token) : prefill.token || "",
    "f-pack": entry?.pack || prefill.pack || filterPack,
    "f-style": entry?.style || "neutral",
    "f-pronouns": entry?.pronouns || "",
    "f-safe-note": entry?.safe_note || "",
    "f-ratio": entry?.ratio_label || "",
    "f-tags": (entry?.tags || []).join(", "),
    "f-ttl": entry?.expires_at ? "preserve" : "",
    "f-full": s.full || prefill.full || "",
    "f-first": s.first || "",
    "f-phone": s.phone || "",
    "f-email": s.email || "",
    "f-extra": s.extra || "",
    "rc-base": "",
    "rc-cand": "",
  };
  Object.entries(vals).forEach(([id, v]) => ($(id).value = v));
  $("f-token").disabled = Boolean(entry);
  $("f-ttl").querySelector('[value="preserve"]').hidden = !entry?.expires_at;
  lintEditor();
  $("alias-dialog").showModal();
  (entry ? $("f-safe-note") : $("f-token").value ? $("f-full") : $("f-token")).focus();
}

function typedToken() {
  const raw = $("f-token").value.trim().toUpperCase().replace(/^\[\[|\]\]$/g, "").replace(/\s+/g, "_");
  return raw ? `[[${raw}]]` : "";
}

function editorSecret() {
  return {
    full: $("f-full").value.trim(),
    first: $("f-first").value.trim(),
    phone: $("f-phone").value.trim(),
    email: $("f-email").value.trim(),
    extra: $("f-extra").value.trim(),
  };
}

function lintEditor() {
  const text = `${$("f-safe-note").value}\n${$("f-ratio").value}\n${$("f-tags").value}`;
  const box = $("safe-note-lint");
  // Same checks as the Privacy page, so the editor and the score never disagree
  const draft = {
    token: state.editing || typedToken() || "this alias",
    pack: $("f-pack").value.trim().toLowerCase(),
    safe_note: $("f-safe-note").value,
    ratio_label: $("f-ratio").value,
    tags: $("f-tags").value.split(","),
    secret: editorSecret(),
  };
  const findings = inspectAlias(draft, state.aliases);
  $("save-alias-btn").disabled = findings.some((f) => f.severity === "critical");
  if (!text.trim()) {
    box.innerHTML = "";
    return;
  }
  box.innerHTML = findings.length
    ? findings
        .map((f) => `<li class="${f.severity === "critical" ? "bad" : "warn"}">${icon("alert")}<span><strong>${esc(f.title)}.</strong> ${esc(f.detail)}</span></li>`)
        .join("")
    : `<li class="ok">${icon("check")}<span>Nothing here points to a real person: no real values, contact details, IDs, exact amounts or identifying combinations.</span></li>`;
}

async function saveAlias(e) {
  e.preventDefault();
  const raw = $("f-token").value.trim().toUpperCase().replace(/^\[\[|\]\]$/g, "").replace(/\s+/g, "_");
  if (!/^[A-Z0-9][A-Z0-9_-]{0,48}$/.test(raw)) {
    toast("Alias: start with a letter or number, then A–Z, 0–9, _ or -.", true);
    return $("f-token").focus();
  }
  const token = `[[${raw}]]`;
  const pack = $("f-pack").value.trim().toLowerCase().replace(/\s+/g, "-") || "general";
  if (!/^[a-z0-9][a-z0-9_-]{0,31}$/.test(pack)) {
    toast("Pack: lowercase letters, numbers, _ or -.", true);
    return $("f-pack").focus();
  }
  const secret = editorSecret();
  const nameLeak = tokenLeaks(token, state.aliases.filter((a) => a.token !== state.editing), secret).find((l) => l.severity === "critical");
  if (nameLeak) {
    toast(`The alias name contains the ${nameLeak.field} of ${nameLeak.owner}. Pick a neutral name like PERSON_1.`, true);
    return $("f-token").focus();
  }
  if (!secret.full) {
    toast("Add the real name or value. It stays encrypted here.", true);
    return $("f-full").focus();
  }
  if (!state.editing && state.aliases.some((a) => a.token === token)) {
    toast(`${token} already exists. Edit it instead.`, true);
    return $("f-token").focus();
  }
  const variants = ["full", ...["first", "phone", "email"].filter((k) => secret[k])];
  const btn = $("save-alias-btn");
  btn.disabled = true;
  const wasEditing = state.editing;
  try {
    const enc = await encryptSecretPayload(state.dek, token, secret, "secret");
    const ttl = $("f-ttl").value;
    const payload = {
      token,
      pack,
      safe_note: $("f-safe-note").value.trim(),
      pronouns: $("f-pronouns").value.trim(),
      style: $("f-style").value,
      ratio_label: $("f-ratio").value.trim(),
      variants,
      tags: $("f-tags").value.split(",").map((t) => t.trim()).filter(Boolean),
      ttl_hours: ttl && ttl !== "preserve" ? Number(ttl) : null,
      preserve_expiry: ttl === "preserve",
      ...enc,
    };
    if (wasEditing) {
      await api(`/api/aliases/${encodeURIComponent(wasEditing)}`, { method: "PUT", body: JSON.stringify(payload) });
    } else {
      await api("/api/aliases", { method: "POST", body: JSON.stringify(payload) });
    }
    $("alias-dialog").close();
    toast(wasEditing ? `Saved ${token}` : `${token} encrypted and saved`);
    await refreshAliases();
    if (state.view === "scrub") renderScrub();
  } catch (err) {
    toast(err.message, true);
  } finally {
    btn.disabled = false;
  }
}

async function deleteAlias(token) {
  const ok = await confirmDialog({
    title: `Delete ${token}?`,
    body: "The real value and the AI-visible note are both removed. Drafts that still use this alias won't unmask.",
    ok: "Delete",
  });
  if (!ok) return;
  await api(`/api/aliases/${encodeURIComponent(token)}`, { method: "DELETE" });
  toast(`Deleted ${token}`);
  await refreshAliases();
}

// ---------------------------------------------------------------------------
// Paste & Scrub
// ---------------------------------------------------------------------------
const NAME_STOP = new Set(
  "I A An The This That These Those Hi Hello Dear Thanks Thank Best Regards Kind Cheers Sincerely Also Before After Please Monday Tuesday Wednesday Thursday Friday Saturday Sunday January February March April May June July August September October November December Mr Mrs Ms Dr".split(" ")
);

/** A neutral alias name. Never derived from the real name, which would hand it to the AI. */
function neutralAliasName() {
  const used = new Set(state.aliases.map((a) => a.token));
  let n = 1;
  while (used.has(`[[PERSON_${n}]]`)) n++;
  return `PERSON_${n}`;
}

/** Capitalised words that look like a name and aren't aliases yet. A heuristic, so the UI says "looks like". */
export function possibleNames(text) {
  const found = new Set();
  const clean = text.replace(/\[\[[^\]]*\]\]/g, " · ");
  const re = /\b([A-Z][a-z]+(?:[ \t]+[A-Z][a-z]+){1,2})\b/g;
  let m;
  while ((m = re.exec(clean))) {
    const words = m[1].split(/\s+/).filter((w) => !NAME_STOP.has(w));
    if (words.length >= 2) found.add(words.join(" "));
  }
  // A lone capitalised word on its own line is usually a sign-off name
  for (const line of clean.split(/\n/)) {
    const t = line.trim().replace(/[,.!]$/, "");
    if (/^[A-Z][a-z]{2,}$/.test(t) && !NAME_STOP.has(t)) found.add(t);
  }
  return [...found].slice(0, 5);
}

function highlightTokens(text, tempMap) {
  return esc(text).replace(/\[\[([A-Za-z0-9_:-]+)\]\]/g, (m, inner) => {
    const isTemp = Object.prototype.hasOwnProperty.call(tempMap, `[[${inner}]]`);
    return `<mark class="${isTemp ? "temp" : "swap"}">${m}</mark>`;
  });
}

function renderScrub() {
  const raw = $("scrub-input").value;
  const preview = $("scrub-preview");
  const notes = $("scrub-notes");
  if (!raw.trim() || !state.dek) {
    preview.innerHTML = `<span class="placeholder">The scrubbed version appears here as you type.</span>`;
    $("scrub-summary").textContent = "";
    notes.innerHTML = "";
    $("copy-scrub-btn").disabled = true;
    state.scrubbed = "";
    return;
  }
  const res = scrubText(raw, state.aliases, $("scrub-regex-toggle").checked);
  state.scrubbed = res.scrubbedText;
  // Temp tokens are kept in memory for this tab so the reply can be unmasked
  state.tempMap = { ...state.tempMap, ...res.tempMap };
  preview.innerHTML = highlightTokens(res.scrubbedText, res.tempMap);
  $("copy-scrub-btn").disabled = false;

  const vault = res.replacements.filter((r) => r.source === "vault").length;
  const temp = res.replacements.length - vault;
  $("scrub-summary").textContent = res.replacements.length
    ? `Replaced ${res.replacements.length}: ${vault} from your vault, ${temp} temporary. Temporary ones unmask in this tab until you lock.`
    : "Nothing from your vault or common patterns found.";

  const items = [];
  const seen = new Set();
  for (const r of res.replacements) {
    const key = `${r.token}|${r.original}`;
    if (seen.has(key)) continue;
    seen.add(key);
    items.push(`<li class="ok">${icon("check")}<span class="grow"><span class="tok">${esc(r.token)}</span> replaced “${esc(state.blur ? "•••" : r.original)}” <span class="muted">· ${esc(r.source === "vault" ? "vault" : r.source.toLowerCase())}</span></span></li>`);
  }
  for (const name of possibleNames(res.scrubbedText)) {
    items.push(`<li class="warn">${icon("alert")}<span class="grow">“${esc(name)}” looks like a name and is still visible.</span><button class="btn sm" data-add-name="${esc(name)}">Make alias</button></li>`);
  }
  notes.innerHTML = items.join("");
}

async function scrubFromClipboard() {
  const text = await readClipboard();
  if (text == null) {
    $("scrub-input").focus();
    return toast("Paste your text into the box (Ctrl+V or long-press), then press Copy.");
  }
  $("scrub-input").value = text;
  renderScrub();
  if (state.scrubbed) await copyText(state.scrubbed, "Scrubbed and copied. Paste it into your AI chat.");
}

// ---------------------------------------------------------------------------
// Paste & Unmask
// ---------------------------------------------------------------------------
function renderUnmask() {
  const draft = $("unmask-input").value;
  const preview = $("unmask-preview");
  const notes = $("unmask-notes");
  const copyBtn = $("copy-unmask-btn");
  if (!draft.trim() || !state.dek) {
    preview.innerHTML = `<span class="placeholder">The unmasked message appears here.</span>`;
    $("unmask-summary").textContent = "";
    notes.innerHTML = "";
    copyBtn.disabled = true;
    copyBtn.innerHTML = `${icon("copy")}Copy`;
    state.unmask = null;
    return;
  }
  const res = unmaskText(draft, state.aliases, state.tempMap, $("unmask-pack-guard").value);
  state.unmask = res;
  copyBtn.disabled = false;
  preview.innerHTML = res.segments
    .map((seg) => {
      if (seg.kind === "replaced") return `<mark class="swap" title="${esc(seg.token)}">${esc(state.blur ? "•••" : seg.text)}</mark>`;
      if (seg.kind === "scope-warn") return `<mark class="scope" title="${esc(seg.token)} is in the ${esc(seg.pack)} pack">${esc(state.blur ? "•••" : seg.text)}</mark>`;
      if (seg.kind === "unmatched") return `<mark class="left" title="${esc(seg.reason)}">${esc(seg.text)}</mark>`;
      return esc(seg.text);
    })
    .join("");
  const issues = res.unmatched.length + res.scopeWarnings.length;
  copyBtn.innerHTML = `${icon("copy")}${issues ? "Copy anyway" : "Copy"}`;
  $("unmask-summary").textContent = `${res.replaced.length} swapped · ${res.unmatched.length} left over · ${res.scopeWarnings.length} from another pack`;

  const items = [];
  const seenScope = new Set();
  for (const w of res.scopeWarnings) {
    if (seenScope.has(w.token)) continue;
    seenScope.add(w.token);
    items.push(`<li class="warn">${icon("alert")}<span><span class="tok">${esc(w.token)}</span> is in your <strong>${esc(w.tokenPack)}</strong> pack, but this message is for <strong>${esc(w.targetPack)}</strong>. Check it belongs here.</span></li>`);
  }
  for (const u of res.unmatched) {
    items.push(`<li class="bad">${icon("alert")}<span><span class="tok">${esc(u.token)}</span> is still a placeholder (${esc(u.reason.toLowerCase())}). Fix it before sending.</span></li>`);
  }
  if (!items.length && res.replaced.length) items.push(`<li class="ok">${icon("check")}<span>All ${res.replaced.length} aliases swapped back. Nothing left over.</span></li>`);
  if (!res.replaced.length && !res.unmatched.length) items.push(`<li>${icon("alert")}<span>No aliases found in this text.</span></li>`);
  notes.innerHTML = items.join("");
}

async function copyUnmasked() {
  renderUnmask();
  const res = state.unmask;
  if (!res) return;
  if (res.unmatched.length + res.scopeWarnings.length) {
    const ok = await confirmDialog({
      title: "Copy with issues?",
      body: `${res.unmatched.length} placeholder(s) are left over and ${res.scopeWarnings.length} swap(s) come from another pack. Whoever you send this to will see them as they are.`,
      ok: "Copy anyway",
      danger: false,
    });
    if (!ok) return;
  }
  await copyText(res.plainText, "Unmasked and copied. Ready to send.");
}

async function unmaskFromClipboard() {
  const text = await readClipboard();
  if (text == null) {
    $("unmask-input").focus();
    return toast("Paste the AI reply into the box (Ctrl+V or long-press), then press Copy.");
  }
  $("unmask-input").value = text;
  await copyUnmasked();
}

// ---------------------------------------------------------------------------
// Audit: what the AI saw
// ---------------------------------------------------------------------------
function relTime(d) {
  const s = Math.round((Date.now() - d.getTime()) / 1000);
  if (s < 45) return "just now";
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  return d.toLocaleDateString();
}

function renderAudit() {
  const filter = $("audit-filter").value;
  const entries = state.audit.filter((e) => filter === "all" || e.source === filter);
  const leaks = findRealValuesInAudit(state.audit, state.aliases);
  const shown = new Set(state.audit.flatMap((e) => tokensInPayload(e.payload)));
  const verdict = $("audit-verdict");
  verdict.className = `verdict ${leaks.length ? "bad" : ""}`;
  verdict.innerHTML = leaks.length
    ? `<span class="badge">${icon("alert")}</span><div><strong>${leaks.length} real value(s) found in AI responses</strong><span>They came from AI-visible fields. Edit ${esc(leaks.map((l) => l.token).join(", "))}.</span></div>`
    : `<span class="badge">${icon("shield")}</span><div><strong>${state.audit.length ? "No real values in any response" : "No lookups yet"}</strong><span>${
        state.audit.length
          ? `${state.audit.length} response(s) checked against your vault · ${shown.size} alias(es) shown`
          : "Connect an app or try a lookup below."
      }</span></div>`;

  const list = $("audit-list");
  if (!entries.length) {
    list.innerHTML = `<li class="empty"><strong>Nothing logged${filter === "all" ? "" : " for this filter"}</strong><span>When an AI app calls maskbox, its exact response shows up here within a few seconds.</span></li>`;
    return;
  }
  const openKeys = new Set([...list.querySelectorAll("details[open]")].map((d) => d.dataset.key));
  list.innerHTML = entries
    .slice(0, 100)
    .map((e, i) => {
      const key = `${e.timestamp}|${e.tool}`;
      const toks = tokensInPayload(e.payload);
      const bad = findRealValuesInAudit([e], state.aliases).length > 0;
      const denied = e.payload && typeof e.payload === "object" && "error" in e.payload;
      const when = new Date(e.timestamp);
      const args = Object.entries(e.args || {}).filter(([, v]) => v !== null && v !== "");
      const open = i === 0 || openKeys.has(key);
      return `<li class="card entry">
        <div class="entry-head">
          <span class="chip ${e.source === "mcp" ? "accent" : ""}">${e.source === "mcp" ? "AI app" : "Preview"}</span>
          <span class="tool">${esc(e.tool)}</span>
          ${args.map(([k, v]) => `<span class="chip">${esc(k)}: ${esc(typeof v === "string" ? v : JSON.stringify(v))}</span>`).join("")}
          <span class="chip">scope: ${esc((e.allowed_packs || ["*"]).join(", "))}</span>
          ${bad ? `<span class="chip danger">Real value found</span>` : denied ? `<span class="chip warn">Refused or not found</span>` : `<span class="chip accent">No real values</span>`}
          <time datetime="${esc(e.timestamp)}" title="${esc(when.toLocaleString())}">${esc(relTime(when))}</time>
        </div>
        <div class="entry-saw">${toks.length ? `Shown: ${toks.map((t) => `<span class="tok">${esc(t)}</span>`).join(" ")}` : "No aliases in this response."}</div>
        <details data-key="${esc(key)}" ${open ? "open" : ""}><summary>Exact JSON sent to the AI</summary><pre class="code" tabindex="0">${esc(JSON.stringify(e.payload, null, 2))}</pre></details>
      </li>`;
    })
    .join("");
}

async function runPreview(e) {
  e.preventDefault();
  const tool = $("preview-tool").value;
  const arg = $("preview-arg").value.trim();
  const body = { tool };
  if (tool === "get_alias") body.token = arg || state.aliases[0]?.token || "[[LANDLORD]]";
  else if (tool === "search_context") body.query = arg;
  else if (tool === "list_aliases" && arg) body.pack = arg.toLowerCase();
  try {
    await api("/api/audit/preview", { method: "POST", body: JSON.stringify(body) });
    state.auditSig = "";
    await refreshAudit();
    toast("Lookup logged. This is exactly what an AI would get.");
  } catch (err) {
    toast(err.message, true);
  }
}

// ---------------------------------------------------------------------------
// Security & MCP
// ---------------------------------------------------------------------------
function renderSecurity() {
  renderClientConfig();
  renderTokens();
  $("autolock").value = localStorage.getItem("maskbox-autolock") ?? "15";
}

function renderClientConfig() {
  if (!state.mcp) return;
  const withToken = (cfg) => {
    const c = JSON.parse(JSON.stringify(cfg));
    if (state.issuedToken) c.mcpServers.maskbox.env.MASKBOX_MCP_TOKEN = state.issuedToken;
    return JSON.stringify(c, null, 2);
  };
  const endpoint = state.mcp.http_endpoint || "http://localhost:8001/mcp";
  const map = {
    claude: {
      hint: "Paste into claude_desktop_config.json (Claude Desktop → Settings → Developer → Edit config), then restart Claude Desktop.",
      text: withToken(state.mcp.claude_desktop_config),
    },
    cursor: {
      hint: "Paste into ~/.cursor/mcp.json, or .cursor/mcp.json inside a project, then reload Cursor.",
      text: withToken(state.mcp.cursor_config || state.mcp.claude_desktop_config),
    },
    chatgpt: {
      hint: "ChatGPT connects over HTTPS rather than starting a local command. Run the MCP server in HTTP mode, put it behind an HTTPS address you control, and add that address in ChatGPT. Anyone who reaches it with a valid token can read your safe notes, so give ChatGPT a pack-scoped token.",
      text: [
        `MCP endpoint on this machine   ${endpoint}`,
        "Endpoint to give ChatGPT       https://<your-host>/mcp",
        "",
        "Start the server in HTTP mode:",
        "  python mcp_server/server.py --transport streamable-http --port 8001",
        "",
        "Step-by-step setup: docs/CHATGPT-APP.md",
      ].join("\n"),
    },
  };
  const cur = map[state.client];
  $("client-hint").textContent = cur.hint;
  $("client-config").textContent = cur.text;
  $("chatgpt-docs-link").hidden = state.client !== "chatgpt";
  document.querySelectorAll(".seg-btn").forEach((b) => {
    const on = b.dataset.client === state.client;
    b.setAttribute("aria-selected", String(on));
    b.tabIndex = on ? 0 : -1;
  });
  $("client-panel").setAttribute("aria-labelledby", `tab-${state.client}`);
}

function renderTokens() {
  const packs = [...new Set([...STANDARD_PACKS, ...state.packs])];
  const box = $("token-packs");
  const checked = new Set([...box.querySelectorAll("input:checked")].map((i) => i.value));
  if (!checked.size) checked.add("*");
  box.innerHTML = ["*", ...packs]
    .map((p) => `<label class="pack-toggle"><input type="checkbox" value="${esc(p)}" ${checked.has(p) ? "checked" : ""} /><span>${p === "*" ? "All packs" : esc(p)}</span></label>`)
    .join("");

  const active = state.tokens.filter((t) => !t.revoked);
  const locked = state.tokens.length > 0 && !active.length;
  $("mcp-lock-pill").hidden = !locked;
  const status = $("token-status");
  status.textContent = locked ? "MCP locked" : active.length ? `${active.length} active` : "Open locally";
  status.className = `chip ${locked ? "danger" : active.length ? "accent" : "warn"}`;

  $("tokens-list").innerHTML = state.tokens.length
    ? state.tokens
        .map(
          (t) => `<li class="token-row ${t.revoked ? "revoked" : ""}">
            <div><strong>${esc(t.label)}</strong> <code>${esc(t.token_prefix)}</code><br/><span class="fine">Packs: ${esc(t.allowed_packs)} · issued ${esc(new Date(t.created_at).toLocaleDateString())}</span></div>
            ${t.revoked ? '<span class="chip danger">Revoked</span>' : `<button class="btn sm danger-ghost" data-revoke="${esc(t.id)}" aria-label="Revoke ${esc(t.label)}">Revoke</button>`}
          </li>`
        )
        .join("")
    : `<li class="fine">No tokens yet. Until you issue one, any MCP process on this machine can read <code>aliases.db</code>.</li>`;
}

function renderOauthClients(clients) {
  $("oauth-list").innerHTML = clients.length
    ? clients
        .map(
          (c) => `<li class="token-row ${c.revoked ? "revoked" : ""}">
            <div><strong>${esc(c.client_name)}</strong><br/><span class="fine">Packs: ${esc(c.allowed_packs)} · approved ${esc(new Date(c.created_at).toLocaleDateString())}${c.last_used_at ? ` · last refresh ${esc(new Date(c.last_used_at).toLocaleDateString())}` : ""}</span></div>
            ${c.revoked ? '<span class="chip danger">Revoked</span>' : `<button class="btn sm danger-ghost" data-revoke-oauth="${esc(c.id)}" aria-label="Revoke ${esc(c.client_name)}">Revoke</button>`}
          </li>`
        )
        .join("")
    : `<li class="fine">No apps connected with OAuth yet.</li>`;
}

async function issueToken(e) {
  e.preventDefault();
  let packs = [...$("token-packs").querySelectorAll("input:checked")].map((i) => i.value);
  if (!packs.length || packs.includes("*")) packs = ["*"];
  try {
    const res = await api("/api/tokens", {
      method: "POST",
      body: JSON.stringify({ label: $("token-label").value.trim(), allowed_packs: packs.join(",") }),
    });
    state.issuedToken = res.token;
    $("token-label").value = "";
    const banner = $("new-token");
    banner.innerHTML = `<strong>Copy this token now. It won't be shown again.</strong><br/><code>${esc(res.token)}</code>
      <div class="row gap" style="margin-top:8px"><button class="btn sm" data-copy-value="${esc(res.token)}">${icon("copy")}Copy token</button></div>
      <p class="fine" style="margin-top:6px">It's already filled into the config above.</p>`;
    banner.hidden = false;
    renderClientConfig();
    await refreshTokens();
  } catch (err) {
    toast(err.message, true);
  }
}

async function panic() {
  const ok = await confirmDialog({
    title: "Revoke every MCP token?",
    body: "All connected AI apps lose access on their next lookup. You can issue new tokens afterwards.",
    ok: "Revoke all",
  });
  if (!ok) return;
  const res = await api("/api/tokens/panic-revoke", { method: "POST" });
  state.issuedToken = "";
  $("new-token").hidden = true;
  await refreshTokens();
  renderClientConfig();
  toast(`Panic lock on. ${res.revoked_count} token(s) revoked.`);
}

async function exportBackup() {
  try {
    const res = await fetch("/api/backup/export");
    if (!res.ok) throw new Error((await res.json()).detail || "Export failed");
    const name = (res.headers.get("content-disposition") || "").match(/filename="([^"]+)"/)?.[1] || "vault.maskbox";
    download(name, await res.blob());
    toast("Backup saved. It opens only with your passphrase or recovery key.");
  } catch (err) {
    toast(err.message, true);
  }
}

async function importBackup(e) {
  const file = e.target.files?.[0];
  e.target.value = "";
  if (!file) return;
  let bundle;
  try {
    bundle = JSON.parse(await file.text());
    if (bundle.format !== "maskbox-e2ee-v1" || !bundle.vault_meta || !Array.isArray(bundle.aliases)) throw new Error();
  } catch {
    return toast("That file isn't a maskbox backup.", true);
  }
  const ok = await confirmDialog({
    title: `Restore ${bundle.aliases.length} alias(es)?`,
    body: "This replaces the vault on this device. Unlock it afterwards with the passphrase that was active when the backup was made.",
    ok: "Restore",
    typeWord: "restore",
  });
  if (!ok) return;
  try {
    await api("/api/backup/import", { method: "POST", body: JSON.stringify(bundle) });
    state.meta = await api("/api/vault/meta");
    lock("Backup restored. Unlock it with its passphrase.");
  } catch (err) {
    toast(`Restore failed: ${err.message}`, true);
  }
}

async function rotatePassphrase(e) {
  e.preventDefault();
  const current = $("cur-pass").value;
  const pass = $("new-pass").value;
  if (pass.length < 8) return toast("Use at least 8 characters.", true);
  let exportable;
  try {
    // The unlocked key is non-extractable, so re-open an exportable copy just for this re-wrap.
    // Either the current passphrase or the recovery key works.
    ({ dek: exportable } = await unlockVaultWithPassphrase(state.meta, current, true).catch(() => unlockVaultWithRecovery(state.meta, current, true)));
  } catch {
    return toast("Current passphrase or recovery key is wrong.", true);
  }
  try {
    const updated = await rewrapDekWithPassphrase(exportable, pass);
    await api("/api/vault/passphrase", { method: "PUT", body: JSON.stringify(updated) });
    state.meta = await api("/api/vault/meta");
    $("cur-pass").value = $("new-pass").value = "";
    toast("Passphrase changed.");
  } catch (err) {
    toast(err.message, true);
  }
}

async function resetVault() {
  const ok = await confirmDialog({
    title: "Delete this vault?",
    body: "Every alias, real value, token and suggestion on this device is wiped. Without a backup this can't be undone.",
    ok: "Delete everything",
    typeWord: "delete",
  });
  if (!ok) return;
  await api("/api/vault/reset", { method: "POST" });
  state.meta = { initialized: false };
  lock("Vault deleted.");
}

function recoveryText() {
  return `maskbox recovery key\n\n${state.recoveryKey}\n\nCreated ${new Date().toLocaleString()}\nThis key unlocks your vault if you forget your passphrase. Keep it offline.\n`;
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------
const ACTIONS = {
  demo: loadDemo,
  "new-alias": () => openAlias(),
  "copy-recovery": () => copyText(state.recoveryKey, "Recovery key copied. Paste it somewhere offline."),
  "download-recovery": () => download("maskbox-recovery-key.txt", new Blob([recoveryText()], { type: "text/plain" })),
  "print-recovery": () => {
    $("print-key").textContent = state.recoveryKey;
    $("print-date").textContent = new Date().toLocaleString();
    window.print();
  },
  "scrub-sample": () => {
    $("scrub-input").value = SAMPLE_RAW_EMAIL;
    renderScrub();
  },
  "scrub-clear": () => {
    $("scrub-input").value = "";
    renderScrub();
    $("scrub-input").focus();
  },
  "scrub-paste": scrubFromClipboard,
  "unmask-sample": () => {
    $("unmask-input").value = SAMPLE_AI_DRAFT;
    renderUnmask();
  },
  "unmask-clear": () => {
    $("unmask-input").value = "";
    renderUnmask();
    $("unmask-input").focus();
  },
  "unmask-paste": unmaskFromClipboard,
  "clear-audit": async () => {
    const ok = await confirmDialog({ title: "Clear the log?", body: "This removes the record of past lookups. It doesn't touch your vault.", ok: "Clear log" });
    if (!ok) return;
    await api("/api/audit", { method: "DELETE" });
    state.auditSig = "";
    await refreshAudit();
    renderAudit();
  },
  "copy-config": () => copyText($("client-config").textContent, "Copied."),
  panic,
  export: exportBackup,
  reset: resetVault,
  "compute-ratio": () => {
    const label = ($("f-token").value.trim().toUpperCase().replace(/\s+/g, "_") || "VALUE") + "_DELTA";
    const str = computeSafeRatio($("rc-base").value, $("rc-cand").value, label);
    if (!str) return toast("Enter two numbers. The first can't be zero.", true);
    $("f-ratio").value = str;
    $("rc-base").value = $("rc-cand").value = "";
    lintEditor();
    toast("Ratio label made. The numbers weren't stored.");
  },
};

function bind() {
  document.addEventListener("click", async (e) => {
    const t = e.target.closest("button, [data-action]");
    if (!t || t.disabled) return;
    const d = t.dataset;
    try {
      if (d.action && ACTIONS[d.action]) return await ACTIONS[d.action]();
      if (d.goto) return showStep(d.goto);
      if (d.view) return switchView(d.view);
      if (d.gotoView) return switchView(d.gotoView);
      if (d.pack) {
        state.packFilter = d.pack;
        renderPackFilter();
        return renderAliases();
      }
      if (d.copyToken) return await copyText(d.copyToken, `Copied ${d.copyToken}. Use it in your chat.`);
      if (d.copyValue) return await copyText(d.copyValue, "Token copied.");
      if (d.edit || d.fixEdit) {
        const a = state.aliases.find((x) => x.token === (d.edit || d.fixEdit));
        return a && openAlias(a);
      }
      if (d.delete) return await deleteAlias(d.delete);
      if (d.addName) return openAlias(null, { token: neutralAliasName(), full: d.addName });
      if (d.revokeOauth) {
        await api(`/api/oauth/clients/${encodeURIComponent(d.revokeOauth)}/revoke`, { method: "POST" });
        await refreshTokens();
        return toast("App disconnected.");
      }
      if (d.revoke) {
        await api(`/api/tokens/${encodeURIComponent(d.revoke)}/revoke`, { method: "POST" });
        await refreshTokens();
        return toast("Token revoked.");
      }
      if (d.approve) {
        await api(`/api/proposed/${d.approve}/approve`, { method: "POST" });
        await Promise.all([refreshProposals(), refreshAliases()]);
        return toast("Note updated.");
      }
      if (d.reject) {
        await api(`/api/proposed/${d.reject}/reject`, { method: "POST" });
        await refreshProposals();
        return toast("Suggestion dismissed.");
      }
      if (d.client) {
        state.client = d.client;
        return renderClientConfig();
      }
      if (t.hasAttribute("data-close")) return t.closest("dialog").close();
    } catch (err) {
      toast(err.message, true);
    }
  });

  $("setup-form").addEventListener("submit", handleSetup);
  $("setup-pass").addEventListener("input", updateStrength);
  $("recovery-ack").addEventListener("change", (e) => ($("recovery-done-btn").disabled = !e.target.checked));
  $("recovery-done-btn").addEventListener("click", async () => {
    state.recoveryKey = "";
    $("recovery-key-display").textContent = "";
    await enterApp();
    toast("Your vault is ready. Add your first alias.");
  });
  $("unlock-form").addEventListener("submit", handleUnlock);
  $("recovery-form").addEventListener("submit", handleRecoveryUnlock);
  $("fill-demo-pass-btn").addEventListener("click", () => ($("unlock-pass").value = DEMO_PASSPHRASE));

  $("theme-btn").addEventListener("click", () => {
    const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    localStorage.setItem("maskbox-theme", next);
    applyTheme(next);
  });
  $("blur-btn").addEventListener("click", () => {
    state.blur = !state.blur;
    $("blur-btn").setAttribute("aria-pressed", String(state.blur));
    $("blur-btn").querySelector(".lbl").textContent = state.blur ? "Show values" : "Hide values";
    renderAliases();
    renderScrub();
    renderUnmask();
  });
  $("lock-btn").addEventListener("click", () => lock());

  $("vault-search").addEventListener("input", (e) => {
    state.search = e.target.value;
    renderAliases();
  });

  $("alias-form").addEventListener("submit", saveAlias);
  ["f-token", "f-safe-note", "f-ratio", "f-tags", "f-pack", "f-full", "f-first", "f-phone", "f-email"].forEach((id) => $(id).addEventListener("input", lintEditor));

  $("scrub-input").addEventListener("input", renderScrub);
  $("scrub-regex-toggle").addEventListener("change", renderScrub);
  $("copy-scrub-btn").addEventListener("click", () => state.scrubbed && copyText(state.scrubbed, "Scrubbed text copied. Paste it into your AI chat."));

  $("unmask-input").addEventListener("input", renderUnmask);
  $("unmask-pack-guard").addEventListener("change", renderUnmask);
  $("copy-unmask-btn").addEventListener("click", copyUnmasked);

  $("audit-filter").addEventListener("change", renderAudit);
  $("audit-live").addEventListener("change", (e) => e.target.checked && refreshAudit());
  $("preview-form").addEventListener("submit", runPreview);

  $("token-form").addEventListener("submit", issueToken);
  $("token-packs").addEventListener("change", (e) => {
    // "All packs" and specific packs are mutually exclusive
    const boxes = [...$("token-packs").querySelectorAll("input")];
    if (e.target.value === "*" && e.target.checked) boxes.forEach((b) => b !== e.target && (b.checked = false));
    else if (e.target.checked) boxes.find((b) => b.value === "*").checked = false;
  });
  $("import-input").addEventListener("change", importBackup);
  $("rotate-form").addEventListener("submit", rotatePassphrase);
  $("autolock").addEventListener("change", (e) => localStorage.setItem("maskbox-autolock", e.target.value));

  // Arrow keys move between the client tabs
  document.querySelector(".seg").addEventListener("keydown", (e) => {
    if (!["ArrowLeft", "ArrowRight"].includes(e.key)) return;
    const tabs = [...document.querySelectorAll(".seg-btn")];
    const i = tabs.findIndex((t) => t.dataset.client === state.client);
    const next = tabs[(i + (e.key === "ArrowRight" ? 1 : tabs.length - 1)) % tabs.length];
    state.client = next.dataset.client;
    renderClientConfig();
    next.focus();
  });

  // Click on the backdrop closes the editor
  $("alias-dialog").addEventListener("click", (e) => e.target === e.currentTarget && e.currentTarget.close());

  ["pointerdown", "keydown"].forEach((ev) => document.addEventListener(ev, () => (state.lastActivity = Date.now()), { passive: true }));

  document.addEventListener("keydown", (e) => {
    if (!state.dek || document.querySelector("dialog[open]")) return;
    const typing = /INPUT|TEXTAREA|SELECT/.test(document.activeElement?.tagName);
    if (e.key === "/" && !typing) {
      e.preventDefault();
      switchView("vault");
      $("vault-search").focus();
    }
  });

  window.addEventListener("hashchange", () => {
    readDraftFragment();
    if (state.pendingDraft && state.dek) {
      $("unmask-input").value = state.pendingDraft;
      state.pendingDraft = "";
      switchView("unmask");
      renderUnmask();
    }
  });
}

function init() {
  initTheme();
  readDraftFragment();
  bind();
  loadMeta();
  const local = ["localhost", "127.0.0.1"].includes(location.hostname);
  if ("serviceWorker" in navigator && (location.protocol === "https:" || local)) {
    navigator.serviceWorker.register("/sw.js").catch(() => {});
  }
}

init();
