import {
  createVaultHeader,
  decryptSecretPayload,
  encryptSecretPayload,
  rewrapDekWithPassphrase,
  unlockVaultWithPassphrase,
  unlockVaultWithRecovery,
} from "/static/crypto.js";
import {
  DEMO_ALIASES,
  DEMO_PASSPHRASE,
  SAMPLE_AI_DRAFT,
  SAMPLE_RAW_EMAIL,
} from "/static/demo.js";
import {
  computeSafeRatio,
  lintSafeNote,
  scrubText,
  unmaskText,
} from "/static/privacy.js";

// ---------------------------------------------------------------------------
// Application State (DEK & decrypted secrets exist ONLY in memory)
// ---------------------------------------------------------------------------
const state = {
  meta: null,
  dek: null,
  aliases: [], // [{ ...publicFields, secret: {full,first,phone,email,extra} }]
  packs: [],
  activePack: "all",
  search: "",
  blurSecrets: false,
  editingToken: null,
  tempScrubMap: {},
  lastUnmaskPlain: "",
  auditTimer: null,
  mcpConfig: null,
  issuedMcpToken: "",
};

const $ = (id) => document.getElementById(id);

function showToast(msg, isError = false) {
  const el = $("toast");
  el.textContent = msg;
  el.classList.toggle("error", isError);
  el.classList.remove("hidden");
  clearTimeout(showToast._t);
  showToast._t = setTimeout(() => el.classList.add("hidden"), 3200);
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

async function api(path, options = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  });
  const text = await res.text();
  let data = {};
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = { detail: text };
  }
  if (!res.ok) {
    throw new Error(data.detail || `Request failed (${res.status})`);
  }
  return data;
}

function normalizeTokenInput(raw) {
  let clean = (raw || "").trim().toUpperCase();
  if (clean.startsWith("[[") && clean.endsWith("]]")) clean = clean.slice(2, -2).trim();
  clean = clean.replace(/\s+/g, "_");
  return `[[${clean}]]`;
}

function formatTtlBadge(expiresAt) {
  if (!expiresAt) return null;
  const ms = new Date(expiresAt).getTime() - Date.now();
  if (ms <= 0) return "Expired";
  const hours = Math.ceil(ms / (1000 * 60 * 60));
  if (hours <= 48) return `⏳ ${hours}h left`;
  return `⏳ ${Math.ceil(hours / 24)}d left`;
}

// ---------------------------------------------------------------------------
// Initialization & Gate
// ---------------------------------------------------------------------------
async function init() {
  bindEvents();
  checkFragmentDraft();
  await loadVaultMeta();
}

function checkFragmentDraft() {
  // URL fragments (#draft=...) are NEVER sent to the server!
  const hash = window.location.hash || "";
  if (hash.includes("draft=")) {
    const raw = hash.split("draft=")[1].split("&")[0];
    try {
      const decoded = decodeURIComponent(raw);
      $("unmask-input").value = decoded;
    } catch {
      // ignore malformed fragment
    }
  }
}

async function loadVaultMeta() {
  try {
    const meta = await api("/api/vault/meta");
    state.meta = meta;
    renderGate();
  } catch (err) {
    showGateError(`Unable to reach Vault API: ${err.message}`);
  }
}

function showGateError(msg) {
  const el = $("gate-error");
  if (!msg) {
    el.classList.add("hidden");
    el.textContent = "";
    return;
  }
  el.textContent = msg;
  el.classList.remove("hidden");
}

function renderGate() {
  $("gate-view").classList.remove("hidden");
  $("app-view").classList.add("hidden");
  showGateError("");

  const initialized = Boolean(state.meta?.initialized);
  $("setup-form").classList.toggle("hidden", initialized);
  $("unlock-form").classList.toggle("hidden", !initialized);
  $("recovery-form").classList.add("hidden");

  const isDemo = Boolean(state.meta?.is_demo);
  $("demo-badge").classList.toggle("hidden", !isDemo);
  $("fill-demo-pass-btn").classList.toggle("hidden", !isDemo);
}

async function enterApp() {
  $("gate-view").classList.add("hidden");
  $("app-view").classList.remove("hidden");
  $("app-demo-pill").classList.toggle("hidden", !state.meta?.is_demo);

  await Promise.all([
    refreshAliases(),
    refreshAudit(),
    refreshMcpConfig(),
    refreshTokens(),
    refreshProposed(),
  ]);

  if (window.location.hash.includes("draft=")) {
    switchTab("unmask");
    renderUnmask();
  }
}

// ---------------------------------------------------------------------------
// Vault Data Loading & Decryption (strictly in browser)
// ---------------------------------------------------------------------------
async function refreshAliases() {
  const data = await api("/api/aliases");
  const decrypted = [];
  for (const row of data.aliases) {
    let secret = { full: "", first: "", phone: "", email: "", extra: "" };
    if (row.ciphertext_b64 && row.iv_b64 && row.aad && state.dek) {
      try {
        secret = await decryptSecretPayload(
          state.dek,
          row.ciphertext_b64,
          row.iv_b64,
          row.aad
        );
      } catch (err) {
        console.error("Failed to decrypt alias", row.token, err);
        secret = { full: "[Decryption error]", first: "", phone: "", email: "", extra: "" };
      }
    }
    decrypted.push({ ...row, secret });
  }
  state.aliases = decrypted;
  state.packs = data.packs || [];

  renderStats();
  renderPackPills();
  renderAliasCards();
  renderUnmaskPackOptions();
  if (!$("tab-unmask").classList.contains("hidden")) renderUnmask();
}

async function refreshAudit() {
  const data = await api("/api/audit?limit=80");
  const container = $("audit-list");
  if (!data.entries.length) {
    container.innerHTML = `<div class="empty-state">
      <strong>No MCP requests logged yet.</strong><br/>
      Click <em>Run Safe Preview</em> above or connect Claude Desktop / Cursor to see every payload returned by <code>mcp_server</code>.
    </div>`;
    return;
  }
  container.innerHTML = data.entries
    .map((e) => {
      const badgeClass = e.source === "mcp" ? "safe" : "accent";
      const sourceLabel = e.source === "mcp" ? "LIVE MCP" : "PREVIEW";
      const time = new Date(e.timestamp).toLocaleString();
      return `<div class="audit-entry">
        <div class="audit-head">
          <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
            <span class="pill ${badgeClass}">${sourceLabel}</span>
            <strong class="mono">${escapeHtml(e.tool)}</strong>
            <span class="tag">scope: ${escapeHtml((e.allowed_packs || ["*"]).join(","))}</span>
            <span class="tag">args: ${escapeHtml(JSON.stringify(e.args || {}))}</span>
          </div>
          <span style="color:var(--text-dim);">${escapeHtml(time)}</span>
        </div>
        <pre class="audit-pre">${escapeHtml(JSON.stringify(e.payload, null, 2))}</pre>
      </div>`;
    })
    .join("");
}

function renderMcpConfig() {
  if (!state.mcpConfig) return;
  const cfg = JSON.parse(JSON.stringify(state.mcpConfig));
  const env = cfg?.mcpServers?.maskbox?.env;
  if (env && state.issuedMcpToken) {
    env.MASKBOX_MCP_TOKEN = state.issuedMcpToken;
  }
  $("mcp-config-pre").textContent = JSON.stringify(cfg, null, 2);
}

async function refreshMcpConfig() {
  const data = await api("/api/mcp/config");
  state.mcpConfig = data.claude_desktop_config;
  renderMcpConfig();
}

async function refreshTokens() {
  const data = await api("/api/tokens");
  const container = $("tokens-list");
  if (!data.tokens.length) {
    container.innerHTML = `<div class="inline-note">No MCP tokens issued yet.</div>`;
    return;
  }
  container.innerHTML = data.tokens
    .map((t) => {
      const status = t.revoked
        ? `<span class="pill danger">REVOKED</span>`
        : `<span class="pill safe">ACTIVE</span>`;
      return `<div class="lint-item ${t.revoked ? "" : "ok"}" style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
        <span><strong>${escapeHtml(t.label)}</strong> <code class="mono">${escapeHtml(t.token_prefix)}</code> · packs: <code>${escapeHtml(t.allowed_packs)}</code></span>
        ${status}
      </div>`;
    })
    .join("");
}

async function refreshProposed() {
  const data = await api("/api/proposed?status=pending");
  $("stat-proposed").textContent = String(data.items.length);
  const container = $("proposed-list");
  if (!data.items.length) {
    container.innerHTML = `<div class="inline-note">No pending AI-proposed note updates.</div>`;
    return;
  }
  container.innerHTML = data.items
    .map(
      (item) => `<div class="lint-item" style="display:flex;flex-direction:column;gap:6px;">
        <div><strong class="mono">${escapeHtml(item.token)}</strong> — ${escapeHtml(item.proposed_note)}</div>
        <div style="display:flex;gap:8px;">
          <button class="btn sm primary" data-approve="${item.id}">Approve</button>
          <button class="btn sm danger" data-reject="${item.id}">Reject</button>
        </div>
      </div>`
    )
    .join("");

  container.querySelectorAll("[data-approve]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      await api(`/api/proposed/${btn.dataset.approve}/approve`, { method: "POST" });
      showToast("Proposed note approved and synced to aliases.db");
      await Promise.all([refreshProposed(), refreshAliases()]);
    });
  });
  container.querySelectorAll("[data-reject]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      await api(`/api/proposed/${btn.dataset.reject}/reject`, { method: "POST" });
      showToast("Proposed note rejected");
      await refreshProposed();
    });
  });
}

// ---------------------------------------------------------------------------
// Rendering Vault UI
// ---------------------------------------------------------------------------
function renderStats() {
  $("stat-aliases").textContent = String(state.aliases.length);
  $("stat-packs").textContent = String(state.packs.length);
  $("stat-ttl").textContent = String(state.aliases.filter((a) => a.expires_at).length);
}

function renderPackPills() {
  const el = $("pack-pills");
  const all = ["all", ...state.packs];
  el.innerHTML = all
    .map(
      (p) =>
        `<button class="pack-chip ${state.activePack === p ? "active" : ""}" data-pack="${escapeHtml(p)}">${
          p === "all" ? "All packs" : escapeHtml(p)
        }</button>`
    )
    .join("");
  el.querySelectorAll(".pack-chip").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.activePack = btn.dataset.pack;
      renderPackPills();
      renderAliasCards();
    });
  });
}

function renderUnmaskPackOptions() {
  const sel = $("unmask-pack-guard");
  const current = sel.value || "all";
  sel.innerHTML =
    `<option value="all">Allow all packs</option>` +
    state.packs
      .map((p) => `<option value="${escapeHtml(p)}">Only '${escapeHtml(p)}'</option>`)
      .join("");
  if ([...sel.options].some((o) => o.value === current)) sel.value = current;
}

function renderAliasCards() {
  const list = $("alias-list");
  const q = state.search.trim().toLowerCase();
  const filtered = state.aliases.filter((a) => {
    if (state.activePack !== "all" && a.pack !== state.activePack) return false;
    if (!q) return true;
    return (
      a.token.toLowerCase().includes(q) ||
      a.safe_note.toLowerCase().includes(q) ||
      a.pack.toLowerCase().includes(q) ||
      (a.tags || []).some((t) => t.toLowerCase().includes(q)) ||
      (a.ratio_label || "").toLowerCase().includes(q)
    );
  });

  if (!filtered.length) {
    list.innerHTML = `<div class="empty-state">
      <strong>No aliases match this view.</strong><br/>
      Click <em>+ Add Alias</em> to store a real value encrypted in your browser.
    </div>`;
    return;
  }

  const blurClass = state.blurSecrets ? "blurred" : "";

  list.innerHTML = filtered
    .map((a) => {
      const s = a.secret || {};
      const ttl = formatTtlBadge(a.expires_at);
      const variants = (a.variants || [])
        .map((v) => `<span class="tag">:${escapeHtml(v)}</span>`)
        .join("");
      const tags = (a.tags || [])
        .map((t) => `<span class="tag">#${escapeHtml(t)}</span>`)
        .join("");
      const metaLines = [
        s.first ? `First: ${escapeHtml(s.first)}` : "",
        s.phone ? `Phone: ${escapeHtml(s.phone)}` : "",
        s.email ? `Email: ${escapeHtml(s.email)}` : "",
        s.extra ? `Private: ${escapeHtml(s.extra)}` : "",
      ].filter(Boolean);

      return `<article class="alias-card">
        <div class="alias-secret-pane">
          <div class="pane-label secret">
            <span>🔒 Browser-Encrypted (vault.db)</span>
            <span>AAD bound</span>
          </div>
          <p class="secret-value ${blurClass}">${escapeHtml(s.full || "—")}</p>
          <div class="secret-meta ${blurClass}">
            ${metaLines.map((l) => `<span>${l}</span>`).join("") || "<span>No extra variants</span>"}
          </div>
        </div>
        <div class="alias-safe-pane">
          <div>
            <div class="pane-label safe">
              <span>🛡️ AI-Safe via MCP (aliases.db)</span>
              <span>${escapeHtml(a.pack)} · ${escapeHtml(a.style)}${a.pronouns ? ` · ${escapeHtml(a.pronouns)}` : ""}</span>
            </div>
            <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:8px;">
              <button type="button" class="token-badge" data-copy-token="${escapeHtml(a.token)}" title="Copy token">${escapeHtml(a.token)}</button>
              ${ttl ? `<span class="pill secret">${escapeHtml(ttl)}</span>` : ""}
            </div>
            <p class="safe-note-text">${escapeHtml(a.safe_note || "(No safe note yet)")}</p>
            ${a.ratio_label ? `<div class="ratio-chip">📊 ${escapeHtml(a.ratio_label)}</div>` : ""}
          </div>
          <div class="card-footer">
            <div class="tag-row">${variants}${tags}</div>
            <div style="display:flex;gap:6px;">
              <button class="btn sm" data-edit="${escapeHtml(a.token)}">Edit</button>
              <button class="btn sm danger" data-delete="${escapeHtml(a.token)}">Delete</button>
            </div>
          </div>
        </div>
      </article>`;
    })
    .join("");

  list.querySelectorAll("[data-copy-token]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      await navigator.clipboard.writeText(btn.dataset.copyToken);
      showToast(`Copied ${btn.dataset.copyToken}`);
    });
  });

  list.querySelectorAll("[data-edit]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const entry = state.aliases.find((x) => x.token === btn.dataset.edit);
      if (entry) openAliasModal(entry);
    });
  });

  list.querySelectorAll("[data-delete]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const tok = btn.dataset.delete;
      if (!confirm(`Delete ${tok} from both aliases.db and vault.db?`)) return;
      await api(`/api/aliases/${encodeURIComponent(tok)}`, { method: "DELETE" });
      showToast(`Deleted ${tok}`);
      await refreshAliases();
    });
  });
}

// ---------------------------------------------------------------------------
// Alias Modal & Live Safe-Note PII Linter
// ---------------------------------------------------------------------------
function openAliasModal(entry = null) {
  state.editingToken = entry ? entry.token : null;
  $("alias-modal-title").textContent = entry ? `Edit ${entry.token}` : "Add New Alias";
  $("f-token").value = entry ? entry.token.replace(/^\[\[|\]\]$/g, "") : "";
  $("f-token").disabled = Boolean(entry);
  $("f-pack").value = entry ? entry.pack : "general";
  $("f-style").value = entry ? entry.style : "neutral";
  $("f-pronouns").value = entry ? entry.pronouns : "";
  $("f-safe-note").value = entry ? entry.safe_note : "";
  $("f-ratio").value = entry ? entry.ratio_label : "";
  $("f-tags").value = entry ? (entry.tags || []).join(", ") : "";
  $("f-ttl").value = entry?.expires_at ? "preserve" : "";

  const s = entry?.secret || {};
  $("f-full").value = s.full || "";
  $("f-first").value = s.first || "";
  $("f-phone").value = s.phone || "";
  $("f-email").value = s.email || "";
  $("f-extra").value = s.extra || "";
  $("rc-base").value = "";
  $("rc-cand").value = "";

  $("alias-modal").classList.remove("hidden");
  updateSafeNoteLint();
}

function closeAliasModal() {
  $("alias-modal").classList.add("hidden");
  state.editingToken = null;
}

function getModalSecretObj() {
  return {
    full: $("f-full").value.trim(),
    first: $("f-first").value.trim(),
    phone: $("f-phone").value.trim(),
    email: $("f-email").value.trim(),
    extra: $("f-extra").value.trim(),
  };
}

function updateSafeNoteLint() {
  const combined = `${$("f-safe-note").value}\n${$("f-ratio").value}`;
  const findings = lintSafeNote(combined, state.aliases, getModalSecretObj());
  const box = $("safe-note-lint");
  const saveBtn = $("save-alias-btn");

  const hasCritical = findings.some((f) => f.severity === "critical");
  saveBtn.disabled = hasCritical;

  if (!combined.trim()) {
    box.innerHTML = "";
    return;
  }
  if (!findings.length) {
    box.innerHTML = `<div class="lint-item ok">✓ Safe-note linter passed — no emails, phones, IDs, or vault values detected.</div>`;
    return;
  }
  box.innerHTML = findings
    .map(
      (f) =>
        `<div class="lint-item ${f.severity === "critical" ? "critical" : ""}">${
          f.severity === "critical" ? "⛔ " : "⚠️ "
        }${escapeHtml(f.message)}</div>`
    )
    .join("");
}

async function handleSaveAlias(e) {
  e.preventDefault();
  const token = normalizeTokenInput($("f-token").value);
  const secret = getModalSecretObj();
  if (!secret.full) {
    showToast("Please enter a real full value.", true);
    return;
  }

  // Final lint gate against vault leaks
  const findings = lintSafeNote(
    `${$("f-safe-note").value}\n${$("f-ratio").value}`,
    state.aliases,
    secret
  );
  if (findings.some((f) => f.severity === "critical")) {
    showToast("Remove leaked secret values from the safe note before saving.", true);
    return;
  }

  const variants = [];
  if (secret.full) variants.push("full");
  if (secret.first) variants.push("first");
  if (secret.phone) variants.push("phone");
  if (secret.email) variants.push("email");

  const enc = await encryptSecretPayload(state.dek, token, secret, "secret");
  const ttlRaw = $("f-ttl").value;
  const payload = {
    token,
    pack: $("f-pack").value.trim() || "general",
    safe_note: $("f-safe-note").value.trim(),
    pronouns: $("f-pronouns").value.trim(),
    style: $("f-style").value,
    ratio_label: $("f-ratio").value.trim(),
    variants,
    tags: $("f-tags")
      .value.split(",")
      .map((t) => t.trim())
      .filter(Boolean),
    ttl_hours: ttlRaw && ttlRaw !== "preserve" ? Number(ttlRaw) : null,
    preserve_expiry: ttlRaw === "preserve",
    ...enc,
  };

  try {
    if (state.editingToken) {
      await api(`/api/aliases/${encodeURIComponent(state.editingToken)}`, {
        method: "PUT",
        body: JSON.stringify(payload),
      });
      showToast(`Updated ${token}`);
    } else {
      await api("/api/aliases", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      showToast(`Encrypted & saved ${token}`);
    }
    closeAliasModal();
    await refreshAliases();
  } catch (err) {
    showToast(err.message, true);
  }
}

// ---------------------------------------------------------------------------
// Paste & Scrub / Paste & Unmask
// ---------------------------------------------------------------------------
function runScrub() {
  const raw = $("scrub-input").value;
  const includeRegex = $("scrub-regex-toggle").checked;
  const res = scrubText(raw, state.aliases, includeRegex);
  $("scrub-output").value = res.scrubbedText;
  state.tempScrubMap = res.tempMap;

  const count = res.replacements.length;
  $("scrub-summary").textContent = count
    ? `Scrubbed ${count} sensitive item${count === 1 ? "" : "s"} locally.`
    : "No vault values or common PII patterns detected.";

  const box = $("scrub-replacements");
  if (!count) {
    box.innerHTML = "";
    return;
  }
  box.innerHTML = res.replacements
    .map(
      (r) =>
        `<div class="lint-item ok"><span class="mono">${escapeHtml(r.token)}</span> ← ${escapeHtml(
          r.original
        )} <span style="opacity:.7">(${escapeHtml(r.source)})</span></div>`
    )
    .join("");
}

function renderUnmask() {
  const draft = $("unmask-input").value;
  const targetPack = $("unmask-pack-guard").value || "all";
  const res = unmaskText(draft, state.aliases, state.tempScrubMap, targetPack);
  state.lastUnmaskPlain = res.plainText;

  const preview = $("unmask-preview");
  if (!draft.trim()) {
    preview.textContent = "Unmasked preview will appear here…";
    $("unmask-warnings").innerHTML = "";
    $("unmask-summary").textContent =
      "Green = unmasked locally. Amber = cross-scope warning. Red = leftover unmatched token.";
    return;
  }

  preview.innerHTML = res.segments
    .map((seg) => {
      if (seg.kind === "replaced") {
        return `<span class="tok-replaced" title="${escapeHtml(seg.token)}">${escapeHtml(
          seg.text
        )}</span>`;
      }
      if (seg.kind === "scope-warn") {
        return `<span class="tok-warn" title="Cross-scope warning (${escapeHtml(
          seg.pack
        )})">${escapeHtml(seg.text)}</span>`;
      }
      if (seg.kind === "unmatched") {
        return `<span class="tok-unmatched" title="${escapeHtml(seg.reason)}">${escapeHtml(
          seg.text
        )}</span>`;
      }
      return escapeHtml(seg.text);
    })
    .join("");

  const warnings = [];
  for (const sw of res.scopeWarnings) {
    warnings.push(
      `<div class="lint-item">⚠️ Cross-scope guard: <strong>${escapeHtml(
        sw.token
      )}</strong> belongs to pack <code>${escapeHtml(
        sw.tokenPack
      )}</code>, not <code>${escapeHtml(sw.targetPack)}</code>.</div>`
    );
  }
  for (const um of res.unmatched) {
    warnings.push(
      `<div class="lint-item critical">⛔ Leftover token <code>${escapeHtml(
        um.token
      )}</code>: ${escapeHtml(um.reason)}</div>`
    );
  }
  if (!warnings.length && res.replaced.length) {
    warnings.push(
      `<div class="lint-item ok">✓ All ${res.replaced.length} token${
        res.replaced.length === 1 ? "" : "s"
      } unmasked cleanly with zero leftover placeholders.</div>`
    );
  }
  $("unmask-warnings").innerHTML = warnings.join("");
  $("unmask-summary").textContent = `${res.replaced.length} swapped · ${res.unmatched.length} leftover · ${res.scopeWarnings.length} scope warning(s)`;
}

// ---------------------------------------------------------------------------
// Demo Vault Seeding
// ---------------------------------------------------------------------------
async function handleLoadDemo() {
  const btn = $("load-demo-btn");
  btn.disabled = true;
  btn.textContent = "Creating encrypted demo vault…";
  try {
    await api("/api/vault/reset", { method: "POST" });
    const { dek, meta } = await createVaultHeader(DEMO_PASSPHRASE, true);
    await api("/api/vault/setup", {
      method: "POST",
      body: JSON.stringify(meta),
    });

    state.dek = dek;
    state.meta = { initialized: true, ...meta };

    for (const item of DEMO_ALIASES) {
      const enc = await encryptSecretPayload(dek, item.token, item.secret, "secret");
      await api("/api/aliases", {
        method: "POST",
        body: JSON.stringify({
          token: item.token,
          pack: item.pack,
          safe_note: item.safe_note,
          pronouns: item.pronouns,
          style: item.style,
          ratio_label: item.ratio_label,
          variants: item.variants,
          tags: item.tags,
          ttl_hours: item.ttl_hours,
          ...enc,
        }),
      });
    }

    // Seed one preview audit event so "What the AI Saw" shines right away
    await api("/api/audit/preview", {
      method: "POST",
      body: JSON.stringify({ tool: "get_alias", token: "[[LANDLORD]]" }),
    });

    showToast(`Demo vault ready (passphrase: ${DEMO_PASSPHRASE})`);
    await enterApp();
  } catch (err) {
    showGateError(err.message);
  } finally {
    btn.disabled = false;
    btn.textContent = "Load Decoy / Demo Vault (Rajesh, Elena, Offer B)";
  }
}

// ---------------------------------------------------------------------------
// Tabs & Events
// ---------------------------------------------------------------------------
function switchTab(name) {
  document.querySelectorAll(".tab-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.tab === name);
  });
  document.querySelectorAll(".tab-panel").forEach((p) => {
    p.classList.toggle("hidden", p.id !== `tab-${name}`);
  });
  if (name === "audit") refreshAudit();
  if (name === "unmask") renderUnmask();
  if (name === "security") {
    refreshTokens();
    refreshProposed();
  }
}

function bindEvents() {
  // Setup form
  $("setup-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    showGateError("");
    const pass = $("setup-pass").value;
    const confirmPass = $("setup-pass-confirm").value;
    if (pass !== confirmPass) {
      showGateError("Passphrases do not match.");
      return;
    }
    const btn = $("setup-submit-btn");
    btn.disabled = true;
    btn.textContent = "Deriving key (600k PBKDF2)…";
    try {
      const { dek, recoveryKey, meta } = await createVaultHeader(pass, false);
      await api("/api/vault/setup", {
        method: "POST",
        body: JSON.stringify(meta),
      });
      state.dek = dek;
      state.meta = { initialized: true, ...meta };
      $("recovery-key-display").textContent = recoveryKey;
      $("recovery-modal").classList.remove("hidden");
      await enterApp();
    } catch (err) {
      showGateError(err.message);
    } finally {
      btn.disabled = false;
      btn.textContent = "Create Encrypted Vault";
    }
  });

  // Unlock form
  $("unlock-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    showGateError("");
    const btn = $("unlock-submit-btn");
    btn.disabled = true;
    btn.textContent = "Unlocking…";
    try {
      state.dek = await unlockVaultWithPassphrase(state.meta, $("unlock-pass").value);
      $("unlock-pass").value = "";
      await enterApp();
    } catch {
      showGateError("Incorrect passphrase. Try again or use your Recovery Key.");
    } finally {
      btn.disabled = false;
      btn.textContent = "Unlock Vault";
    }
  });

  $("fill-demo-pass-btn").addEventListener("click", () => {
    $("unlock-pass").value = DEMO_PASSPHRASE;
  });

  $("toggle-recovery-btn").addEventListener("click", () => {
    $("unlock-form").classList.add("hidden");
    $("recovery-form").classList.remove("hidden");
  });

  $("back-to-pass-btn").addEventListener("click", () => {
    $("recovery-form").classList.add("hidden");
    $("unlock-form").classList.remove("hidden");
  });

  $("recovery-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    showGateError("");
    try {
      state.dek = await unlockVaultWithRecovery(state.meta, $("recovery-input").value);
      $("recovery-input").value = "";
      await enterApp();
    } catch {
      showGateError("Invalid Recovery Key.");
    }
  });

  $("load-demo-btn").addEventListener("click", handleLoadDemo);

  $("copy-recovery-btn").addEventListener("click", async () => {
    await navigator.clipboard.writeText($("recovery-key-display").textContent);
    showToast("Recovery key copied");
  });
  $("close-recovery-btn").addEventListener("click", () => {
    $("recovery-modal").classList.add("hidden");
  });

  // Topbar actions
  $("toggle-blur-btn").addEventListener("click", () => {
    state.blurSecrets = !state.blurSecrets;
    $("toggle-blur-btn").textContent = state.blurSecrets
      ? "👁️ Reveal Secrets"
      : "👁️ Hide Secrets";
    renderAliasCards();
  });

  $("lock-btn").addEventListener("click", () => {
    state.dek = null;
    state.aliases = [];
    state.tempScrubMap = {};
    renderGate();
    showToast("Vault locked — keys cleared from memory");
  });

  $("panic-btn").addEventListener("click", async () => {
    if (!confirm("Immediately revoke ALL MCP access tokens?")) return;
    const res = await api("/api/tokens/panic-revoke", { method: "POST" });
    showToast(`Panic Revoke complete (${res.revoked_count} active token(s) revoked)`);
    await refreshTokens();
  });

  // Tabs
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  // Vault toolbar & modal
  $("vault-search").addEventListener("input", (e) => {
    state.search = e.target.value;
    renderAliasCards();
  });
  $("new-alias-btn").addEventListener("click", () => openAliasModal(null));
  $("close-alias-modal-btn").addEventListener("click", closeAliasModal);
  $("cancel-alias-btn").addEventListener("click", closeAliasModal);
  $("alias-form").addEventListener("submit", handleSaveAlias);

  for (const id of ["f-safe-note", "f-ratio", "f-full", "f-first", "f-phone", "f-email"]) {
    $(id).addEventListener("input", updateSafeNoteLint);
  }

  $("rc-compute-btn").addEventListener("click", () => {
    const label = normalizeTokenInput($("f-token").value || "VALUE")
      .replace(/^\[\[|\]\]$/g, "") + "_DELTA";
    const str = computeSafeRatio($("rc-base").value, $("rc-cand").value, label);
    if (!str) {
      showToast("Enter valid non-zero baseline and candidate numbers.", true);
      return;
    }
    $("f-ratio").value = str;
    updateSafeNoteLint();
    showToast("Safe ratio computed locally");
  });

  // Scrub
  $("scrub-sample-btn").addEventListener("click", () => {
    $("scrub-input").value = SAMPLE_RAW_EMAIL;
    runScrub();
  });
  $("run-scrub-btn").addEventListener("click", runScrub);
  $("scrub-input").addEventListener("input", runScrub);
  $("scrub-regex-toggle").addEventListener("change", runScrub);
  $("copy-scrub-btn").addEventListener("click", async () => {
    const text = $("scrub-output").value;
    if (!text) return;
    await navigator.clipboard.writeText(text);
    showToast("Scrubbed prompt copied!");
  });
  $("use-temp-unmask-btn").addEventListener("click", () => {
    const count = Object.keys(state.tempScrubMap).length;
    switchTab("unmask");
    showToast(`Keeping ${count} temporary session token(s) for unmasking.`);
  });

  // Unmask
  $("unmask-sample-btn").addEventListener("click", () => {
    $("unmask-input").value = SAMPLE_AI_DRAFT;
    renderUnmask();
  });
  $("unmask-input").addEventListener("input", renderUnmask);
  $("unmask-pack-guard").addEventListener("change", renderUnmask);
  $("copy-unmask-btn").addEventListener("click", async () => {
    renderUnmask();
    if (!state.lastUnmaskPlain) return;
    await navigator.clipboard.writeText(state.lastUnmaskPlain);
    showToast("Unmasked message copied!");
  });

  // Audit
  $("refresh-audit-btn").addEventListener("click", refreshAudit);
  $("clear-audit-btn").addEventListener("click", async () => {
    await api("/api/audit", { method: "DELETE" });
    await refreshAudit();
    showToast("Audit log cleared");
  });
  $("run-preview-btn").addEventListener("click", async () => {
    const tool = $("preview-tool").value;
    const arg = $("preview-arg").value.trim();
    const body = { tool };
    if (tool === "get_alias") body.token = arg || "[[LANDLORD]]";
    else if (tool === "search_context") body.query = arg || "lease";
    else if (tool === "list_aliases" && arg) body.pack = arg;
    try {
      await api("/api/audit/preview", { method: "POST", body: JSON.stringify(body) });
      await refreshAudit();
      showToast("Safe preview recorded");
    } catch (err) {
      showToast(err.message, true);
    }
  });

  // Security & MCP
  $("copy-mcp-config-btn").addEventListener("click", async () => {
    await navigator.clipboard.writeText($("mcp-config-pre").textContent);
    showToast("MCP config JSON copied!");
  });

  $("create-token-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const res = await api("/api/tokens", {
      method: "POST",
      body: JSON.stringify({
        label: $("token-label").value.trim(),
        allowed_packs: $("token-packs").value.trim() || "*",
      }),
    });
    $("token-label").value = "";
    state.issuedMcpToken = res.token;
    const banner = $("new-token-banner");
    banner.textContent = `Copy this token now (shown once): ${res.token}. It is filled into the MCP config above.`;
    banner.classList.remove("hidden");
    renderMcpConfig();
    await refreshTokens();
  });

  $("export-backup-btn").addEventListener("click", () => {
    window.location.href = "/api/backup/export";
  });

  $("import-backup-input").addEventListener("change", async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const json = JSON.parse(await file.text());
      await api("/api/backup/import", { method: "POST", body: JSON.stringify(json) });
      showToast("Encrypted backup imported. Please unlock with its passphrase.");
      state.dek = null;
      await loadVaultMeta();
    } catch (err) {
      showToast(`Import failed: ${err.message}`, true);
    } finally {
      e.target.value = "";
    }
  });

  $("rotate-pass-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const newPass = $("new-pass-input").value;
    try {
      const updated = await rewrapDekWithPassphrase(state.dek, newPass);
      await api("/api/vault/passphrase", {
        method: "PUT",
        body: JSON.stringify(updated),
      });
      state.meta = { ...state.meta, ...updated };
      $("new-pass-input").value = "";
      showToast("Passphrase rotated — DEK rewrapped without touching alias rows!");
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $("reset-vault-btn").addEventListener("click", async () => {
    if (!confirm("Permanently wipe BOTH vault.db and aliases.db locally?")) return;
    await api("/api/vault/reset", { method: "POST" });
    state.dek = null;
    state.aliases = [];
    await loadVaultMeta();
    showToast("Both local databases wiped");
  });
}

init();
