/**
 * Privacy exposure assessment. Runs only in the browser on already-decrypted data.
 *
 * It looks at what the AI side can read (safe notes, ratio labels, tags, token
 * scopes, audit log) and explains, in plain language, what could still point at a
 * real person. Scores are heuristics, not guarantees; the UI says so.
 */

import { lintSafeNote } from "/static/privacy.js";

const WEIGHT = { critical: 40, high: 15, medium: 7, low: 3, info: 0 };
const SENSITIVE_PACKS = new Set(["health", "family"]);

const QUASI_RULES = [
  {
    id: "address",
    label: "address or locality detail",
    regex: /\b(street|st\.|road|rd\.|lane|avenue|ave\.|apt|apartment|flat\s*\d|floor|block|sector|nagar|colony|layout|pin\s*code|zip)\b|\b\d{6}\b|\b\d{5}(?:-\d{4})?\b/i,
  },
  {
    id: "date",
    label: "exact date",
    regex: /\b\d{1,2}[/-]\d{1,2}[/-]\d{2,4}\b|\b(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)[a-z]*\.?\s+\d{1,2}(?:st|nd|rd|th)?\b|\b\d{1,2}(?:st|nd|rd|th)?\s+(?:of\s+)?(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)[a-z]*\b|\bborn\s+(?:in\s+)?\d{4}\b/i,
  },
  {
    id: "age",
    label: "exact age",
    regex: /\b\d{1,3}[- ]?(?:years?|yrs?)[- ]?old\b|\baged?\s+\d{1,3}\b/i,
  },
  {
    id: "title",
    label: "rare job title",
    regex: /\b(ceo|cto|cfo|coo|founder|co-founder|vp|vice president|director|head of|chief|principal|partner|professor|judge|mayor|minister)\b/i,
  },
  {
    id: "health",
    label: "health detail",
    regex: /\b(diagnos\w*|therapy|therapist|pregnan\w*|hiv|cancer|diabetes|depress\w*|anxiety|medication|prescription|surgery|ivf|psychiatr\w*|rehab)\b/i,
  },
  {
    id: "proper",
    label: "name-like words",
    // Two or more Capitalised words in a row, not at the start of the note
    regex: /(?<=[a-z,;:]\s)(?:[A-Z][a-z]+\s){1,3}[A-Z][a-z]+\b/,
  },
];

function aliasText(a) {
  return [a.safe_note || "", a.ratio_label || "", (a.tags || []).join(" ")].join("\n");
}

/**
 * Inspect a single alias's AI-visible fields. Returns finding objects.
 */
export function inspectAlias(alias, vault = []) {
  const findings = [];
  const text = aliasText(alias);
  const others = vault.filter((v) => v.token !== alias.token);

  for (const f of lintSafeNote(text, others, alias.secret || null)) {
    findings.push({
      severity: f.severity === "critical" ? "critical" : f.severity === "high" ? "high" : "medium",
      token: alias.token,
      title: f.severity === "critical" ? "A real value is in the AI-visible note" : `${f.type} in the AI-visible note`,
      detail:
        f.severity === "critical"
          ? `${f.message} The AI reads this note on every lookup.`
          : `"${f.match}" is readable by any connected AI. Swap it for a range, a ratio or a vaguer word.`,
      fix: "edit",
    });
  }

  const hits = QUASI_RULES.filter((r) => r.regex.test(text));
  const notHealthPack = alias.pack !== "health";
  const combined = hits.length >= 3;
  for (const r of hits) {
    if (r.id === "health" && !notHealthPack) continue;
    // When several combine, one "fingerprint" finding says it better than a list of small ones
    if (combined && r.id !== "health") continue;
    findings.push({
      severity: r.id === "address" || (r.id === "health" && notHealthPack) ? "medium" : "low",
      token: alias.token,
      title: r.id === "health" ? "Health detail outside the health pack" : `Note includes ${r.label}`,
      detail:
        r.id === "health"
          ? "Health details are kept tighter when they sit in the health pack, so a work-scoped token can't read them."
          : `On its own this is usually fine. Combined with other details it can narrow down who this is.`,
      fix: "edit",
    });
  }
  if (combined) {
    findings.push({
      severity: "high",
      token: alias.token,
      title: "These details together could single someone out",
      detail: `This note mixes ${hits.map((h) => h.label).join(", ")}. Each is harmless alone; together they work like a fingerprint even without a name.`,
      fix: "edit",
    });
  }
  if ((alias.safe_note || "").length > 240) {
    findings.push({
      severity: "low",
      token: alias.token,
      title: "Long safe note",
      detail: "Long notes tend to collect identifying detail over time. Keep only what helps the AI write well: tone, role, timing.",
      fix: "edit",
    });
  }
  if (alias.expires_at) {
    const ms = new Date(alias.expires_at).getTime() - Date.now();
    if (ms <= 0) {
      findings.push({
        severity: "low",
        token: alias.token,
        title: "Burner context has expired",
        detail: "The MCP server already hides it. It will be purged on the next sweep.",
        fix: "none",
      });
    } else if (ms < 24 * 3600 * 1000) {
      findings.push({
        severity: "info",
        token: alias.token,
        title: "Burner context expires within a day",
        detail: "After that the AI stops seeing it and it is deleted from both databases.",
        fix: "edit",
      });
    }
  }
  return findings;
}

/**
 * Collect every finding across the vault, MCP tokens and audit log.
 * auditHits: tokens seen in MCP payloads that contained a real value (should be empty).
 */
export function assessExposure({ aliases = [], tokens = [], audit = [] } = {}) {
  const findings = [];
  for (const a of aliases) findings.push(...inspectAlias(a, aliases));

  const active = tokens.filter((t) => !t.revoked);
  const packs = new Set(aliases.map((a) => a.pack));
  const sensitive = [...packs].filter((p) => SENSITIVE_PACKS.has(p));
  const wildcard = active.filter((t) => (t.allowed_packs || "*").split(",").map((s) => s.trim()).includes("*"));
  if (wildcard.length && sensitive.length) {
    findings.push({
      severity: "medium",
      token: null,
      title: `${wildcard.length} connected app${wildcard.length === 1 ? " can" : "s can"} read every pack`,
      detail: `A token with scope "*" also returns your ${sensitive.join(" and ")} aliases. Issue a token per pack so a work chat never sees them.`,
      fix: "security",
    });
  }
  if (active.length > 3) {
    findings.push({
      severity: "low",
      token: null,
      title: `${active.length} MCP tokens are active`,
      detail: "Revoke tokens for devices or apps you no longer use.",
      fix: "security",
    });
  }

  const leaks = findRealValuesInAudit(audit, aliases);
  for (const leak of leaks) {
    findings.push({
      severity: "critical",
      token: leak.token,
      title: "An AI response contained a real value",
      detail: `The ${leak.field} of ${leak.token} appeared in a "${leak.tool}" response. That value lives in an AI-visible field; edit the alias to remove it.`,
      fix: "edit",
    });
  }

  const score = Math.min(100, findings.reduce((s, f) => s + (WEIGHT[f.severity] || 0), 0));
  const level = score === 0 ? "minimal" : score <= 15 ? "low" : score <= 40 ? "moderate" : "high";
  const order = ["critical", "high", "medium", "low", "info"];
  findings.sort((a, b) => order.indexOf(a.severity) - order.indexOf(b.severity));
  return { score, level, findings };
}

/**
 * Check audit payloads against decrypted vault values. Lets the user confirm with
 * their own eyes that the MCP side never returned a real value.
 */
export function findRealValuesInAudit(entries = [], aliases = []) {
  const needles = [];
  for (const a of aliases) {
    const s = a.secret || {};
    for (const [field, v] of [["full value", s.full], ["first name", s.first], ["phone", s.phone], ["email", s.email], ["private note", s.extra]]) {
      if (v && v.trim().length >= 4) needles.push({ token: a.token, field, value: v.trim().toLowerCase() });
    }
  }
  const out = [];
  const seen = new Set();
  for (const e of entries) {
    const hay = JSON.stringify(e.payload || {}).toLowerCase();
    for (const n of needles) {
      const key = `${n.token}|${n.field}`;
      if (!seen.has(key) && hay.includes(n.value)) {
        seen.add(key);
        out.push({ ...n, tool: e.tool });
      }
    }
  }
  return out;
}

/** Tokens (handles) returned to the AI in an audit entry payload. */
export function tokensInPayload(payload) {
  const found = new Set();
  JSON.stringify(payload || {}).replace(/\[\[[A-Z0-9_-]+\]\]/g, (m) => found.add(m));
  return [...found];
}

/** Rough passphrase strength: bits estimate from length and character classes. */
export function passphraseStrength(p = "") {
  if (!p) return { bits: 0, label: "", pct: 0 };
  let pool = 0;
  if (/[a-z]/.test(p)) pool += 26;
  if (/[A-Z]/.test(p)) pool += 26;
  if (/\d/.test(p)) pool += 10;
  if (/[^A-Za-z0-9]/.test(p)) pool += 20;
  let bits = Math.round(p.length * Math.log2(Math.max(pool, 2)));
  // Repeated characters or a single repeated word add little
  if (/^(.)\1+$/.test(p)) bits = Math.min(bits, 10);
  const label = bits < 40 ? "Weak" : bits < 60 ? "Fair" : bits < 80 ? "Good" : "Strong";
  return { bits, label, pct: Math.min(100, Math.round((bits / 90) * 100)) };
}
