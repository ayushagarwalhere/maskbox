/**
 * Client-side privacy engines (zero data ever leaves the browser):
 * 1. Safe-Note PII Linter (regexes + checks against decrypted vault values)
 * 2. Paste & Scrub (Input Shield with persistent + temp session tokens)
 * 3. Tolerant Paste & Unmask (Output Shield + diff preview + cross-scope guard)
 * 4. Numeric Abstraction / Ratio Mode helper
 */

function digits(str) {
  return (str.match(/\d/g) || []).join("");
}

function luhnOk(raw) {
  const nums = digits(raw).split("").reverse().map(Number);
  const total = nums.reduce((sum, n, i) => sum + (i % 2 === 0 ? n : n * 2 > 9 ? n * 2 - 9 : n * 2), 0);
  return total % 10 === 0;
}

const ND = "(?<![\\w+])"; // not preceded by a word char or "+"
// Indian state/UT codes that start a vehicle registration (incl. older OR, UA, DN, DD).
const VEHICLE_STATES = "AN|AP|AR|AS|BR|CG|CH|DD|DL|DN|GA|GJ|HP|HR|JH|JK|KA|KL|LA|LD|MH|ML|MN|MP|MZ|NL|OD|OR|PB|PY|RJ|SK|TG|TN|TR|TS|UA|UK|UP|WB";
const SALARY_WORDS = "(?:salary|ctc|pay|paid|package|offer|stipend|income|rent|base|bonus|earn(?:s|ing)?)";

/**
 * Ordered PII rules, shared in spirit with mcp_server's PII_RULES (same order and
 * patterns for the overlapping kinds). Order matters: cards and Aadhaar run before
 * phones so a phone rule never takes half a card number; dates and amounts run
 * before the bare-number rules. classify(raw) may return null (keep scanning, leave
 * the text alone) or an override {id,label,severity,tempPrefix}.
 */
export const PII_RULES = [
  { id: "email", label: "Email address", severity: "high", tempPrefix: "TEMP_EMAIL", regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g },
  { id: "upi", label: "UPI handle", severity: "high", tempPrefix: "TEMP_UPI", regex: /\b[a-zA-Z0-9._-]{2,}@[a-zA-Z]{2,}\b/g },
  { id: "url", label: "URL / link", severity: "medium", tempPrefix: "TEMP_URL", regex: /\bhttps?:\/\/[^\s<>'"]+/gi },
  {
    id: "card", label: "Payment card number", severity: "high", tempPrefix: "TEMP_CARD",
    regex: new RegExp(ND + "\\d(?:[ -]?\\d){12,18}(?!\\w)", "g"),
    classify: (raw) => (luhnOk(raw) ? undefined : { id: "account", label: "Account / ID number", severity: "high", tempPrefix: "TEMP_ACCOUNT" }),
  },
  { id: "aadhaar", label: "Aadhaar-like ID", severity: "high", tempPrefix: "TEMP_ID", regex: new RegExp(ND + "[2-9]\\d{3}[ -]?\\d{4}[ -]?\\d{4}(?!\\w)", "g") },
  { id: "ssn", label: "SSN-like ID", severity: "high", tempPrefix: "TEMP_ID", regex: /\b\d{3}-\d{2}-\d{4}\b/g },
  { id: "gstin", label: "GSTIN tax number", severity: "high", tempPrefix: "TEMP_ID", regex: /\b\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b/g },
  { id: "pan", label: "PAN-like ID", severity: "high", tempPrefix: "TEMP_ID", regex: /\b[A-Z]{5}\d{4}[A-Z]\b/g },
  { id: "ifsc", label: "IFSC bank code", severity: "medium", tempPrefix: "TEMP_BANK", regex: /\b[A-Z]{4}0[A-Z0-9]{6}\b/g },
  { id: "iban", label: "IBAN account", severity: "high", tempPrefix: "TEMP_ACCOUNT", regex: /\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/g },
  {
    // KA01AB1234, KA 01 AB 1234, DL3CAB1234, KA05M1234, and BH-series 22BH1234AA.
    // The state code must be real and the full plate present, so "KA01" alone or a PAN never matches.
    id: "vehicle", label: "Vehicle registration number", severity: "high", tempPrefix: "TEMP_VEHICLE",
    regex: new RegExp(`\\b(?:(?:${VEHICLE_STATES})[ -]?\\d{1,2}[ -]?[A-Z](?:[ -]?[A-Z]){0,2}[ -]?\\d{4}|\\d{2}[ -]?BH[ -]?\\d{4}[ -]?[A-Z]{1,2})\\b`, "g"),
  },
  { id: "passport", label: "Passport-like number", severity: "high", tempPrefix: "TEMP_ID", regex: /\b[A-Z][1-9]\d{6}\b/g },
  {
    id: "date", label: "Exact date (e.g. date of birth)", severity: "medium", tempPrefix: "TEMP_DATE",
    regex: /\b(?:(?:0?[1-9]|[12]\d|3[01])[/.-](?:0?[1-9]|1[0-2])[/.-](?:19|20)\d{2}|(?:19|20)\d{2}-(?:0?[1-9]|1[0-2])-(?:0?[1-9]|[12]\d|3[01]))\b/g,
  },
  { id: "phone", label: "Phone number", severity: "high", tempPrefix: "TEMP_PHONE", regex: new RegExp(ND + "(?:\\+91[ .-]?|0)?[6-9]\\d{4}[ .-]?\\d{5}(?!\\w)", "g") },
  {
    id: "phone", label: "Phone number", severity: "high", tempPrefix: "TEMP_PHONE",
    regex: /(?<!\w)\+\d{1,3}(?:[ .-]?\(?\d{1,5}\)?){1,5}(?!\w)/g,
    classify: (raw) => (digits(raw).length >= 8 && digits(raw).length <= 15 ? undefined : null),
  },
  { id: "phone", label: "Phone number", severity: "high", tempPrefix: "TEMP_PHONE", regex: new RegExp(ND + "\\(?\\d{3}\\)?[ .-]\\d{3}[ .-]\\d{4}(?!\\w)", "g") },
  {
    id: "currency", label: "Exact currency amount", severity: "medium", tempPrefix: "TEMP_AMOUNT",
    regex: /(?:[$€£₹]|\b(?:USD|INR|EUR|GBP|Rs)\.?)\s?\d[\d,]*(?:\.\d{1,2})?(?:\s?(?:k|K|L|Cr|lakhs?|crores?|m|M|LPA)\b)?/g,
  },
  { id: "currency", label: "Exact pay figure", severity: "medium", tempPrefix: "TEMP_AMOUNT", regex: /\b\d+(?:\.\d+)?\s?(?:LPA|lpa|lakhs? per annum|lakhs?|crores?|Cr)\b/g },
  { id: "currency", label: "Exact pay figure", severity: "medium", tempPrefix: "TEMP_AMOUNT", regex: /\b\d{2,3}(?:\.\d)?[kK]\b/g },
  {
    // A bare number right after a pay word: "salary 120000", "CTC of 18,00,000"
    id: "currency", label: "Exact pay figure", severity: "medium", tempPrefix: "TEMP_AMOUNT",
    regex: new RegExp(`(?<=\\b${SALARY_WORDS}\\b[^\\d\\n]{0,20})\\d[\\d,]{3,}(?:\\.\\d+)?`, "gi"),
  },
  { id: "pin", label: "PIN / postal code", severity: "medium", tempPrefix: "TEMP_PIN", regex: /\b[1-9]\d{2}\s?\d{3}\b(?![\d,])/g },
  { id: "account", label: "Account / ID number", severity: "high", tempPrefix: "TEMP_ACCOUNT", regex: new RegExp(ND + "\\d{9,18}(?!\\w)", "g") },
];

/**
 * Run every rule in order, masking each match so later rules can't re-match it.
 * Returns the masked text (with \u0000 sentinels), the ordered matches and a resolver.
 */
export function detectPii(text) {
  const matches = [];
  let out = text || "";
  for (const rule of PII_RULES) {
    out = out.replace(rule.regex, (m) => {
      if (m.includes("\u0000")) return m;
      const over = rule.classify ? rule.classify(m) : undefined;
      if (over === null) return m;
      const kind = over || rule;
      const idx = matches.length;
      matches.push({ value: m, id: kind.id, label: kind.label, severity: kind.severity, tempPrefix: kind.tempPrefix });
      return `\u0000PII${idx}\u0000`;
    });
  }
  return { masked: out, matches };
}

function escapeRegex(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}


/**
 * Check a safe_note (and ratio_label) for common PII patterns and any leaked
 * decrypted real values from the user's vault.
 */
export function lintSafeNote(text, vaultEntries = [], currentSecret = null) {
  const findings = [];
  const source = text || "";
  if (!source.trim()) return findings;

  // 1. Common PII patterns (same ordered rules the scrubber uses)
  for (const m of detectPii(source).matches) {
    findings.push({
      severity: m.severity,
      type: m.label,
      match: m.value,
      message: `Possible ${m.label.toLowerCase()} detected: "${m.value}"`,
    });
  }

  // 2. Check against decrypted real values & variants across the whole vault
  const lowerNote = source.toLowerCase();
  const candidates = [];

  for (const entry of vaultEntries) {
    if (!entry.secret) continue;
    const { full, first, phone, email, extra } = entry.secret;
    for (const [field, val] of [
      ["full value", full],
      ["first name", first],
      ["phone", phone],
      ["email", email],
      ["private note", extra],
    ]) {
      if (val && val.trim().length >= 3 && field !== "private note") {
        candidates.push({ token: entry.token, field, value: val.trim() });
      }
    }
  }

  if (currentSecret) {
    for (const [field, val] of [
      ["full value", currentSecret.full],
      ["first name", currentSecret.first],
      ["phone", currentSecret.phone],
      ["email", currentSecret.email],
    ]) {
      if (val && val.trim().length >= 3) {
        candidates.push({ token: "this alias", field, value: val.trim() });
      }
    }
  }

  const seen = new Set();
  for (const cand of candidates) {
    const key = `${cand.token}|${cand.value.toLowerCase()}`;
    if (seen.has(key)) continue;
    const needle = cand.value.toLowerCase();
    // Require word-boundary match for short tokens (<5 chars) to cut false positives
    const matched =
      needle.length < 5
        ? new RegExp(`\\b${escapeRegex(needle)}\\b`, "i").test(source)
        : lowerNote.includes(needle);
    if (matched) {
      seen.add(key);
      findings.push({
        severity: "critical",
        type: "Vault Leak",
        match: cand.value,
        message: `Contains secret ${cand.field} from ${cand.token}! Remove it before saving.`,
      });
    }
  }

  return findings;
}

/**
 * Paste & Scrub: replace known vault secrets (longest match first) and common
 * PII patterns with persistent or ephemeral [[TEMP_*]] tokens.
 */
export function scrubText(rawText, vaultEntries = [], includeRegexPii = true) {
  let text = rawText || "";
  const replacements = [];
  const tempMap = {};
  const tempCounters = {};

  const pairs = [];
  for (const entry of vaultEntries) {
    if (!entry.secret) continue;
    const bare = entry.token.replace(/^\[\[|\]\]$/g, "");
    const { full, first, phone, email } = entry.secret;
    if (full && full.trim().length >= 2) {
      pairs.push({ value: full.trim(), token: entry.token, source: "vault" });
    }
    if (first && first.trim().length >= 2 && first.trim().toLowerCase() !== (full || "").trim().toLowerCase()) {
      pairs.push({ value: first.trim(), token: `[[${bare}:first]]`, source: "vault" });
    }
    if (phone && phone.trim().length >= 5) {
      pairs.push({ value: phone.trim(), token: `[[${bare}:phone]]`, source: "vault" });
    }
    if (email && email.trim().length >= 5) {
      pairs.push({ value: email.trim(), token: `[[${bare}:email]]`, source: "vault" });
    }
  }

  // Longest value first so "Rajesh Verma" replaces before "Rajesh"
  pairs.sort((a, b) => b.value.length - a.value.length);

  // Use unique placeholder sentinels during pass so replaced tokens don't get re-matched
  const sentinelValues = [];

  for (const pair of pairs) {
    const useBoundary = /^[A-Za-z0-9 ]+$/.test(pair.value);
    const pattern = useBoundary
      ? new RegExp(`\\b${escapeRegex(pair.value)}\\b`, "gi")
      : new RegExp(escapeRegex(pair.value), "gi");
    text = text.replace(pattern, (matched) => {
      const idx = sentinelValues.length;
      sentinelValues.push(pair.token);
      replacements.push({ original: matched, token: pair.token, source: "vault" });
      return `\u0000MBX${idx}\u0000`;
    });
  }

  if (includeRegexPii) {
    const valueToTempToken = new Map();
    const { masked, matches } = detectPii(text);
    text = masked.replace(/\u0000PII(\d+)\u0000/g, (_m, i) => {
      const hit = matches[Number(i)];
      const norm = hit.value.trim();
      let tok = valueToTempToken.get(norm);
      if (!tok) {
        tempCounters[hit.tempPrefix] = (tempCounters[hit.tempPrefix] || 0) + 1;
        tok = `[[${hit.tempPrefix}_${tempCounters[hit.tempPrefix]}]]`;
        valueToTempToken.set(norm, tok);
        tempMap[tok] = norm;
      }
      const idx = sentinelValues.length;
      sentinelValues.push(tok);
      replacements.push({ original: norm, token: tok, source: hit.label });
      return `\u0000MBX${idx}\u0000`;
    });
  }

  text = text.replace(/\u0000MBX(\d+)\u0000/g, (_m, i) => sentinelValues[Number(i)]);

  return {
    scrubbedText: text,
    replacements,
    tempMap,
  };
}

/**
 * Normalize smart/fullwidth brackets and quotes around potential alias tokens,
 * then unmask tolerantly with diff segments and safety warnings.
 */
export function unmaskText(draftText, vaultEntries = [], tempMap = {}, targetPack = "all") {
  // Normalize common smart brackets / zero-width chars
  const normalized = (draftText || "")
    .replace(/[\u200B-\u200D\uFEFF]/g, "")
    .replace(/［/g, "[")
    .replace(/］/g, "]")
    .replace(/[\u2018\u2019]/g, "'");

  // Build lookup map keyed by bare UPPER token
  const lookup = new Map();
  for (const entry of vaultEntries) {
    const bare = entry.token.replace(/^\[\[|\]\]$/g, "").toUpperCase();
    lookup.set(bare, entry);
  }
  const tempLookup = new Map();
  for (const [tok, val] of Object.entries(tempMap || {})) {
    const bare = tok.replace(/^\[\[|\]\]$/g, "").toUpperCase();
    tempLookup.set(bare, val);
  }

  // Matches [[ TOKEN ]] or [[ TOKEN : variant ]] with flexible spaces
  const tokenRegex = /\[\[\s*([A-Za-z0-9_-]+)(?:\s*:\s*([A-Za-z0-9_-]+))?\s*\]\]/g;

  const segments = [];
  const replaced = [];
  const unmatched = [];
  const scopeWarnings = [];
  let plainOut = "";
  let lastIdx = 0;

  let m;
  while ((m = tokenRegex.exec(normalized)) !== null) {
    if (m.index > lastIdx) {
      const chunk = normalized.slice(lastIdx, m.index);
      segments.push({ kind: "text", text: chunk });
      plainOut += chunk;
    }

    const rawMatch = m[0];
    const bare = m[1].toUpperCase();
    const variant = (m[2] || "full").toLowerCase();

    if (tempLookup.has(bare)) {
      const real = tempLookup.get(bare);
      segments.push({ kind: "replaced", text: real, token: `[[${bare}]]`, temp: true });
      replaced.push({ token: rawMatch, value: real, pack: "session" });
      plainOut += real;
    } else if (lookup.has(bare)) {
      const entry = lookup.get(bare);
      const s = entry.secret || {};
      let real = s.full || "";
      if (variant === "first") real = s.first || (s.full || "").split(/\s+/)[0] || "";
      else if (variant === "phone") real = s.phone || "";
      else if (variant === "email") real = s.email || "";
      else if (variant === "full") real = s.full || "";

      if (!real) {
        segments.push({ kind: "unmatched", text: rawMatch, reason: `Missing '${variant}' value` });
        unmatched.push({ token: rawMatch, reason: `Variant '${variant}' is empty on ${entry.token}` });
        plainOut += rawMatch;
      } else {
        const crossScope =
          targetPack &&
          targetPack !== "all" &&
          entry.pack.toLowerCase() !== targetPack.toLowerCase();
        if (crossScope) {
          scopeWarnings.push({
            token: entry.token,
            tokenPack: entry.pack,
            targetPack,
          });
        }
        segments.push({
          kind: crossScope ? "scope-warn" : "replaced",
          text: real,
          token: rawMatch,
          pack: entry.pack,
        });
        replaced.push({ token: rawMatch, value: real, pack: entry.pack });
        plainOut += real;
      }
    } else {
      segments.push({ kind: "unmatched", text: rawMatch, reason: "Unknown token" });
      unmatched.push({ token: rawMatch, reason: "No matching alias in unlocked vault" });
      plainOut += rawMatch;
    }

    lastIdx = m.index + rawMatch.length;
  }

  if (lastIdx < normalized.length) {
    const tail = normalized.slice(lastIdx);
    segments.push({ kind: "text", text: tail });
    plainOut += tail;
  }

  return {
    plainText: plainOut,
    segments,
    replaced,
    unmatched,
    scopeWarnings,
  };
}

/**
 * Numeric Abstraction / Ratio Mode:
 * Converts two exact numbers (e.g. current salary vs offer B) into a safe
 * relative percentage string so exact values never leave the browser.
 */
export function computeSafeRatio(baseline, candidate, label = "DELTA") {
  const base = Number(baseline);
  const cand = Number(candidate);
  if (!Number.isFinite(base) || !Number.isFinite(cand) || base === 0) {
    return "";
  }
  const pct = ((cand - base) / Math.abs(base)) * 100;
  const sign = pct >= 0 ? "+" : "";
  const rounded = Math.abs(pct) < 10 ? pct.toFixed(1) : Math.round(pct).toString();
  const cleanLabel = (label || "DELTA").trim().toUpperCase();
  return `${cleanLabel}: ${sign}${rounded}% vs baseline`;
}
