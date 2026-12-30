/**
 * Client-side privacy engines (zero data ever leaves the browser):
 * 1. Safe-Note PII Linter (regexes + checks against decrypted vault values)
 * 2. Paste & Scrub (Input Shield with persistent + temp session tokens)
 * 3. Tolerant Paste & Unmask (Output Shield + diff preview + cross-scope guard)
 * 4. Numeric Abstraction / Ratio Mode helper
 */

const PII_PATTERNS = [
  {
    id: "email",
    label: "Email address",
    severity: "high",
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    tempPrefix: "TEMP_EMAIL",
  },
  {
    id: "phone",
    label: "Phone number",
    severity: "high",
    regex: /(?:\+?\d{1,3}[\s.-]?)?(?:\(?\d{3,5}\)?[\s.-]?)\d{3,5}[\s.-]?\d{3,5}\b/g,
    tempPrefix: "TEMP_PHONE",
    minDigits: 9,
  },
  {
    id: "url",
    label: "URL / link",
    severity: "medium",
    regex: /\bhttps?:\/\/[^\s<>'"]+/gi,
    tempPrefix: "TEMP_URL",
  },
  {
    id: "ssn",
    label: "SSN-like ID",
    severity: "high",
    regex: /\b\d{3}-\d{2}-\d{4}\b/g,
    tempPrefix: "TEMP_ID",
  },
  {
    id: "pan",
    label: "PAN-like ID",
    severity: "high",
    regex: /\b[A-Z]{5}\d{4}[A-Z]\b/g,
    tempPrefix: "TEMP_ID",
  },
  {
    id: "upi",
    label: "UPI handle",
    severity: "high",
    regex: /\b[a-zA-Z0-9._-]{2,}@(?:upi|okaxis|okicici|oksbi|okhdfcbank|ybl|ibl|axl|paytm)\b/gi,
    tempPrefix: "TEMP_UPI",
  },
  {
    id: "iban",
    label: "IBAN account",
    severity: "high",
    regex: /\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/g,
    tempPrefix: "TEMP_ACCOUNT",
  },
  {
    id: "currency",
    label: "Exact currency amount",
    severity: "medium",
    regex: /(?:[$€£₹]|USD|INR|EUR|GBP)\s?\d[\d,]*(?:\.\d{1,2})?(?:\s?(?:k|K|L|Cr|lakhs?|crores?|m|M))?\b/g,
    tempPrefix: "TEMP_AMOUNT",
  },
];

function escapeRegex(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function digitCount(str) {
  return (str.match(/\d/g) || []).length;
}

/**
 * Check a safe_note (and ratio_label) for common PII patterns and any leaked
 * decrypted real values from the user's vault.
 */
export function lintSafeNote(text, vaultEntries = [], currentSecret = null) {
  const findings = [];
  const source = text || "";
  if (!source.trim()) return findings;

  // 1. Check common PII regexes
  for (const rule of PII_PATTERNS) {
    const matches = source.match(rule.regex) || [];
    for (const m of matches) {
      if (rule.minDigits && digitCount(m) < rule.minDigits) continue;
      findings.push({
        severity: rule.severity,
        type: rule.label,
        match: m,
        message: `Possible ${rule.label.toLowerCase()} detected: "${m}"`,
      });
    }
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
    for (const rule of PII_PATTERNS) {
      text = text.replace(rule.regex, (matched) => {
        if (rule.minDigits && digitCount(matched) < rule.minDigits) return matched;
        const norm = matched.trim();
        let tok = valueToTempToken.get(norm);
        if (!tok) {
          tempCounters[rule.tempPrefix] = (tempCounters[rule.tempPrefix] || 0) + 1;
          tok = `[[${rule.tempPrefix}_${tempCounters[rule.tempPrefix]}]]`;
          valueToTempToken.set(norm, tok);
          tempMap[tok] = norm;
        }
        const idx = sentinelValues.length;
        sentinelValues.push(tok);
        replacements.push({ original: norm, token: tok, source: rule.label });
        return `\u0000MBX${idx}\u0000`;
      });
    }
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
