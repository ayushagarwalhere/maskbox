// Pattern harness for web/privacy.js. Run: node tests/privacy_patterns.mjs
// Exits non-zero on the first failing case.
import { pathToFileURL } from "node:url";
import path from "node:path";
import assert from "node:assert/strict";

const here = path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1"));
const { detectPii, scrubText, lintSafeNote } = await import(pathToFileURL(path.join(here, "..", "web", "privacy.js")));

// [text, expected rule id, the exact value that must be caught whole]
const MUST_CATCH = [
  ["call +91 98765 43210 today", "phone", "+91 98765 43210"],
  ["ring 98765-43210", "phone", "98765-43210"],
  ["ring 98765.43210", "phone", "98765.43210"],
  ["london +44 20 7946 0958 office", "phone", "+44 20 7946 0958"],
  ["blr landline +91 80 2345 6789", "phone", "+91 80 2345 6789"],
  ["us (415) 555-0194 desk", "phone", "(415) 555-0194"],
  ["card 4111 1111 1111 1111 exp", "card", "4111 1111 1111 1111"],
  ["card 4111-1111-1111-1111", "card", "4111-1111-1111-1111"],
  ["aadhaar 2345 6789 0123", "aadhaar", "2345 6789 0123"],
  ["IFSC HDFC0001234 branch", "ifsc", "HDFC0001234"],
  ["GSTIN 27ABCDE1234F1Z5 invoice", "gstin", "27ABCDE1234F1Z5"],
  ["PAN ABCDE1234F", "pan", "ABCDE1234F"],
  ["passport J8369854 valid", "passport", "J8369854"],
  ["DOB 12/05/1990", "date", "12/05/1990"],
  ["born 1990-05-12", "date", "1990-05-12"],
  ["Bengaluru 560001", "pin", "560001"],
  ["pay me at ravi@axisbank", "upi", "ravi@axisbank"],
  ["pay me at ravi.k@icici", "upi", "ravi.k@icici"],
  ["mail a.b@example.com", "email", "a.b@example.com"],
  ["rent Rs. 1,20,000 per month", "currency", "Rs. 1,20,000"],
  ["offer Rs 85000", "currency", "Rs 85000"],
  ["new offer is 18.5 LPA", "currency", "18.5 LPA"],
  ["they said 85k fixed", "currency", "85k"],
  ["my salary is 120000 now", "currency", "120000"],
  ["rent hike ₹4,800/month", "currency", "₹4,800"],
  ["acct 123456789012", "account", "123456789012"],
  ["ssn 123-45-6789", "ssn", "123-45-6789"],
  ["car KA01AB1234 parked", "vehicle", "KA01AB1234"],
  ["car KA 01 AB 1234 parked", "vehicle", "KA 01 AB 1234"],
  ["car KA-01-AB-1234 parked", "vehicle", "KA-01-AB-1234"],
  ["bike MH12DE1433 outside", "vehicle", "MH12DE1433"],
  ["cab DL3CAB1234 waiting", "vehicle", "DL3CAB1234"],
  ["cab DL 3C AB 1234 waiting", "vehicle", "DL 3C AB 1234"],
  ["old scooter KA05M1234", "vehicle", "KA05M1234"],
  ["new car 22BH1234AA", "vehicle", "22BH1234AA"],
  ["new car 22 BH 1234 AA", "vehicle", "22 BH 1234 AA"],
];

for (const [text, id, value] of MUST_CATCH) {
  const hits = detectPii(text).matches;
  const hit = hits.find((h) => h.value === value);
  assert.ok(hit, `missed ${id} "${value}" in "${text}" (got ${JSON.stringify(hits)})`);
  assert.equal(hit.id, id, `"${value}" labelled ${hit.id}, expected ${id}`);
  const out = scrubText(text, [], true).scrubbedText;
  for (const chunk of value.split(/[\s.,/-]+/).filter((c) => /\d{3,}/.test(c))) {
    assert.ok(!out.includes(chunk), `scrub leaked "${chunk}" from "${value}": ${out}`);
  }
}

// Things that must stay untouched
for (const text of ["lease renewal in March 2025", "meeting at 10:30", "flat 4B", "rent went up 12%"]) {
  assert.deepEqual(detectPii(text).matches, [], `false positive in "${text}"`);
}

// Vehicle plates need a real state code and the whole plate; PAN and IFSC keep their own kinds
assert.deepEqual(detectPii("PAN ABCDE1234F").matches.map((m) => m.id), ["pan"]);
assert.deepEqual(detectPii("IFSC HDFC0001234").matches.map((m) => m.id), ["ifsc"]);
for (const text of ["KA01 is a code", "XY01AB1234 is not a plate", "the KA01AB form"]) {
  assert.ok(!detectPii(text).matches.some((m) => m.id === "vehicle"), `vehicle false positive in "${text}"`);
}
assert.match(scrubText("my car KA01AB1234", [], true).scrubbedText, /\[\[TEMP_VEHICLE_1\]\]/);
// The dashboard's exposure findings use the same linter, so a plate in a safe note is flagged
assert.deepEqual(lintSafeNote("parks KA01AB1234 outside", []).map((f) => f.type), ["Vehicle registration number"]);

// Card that fails Luhn is still scrubbed, as an account number
assert.equal(detectPii("no 4111 1111 1111 1112").matches[0].id, "account");

// Linter reports each value once, with its proper label
const lint = lintSafeNote("card 4111 1111 1111 1111 and r@example.com", []);
assert.deepEqual(lint.map((f) => f.type), ["Email address", "Payment card number"]);

console.log(`privacy patterns ok: ${MUST_CATCH.length} cases`);
