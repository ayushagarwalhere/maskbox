/**
 * Built-in Decoy / Demo Vault for safe screenshots, testing, and 1-click onboarding.
 * Contains strictly fictional data.
 */

export const DEMO_PASSPHRASE = "demo-maskbox-vault";

export const DEMO_ALIASES = [
  {
    token: "[[LANDLORD]]",
    pack: "housing",
    style: "formal",
    pronouns: "he/him",
    safe_note: "Prefers short, polite messages; lease renewal comes up in March.",
    ratio_label: "PROPOSED_HIKE: +12% vs current rent",
    variants: ["first", "full", "phone"],
    tags: ["lease", "rent"],
    ttl_hours: null,
    secret: {
      full: "Rajesh Verma",
      first: "Rajesh",
      phone: "+91 98200 11223",
      email: "r.verma.estate@example.com",
      extra: "Flat 4B, Green Park Residency",
    },
  },
  {
    token: "[[MANAGER]]",
    pack: "work",
    style: "concise",
    pronouns: "she/her",
    safe_note: "Direct, bullet-point communicator; values early risk flags before Friday sync.",
    ratio_label: "",
    variants: ["first", "full", "email"],
    tags: ["eng", "1on1"],
    ttl_hours: null,
    secret: {
      full: "Elena Brooks",
      first: "Elena",
      phone: "",
      email: "elena.brooks@acme-corp.example",
      extra: "VP Engineering, North Star team",
    },
  },
  {
    token: "[[OFFER_B]]",
    pack: "job-hunt",
    style: "warm",
    pronouns: "they/them",
    safe_note: "Startup recruiter; flexible on remote days, deadline next Friday.",
    ratio_label: "OFFER_B_DELTA: +18% fixed, -5% variable vs current",
    variants: ["first", "full", "email"],
    tags: ["negotiation", "offer"],
    ttl_hours: 24 * 7, // 7-day burner context
    secret: {
      full: "Northbeam Labs (Samira Patel)",
      first: "Samira",
      phone: "",
      email: "samira@northbeam.example",
      extra: "Base: $165,000 + 0.15% equity over 4 years",
    },
  },
  {
    token: "[[CLINIC]]",
    pack: "health",
    style: "formal",
    pronouns: "",
    safe_note: "Dental checkup follow-up; morning slots preferred.",
    ratio_label: "",
    variants: ["full", "phone"],
    tags: ["appointment"],
    ttl_hours: 24 * 30,
    secret: {
      full: "Harbor Dental Care",
      first: "Harbor",
      phone: "+1 415-555-0194",
      email: "desk@harbordental.example",
      extra: "Policy #HD-44902",
    },
  },
  {
    // Deliberately too specific: shows the quasi-identifier warning on the Privacy page
    token: "[[NEIGHBOUR]]",
    pack: "housing",
    style: "casual",
    pronouns: "he/him",
    safe_note: "Retired 67-year-old school principal on Linden Road; waters our plants when we travel.",
    ratio_label: "",
    variants: ["first", "full"],
    tags: ["home"],
    ttl_hours: null,
    secret: {
      full: "Gopal Iyer",
      first: "Gopal",
      phone: "",
      email: "",
      extra: "House 12, next door",
    },
  },
  {
    token: "[[MOM]]",
    pack: "family",
    style: "warm",
    pronouns: "she/her",
    safe_note: "Prefers voice-note style warmth, avoid corporate phrasing.",
    ratio_label: "",
    variants: ["first", "full"],
    tags: ["family", "travel"],
    ttl_hours: null,
    secret: {
      full: "Anita Sharma",
      first: "Maa",
      phone: "+91 98111 44556",
      email: "",
      extra: "Visiting in early January",
    },
  },
];

export const SAMPLE_RAW_EMAIL = `Hi Rajesh Verma,

Thank you for sending the renewal terms. I noticed the rent increase is ₹4,800/month. Before confirming, could we schedule a brief call at +91 98200 11223 or reply to r.verma.estate@example.com?

Also Elena Brooks mentioned I might relocate later this year if Northbeam Labs (Samira Patel) matches my offer.

Best,
Alex`;

export const SAMPLE_AI_DRAFT = `Hi [[LANDLORD:first]],

Hope you are doing well. Thank you for sharing the renewal update for the lease ending in March.

I'd love to renew and continue taking good care of the apartment. Would [[LANDLORD]] be open to capping the increase closer to 5% instead of the proposed hike? Happy to sign a longer renewal if that works better for both of us.

Please let me know at [[LANDLORD:phone]] when you have a moment to confirm.

(Note: Double-check with [[UNKNOWN_LAWYER]] or [[MANAGER]] before sending!)

Best regards,`;
