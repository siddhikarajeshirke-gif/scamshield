/**
 * ScamShield — Phase 6: Refined Local Heuristic Scanning Engine & UI Wiring
 *
 * Pure client-side pattern analysis. Makes zero network requests.
 * Exposes `window.ScamShieldEngine` for testing and debugging.
 */

(function () {
  "use strict";

  /* -------------------------------------------------------------------------- */
  /* Detection Rules & Pattern Tables                                           */
  /* -------------------------------------------------------------------------- */

  const RISKY_EXTENSIONS = [
    "exe", "apk", "scr", "bat", "cmd", "vbs",
    "js", "jar", "msi", "iso", "zip", "rar"
  ];

  const DECOY_EXTENSIONS = [
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
    "txt", "csv", "jpg", "jpeg", "png", "gif"
  ];

  const DOUBLE_EXT_RISKY_EXTENSIONS = [
    "exe", "scr", "bat", "cmd", "vbs", "vbe",
    "js", "jse", "wsf", "wsh", "msi", "apk", "jar", "ps1"
  ];

  const VIRUS_PHRASES = [
    // Explicit execution / macro / security-disable lures
    { pattern: /\benable\s+macros?\b/i, label: "enable macros", weight: 3, negationSafe: true, reason: "Macros can execute hidden malicious code inside documents." },
    { pattern: /\benable\s+content\b/i, label: "enable content", weight: 2, negationSafe: true, reason: "Prompts to enable document content are commonly used to run malware." },
    { pattern: /\brun\s+this\s+(?:file|script|program|installer)\b/i, label: "run this file", weight: 3, negationSafe: true, reason: "Encourages executing an untrusted file directly on your device." },
    { pattern: /\bdisable\s+(?:your\s+)?(?:antivirus|firewall|defender|windows\s+security)\b/i, label: "disable antivirus/firewall", weight: 4, negationSafe: true, reason: "Legitimate software will not ask you to turn off security protection." },
    { pattern: /\bcracked\s+(?:app|software|game|version|pro|apk|windows|office|download|installer|tool|edition)\b/i, label: "cracked software", weight: 3, reason: "Cracked software frequently bundles trojans or spyware." },
    { pattern: /\bfree\s+keygen\b/i, label: "free keygen", weight: 3, reason: "Keygens are a very common source of malware and ransomware." },
    { pattern: /\bsecurity\s+patch\b/i, label: "security patch", weight: 2, requiresContext: true, reason: "Scammers often disguise malware as an urgent security patch alongside a link or file." },
    { pattern: /\bkeygen\b/i, label: "keygen", weight: 2, requiresContext: true, reason: "Unofficial license generators often contain malicious payloads." },

    // Strong scareware alert patterns (explicit threat claims targeting the user's device)
    { pattern: /\b(?:warning|alert|critical)[:! -]+[^.!?\n]{0,30}\b(?:virus|malware|trojan)\b/i, label: "scareware alert", weight: 3, negationSafe: true, detectionClaim: true, reason: "Urgent fake virus warning popups are classic scareware tactics." },
    { pattern: /\byour\s+(?:device|computer|pc|phone|laptop|system)\s+is\s+infected\b/i, label: "device is infected", weight: 3, negationSafe: true, detectionClaim: true, reason: "Fake infection claims try to scare you into installing unwanted tools." },
    { pattern: /\b(?:virus|malware|trojan)\s+detected\s+on\s+your\b/i, label: "virus detected alert", weight: 3, negationSafe: true, detectionClaim: true, reason: "Unexpected device-infection alerts in messages are commonly scareware." },

    // Context-only detection phrasing (ignored in normal discussion unless paired with other risk signals)
    { pattern: /\b(?:virus|malware|trojan)\s+detected\b/i, label: "virus/malware detected", weight: 2, negationSafe: true, detectionClaim: true, requiresContext: true, reason: "Unexpected virus alerts paired with other warning cues can signal scareware." }
  ];

  const SOCIAL_ENGINEERING_RULES = [
    // Urgent pressure
    { pattern: /\bact\s+now\b/i, label: "act now", weight: 2, reason: "Creates artificial urgency to rush you past careful checking." },
    { pattern: /\bwithin\s+24\s+hours?\b/i, label: "within 24 hours", weight: 2, reason: "Tight deadlines are commonly used to pressure victims." },
    { pattern: /\baccount\s+(?:has\s+been\s+|is\s+|will\s+be\s+)?suspended\b/i, label: "account suspended", weight: 3, reason: "Suspension threats aim to provoke panic and hasty clicks." },
    { pattern: /\bfinal\s+notice\b/i, label: "final notice", weight: 2, reason: "Fear of losing access or money is a frequent phishing hook." },
    { pattern: /\b(?:act|click|reply|verify|call|pay|respond|update|download|open|contact\s+us)\s+immediately\b/i, label: "urgent action cue", weight: 2, reason: "Urgent action wording is commonly used to push past normal caution." },
    { pattern: /\b(?:last\s+warning|expires?\s+today|urgent\s+action\s+required)\b/i, label: "urgent deadline warning", weight: 2, reason: "High-pressure deadlines are a hallmark of social engineering." },

    // Credential / OTP / bank requests
    { pattern: /\bverify\s+your\s+password\b/i, label: "verify your password", weight: 3, negationSafe: true, reason: "Legitimate services rarely ask you to verify passwords via message." },
    { pattern: /\b(?:share|send|enter|provide)\s+(?:your\s+)?(?:the\s+)?otp\b/i, label: "share OTP", weight: 4, negationSafe: true, reason: "Sharing a one-time passcode gives attackers direct account access." },
    { pattern: /\bone[- ]time\s+password\b/i, label: "one-time password", weight: 2, negationSafe: true, requiresContext: true, reason: "Mentions of OTPs in unexpected messages warrant extra caution." },
    { pattern: /\bupi\s+pin\b/i, label: "UPI PIN", weight: 4, negationSafe: true, reason: "No bank or recipient ever needs your UPI PIN to send you money." },
    { pattern: /\bcard\s+details\b/i, label: "card details", weight: 3, negationSafe: true, reason: "Requests for payment card details via message indicate high phishing risk." },
    { pattern: /\b(?:cvv|cvc|pin\s+number|seed\s+phrase|recovery\s+phrase)\b/i, label: "sensitive security code", weight: 4, negationSafe: true, reason: "Asking for secret security codes or recovery phrases is a major red flag." },
    { pattern: /\bverify\s+your\s+account\b/i, label: "verify your account", weight: 2, reason: "Account-verification messages often link to fake login pages." },
    { pattern: /\b(?:confirm\s+your\s+identity|login\s+credentials|bank\s+details)\b/i, label: "identity/credential request", weight: 3, negationSafe: true, reason: "Unexpected requests for personal or banking credentials are risky." },

    // Authority / prize lures
    { pattern: /\blottery\b/i, label: "lottery", weight: 3, reason: "Unexpected lottery wins are a classic advance-fee scam lure." },
    { pattern: /\b(?:won\s+a\s+prize|claim\s+your\s+(?:prize|reward)|congratulations[,!]\s+you\s+won)\b/i, label: "prize lure", weight: 3, reason: "Unsolicited prize claims are frequently used to steal data or money." },
    { pattern: /\b(?:claim\s+(?:your\s+)?refund|pending\s+refund|tax\s+refund|refund\s+(?:has\s+been\s+|is\s+)?(?:approved|failed|rejected)|unclaimed\s+refund)\b/i, label: "refund lure", weight: 2, reason: "Unexpected refund claims often redirect to phishing or payment traps." },
    { pattern: /\brefund\b/i, label: "refund", weight: 1, requiresContext: true, reason: "Refund wording combined with other warning cues can indicate a payment scam." },
    { pattern: /\btax\s+department\b/i, label: "tax department", weight: 3, reason: "Scammers frequently impersonate government or tax agencies." },
    { pattern: /\bcustomer\s+support\b/i, label: "customer support", weight: 1, requiresContext: true, reason: "Attackers often pose as customer support alongside urgent requests or links." },
    { pattern: /\b(?:legal\s+action|arrest\s+warrant|kyc\s+(?:update|expired|pending))\b/i, label: "authority/KYC threat", weight: 3, reason: "Impersonating officials or threatening legal action is a common scam tactic." }
  ];

  const URL_SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "rb.gy", "cutt.ly", "shorturl.at"
  ];

  const SUSPICIOUS_TLDS = [
    "tk", "xyz", "top", "click", "zip",
    "ml", "ga", "cf", "gq"
  ];

  const REMOTE_DOWNLOAD_RULES = [
    // Remote access / control tools
    { pattern: /\banydesk\b/i, label: "AnyDesk", weight: 3, negationSafe: true, reason: "Remote-access tools can give someone full control over your device." },
    { pattern: /\bteamviewer\b/i, label: "TeamViewer", weight: 3, negationSafe: true, reason: "Unexpected requests to install TeamViewer are common in tech-support scams." },
    { pattern: /\bquicksupport\b/i, label: "QuickSupport", weight: 3, negationSafe: true, reason: "QuickSupport allows remote viewing and control of your phone or PC." },
    { pattern: /\bremote\s+access\b/i, label: "remote access", weight: 3, negationSafe: true, reason: "Granting remote access lets callers interact with your files and banking." },
    { pattern: /\bscreen\s*share\b/i, label: "screen share", weight: 2, negationSafe: true, reason: "Screen sharing can expose OTPs, passwords, and private data." },
    { pattern: /\bshare\s+your\s+screen\b/i, label: "share your screen", weight: 3, negationSafe: true, reason: "Scammers use live screen sharing to steal login codes and card info." },
    { pattern: /\b(?:rustdesk|ultraviewer|ammyy|remote\s+desktop)\b/i, label: "remote control software", weight: 3, negationSafe: true, reason: "Unexpected requests for remote control tools carry high takeover risk." },

    // Forced / urgent download prompts
    { pattern: /\bdownload\s+now\b/i, label: "download now", weight: 2, negationSafe: true, reason: "Urgent download prompts may lead to malicious installers or apps." },
    { pattern: /\binstall\s+(?:this\s+|the\s+)?app\b/i, label: "install app", weight: 2, negationSafe: true, reason: "Installing apps from message links can bypass official store protections." },
    { pattern: /\bopen\s+(?:the\s+)?attachment\b/i, label: "open attachment", weight: 2, negationSafe: true, reason: "Unexpected attachments are a common delivery method for malware." },
    { pattern: /\bdownload\s+(?:the\s+)?attachment\b/i, label: "download attachment", weight: 2, negationSafe: true, reason: "Verify unexpected attachments before downloading or opening them." },
    { pattern: /\ballow\s+unknown\s+sources\b/i, label: "allow unknown sources", weight: 4, negationSafe: true, reason: "Disabling install restrictions lets unverified malicious apps run." },
    { pattern: /\bclick\s+to\s+download\b/i, label: "click to download", weight: 2, negationSafe: true, reason: "Direct download prompts in unsolicited messages should be treated cautiously." }
  ];

  const SENSITIVE_URL_PATHS = /\/(?:login|signin|sign-in|verify|bank|banking|account|otp|password|reset|kyc|payment|billing|secure|claim)\b/i;

  const CATEGORY_META = {
    virus: {
      title: "Virus",
      cleanSummary: "Clear — no risky file extensions, double extensions, or malware lure wording found."
    },
    socialEngineering: {
      title: "Social Engineering",
      cleanSummary: "Clear — no urgent threats, impersonation cues, or credential requests found."
    },
    suspiciousLink: {
      title: "Suspicious Link",
      cleanSummary: "Clear — no links or suspicious web addresses found in this message."
    },
    remoteDownload: {
      title: "Remote / Download",
      cleanSummary: "Clear — no remote-access tool requests or forced download prompts found."
    }
  };

  /* -------------------------------------------------------------------------- */
  /* Utility & Parsing Helpers                                                  */
  /* -------------------------------------------------------------------------- */

  /**
   * Normalizes raw user input for consistent matching:
   * strips invisible zero-width chars, standardizes quotes/dashes/spaces.
   * @param {string} rawInput
   * @returns {string}
   */
  function normalizeInput(rawInput) {
    if (typeof rawInput !== "string") return "";
    return rawInput
      .replace(/[\u200B-\u200D\u2060\uFEFF]/g, "")
      .replace(/\u00A0/g, " ")
      .replace(/[\u2018\u2019]/g, "'")
      .replace(/[\u201C\u201D]/g, "\"")
      .replace(/[\u2013\u2014]/g, "-")
      .replace(/[ \t]+/g, " ")
      .trim();
  }

  /**
   * Returns true if a match appears right after negation/warning phrasing
   * (e.g., "Never share your OTP", "Do not install AnyDesk", or "No virus detected").
   * @param {string} text
   * @param {number} index
   * @param {boolean} includeDetectionNegation
   * @returns {boolean}
   */
  function isNegatedContext(text, index, includeDetectionNegation = false) {
    const windowStart = Math.max(0, index - 44);
    const preceding = text.slice(windowStart, index);
    if (/\b(?:never|do\s+not|don't|will\s+not|won't|avoid|refrain\s+from|stop\s+before\s+you)\b[^.!?;]{0,24}$/i.test(preceding)) {
      return true;
    }
    if (includeDetectionNegation) {
      return /\b(?:no|zero|0|not|without|false|none)\b[^.!?;]{0,20}$/i.test(preceding);
    }
    return false;
  }

  /**
   * Re-fanged copy of URL text so `hxxps://` and `[.]` are still inspected cleanly.
   * @param {string} text
   * @returns {string}
   */
  function refangForUrlScan(text) {
    return text
      .replace(/\bhxxp(s?):\/\//gi, "http$1://")
      .replace(/\[\.\]/g, ".")
      .replace(/\(\.\)/g, ".");
  }

  /**
   * Deduplicates indicator objects by normalized indicator text.
   * @param {Array<object>} items
   * @returns {Array<object>}
   */
  function dedupeIndicators(items) {
    const seen = new Set();
    return items.filter((item) => {
      const key = `${item.category}::${item.indicator.toLowerCase()}::${item.reason}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });
  }

  /**
   * Maps a numeric category score to a standardized level token and display label.
   * @param {number} score
   * @returns {{ level: "clear" | "low" | "medium" | "high", label: string }}
   */
  function scoreToCategoryLevel(score) {
    if (score <= 0) return { level: "clear", label: "Clear" };
    if (score <= 2) return { level: "low", label: "Low" };
    if (score <= 4) return { level: "medium", label: "Medium" };
    return { level: "high", label: "High" };
  }

  /**
   * Strips trailing punctuation commonly left attached to pasted URLs.
   * @param {string} raw
   * @returns {string}
   */
  function cleanUrlToken(raw) {
    return raw.replace(/[),.;:!?'"\]]+$/g, "");
  }

  /**
   * Safely parses a URL token with the built-in URL API (no network call).
   * @param {string} rawUrl
   * @returns {{ raw: string, parsed: URL | null, hasScheme: boolean }}
   */
  function parseUrlSafe(rawUrl) {
    const cleaned = cleanUrlToken(rawUrl);
    const hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(cleaned);
    const candidate = hasScheme ? cleaned : `http://${cleaned}`;

    try {
      const parsed = new URL(candidate);
      if (!parsed.hostname) {
        return { raw: cleaned, parsed: null, hasScheme };
      }
      return { raw: cleaned, parsed, hasScheme };
    } catch {
      return { raw: cleaned, parsed: null, hasScheme };
    }
  }

  /**
   * Extracts URLs and link-like strings (including bare shorteners/IP URLs)
   * directly from text without contacting any external service.
   * @param {string} text
   * @returns {Array<{ raw: string, parsed: URL | null, hasScheme: boolean }>}
   */
  function extractUrls(text) {
    const scanText = refangForUrlScan(normalizeInput(text));
    // Match scheme/www URLs, `@` redirects, bare shorteners, IP URLs, and risky TLDs
    // (requiring a `/` path for bare `.zip` so filenames like `report.zip` stay classified as files).
    const urlPattern = /(?:https?:\/\/[^\s<>"{}|\\^`]+|www\.[^\s<>"{}|\\^`]+|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*@[a-z0-9-]+(?:\.[a-z0-9-]+)+(?:\/[^\s<>"{}|\\^`]*)?|\b(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|ow\.ly|is\.gd|rb\.gy|cutt\.ly|shorturl\.at)\/[^\s<>"{}|\\^`]*|\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?:\/[^\s<>"{}|\\^`]*)?(?=$|[\s"'`),;!?]|\.(?=$|\s))|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:tk|xyz|top|click|ml|ga|cf|gq)(?:\/[^\s<>"{}|\\^`]*)?(?=$|[\s"'`),;!?]|\.(?=$|\s))|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.zip\/[^\s<>"{}|\\^`]*)/gi;
    const seen = new Set();
    const results = [];

    let matchObj;
    while ((matchObj = urlPattern.exec(scanText)) !== null) {
      const match = matchObj[0];
      const cleaned = cleanUrlToken(match);

      // Filter out version numbers like "version 1.2.3.4" that lack a scheme, port, or path
      if (!/^(?:https?:\/\/|www\.)/i.test(cleaned) && /^(?:\d{1,3}\.){3}\d{1,3}$/.test(cleaned)) {
        const before = scanText.slice(Math.max(0, matchObj.index - 16), matchObj.index);
        if (/\b(?:version|ver\.?|v|build|release)\s*$/i.test(before)) {
          continue;
        }
      }

      // Filter out plain email addresses (e.g. alice@company.com)
      if (!/^(?:https?:\/\/|www\.)/i.test(cleaned) && cleaned.includes("@")) {
        const atIndex = cleaned.indexOf("@");
        const userPart = cleaned.slice(0, atIndex);
        const hostPart = cleaned.slice(atIndex + 1);
        const looksLikeDomainUser = /\.[a-z]{2,}$/i.test(userPart);
        const hasPath = hostPart.includes("/");
        if (!looksLikeDomainUser && !hasPath) {
          continue;
        }
      }

      const key = cleaned.toLowerCase();
      if (seen.has(key)) continue;
      seen.add(key);
      results.push(parseUrlSafe(cleaned));
    }

    return results;
  }

  /**
   * Builds a clean category result object from matched indicators.
   * @param {"virus" | "socialEngineering" | "suspiciousLink" | "remoteDownload"} categoryKey
   * @param {Array<object>} matches
   * @returns {object}
   */
  function buildCategoryResult(categoryKey, matches) {
    const deduped = dedupeIndicators(matches);
    const score = deduped.reduce((sum, item) => sum + item.weight, 0);
    const { level, label } = scoreToCategoryLevel(score);
    const meta = CATEGORY_META[categoryKey];

    let summary = meta.cleanSummary;
    if (deduped.length > 0) {
      summary = `Found ${deduped.length} ${deduped.length === 1 ? "indicator" : "indicators"} (${label} level).`;
    }

    return {
      key: categoryKey,
      title: meta.title,
      score,
      level,
      label,
      summary,
      matches: deduped
    };
  }

  /**
   * Checks whether a hostname is a valid IPv4 or IPv6 literal.
   * @param {string} hostname
   * @returns {boolean}
   */
  function isIpAddress(hostname) {
    if (!hostname) return false;
    // IPv6 literal inside URL.hostname may look like `[2001:db8::1]`
    if (hostname.startsWith("[") && hostname.endsWith("]")) return true;

    const ipv4 = /^(?:\d{1,3}\.){3}\d{1,3}$/;
    if (!ipv4.test(hostname)) return false;

    return hostname.split(".").every((octet) => {
      const num = Number(octet);
      return num >= 0 && num <= 255;
    });
  }

  /* -------------------------------------------------------------------------- */
  /* Category Analyzers                                                         */
  /* -------------------------------------------------------------------------- */

  /**
   * Matches a list of regex rules with optional negation guards and context gating.
   * @param {string} text
   * @param {Array<object>} rules
   * @param {string} category
   * @param {string} categoryTitle
   * @returns {Array<object>}
   */
  function matchPhraseRules(text, rules, category, categoryTitle) {
    const matches = [];

    for (const rule of rules) {
      const flags = rule.pattern.flags.includes("g")
        ? rule.pattern.flags
        : `${rule.pattern.flags}g`;
      const globalPattern = new RegExp(rule.pattern.source, flags);

      let found;
      while ((found = globalPattern.exec(text)) !== null) {
        if (rule.negationSafe && isNegatedContext(text, found.index, Boolean(rule.detectionClaim))) {
          continue;
        }

        matches.push({
          category,
          categoryTitle,
          indicator: found[0],
          weight: rule.weight,
          requiresContext: Boolean(rule.requiresContext),
          severity: rule.weight >= 3 ? "high" : rule.weight >= 2 ? "medium" : "low",
          reason: rule.reason
        });
        break; // Record each distinct rule once per category
      }
    }

    return matches;
  }

  const FILE_CONTEXT_CUE = /\b(?:file|attachment|attached|download(?:ed|ing|s)?|open(?:ed|ing)?|run(?:ning)?|execute|launch|install(?:ed|er|ing)?|extract|unzip|sent|send(?:ing)?|received?|click|tap|double[- ]click|payload|link|save(?:d)?)\b/i;

  /**
   * Returns true when a bare filename in prose sits near a file, attachment,
   * download, delivery, or execution cue (avoiding casual mentions like "script.js").
   * @param {string} text
   * @param {number} index
   * @param {number} length
   * @returns {boolean}
   */
  function hasFileActionContext(text, index, length) {
    // Require a clean start boundary (start of text, whitespace, quote, paren, or slash)
    if (index > 0 && !/[\s"'(/\\:]/.test(text[index - 1])) {
      return false;
    }

    const beforeStart = Math.max(0, index - 48);
    const afterEnd = Math.min(text.length, index + length + 36);
    const rawBefore = text.slice(beforeStart, index);
    const rawAfter = text.slice(index + length, afterEnd);

    // Stay within the same sentence/clause
    const beforeClause = rawBefore.split(/[.!?\n]/).pop() || "";
    const afterClause = rawAfter.split(/[.!?\n]/)[0] || "";

    return FILE_CONTEXT_CUE.test(beforeClause) || FILE_CONTEXT_CUE.test(afterClause);
  }

  /**
   * Detects risky file extensions, double extensions, and malware lure wording.
   * @param {string} text
   * @param {Array<{ raw: string, parsed: URL | null }>} urls
   * @returns {object}
   */
  function analyzeVirusClues(text, urls) {
    const normalized = normalizeInput(text);
    const matches = [];

    // Check URL pathnames separately so a `.zip` domain TLD doesn't trigger an archive hit
    // and URL-delivered files (.exe, .apk, .js, etc.) are always flagged.
    const urlPathText = urls
      .map((u) => (u.parsed ? decodeURIComponentSafe(u.parsed.pathname) : ""))
      .join(" ");

    // Strip raw URLs (and refanged copies) from body text before scanning filenames
    let nonUrlText = refangForUrlScan(normalized);
    for (const urlObj of urls) {
      nonUrlText = nonUrlText.split(urlObj.raw).join(" ");
    }

    const extBoundary = `(?=$|[\\s"'\\),;!?/#&]|\\.(?=$|\\s))`;
    const doubleExtPattern = new RegExp(
      `\\b[a-z0-9_-]+\\.(?:${DECOY_EXTENSIONS.join("|")})\\.(?:${DOUBLE_EXT_RISKY_EXTENSIONS.join("|")})\\b`,
      "gi"
    );
    const singleExtPattern = new RegExp(
      `[\\w.-]+\\.(?:${RISKY_EXTENSIONS.join("|")})${extBoundary}`,
      "gi"
    );

    const flaggedDoubleFiles = [];

    // 1. Double extensions (e.g., invoice.pdf.exe) — strict dot-joined filename, no spaces
    const scanSources = [nonUrlText, urlPathText];
    for (const source of scanSources) {
      doubleExtPattern.lastIndex = 0;
      let dblMatch;
      while ((dblMatch = doubleExtPattern.exec(source)) !== null) {
        const filename = dblMatch[0];
        if (dblMatch.index > 0 && !/[\s"'(/\\:]/.test(source[dblMatch.index - 1])) {
          continue;
        }
        flaggedDoubleFiles.push(filename.toLowerCase());
        matches.push({
          category: "virus",
          categoryTitle: CATEGORY_META.virus.title,
          indicator: filename,
          weight: 5,
          requiresContext: false,
          severity: "high",
          reason: "Uses a deceptive double extension to disguise a risky executable or script as a harmless document."
        });
      }
    }

    // Helper to record a single risky extension hit without duplicating double extensions
    function pushSingleExtensionMatch(filename) {
      const lower = filename.toLowerCase();
      if (flaggedDoubleFiles.some((dbl) => dbl === lower || dbl.endsWith(`.${lower}`) || dbl.endsWith(lower))) {
        return;
      }

      const ext = lower.split(".").pop();
      const isArchive = ext === "zip" || ext === "rar" || ext === "iso";
      matches.push({
        category: "virus",
        categoryTitle: CATEGORY_META.virus.title,
        indicator: filename,
        weight: isArchive ? 2 : 3,
        requiresContext: false,
        severity: isArchive ? "medium" : "high",
        reason: isArchive
          ? `References an archive/disk file (.${ext}) that can hide malicious contents.`
          : `References a risky executable or script file (.${ext}) that can run code on your device.`
      });
    }

    // 2a. Single risky extensions inside URL paths — always flag
    let urlFileMatch;
    singleExtPattern.lastIndex = 0;
    while ((urlFileMatch = singleExtPattern.exec(urlPathText)) !== null) {
      const filename = urlFileMatch[0];
      if (urlFileMatch.index > 0 && !/[\s"'(/\\:]/.test(urlPathText[urlFileMatch.index - 1])) {
        continue;
      }
      pushSingleExtensionMatch(filename);
    }

    // 2b. Single risky extensions in ordinary prose — require immediate file/action context
    let textFileMatch;
    singleExtPattern.lastIndex = 0;
    while ((textFileMatch = singleExtPattern.exec(nonUrlText)) !== null) {
      const filename = textFileMatch[0];
      const ext = filename.toLowerCase().split(".").pop();

      if (textFileMatch.index > 0 && !/[\s"'(/\\]/.test(nonUrlText[textFileMatch.index - 1])) {
        continue;
      }
      if (isNegatedContext(nonUrlText, textFileMatch.index)) {
        continue;
      }

      const nearbyBefore = nonUrlText.slice(Math.max(0, textFileMatch.index - 28), textFileMatch.index).toLowerCase();
      const nearbyAfter = nonUrlText.slice(
        textFileMatch.index + filename.length,
        Math.min(nonUrlText.length, textFileMatch.index + filename.length + 20)
      ).toLowerCase();

      const hasImmediateAction =
        /\b(?:attach(?:ed|ment)?|download|install|open|run|execute|launch|extract|unzip|send|sent)\s+(?:the\s+|this\s+|an?\s+)?$/i.test(nearbyBefore) ||
        /^\s*(?:file|attachment|installer|setup|payload|script)\b/i.test(nearbyAfter) ||
        (hasFileActionContext && hasFileActionContext(nonUrlText, textFileMatch.index, filename.length) && /\b(?:attachment|download|installer|setup|malicious|payload)\b/i.test(nearbyBefore + " " + nearbyAfter));

      // Code/web filenames like script.js in casual prose shouldn't trigger unless paired with download/execution/attachment cues
      if (ext === "js" && !hasImmediateAction) {
        continue;
      }
      if (!hasImmediateAction && !(hasFileActionContext && hasFileActionContext(nonUrlText, textFileMatch.index, filename.length))) {
        continue;
      }

      pushSingleExtensionMatch(filename);
    }

    // 3. Malware lure phrases (with negation guard)
    matches.push(
      ...matchPhraseRules(normalized, VIRUS_PHRASES, "virus", CATEGORY_META.virus.title)
    );

    return buildCategoryResult("virus", matches);
  }

  /**
   * Detects urgency, credential/OTP/bank requests, and authority/prize lures.
   * @param {string} text
   * @returns {object}
   */
  function analyzeSocialEngineeringClues(text) {
    const normalized = normalizeInput(text);
    const matches = matchPhraseRules(
      normalized,
      SOCIAL_ENGINEERING_RULES,
      "socialEngineering",
      CATEGORY_META.socialEngineering.title
    );

    return buildCategoryResult("socialEngineering", matches);
  }

  /**
   * Inspects extracted URLs for IP hosts, shorteners, `@` redirects,
   * excessive subdomains, long query strings, and suspicious TLDs.
   * @param {Array<{ raw: string, parsed: URL | null, hasScheme: boolean }>} urls
   * @returns {object}
   */
  function analyzeSuspiciousLinks(urls) {
    const matches = [];

    for (const entry of urls) {
      const { raw, parsed } = entry;
      if (!parsed) continue;

      const hostname = parsed.hostname.toLowerCase();
      const labels = hostname.split(".").filter(Boolean);
      const tld = labels.length > 1 ? labels[labels.length - 1] : "";

      // 1. `@` redirect trick (userinfo before host)
      if (parsed.username || raw.includes("@")) {
        matches.push({
          category: "suspiciousLink",
          categoryTitle: CATEGORY_META.suspiciousLink.title,
          indicator: raw,
          weight: 4,
          severity: "high",
          reason: "Contains an '@' symbol in the URL, which can hide the real destination website."
        });
      }

      // 2. Raw IP-address URL
      if (isIpAddress(hostname)) {
        matches.push({
          category: "suspiciousLink",
          categoryTitle: CATEGORY_META.suspiciousLink.title,
          indicator: raw,
          weight: 4,
          severity: "high",
          reason: "Uses a raw IP address instead of a recognizable domain name."
        });
      }

      // 3. URL shorteners
      const matchedShortener = URL_SHORTENERS.find(
        (domain) => hostname === domain || hostname.endsWith(`.${domain}`)
      );
      if (matchedShortener) {
        matches.push({
          category: "suspiciousLink",
          categoryTitle: CATEGORY_META.suspiciousLink.title,
          indicator: raw,
          weight: 2,
          severity: "medium",
          reason: `Uses a URL shortener (${matchedShortener}) that conceals the real destination.`
        });
      }

      // 4. Suspicious top-level domains
      if (SUSPICIOUS_TLDS.includes(tld)) {
        matches.push({
          category: "suspiciousLink",
          categoryTitle: CATEGORY_META.suspiciousLink.title,
          indicator: raw,
          weight: 3,
          severity: "high",
          reason: `Uses a high-risk top-level domain (.${tld}) frequently seen in phishing links.`
        });
      }

      // 5. Excessive subdomains (e.g., login.secure.verify.bank.example.com)
      if (!isIpAddress(hostname) && labels.length >= 5) {
        matches.push({
          category: "suspiciousLink",
          categoryTitle: CATEGORY_META.suspiciousLink.title,
          indicator: raw,
          weight: 3,
          severity: "medium",
          reason: "Contains an unusually high number of subdomains, a common lookalike tactic."
        });
      } else if (!isIpAddress(hostname) && labels.length === 4 && labels[0] !== "www") {
        matches.push({
          category: "suspiciousLink",
          categoryTitle: CATEGORY_META.suspiciousLink.title,
          indicator: raw,
          weight: 1,
          severity: "low",
          reason: "Uses multiple subdomains—verify the main root domain before clicking."
        });
      }

      // 6. Very long query strings or unusually many parameters
      const query = parsed.search || "";
      const paramCount = Array.from(parsed.searchParams.keys()).length;
      if (query.length >= 80 || paramCount >= 5) {
        matches.push({
          category: "suspiciousLink",
          categoryTitle: CATEGORY_META.suspiciousLink.title,
          indicator: raw,
          weight: 2,
          severity: "medium",
          reason: "Has an unusually long or complex query string that can hide tracking or redirect data."
        });
      }

      // 7. Punycode lookalike domain marker
      if (hostname.includes("xn--")) {
        matches.push({
          category: "suspiciousLink",
          categoryTitle: CATEGORY_META.suspiciousLink.title,
          indicator: raw,
          weight: 3,
          requiresContext: false,
          severity: "high",
          reason: "Uses punycode encoding (xn--), which can imitate letters from trusted brand names."
        });
      }

      // 8. Unencrypted HTTP on sensitive login/payment/verification paths
      if (entry.hasScheme && parsed.protocol === "http:" && SENSITIVE_URL_PATHS.test(parsed.pathname)) {
        matches.push({
          category: "suspiciousLink",
          categoryTitle: CATEGORY_META.suspiciousLink.title,
          indicator: raw,
          weight: 2,
          requiresContext: false,
          severity: "medium",
          reason: "Uses unencrypted http:// for a login, verification, or payment-style path."
        });
      }
    }

    const result = buildCategoryResult("suspiciousLink", matches);
    result.urlsChecked = urls.length;
    if (result.matches.length === 0 && urls.length > 0) {
      result.summary = `Clear — checked ${urls.length} ${urls.length === 1 ? "link" : "links"} with no suspicious URL patterns found.`;
    }
    return result;
  }

  /**
   * Detects remote-access tool mentions and urgent/forced download prompts.
   * @param {string} text
   * @returns {object}
   */
  function analyzeRemoteDownloadClues(text) {
    const normalized = normalizeInput(text);
    const matches = matchPhraseRules(
      normalized,
      REMOTE_DOWNLOAD_RULES,
      "remoteDownload",
      CATEGORY_META.remoteDownload.title
    );

    return buildCategoryResult("remoteDownload", matches);
  }

  /**
   * Safely decodes URI components without throwing on malformed percent sequences.
   * @param {string} value
   * @returns {string}
   */
  function decodeURIComponentSafe(value) {
    try {
      return decodeURIComponent(value);
    } catch {
      return value;
    }
  }

  /* -------------------------------------------------------------------------- */
  /* Risk Aggregation & Human-Readable Explanations                             */
  /* -------------------------------------------------------------------------- */

  /**
   * Computes the overall risk tier from combined category scores.
   * @param {number} totalScore
   * @param {object} categories
   * @returns {{ level: "low" | "medium" | "high", label: string, summary: string }}
   */
  function calculateOverallRisk(totalScore, categories) {
    const list = Object.values(categories);
    const highestScore = Math.max(...list.map((c) => c.score));
    const triggeredCount = list.filter((c) => c.score > 0).length;

    if (totalScore >= 7 || highestScore >= 6 || (triggeredCount >= 3 && totalScore >= 5)) {
      return {
        level: "high",
        label: "High Risk",
        summary: "Multiple strong scam or malware warning signs were detected. Avoid clicking links, downloading files, or sharing any information."
      };
    }

    if (totalScore >= 3 || list.some((c) => c.level === "medium" || c.level === "high")) {
      return {
        level: "medium",
        label: "Medium Risk",
        summary: "Some suspicious patterns were detected. Verify the sender independently using an official website, app, or phone number before acting."
      };
    }

    return {
      level: "low",
      label: "Low Risk",
      summary: totalScore > 0
        ? "Only minor caution cues were detected, but always double-check unexpected messages independently."
        : "No common scam or malware patterns were detected. Stay cautious with unexpected requests, as genuine-looking messages can still be risky."
    };
  }

  /**
   * Generates concise "Why It Is Dangerous" explanations tied to the overall risk level
   * and the specific categories that triggered.
   * @param {object} categories
   * @param {"low" | "medium" | "high"} overallLevel
   * @returns {Array<string>}
   */
  function buildWhyDangerous(categories, overallLevel) {
    const explanations = [];

    if (overallLevel === "high") {
      explanations.push("High Risk assessment: this message combines strong or multiple indicators often used in scams or malware delivery.");
    } else if (overallLevel === "medium") {
      explanations.push("Medium Risk assessment: one or more suspicious cues were detected and warrant independent verification before acting.");
    }

    if (categories.virus.score > 0) {
      explanations.push(
        "Risky file extensions, double extensions, or malware lure phrases can trick you into running harmful software that steals data, locks files, or compromises your device."
      );
    }

    if (categories.socialEngineering.score > 0) {
      explanations.push(
        "Urgent deadlines, threats, prize lures, or requests for OTPs/passwords aim to pressure you into handing over sensitive information or money without verifying the source."
      );
    }

    if (categories.suspiciousLink.score > 0) {
      explanations.push(
        "Obfuscated links (shorteners, raw IP addresses, '@' redirects, risky domains, or unencrypted login paths) can hide phishing pages designed to capture credentials or trigger unwanted downloads."
      );
    }

    if (categories.remoteDownload.score > 0) {
      explanations.push(
        "Remote-access apps and forced downloads can hand attackers direct control over your screen, files, messages, and banking apps."
      );
    }

    if (explanations.length === 0) {
      explanations.push(
        "Low Risk assessment: no major red flags were matched by this local pattern check. However, sophisticated scammers sometimes use normal-sounding messages with no obvious keywords."
      );
    }

    return explanations;
  }

  /**
   * Generates practical next steps tailored to the overall risk level and matches.
   * @param {object} categories
   * @param {"low" | "medium" | "high"} overallLevel
   * @returns {Array<string>}
   */
  function buildRecommendedActions(categories, overallLevel) {
    const actions = [];

    if (overallLevel === "high") {
      actions.push("Do not click any links, open attachments, reply, or call numbers listed inside this message.");
    }

    if (categories.suspiciousLink.score > 0) {
      actions.push("Instead of clicking the link, manually visit the company's official website or app by typing the address yourself.");
    }

    if (categories.socialEngineering.score > 0) {
      actions.push("Never share OTPs, passwords, UPI PINs, CVVs, or recovery phrases—real banks and support teams will not ask for them.");
    }

    if (categories.virus.score > 0) {
      actions.push("Do not open, extract, or run any attached or linked file. If you already ran it, disconnect from the internet and scan with trusted antivirus software.");
    }

    if (categories.remoteDownload.score > 0) {
      actions.push("Do not install remote-access apps or enable screen sharing for unexpected callers or messages.");
    }

    if (overallLevel === "low") {
      actions.push("If this message came from someone you know or a service you use, still confirm unexpected requests through a separate official channel.");
      actions.push("Keep your device, browser, and security software updated.");
    } else {
      actions.push("Verify the claim through an official phone number, app, or website, then report and block the sender if it cannot be confirmed.");
    }

    return Array.from(new Set(actions));
  }

  /* -------------------------------------------------------------------------- */
  /* Public Scan Entry Point                                                    */
  /* -------------------------------------------------------------------------- */

  /**
   * Filters out context-only words (like standalone "refund" or "customer support")
   * when no primary suspicious signal or link exists anywhere in the message.
   * @param {object} rawCategories
   * @param {boolean} hasSuspiciousContext
   * @returns {object}
   */
  function applyContextFiltering(rawCategories, hasSuspiciousContext) {
    if (hasSuspiciousContext) {
      return rawCategories;
    }

    const filtered = {};
    for (const [key, cat] of Object.entries(rawCategories)) {
      const kept = cat.matches.filter((m) => !m.requiresContext);
      const rebuilt = buildCategoryResult(key, kept);
      if (key === "suspiciousLink" && typeof cat.urlsChecked === "number") {
        rebuilt.urlsChecked = cat.urlsChecked;
        if (rebuilt.matches.length === 0 && cat.urlsChecked > 0) {
          rebuilt.summary = cat.summary;
        }
      }
      filtered[key] = rebuilt;
    }
    return filtered;
  }

  /**
   * Analyzes a pasted message or link locally using heuristic rules.
   * @param {string} rawInput
   * @returns {object} Structured scan result ready for UI rendering.
   */
  function analyzeMessage(rawInput) {
    const text = normalizeInput(rawInput);
    const extractedUrls = extractUrls(text);

    const rawCategories = {
      virus: analyzeVirusClues(text, extractedUrls),
      socialEngineering: analyzeSocialEngineeringClues(text),
      suspiciousLink: analyzeSuspiciousLinks(extractedUrls),
      remoteDownload: analyzeRemoteDownloadClues(text)
    };

    const hasPrimarySignal = Object.values(rawCategories).some((cat) =>
      cat.matches.some((m) => !m.requiresContext)
    );
    const hasSuspiciousContext = hasPrimarySignal || rawCategories.suspiciousLink.score > 0;

    const categories = applyContextFiltering(rawCategories, hasSuspiciousContext);

    const totalScore = Object.values(categories).reduce((sum, cat) => sum + cat.score, 0);
    const overallRisk = calculateOverallRisk(totalScore, categories);

    const flaggedIndicators = dedupeIndicators(
      Object.values(categories).flatMap((cat) => cat.matches)
    ).sort((a, b) => b.weight - a.weight);

    return {
      inputLength: text.length,
      extractedUrls: extractedUrls.map((u) => u.raw),
      totalScore,
      overallRisk,
      categories,
      flaggedIndicators,
      whyDangerous: buildWhyDangerous(categories, overallRisk.level),
      recommendedActions: buildRecommendedActions(categories, overallRisk.level)
    };
  }

  /* -------------------------------------------------------------------------- */
  /* DOM Elements, Defaults & UI Rendering                                      */
  /* -------------------------------------------------------------------------- */

  const DEFAULT_RISK_SUMMARY =
    "Placeholder — this box will display Low Risk, Medium Risk, or High Risk along with a brief summary after a message is scanned.";

  const DEFAULT_CATEGORY_COPY = {
    virus: {
      elementId: "threat-virus",
      summary: "Checks for fake virus alerts, scareware wording, and malware-related claims."
    },
    socialEngineering: {
      elementId: "threat-social-engineering",
      summary: "Checks for urgency, threats, impersonation, and requests for sensitive information."
    },
    suspiciousLink: {
      elementId: "threat-suspicious-link",
      summary: "Checks for shortened URLs, deceptive domains, unusual formats, and risky link cues."
    },
    remoteDownload: {
      elementId: "threat-remote-download",
      summary: "Checks for remote-access tool requests and prompts to download risky files or installers."
    }
  };

  const DEFAULT_WHY_DANGEROUS =
    "Placeholder — an explanation of why any detected patterns may put you at risk will appear here.";

  const DEFAULT_FLAGGED_ITEM =
    "Placeholder — specific words, phrases, or links that triggered warnings will be listed here.";

  const DEFAULT_ACTION_ITEM =
    "Placeholder — practical next steps based on the detected risk level will appear here.";

  /**
   * Replaces a <ul> element's children with safe text <li> items.
   * @param {HTMLElement} listEl
   * @param {Array<string>} items
   * @param {boolean} isPlaceholder
   */
  function renderTextList(listEl, items, isPlaceholder) {
    listEl.replaceChildren();
    listEl.classList.toggle("placeholder-text", isPlaceholder);

    for (const text of items) {
      const li = document.createElement("li");
      li.textContent = text;
      listEl.appendChild(li);
    }
  }

  /**
   * Renders flagged phrases/indicators safely (no innerHTML) using `.phrase-chip`.
   * @param {HTMLElement} listEl
   * @param {Array<object>} indicators
   */
  function renderFlaggedIndicators(listEl, indicators) {
    listEl.replaceChildren();

    if (indicators.length === 0) {
      listEl.classList.add("placeholder-text");
      const li = document.createElement("li");
      li.textContent =
        "None flagged — no suspicious phrases, risky filenames, or flagged link patterns were detected in this message.";
      listEl.appendChild(li);
      return;
    }

    listEl.classList.remove("placeholder-text");

    for (const item of indicators) {
      const li = document.createElement("li");

      const chip = document.createElement("code");
      chip.className = "phrase-chip";
      chip.textContent = item.indicator;

      const meta = document.createTextNode(` — ${item.categoryTitle}: ${item.reason}`);

      li.appendChild(chip);
      li.appendChild(meta);
      listEl.appendChild(li);
    }
  }

  /**
   * Updates one Threat Breakdown card with its scan state and concise summary.
   * @param {string} categoryKey
   * @param {object} categoryResult
   */
  function renderCategoryCard(categoryKey, categoryResult) {
    const config = DEFAULT_CATEGORY_COPY[categoryKey];
    if (!config) return;

    const card = document.getElementById(config.elementId);
    if (!card) return;

    const statusEl = card.querySelector(".threat-status");
    const summaryEl = card.querySelector(".threat-summary");

    card.dataset.level = categoryResult.level;

    if (statusEl) {
      statusEl.textContent = categoryResult.label;
    }

    if (summaryEl) {
      summaryEl.classList.remove("placeholder-text");

      if (categoryResult.matches.length === 0) {
        summaryEl.textContent = categoryResult.summary;
      } else {
        const topMatch = [...categoryResult.matches].sort((a, b) => b.weight - a.weight)[0];
        const countLabel =
          categoryResult.matches.length === 1
            ? "1 signal"
            : `${categoryResult.matches.length} signals`;

        if (categoryKey === "suspiciousLink") {
          const uniqueLinks = new Set(
            categoryResult.matches.map((m) => m.indicator.toLowerCase())
          ).size;
          const linkNote = uniqueLinks === 1 ? "1 link" : `${uniqueLinks} links`;
          summaryEl.textContent = `${countLabel} across ${linkNote} — ${topMatch.reason}`;
        } else {
          summaryEl.textContent = `${countLabel} detected — ${topMatch.reason}`;
        }
      }
    }
  }

  /**
   * Returns all result UI elements to their clean neutral/idle state.
   * @param {object} dom
   */
  function resetResultsToIdle(dom) {
    if (dom.riskBox) {
      dom.riskBox.dataset.risk = "none";
    }
    if (dom.riskBadge) {
      dom.riskBadge.textContent = "Awaiting Scan";
    }
    if (dom.riskSummary) {
      dom.riskSummary.classList.add("placeholder-text");
      dom.riskSummary.textContent = DEFAULT_RISK_SUMMARY;
    }

    for (const config of Object.values(DEFAULT_CATEGORY_COPY)) {
      const card = document.getElementById(config.elementId);
      if (!card) continue;

      card.dataset.level = "none";
      const statusEl = card.querySelector(".threat-status");
      const summaryEl = card.querySelector(".threat-summary");

      if (statusEl) {
        statusEl.textContent = "Pending";
      }
      if (summaryEl) {
        summaryEl.classList.add("placeholder-text");
        summaryEl.textContent = config.summary;
      }
    }

    if (dom.whyDangerous) {
      dom.whyDangerous.classList.add("placeholder-text");
      dom.whyDangerous.textContent = DEFAULT_WHY_DANGEROUS;
    }
    if (dom.flaggedList) {
      renderTextList(dom.flaggedList, [DEFAULT_FLAGGED_ITEM], true);
    }
    if (dom.actionList) {
      renderTextList(dom.actionList, [DEFAULT_ACTION_ITEM], true);
    }
  }

  /**
   * Renders a full heuristic scan result object into the ScamShield UI.
   * @param {object} result
   * @param {object} dom
   */
  function renderScanResult(result, dom) {
    if (dom.riskBox) {
      dom.riskBox.dataset.risk = result.overallRisk.level;
    }
    if (dom.riskBadge) {
      dom.riskBadge.textContent = result.overallRisk.label;
    }
    if (dom.riskSummary) {
      dom.riskSummary.classList.remove("placeholder-text");
      dom.riskSummary.textContent = result.overallRisk.summary;
    }

    for (const [key, categoryResult] of Object.entries(result.categories)) {
      renderCategoryCard(key, categoryResult);
    }

    if (dom.whyDangerous) {
      dom.whyDangerous.classList.remove("placeholder-text");
      dom.whyDangerous.textContent = result.whyDangerous.join(" ");
    }

    if (dom.flaggedList) {
      renderFlaggedIndicators(dom.flaggedList, result.flaggedIndicators);
    }

    if (dom.actionList) {
      renderTextList(dom.actionList, result.recommendedActions, false);
    }
  }

  /**
   * Initializes character counter, Scan/Clear buttons, and Ctrl/Cmd+Enter shortcut.
   */
  function initApp() {
    const dom = {
      textarea: document.getElementById("message-input"),
      counter: document.getElementById("char-count"),
      scanBtn: document.getElementById("scan-btn"),
      clearBtn: document.getElementById("clear-btn"),
      riskBox: document.getElementById("risk-level-box"),
      riskBadge: document.getElementById("risk-level-badge"),
      riskSummary: document.getElementById("risk-level-summary"),
      whyDangerous: document.getElementById("why-dangerous-content"),
      flaggedList: document.getElementById("flagged-phrases-list"),
      actionList: document.getElementById("recommended-action-list")
    };

    function updateCharacterCount() {
      if (!dom.textarea || !dom.counter) return;
      const len = dom.textarea.value.length;
      dom.counter.textContent = `${len} ${len === 1 ? "character" : "characters"}`;
    }

    function handleScan() {
      if (!dom.textarea) return;
      const rawText = dom.textarea.value;

      if (rawText.trim().length === 0) {
        resetResultsToIdle(dom);
        if (dom.riskBadge) {
          dom.riskBadge.textContent = "Input Required";
        }
        if (dom.riskSummary) {
          dom.riskSummary.classList.remove("placeholder-text");
          dom.riskSummary.textContent =
            "Please paste or type a message, email snippet, or link above before scanning.";
        }
        dom.textarea.focus();
        return;
      }

      const result = analyzeMessage(rawText);
      renderScanResult(result, dom);

      if (dom.riskBox) {
        dom.riskBox.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    }

    function handleClear() {
      if (dom.textarea) {
        dom.textarea.value = "";
        dom.textarea.focus();
      }
      updateCharacterCount();
      resetResultsToIdle(dom);
    }

    if (dom.textarea) {
      dom.textarea.addEventListener("input", updateCharacterCount);
      dom.textarea.addEventListener("keydown", (event) => {
        if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) {
          event.preventDefault();
          handleScan();
        }
      });
    }

    if (dom.scanBtn) {
      dom.scanBtn.addEventListener("click", handleScan);
    }

    if (dom.clearBtn) {
      dom.clearBtn.addEventListener("click", handleClear);
    }

    updateCharacterCount();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initApp);
  } else {
    initApp();
  }

  /* Expose modular API for testing and debugging */
  window.ScamShieldEngine = {
    normalizeInput,
    analyzeMessage,
    extractUrls,
    analyzeVirusClues,
    analyzeSocialEngineeringClues,
    analyzeSuspiciousLinks,
    analyzeRemoteDownloadClues,
    calculateOverallRisk,
    scoreToCategoryLevel
  };
})();
