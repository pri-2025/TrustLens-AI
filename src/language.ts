/**
 * Language Detection for TrustLens AI
 * Detects:
 * - English
 * - Hinglish (Hindi written in Roman / Latin script using lexical heuristics)
 * - Other script / Unsupported (e.g. Devanagari, Arabic, Cyrillic, Chinese, etc.)
 */

export type DetectedLanguage = "en" | "hinglish" | "unsupported";

export interface LanguageDetectionResult {
  language: DetectedLanguage;
  label: string;
  badgeColor: "emerald" | "amber" | "slate";
  confidence: number;
}

// Common Romanized Hindi / Hinglish indicator tokens
const HINGLISH_TOKENS = new Set([
  "aap", "aapka", "aapki", "aapke", "tum", "tumhara", "tera", "meri", "mera", "mere",
  "hai", "hain", "ho", "hoga", "hogi", "honge", "karein", "karo", "karna", "kiya",
  "nahi", "nahin", "mat", "turant", "jaldi", "abhi", "band", "chalu", "paise", "rupaye",
  "bhejo", "bhejein", "milega", "milegi", "khatra", "suchna", "dhyan", "de", "den",
  "batayein", "bataye", "batao", "kripya", "suno", "dekho", "par", "pe", "se", "ko",
  "mein", "me", "ka", "ki", "ke", "aur", "ya", "lekin", "magar", "kyun", "kya", "kaise",
  "khata", "sambandhit", "rok", "shuru", "jeet", "inaam", "vibhag", "sarkari", "adhikari"
]);

/**
 * Checks if the string contains non-Latin scripts (Devanagari, Cyrillic, Arabic, CJK, etc.)
 */
function hasNonLatinScript(text: string): boolean {
  // Regex matches characters outside Basic Latin, Latin-1 Supplement, punctuation, whitespace
  return /[\u0600-\u06FF\u0900-\u097F\u0A00-\u0A7F\u0A80-\u0AFF\u0B00-\u0B7F\u0B80-\u0BFF\u0C00-\u0C7F\u0C80-\u0CFF\u0D00-\u0D7F\u4E00-\u9FFF\u0400-\u04FF]/.test(text);
}

export function detectLanguage(text: string): LanguageDetectionResult {
  const trimmed = text.trim();
  if (!trimmed) {
    return { language: "en", label: "English", badgeColor: "emerald", confidence: 1.0 };
  }

  // 1. Check for non-Latin script
  if (hasNonLatinScript(trimmed)) {
    return {
      language: "unsupported",
      label: "Unsupported Script",
      badgeColor: "slate",
      confidence: 0.95
    };
  }

  // 2. Tokenize Latin script words
  const words = trimmed
    .toLowerCase()
    .replace(/[^a-z\s]/g, " ")
    .split(/\s+/)
    .filter((w) => w.length >= 2);

  if (words.length === 0) {
    return { language: "en", label: "English", badgeColor: "emerald", confidence: 1.0 };
  }

  let hinglishCount = 0;
  for (const w of words) {
    if (HINGLISH_TOKENS.has(w)) {
      hinglishCount++;
    }
  }

  const ratio = hinglishCount / words.length;

  // If at least 2 Hinglish tokens or >15% of words are Hinglish
  if (hinglishCount >= 2 || (words.length >= 4 && ratio >= 0.15)) {
    return {
      language: "hinglish",
      label: "Hinglish (Hindi-English)",
      badgeColor: "amber",
      confidence: Math.min(1.0, 0.5 + ratio)
    };
  }

  return {
    language: "en",
    label: "English",
    badgeColor: "emerald",
    confidence: 0.9
  };
}
