const u = /* @__PURE__ */ new Set([
  "aap",
  "aapka",
  "aapki",
  "aapke",
  "tum",
  "tumhara",
  "tera",
  "meri",
  "mera",
  "mere",
  "hai",
  "hain",
  "ho",
  "hoga",
  "hogi",
  "honge",
  "karein",
  "karo",
  "karna",
  "kiya",
  "nahi",
  "nahin",
  "mat",
  "turant",
  "jaldi",
  "abhi",
  "band",
  "chalu",
  "paise",
  "rupaye",
  "bhejo",
  "bhejein",
  "milega",
  "milegi",
  "khatra",
  "suchna",
  "dhyan",
  "de",
  "den",
  "batayein",
  "bataye",
  "batao",
  "kripya",
  "suno",
  "dekho",
  "par",
  "pe",
  "se",
  "ko",
  "mein",
  "me",
  "ka",
  "ki",
  "ke",
  "aur",
  "ya",
  "lekin",
  "magar",
  "kyun",
  "kya",
  "kaise",
  "khata",
  "sambandhit",
  "rok",
  "shuru",
  "jeet",
  "inaam",
  "vibhag",
  "sarkari",
  "adhikari"
]);
function l(e) {
  return /[\u0600-\u06FF\u0900-\u097F\u0A00-\u0A7F\u0A80-\u0AFF\u0B00-\u0B7F\u0B80-\u0BFF\u0C00-\u0C7F\u0C80-\u0CFF\u0D00-\u0D7F\u4E00-\u9FFF\u0400-\u04FF]/.test(e);
}
function o(e) {
  const n = e.trim();
  if (!n)
    return { language: "en", label: "English", badgeColor: "emerald", confidence: 1 };
  if (l(n))
    return {
      language: "unsupported",
      label: "Unsupported Script",
      badgeColor: "slate",
      confidence: 0.95
    };
  const a = n.toLowerCase().replace(/[^a-z\s]/g, " ").split(/\s+/).filter((r) => r.length >= 2);
  if (a.length === 0)
    return { language: "en", label: "English", badgeColor: "emerald", confidence: 1 };
  let i = 0;
  for (const r of a)
    u.has(r) && i++;
  const t = i / a.length;
  return i >= 2 || a.length >= 4 && t >= 0.15 ? {
    language: "hinglish",
    label: "Hinglish (Hindi-English)",
    badgeColor: "amber",
    confidence: Math.min(1, 0.5 + t)
  } : {
    language: "en",
    label: "English",
    badgeColor: "emerald",
    confidence: 0.9
  };
}
export {
  o as detectLanguage
};
