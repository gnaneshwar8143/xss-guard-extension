// XSS patterns (user-input focused)
const xssPatterns = [
  /<script\b[^>]*>/gi,
  /<\/script>/gi,
  /javascript:/gi,
  /onerror\s*=/gi,
  /onload\s*=/gi,
  /alert\s*\(/gi,
  /document\.cookie/gi,
  /eval\s*\(/gi
];

// Detect XSS
function detectXSS(input) {
  return xssPatterns.some(pattern => pattern.test(input));
}

// ✅ 1. Monitor INPUT FIELDS only (SAFE)
document.addEventListener("input", (e) => {
  const value = e.target.value;
  if (value && detectXSS(value)) {
    alert("🚫 XSS Guard: Malicious input detected and blocked!");
    e.target.value = "";
  }
});

// ✅ 2. Check URL parameters only
const urlParams = decodeURIComponent(window.location.search);
if (urlParams && detectXSS(urlParams)) {
  alert("⚠️ XSS Guard: Suspicious code detected in URL parameters!");
}

// ❌ 3. DO NOT scan entire page HTML (avoids false positives)
