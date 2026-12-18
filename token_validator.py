#!/usr/bin/env python3
"""
Token Validator - scans text/files/repos for API keys and tokens and
classifies each as LIKELY REAL, UNCERTAIN, or LIKELY PLACEHOLDER.

Usage:
    python token_validator.py <file_or_folder> [--json report.json]

Only scan code you own or have permission to test.
"""
import re, sys, os, math, json, argparse

# name -> (regex, base_confidence_that_format_is_real)
PATTERNS = {
    "AWS Access Key ID":   (re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), 0.8),
    "GitHub Token":        (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), 0.8),
    "Google API Key":      (re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"), 0.8),
    "SendGrid API Key":    (re.compile(r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b"), 0.8),
    "Slack Token":         (re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b"), 0.8),
    "Stripe Secret Key":   (re.compile(r"\bsk_live_[0-9a-zA-Z]{24,}\b"), 0.9),
    "JWT":                 (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), 0.6),
    "Generic secret assignment": (re.compile(
        r"(?i)\b(api[_-]?key|secret|token|passwd|password)\b\s*[:=]\s*['\"]([^'\"\s]{8,})['\"]"), 0.4),
}

PLACEHOLDER_WORDS = ["example", "your_", "your-", "yourkey", "placeholder", "changeme",
                     "dummy", "sample", "test", "fake", "xxxx", "<", ">", "insert",
                     "replace", "todo", "redacted", "abcdef", "123456"]
SKIP_DIRS = {".git", "node_modules", "venv", "__pycache__"}
SKIP_EXT = {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".exe", ".bin"}

def entropy(s):
    if not s: return 0.0
    freq = {c: s.count(c) for c in set(s)}
    return -sum(n/len(s) * math.log2(n/len(s)) for n in freq.values())

def classify(value, base, line):
    """Return (verdict, score 0-100, reasons)."""
    score, reasons = base * 100, []
    low = value.lower()
    ctx = line.lower()
    if any(w in low for w in PLACEHOLDER_WORDS):
        score -= 50; reasons.append("contains placeholder-like words")
    if any(w in ctx for w in ("example", "e.g.", "sample", "dummy", "docs", "readme")):
        score -= 20; reasons.append("surrounding line looks like documentation/example")
    if len(set(value)) <= 4:
        score -= 40; reasons.append("very low character variety (repeated chars)")
    e = entropy(value)
    if e >= 4.0:
        score += 15; reasons.append(f"high entropy ({e:.2f}) typical of random secrets")
    elif e < 3.0:
        score -= 20; reasons.append(f"low entropy ({e:.2f}) typical of human-made strings")
    score = max(0, min(100, round(score)))
    verdict = "LIKELY REAL" if score >= 65 else "UNCERTAIN" if score >= 35 else "LIKELY PLACEHOLDER"
    return verdict, score, reasons

def scan_text(text, source):
    findings = []
    for lineno, line in enumerate(text.splitlines(), 1):
        seen = set()
        for name, (rx, base) in PATTERNS.items():
            for m in rx.finditer(line):
                value = m.group(2) if name == "Generic secret assignment" else m.group(0)
                if value in seen: continue  # avoid duplicate reports of one token
                seen.add(value)
                verdict, score, reasons = classify(value, base, line)
                findings.append({
                    "file": source, "line": lineno, "type": name,
                    "preview": value[:4] + "..." + value[-2:],  # never print full secrets
                    "verdict": verdict, "score": score, "reasons": reasons})
    return findings

def scan_path(path):
    results = []
    if os.path.isfile(path):
        files = [path]
    else:
        files = [os.path.join(r, f) for r, d, fs in os.walk(path)
                 if not (set(r.split(os.sep)) & SKIP_DIRS) for f in fs]
    for f in files:
        if os.path.splitext(f)[1].lower() in SKIP_EXT: continue
        try:
            with open(f, "r", errors="ignore") as fh:
                results += scan_text(fh.read(), f)
        except OSError:
            pass
    return results

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("path"); ap.add_argument("--json")
    a = ap.parse_args()
    res = scan_path(a.path)
    order = {"LIKELY REAL": 0, "UNCERTAIN": 1, "LIKELY PLACEHOLDER": 2}
    res.sort(key=lambda r: (order[r["verdict"]], -r["score"]))
    for r in res:
        print(f"[{r['verdict']:<18}] {r['score']:>3}  {r['type']}  {r['file']}:{r['line']}  {r['preview']}")
        for why in r["reasons"]: print(f"      - {why}")
    print(f"\n{len(res)} finding(s). Always verify manually before reporting.")
    if a.json:
        with open(a.json, "w") as fh: json.dump(res, fh, indent=2)

if __name__ == "__main__":
    main()
