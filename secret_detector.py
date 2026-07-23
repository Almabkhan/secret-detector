#!/usr/bin/env python3
"""
Secret & API Key Detector
--------------------------
Scans files/directories for accidentally committed secrets: API keys,
tokens, private keys, and hardcoded passwords — using real regex patterns
matched against actual known secret formats (AWS, GitHub, Slack, Google,
generic private keys, JWTs), plus a high-entropy string check as a
fallback for secrets that don't match a known format.

This is a simplified version of what tools like TruffleHog / Gitleaks /
GitHub secret scanning do.

Usage:
    python secret_detector.py path/to/scan
    python secret_detector.py . --json
"""

import argparse
import math
import os
import re
import sys
from pathlib import Path


# --- Known secret signatures ------------------------------------------------
# Each entry: (name, compiled regex, severity)

SECRET_PATTERNS = [
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "critical"),
    ("AWS Secret Access Key", re.compile(r"(?i)aws_secret_access_key\s*=\s*['\"]?[A-Za-z0-9/+=]{40}['\"]?"), "critical"),
    ("GitHub Personal Access Token", re.compile(r"\bghp_[A-Za-z0-9]{36}\b"), "critical"),
    ("GitHub OAuth Token", re.compile(r"\bgho_[A-Za-z0-9]{36}\b"), "critical"),
    ("GitHub App Token", re.compile(r"\b(ghu|ghs)_[A-Za-z0-9]{36}\b"), "critical"),
    ("Slack Token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,72}\b"), "high"),
    ("Slack Webhook", re.compile(r"https://hooks\.slack\.com/services/T[A-Za-z0-9_]+/B[A-Za-z0-9_]+/[A-Za-z0-9_]+"), "high"),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"), "high"),
    ("Stripe API Key", re.compile(r"\b(sk|pk)_(live|test)_[0-9a-zA-Z]{24,}\b"), "critical"),
    ("Generic API Key Assignment", re.compile(
        r"(?i)(api[_-]?key|apikey|secret[_-]?key)\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}['\"]"), "medium"),
    ("Hardcoded Password", re.compile(
        r"(?i)(password|passwd|pwd)\s*[:=]\s*['\"][^'\"\s]{4,}['\"]"), "medium"),
    ("Private Key Block", re.compile(
        r"-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"), "critical"),
    ("JWT Token", re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"), "medium"),
    ("Database Connection String", re.compile(
        r"(?i)(postgres|postgresql|mysql|mongodb)://[^:\s]+:[^@\s]+@[^\s'\"]+"), "high"),
]

# Files/directories that should never be scanned as text (binary, VCS internals, etc.)
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".pytest_cache"}
SKIP_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".tar", ".gz",
    ".exe", ".dll", ".so", ".pyc", ".woff", ".woff2", ".ttf", ".mp4", ".mp3",
}


def shannon_entropy(s: str) -> float:
    """Calculate Shannon entropy of a string — used to flag random-looking
    high-entropy strings that don't match a known secret format but still
    look like a credential (e.g. a custom API key format)."""
    if not s:
        return 0.0
    freq = {}
    for char in s:
        freq[char] = freq.get(char, 0) + 1
    entropy = 0.0
    length = len(s)
    for count in freq.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


GENERIC_HIGH_ENTROPY_RE = re.compile(r"['\"]([A-Za-z0-9+/_\-]{20,64})['\"]")


def mask_secret(value: str) -> str:
    """Mask a secret for safe display: show only the first/last few chars."""
    if len(value) <= 8:
        return "*" * len(value)
    return value[:4] + "*" * (len(value) - 8) + value[-4:]


def should_skip_file(path: Path) -> bool:
    if path.suffix.lower() in SKIP_EXTENSIONS:
        return True
    if any(part in SKIP_DIRS for part in path.parts):
        return True
    return False


def scan_file(path: Path, check_entropy: bool = True) -> list:
    """Scan a single file's content for known secret patterns and,
    optionally, generic high-entropy strings. Returns a list of findings."""
    findings = []
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
    except (UnicodeDecodeError, PermissionError, OSError):
        return findings

    for line_num, line in enumerate(lines, start=1):
        matched_spans = []

        for name, pattern, severity in SECRET_PATTERNS:
            for match in pattern.finditer(line):
                matched_spans.append((match.start(), match.end()))
                findings.append({
                    "file": str(path),
                    "line": line_num,
                    "type": name,
                    "severity": severity,
                    "masked_value": mask_secret(match.group(0)),
                })

        if check_entropy:
            for match in GENERIC_HIGH_ENTROPY_RE.finditer(line):
                # Skip candidates that overlap a span already matched by a
                # known pattern above, to avoid duplicate/noisy findings.
                if any(match.start() < end and match.end() > start for start, end in matched_spans):
                    continue
                candidate = match.group(1)
                entropy = shannon_entropy(candidate)
                if entropy >= 4.3:
                    findings.append({
                        "file": str(path),
                        "line": line_num,
                        "type": "Possible High-Entropy Secret",
                        "severity": "low",
                        "masked_value": mask_secret(candidate),
                        "entropy": round(entropy, 2),
                    })

    return findings


def scan_path(target: str, check_entropy: bool = True) -> list:
    """Scan a single file or recursively scan a directory."""
    target_path = Path(target)
    all_findings = []

    if target_path.is_file():
        if not should_skip_file(target_path):
            all_findings.extend(scan_file(target_path, check_entropy))
    elif target_path.is_dir():
        for root, dirs, files in os.walk(target_path):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for filename in files:
                file_path = Path(root) / filename
                if not should_skip_file(file_path):
                    all_findings.extend(scan_file(file_path, check_entropy))
    else:
        raise ValueError(f"Path not found: {target}")

    return all_findings


def print_report(findings: list, target: str):
    print("\n" + "=" * 65)
    print(f"  SECRET SCAN REPORT: {target}")
    print("=" * 65)
    print(f"  Findings: {len(findings)}")
    print("-" * 65)

    if not findings:
        print("  No secrets detected.")
    else:
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        findings_sorted = sorted(findings, key=lambda f: severity_order.get(f["severity"], 9))
        for f in findings_sorted:
            extra = f" (entropy: {f['entropy']})" if "entropy" in f else ""
            print(f"\n  [{f['severity'].upper()}] {f['type']}{extra}")
            print(f"    File  : {f['file']}:{f['line']}")
            print(f"    Value : {f['masked_value']}")
    print("\n" + "=" * 65 + "\n")


def main():
    parser = argparse.ArgumentParser(description="Scan files/directories for accidentally committed secrets")
    parser.add_argument("path", help="File or directory to scan")
    parser.add_argument("--no-entropy", action="store_true",
                         help="Disable the generic high-entropy string check (known-pattern matches only)")
    parser.add_argument("--json", action="store_true", help="Output raw JSON instead of a formatted report")
    args = parser.parse_args()

    try:
        findings = scan_path(args.path, check_entropy=not args.no_entropy)
    except ValueError as e:
        print(f"[!] {e}")
        sys.exit(1)

    if args.json:
        import json
        print(json.dumps(findings, indent=2))
    else:
        print_report(findings, args.path)

    if findings:
        sys.exit(1)  # non-zero exit so this can be used as a CI gate


if __name__ == "__main__":
    main()
