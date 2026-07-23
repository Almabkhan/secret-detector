# Secret & API Key Detector

A real secret-scanning tool that finds accidentally committed credentials
in source code — API keys, tokens, private keys, and hardcoded passwords —
using actual regex patterns matched against known real-world secret
formats, plus a Shannon-entropy fallback for secrets that don't match a
known vendor format.

This is a simplified version of what tools like **TruffleHog**, **Gitleaks**,
and **GitHub secret scanning** do in production.

## Why this matters (the real-world problem)

Developers regularly commit real credentials to source control by
accident — a hardcoded AWS key in a config file, a database password left
in a script, an API token pasted into a test file. Once pushed, it's in
git history forever unless actively purged. This is one of the most
common real-world causes of data breaches, and it's exactly why GitHub
runs its own secret scanning on every public (and many private) repos.

## What it actually detects

**Known-format signatures (14 patterns):**

- AWS Access Key IDs and Secret Access Keys
- GitHub Personal Access Tokens, OAuth Tokens, App Tokens
- Slack Tokens and Webhooks
- Google API Keys
- Stripe API Keys (live and test)
- Generic API key / secret key assignments
- Hardcoded passwords
- Private key blocks (`-----BEGIN ... PRIVATE KEY-----`)
- JWT tokens
- Database connection strings with embedded credentials (Postgres, MySQL, MongoDB)

**Entropy-based fallback:**
Any quoted string 20–64 characters long is checked with **Shannon entropy**
— a real information-theory measure of randomness. Strings above the
entropy threshold get flagged as a *possible* secret even if they don't
match any known vendor format, since custom/internal API keys won't match
a public pattern list. Findings already caught by a known-pattern match
are excluded from this fallback to avoid duplicate noise.

**Secrets are never printed in full** — every finding is masked (e.g.
`AKIA************MPLE`) so the tool itself doesn't become a new way to
leak the credential it just found.

## Installation

```bash
git clone https://github.com/Almabkhan/secret-detector
cd secret-detector
```

No external dependencies are required to run the scanner (standard
library only). `pytest` is only needed for the test suite.

## Usage

**Scan the included sample vulnerable files:**

```bash
python secret_detector.py sample_vulnerable_code/
```

**Scan any file or directory (e.g. your own project):**

```bash
python secret_detector.py /path/to/your/project
```

**Disable the entropy fallback** (known patterns only, fewer false positives):

```bash
python secret_detector.py . --no-entropy
```

**Raw JSON output** (useful for CI pipelines or feeding into other tools):

```bash
python secret_detector.py . --json
```

The scanner exits with a **non-zero exit code** when secrets are found,
so it can be dropped into a CI pipeline as a gate that fails the build if
a secret is detected.

## Example output

```text
=================================================================
  SECRET SCAN REPORT: sample_vulnerable_code/
=================================================================
  Findings: 9
-----------------------------------------------------------------

  [CRITICAL] AWS Access Key ID
    File  : sample_vulnerable_code/config.py:10
    Value : AKIA************MPLE

  [CRITICAL] GitHub Personal Access Token
    File  : sample_vulnerable_code/config.py:14
    Value : ghp_********************************7890

  [CRITICAL] Private Key Block
    File  : sample_vulnerable_code/id_rsa_backup.txt:1
    Value : ----***********************----

  [HIGH] Database Connection String
    File  : sample_vulnerable_code/config.py:17
    Value : post******************************************************tion

=================================================================
```

## How it works

1. `scan_path()` walks a file or directory (skipping `.git`,
   `node_modules`, binary file extensions, etc.) and calls `scan_file()`
   on each text file.
2. `scan_file()` checks every line against all 14 known-secret regex
   patterns, then against the generic high-entropy pattern — skipping any
   entropy candidate that overlaps a span already matched by a known
   pattern, so the same secret isn't reported twice.
3. `shannon_entropy()` calculates real information-theoretic entropy:
   more "random-looking" strings (varied characters, no repetition) score
   higher than predictable ones.
4. `mask_secret()` ensures no finding in the output ever contains the full
   secret value.

## Running the tests

```bash
pip install pytest
python -m pytest test_secret_detector.py -v
```

17 tests cover entropy calculation, masking, each known secret pattern
individually, the entropy fallback (including that it correctly stays
silent when disabled), directory scanning, and — importantly — that
**clean code with no secrets produces zero findings** (no false positives).

## Project structure

```text
secret-detector/
├── secret_detector.py         # main application
├── test_secret_detector.py    # unit tests
├── sample_vulnerable_code/
│   ├── config.py               # fake secrets for demo/testing
│   └── id_rsa_backup.txt       # fake private key for demo/testing
├── requirements.txt
└── README.md
```

## Limitations / possible extensions

- Regex-based detection can miss custom/obfuscated secret formats (the
  entropy fallback helps, but isn't perfect)
- Doesn't scan git *history* — only the current state of files on disk.
  A real tool like TruffleHog also scans every past commit, since a
  secret removed in a later commit still exists in git history
- Could be extended with a `.secretsignore` file (like `.gitignore`) to
  exclude known-safe false positives, or a pre-commit hook integration

## Disclaimer

All secrets in `sample_vulnerable_code/` are fake, non-functional values
created solely to demonstrate and test the detector. They are not real
credentials.
