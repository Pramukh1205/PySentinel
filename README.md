# PySentinel: Forensic Data Integrity & Spoofing Detection

A command-line file integrity monitoring tool that uses **SHA-256 cryptographic hashing** and **magic byte (file signature) validation** to detect unauthorized file modifications, deletions, and extension-spoofing attacks.

All detections are mapped to **NIST SP 800-53 Rev. 5** security controls, and scan results are exported as structured JSON reports suitable for SIEM ingestion or manual audit review.

> **Academic Context:** This project was developed as a hands-on exercise in the **Network Security** and **Assets, Threats, and Vulnerabilities** domains of the [Google Cybersecurity Professional Certificate](https://www.coursera.org/professional-certificates/google-cybersecurity). It demonstrates practical application of integrity monitoring, cryptographic verification, and forensic analysis concepts.

---

## Architectural Overview

PySentinel operates in two complementary detection layers:

### Layer 1 — SHA-256 Integrity Verification

The tool creates a **baseline** — a JSON snapshot containing the SHA-256 hash of every file in a monitored directory. On subsequent scans, it recomputes hashes and compares them against the baseline to detect three classes of change:

- **Modified files** — hash differs from baseline (content was altered)
- **Added files** — present on disk but absent from baseline
- **Deleted files** — present in baseline but missing from disk

**Why SHA-256 over MD5?** MD5 is a 128-bit hash that is cryptographically broken. In 2004, researchers demonstrated practical collision attacks (Wang et al.), and in 2012, the [Flame malware](https://en.wikipedia.org/wiki/Flame_(malware)) exploited an MD5 collision to forge a Microsoft code-signing certificate. SHA-256 (256-bit, SHA-2 family) has no known collision attacks and is the algorithm specified by NIST SP 800-53 control SI-7(6) for integrity verification.

### Layer 2 — Magic Byte (File Signature) Validation

Every binary file format starts with a fixed byte sequence — its "magic number." For example:

| Format | Magic Bytes | Hex |
|--------|------------|-----|
| JPEG | `FF D8 FF` | `\xFF\xD8\xFF` |
| PNG | `89 50 4E 47` | `\x89PNG` |
| Windows PE (.exe) | `4D 5A` | `MZ` |
| PDF | `25 50 44 46` | `%PDF` |
| ZIP / OOXML | `50 4B 03 04` | `PK\x03\x04` |

The file extension (`.jpg`, `.exe`, `.pdf`) is just a label — it has no effect on the actual content. An attacker can rename `malware.exe` to `report.pdf`, and the operating system will display a PDF icon. PySentinel reads the actual binary header and compares it against the claimed extension.

A mismatch — such as a `.jpg` file containing `MZ` (executable) headers — is flagged as **extension spoofing**, a strong indicator of social engineering or malware delivery.

---

## NIST SP 800-53 Control Mapping

Every finding is mapped to the specific NIST controls it relates to:

| Detection | Severity | NIST Controls | Description |
|-----------|----------|---------------|-------------|
| File Modified | HIGH | SI-7, SI-7(1), CM-3 | Unauthorized content change detected via hash comparison |
| File Added | MEDIUM | SI-7, CM-3 | Unexpected new file appeared in monitored directory |
| File Deleted | HIGH | SI-7, AU-9, CM-3 | File present in baseline is now missing |
| Extension Spoofed | CRITICAL | SI-7, SI-7(6), IR-4 | Binary signature does not match file extension |

### Referenced Controls

| Control | Title |
|---------|-------|
| **SI-7** | Software, Firmware, and Information Integrity |
| **SI-7(1)** | Integrity Checks — periodic automated verification |
| **SI-7(6)** | Cryptographic Protection — SHA-256 for integrity validation |
| **CM-3** | Configuration Change Control |
| **AU-9** | Protection of Audit Information |
| **IR-4** | Incident Handling — preparation, detection, containment, recovery |

---

## Project Structure

```
cybersec-portfolio/
├── integrity_monitor/
│   ├── __main__.py        # CLI entry point (baseline, scan, monitor)
│   ├── hasher.py          # SHA-256 hashing, baseline create/save/load/compare
│   ├── magic_bytes.py     # Magic byte validation and spoofing detection
│   ├── monitor.py         # Scan orchestration and finding aggregation
│   └── reporter.py        # Structured JSON report generation
├── shared/
│   └── config.py          # NIST mappings, magic byte signatures, constants
├── reports/               # Generated scan reports (JSON)
├── pyproject.toml
└── README.md
```

---

## Installation

**Prerequisites:** [uv](https://docs.astral.sh/uv/) (Python package manager)

```bash
# Clone the repository
git clone https://github.com/<your-username>/cybersec-portfolio.git
cd cybersec-portfolio

# Create virtual environment and install (uv handles Python automatically)
uv venv --python 3.12
uv sync
```

No other dependencies are required — PySentinel uses only the Python standard library.

---

## Usage

### 1. Create a Baseline

Snapshot the current state of a directory. This is your trusted reference point.

```bash
uv run python -m integrity_monitor baseline /path/to/monitor
```

Output:
```
[*] Creating SHA-256 baseline for: /path/to/monitor
[+] Baseline saved: .baselines/monitor_20260408T120000Z.json
    Files hashed: 42
```

### 2. Run a One-Time Scan

Compare the current directory state against a saved baseline. Generates a JSON report.

```bash
uv run python -m integrity_monitor scan /path/to/monitor --baseline .baselines/monitor_20260408T120000Z.json
```

Output:
```
[*] Scanning: /path/to/monitor
[*] Comparing against baseline: .baselines/monitor_20260408T120000Z.json

[!] 2 finding(s):

  [CRITICAL] extension_spoofed
    File: /path/to/monitor/photo.jpg
    Detail: SPOOFING DETECTED: File has extension '.jpg' but its binary
            signature indicates it is actually a Windows executable (.exe).
    NIST: SI-7, SI-7(6), IR-4

  [HIGH] file_modified
    File: config.yaml
    Detail: Hash changed. Old: 8bfe26bd... New: 7b62d3aa...
    NIST: SI-7, SI-7(1), CM-3

[+] Report saved: reports/integrity_report_20260408T120100Z.json
```

### 3. Continuous Monitoring

Run periodic scans at a fixed interval (default: 300 seconds).

```bash
uv run python -m integrity_monitor monitor /path/to/monitor \
    --baseline .baselines/monitor_20260408T120000Z.json \
    --interval 60
```

Press `Ctrl+C` to stop.

---

## Report Format

Reports are saved as structured JSON in the `reports/` directory. Each report contains:

- **Executive summary** — file count, finding count, severity breakdown, pass/fail verdict
- **Detailed findings** — finding type, affected file, severity, NIST controls, remediation steps
- **NIST control reference** — full descriptions of all referenced controls
- **Magic byte audit trail** — hex headers and validation results for every scanned file

---

## License

MIT
