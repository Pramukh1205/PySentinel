"""
Central configuration for the Modular SOC Auditing Framework.

Contains NIST SP 800-53 control mappings, magic byte signatures for
forensic file validation, and shared constants used across all modules.

Reference: NIST SP 800-53 Rev. 5 — Security and Privacy Controls
https://csrc.nist.gov/publications/detail/sp/800-53/rev-5/final
"""

from pathlib import Path
from typing import Final


# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

PROJECT_ROOT: Final[Path] = Path(__file__).resolve().parent.parent
REPORTS_DIR: Final[Path] = PROJECT_ROOT / "reports"
BASELINE_DIR: Final[Path] = PROJECT_ROOT / ".baselines"

# ---------------------------------------------------------------------------
# Risk severity levels
# ---------------------------------------------------------------------------

SEVERITY_CRITICAL: Final[str] = "CRITICAL"
SEVERITY_HIGH: Final[str] = "HIGH"
SEVERITY_MEDIUM: Final[str] = "MEDIUM"
SEVERITY_LOW: Final[str] = "LOW"
SEVERITY_INFO: Final[str] = "INFO"

# ---------------------------------------------------------------------------
# NIST SP 800-53 control mappings for integrity monitoring
# ---------------------------------------------------------------------------
# SI-7  : Software, Firmware, and Information Integrity
# SI-7(1): Integrity Checks — automated detection of unauthorized changes
# SI-7(6): Cryptographic Protection — SHA-256 for integrity verification
# CM-3  : Configuration Change Control
# AU-9  : Protection of Audit Information
# IR-4  : Incident Handling
# ---------------------------------------------------------------------------

NIST_CONTROLS: Final[dict[str, dict[str, str]]] = {
    "SI-7": {
        "title": "Software, Firmware, and Information Integrity",
        "description": (
            "Employ integrity verification tools to detect unauthorized "
            "changes to software, firmware, and information."
        ),
    },
    "SI-7(1)": {
        "title": "Integrity Checks",
        "description": (
            "Perform integrity checks on software, firmware, and information "
            "at startup, at transitional states, and on a regular basis."
        ),
    },
    "SI-7(6)": {
        "title": "Cryptographic Protection",
        "description": (
            "Use cryptographic mechanisms (e.g., SHA-256) to validate the "
            "integrity of software, firmware, and information."
        ),
    },
    "CM-3": {
        "title": "Configuration Change Control",
        "description": (
            "Track, review, approve/disapprove, and log changes to "
            "organizational systems."
        ),
    },
    "AU-9": {
        "title": "Protection of Audit Information",
        "description": (
            "Protect audit information and audit logging tools from "
            "unauthorized access, modification, and deletion."
        ),
    },
    "IR-4": {
        "title": "Incident Handling",
        "description": (
            "Implement an incident handling capability that includes "
            "preparation, detection, analysis, containment, eradication, "
            "and recovery."
        ),
    },
}

# Maps each finding type to its relevant NIST controls and severity.
FINDING_NIST_MAP: Final[dict[str, dict[str, str | list[str]]]] = {
    "file_modified": {
        "severity": SEVERITY_HIGH,
        "controls": ["SI-7", "SI-7(1)", "CM-3"],
        "remediation": (
            "Investigate the unauthorized modification. Compare with known-good "
            "backup. If malicious, isolate the system and initiate IR-4 incident "
            "handling procedures."
        ),
    },
    "file_added": {
        "severity": SEVERITY_MEDIUM,
        "controls": ["SI-7", "CM-3"],
        "remediation": (
            "Verify the origin of the new file. If unexpected, quarantine and "
            "scan for malware. Review change control logs (CM-3)."
        ),
    },
    "file_deleted": {
        "severity": SEVERITY_HIGH,
        "controls": ["SI-7", "AU-9", "CM-3"],
        "remediation": (
            "Determine if deletion was authorized. Restore from backup if "
            "needed. Review audit logs for the responsible actor."
        ),
    },
    "extension_spoofed": {
        "severity": SEVERITY_CRITICAL,
        "controls": ["SI-7", "SI-7(6)", "IR-4"],
        "remediation": (
            "CRITICAL: File extension does not match its binary signature. "
            "This is a strong indicator of social engineering or malware. "
            "Quarantine immediately and initiate incident response (IR-4)."
        ),
    },
    "hash_algorithm_weak": {
        "severity": SEVERITY_CRITICAL,
        "controls": ["SI-7(6)"],
        "remediation": (
            "Replace MD5/SHA-1 with SHA-256 or stronger for integrity checks. "
            "MD5 is vulnerable to collision attacks (CVE-2004-2761)."
        ),
    },
}

# ---------------------------------------------------------------------------
# Magic byte signatures for forensic file-type validation
# ---------------------------------------------------------------------------
# Each entry maps a lowercase file extension to a tuple of possible
# magic byte sequences (some formats have multiple valid headers).
#
# Sources:
#   - https://en.wikipedia.org/wiki/List_of_file_signatures
#   - Gary Kessler's File Signature Table
# ---------------------------------------------------------------------------

MAGIC_BYTES: Final[dict[str, list[bytes]]] = {
    # Images
    ".jpg":  [b"\xFF\xD8\xFF"],
    ".jpeg": [b"\xFF\xD8\xFF"],
    ".png":  [b"\x89PNG\r\n\x1A\n"],
    ".gif":  [b"GIF87a", b"GIF89a"],
    ".bmp":  [b"BM"],
    ".webp": [b"RIFF"],          # RIFF container; further bytes specify WEBP
    ".ico":  [b"\x00\x00\x01\x00"],

    # Documents
    ".pdf":  [b"%PDF"],
    ".doc":  [b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"],  # OLE2 compound
    ".docx": [b"PK\x03\x04"],                           # ZIP-based OOXML
    ".xls":  [b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"],
    ".xlsx": [b"PK\x03\x04"],
    ".ppt":  [b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"],
    ".pptx": [b"PK\x03\x04"],

    # Archives
    ".zip":  [b"PK\x03\x04", b"PK\x05\x06"],
    ".rar":  [b"Rar!\x1A\x07"],
    ".7z":   [b"7z\xBC\xAF\x27\x1C"],
    ".gz":   [b"\x1F\x8B"],
    ".tar":  [b"ustar"],         # at offset 257; handled specially in code

    # Executables — key for detecting disguised malware
    ".exe":  [b"MZ"],
    ".dll":  [b"MZ"],
    ".elf":  [b"\x7FELF"],       # Linux executables
    ".msi":  [b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"],

    # Scripts — text-based formats without guaranteed magic bytes.
    # Listed in SOFT_CHECK_EXTENSIONS below; only flagged when the header
    # matches a known *dangerous* binary signature (e.g., MZ executable).
    ".sh":   [b"#!/"],
    ".py":   [b"#!/", b"#!"],
    ".bat":  [b"@echo", b"@ECHO", b"REM ", b"rem "],
    ".ps1":  [b"#!", b"param", b"$"],

    # Audio / Video
    ".mp3":  [b"ID3", b"\xFF\xFB", b"\xFF\xF3"],
    ".mp4":  [b"\x00\x00\x00\x18ftypmp4", b"\x00\x00\x00\x1Cftypisom",
              b"\x00\x00\x00\x20ftypisom", b"ftyp"],
    ".wav":  [b"RIFF"],
    ".avi":  [b"RIFF"],
    ".mkv":  [b"\x1A\x45\xDF\xA3"],
}

# Extensions for text-based scripts that rarely have magic bytes.
# For these, we only flag a mismatch when the header matches a known
# *dangerous* binary type (e.g., MZ executable).  A plain-text .py file
# without a shebang is normal and should NOT be flagged.
SOFT_CHECK_EXTENSIONS: Final[set[str]] = {".py", ".sh", ".bat", ".ps1", ".js", ".ts", ".rb"}

# Signatures that are always dangerous when found in non-executable extensions.
DANGEROUS_SIGNATURES: Final[list[tuple[bytes, str]]] = [
    (b"MZ", "Windows PE executable"),
    (b"\x7FELF", "Linux ELF executable"),
    (b"\xCA\xFE\xBA\xBE", "macOS Mach-O / Java class"),
]

# Maximum bytes to read for magic byte validation.
# Longest signature in our table is 12 bytes; 16 gives comfortable headroom.
MAGIC_READ_SIZE: Final[int] = 16

# ---------------------------------------------------------------------------
# Monitoring defaults
# ---------------------------------------------------------------------------

DEFAULT_SCAN_INTERVAL_SECONDS: Final[int] = 300  # 5 minutes
DEFAULT_HASH_ALGORITHM: Final[str] = "sha256"
