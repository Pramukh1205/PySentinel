"""
SHA-256 file hashing and baseline management.

Implements NIST SI-7(6) — Cryptographic Protection: uses SHA-256 to create
and verify file integrity baselines.  A baseline is a JSON snapshot of every
file's hash within a monitored directory.  Comparing a fresh scan against the
baseline reveals added, modified, and deleted files.

Why SHA-256 and not MD5?
    MD5 produces a 128-bit digest and is vulnerable to practical collision
    attacks (Wang et al., 2004).  Real-world exploits include the Flame
    malware (2012), which forged a Microsoft code-signing certificate using
    an MD5 collision.  SHA-256 (256-bit, SHA-2 family) has no known collision
    attacks and is the algorithm recommended by NIST SP 800-53 SI-7(6) for
    integrity verification.
"""

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import TypeAlias

from integrity_monitor.config import BASELINE_DIR, DEFAULT_HASH_ALGORITHM

# file_path (relative to monitored root) -> hex digest
HashBaseline: TypeAlias = dict[str, str]


def compute_sha256(file_path: Path, *, chunk_size: int = 8192) -> str:
    """Compute the SHA-256 hex digest of a file.

    Reads in chunks to handle large files without loading them entirely
    into memory — important when monitoring directories that may contain
    multi-gigabyte database dumps or disk images.

    Args:
        file_path: Absolute or relative path to the target file.
        chunk_size: Bytes per read iteration (default 8 KiB).

    Returns:
        Lowercase hex string of the SHA-256 digest.

    Raises:
        FileNotFoundError: If *file_path* does not exist.
        PermissionError: If the file cannot be read.
    """
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        while chunk := f.read(chunk_size):
            sha256.update(chunk)
    return sha256.hexdigest()


def create_baseline(target_dir: Path) -> HashBaseline:
    """Walk *target_dir* and compute SHA-256 hashes for every file.

    Skips hidden directories (names starting with '.') and the baseline
    storage directory itself to avoid self-referencing loops.

    Args:
        target_dir: The directory to baseline.

    Returns:
        A dict mapping relative file paths (POSIX-style) to hex digests.
    """
    baseline: HashBaseline = {}
    target_dir = target_dir.resolve()

    for file_path in sorted(target_dir.rglob("*")):
        # Skip directories, hidden paths, and our own baseline storage
        if not file_path.is_file():
            continue
        if any(part.startswith(".") for part in file_path.relative_to(target_dir).parts):
            continue

        relative_key = file_path.relative_to(target_dir).as_posix()
        try:
            baseline[relative_key] = compute_sha256(file_path)
        except (PermissionError, OSError) as err:
            # Log but don't halt — partial baselines are still useful
            baseline[relative_key] = f"ERROR: {err}"

    return baseline


def save_baseline(baseline: HashBaseline, target_dir: Path) -> Path:
    """Persist a baseline to disk as timestamped JSON.

    Baselines are stored in the project's .baselines/ directory, named
    by the monitored directory and creation timestamp.

    Args:
        baseline: The hash map from :func:`create_baseline`.
        target_dir: The directory that was scanned (used for naming).

    Returns:
        Path to the saved baseline JSON file.
    """
    BASELINE_DIR.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    safe_name = target_dir.resolve().name or "root"
    filename = f"{safe_name}_{timestamp}.json"
    output_path = BASELINE_DIR / filename

    payload = {
        "metadata": {
            "target_directory": str(target_dir.resolve()),
            "created_utc": timestamp,
            "algorithm": DEFAULT_HASH_ALGORITHM,
            "file_count": len(baseline),
            "nist_control": "SI-7(6) — Cryptographic Protection",
        },
        "hashes": baseline,
    }

    output_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return output_path


def load_baseline(baseline_path: Path) -> HashBaseline:
    """Load a previously saved baseline from JSON.

    Args:
        baseline_path: Path to a baseline JSON file.

    Returns:
        The hash map stored in the baseline.

    Raises:
        FileNotFoundError: If *baseline_path* does not exist.
        KeyError: If the JSON structure is invalid.
    """
    data = json.loads(baseline_path.read_text(encoding="utf-8"))
    return data["hashes"]


def compare_baselines(
    old: HashBaseline,
    new: HashBaseline,
) -> dict[str, list[str]]:
    """Compare two baselines to detect integrity changes.

    Categorizes every difference into one of three finding types that map
    directly to NIST controls (see shared/config.py FINDING_NIST_MAP):
      - file_added   : present in *new* but not *old*
      - file_deleted : present in *old* but not *new*
      - file_modified: present in both but hash differs

    Args:
        old: The reference (trusted) baseline.
        new: The current scan results.

    Returns:
        Dict with keys ``added``, ``deleted``, ``modified``, each mapping
        to a list of relative file paths.
    """
    old_keys = set(old)
    new_keys = set(new)

    added = sorted(new_keys - old_keys)
    deleted = sorted(old_keys - new_keys)
    modified = sorted(
        path for path in old_keys & new_keys
        if old[path] != new[path]
    )

    return {"added": added, "deleted": deleted, "modified": modified}
