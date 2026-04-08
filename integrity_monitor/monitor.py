"""
Integrity monitoring loop — orchestrates hash verification and magic byte scans.

Combines the hasher and magic_bytes modules into a unified scan pipeline:
  1. Compute fresh SHA-256 hashes for all files in the target directory.
  2. Compare against the stored baseline to detect added/modified/deleted files.
  3. Run magic byte validation to detect extension spoofing.
  4. Aggregate all findings into a structured report.

This implements the continuous monitoring aspect of NIST SI-7(1):
  "Perform integrity checks [...] on a regular basis."
"""

import time
from dataclasses import dataclass, field
from pathlib import Path

from integrity_monitor.hasher import (
    HashBaseline,
    compare_baselines,
    create_baseline,
    load_baseline,
    save_baseline,
)
from integrity_monitor.magic_bytes import MagicByteResult, scan_directory
from integrity_monitor.config import FINDING_NIST_MAP


@dataclass
class Finding:
    """A single security finding from an integrity scan."""

    finding_type: str        # e.g., "file_modified", "extension_spoofed"
    file_path: str
    severity: str
    nist_controls: list[str]
    detail: str
    remediation: str

    def to_dict(self) -> dict:
        return {
            "finding_type": self.finding_type,
            "file_path": self.file_path,
            "severity": self.severity,
            "nist_controls": self.nist_controls,
            "detail": self.detail,
            "remediation": self.remediation,
        }


@dataclass
class ScanResult:
    """Complete result of a single integrity scan cycle."""

    target_directory: str
    total_files_scanned: int = 0
    findings: list[Finding] = field(default_factory=list)
    magic_byte_results: list[dict] = field(default_factory=list)
    scan_duration_seconds: float = 0.0

    @property
    def finding_count_by_severity(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts

    def to_dict(self) -> dict:
        return {
            "target_directory": self.target_directory,
            "total_files_scanned": self.total_files_scanned,
            "finding_count": len(self.findings),
            "severity_summary": self.finding_count_by_severity,
            "scan_duration_seconds": round(self.scan_duration_seconds, 3),
            "findings": [f.to_dict() for f in self.findings],
            "magic_byte_validations": self.magic_byte_results,
        }


def _create_finding(finding_type: str, file_path: str, detail: str) -> Finding:
    """Build a Finding with NIST metadata looked up from the central config."""
    nist_info = FINDING_NIST_MAP.get(finding_type, {})
    return Finding(
        finding_type=finding_type,
        file_path=file_path,
        severity=nist_info.get("severity", "UNKNOWN"),
        nist_controls=nist_info.get("controls", []),
        detail=detail,
        remediation=nist_info.get("remediation", "Review manually."),
    )


def run_scan(
    target_dir: Path,
    baseline_path: Path | None = None,
) -> ScanResult:
    """Execute a full integrity scan against a target directory.

    If *baseline_path* is provided, the scan compares current state against
    that baseline.  If omitted, a new baseline is created (first-run mode).

    Args:
        target_dir: Directory to scan.
        baseline_path: Path to a previously saved baseline JSON, or None.

    Returns:
        A :class:`ScanResult` containing all findings.
    """
    target_dir = Path(target_dir).resolve()
    start_time = time.monotonic()

    result = ScanResult(target_directory=str(target_dir))

    # --- Step 1: Compute current hashes ---
    current_hashes: HashBaseline = create_baseline(target_dir)
    result.total_files_scanned = len(current_hashes)

    # --- Step 2: Compare against baseline (if available) ---
    if baseline_path is not None:
        old_hashes = load_baseline(baseline_path)
        changes = compare_baselines(old_hashes, current_hashes)

        for path in changes["added"]:
            result.findings.append(
                _create_finding("file_added", path, "New file detected since last baseline.")
            )

        for path in changes["deleted"]:
            result.findings.append(
                _create_finding("file_deleted", path, "File was present in baseline but is now missing.")
            )

        for path in changes["modified"]:
            result.findings.append(
                _create_finding(
                    "file_modified",
                    path,
                    f"Hash changed. Old: {old_hashes[path][:16]}... New: {current_hashes[path][:16]}...",
                )
            )

    # --- Step 3: Magic byte validation ---
    mb_results: list[MagicByteResult] = scan_directory(target_dir)
    for mbr in mb_results:
        result.magic_byte_results.append(mbr.to_dict())
        if not mbr.is_match and mbr.expected_signatures is not None:
            # Extension spoofing detected — CRITICAL finding
            result.findings.append(
                _create_finding("extension_spoofed", str(mbr.file_path), mbr.detail)
            )

    result.scan_duration_seconds = time.monotonic() - start_time
    return result


def monitor_loop(
    target_dir: Path,
    baseline_path: Path,
    interval_seconds: int,
    max_cycles: int | None = None,
) -> None:
    """Run continuous integrity monitoring at a fixed interval.

    Implements NIST SI-7(1) continuous monitoring.  Each cycle:
      1. Runs a full scan.
      2. Prints a summary to stdout.
      3. Sleeps for *interval_seconds*.

    Args:
        target_dir: Directory to monitor.
        baseline_path: Path to the reference baseline.
        interval_seconds: Seconds between scan cycles.
        max_cycles: Stop after this many cycles (None = run indefinitely).
    """
    cycle = 0
    while max_cycles is None or cycle < max_cycles:
        cycle += 1
        print(f"\n{'='*60}")
        print(f"  Integrity Scan — Cycle {cycle}")
        print(f"{'='*60}")

        scan = run_scan(target_dir, baseline_path)

        if scan.findings:
            print(f"\n  [!] {len(scan.findings)} finding(s) detected:\n")
            for f in scan.findings:
                print(f"    [{f.severity}] {f.finding_type}: {f.file_path}")
                print(f"             {f.detail}")
        else:
            print("\n  [OK] No integrity violations detected.")

        print(f"\n  Files scanned: {scan.total_files_scanned}")
        print(f"  Duration: {scan.scan_duration_seconds:.3f}s")
        print(f"  Next scan in {interval_seconds}s...")

        if max_cycles is not None and cycle >= max_cycles:
            break

        time.sleep(interval_seconds)
