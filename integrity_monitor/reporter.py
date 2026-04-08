"""
Structured JSON report generation for integrity scan results.

Produces audit-ready reports that include:
  - Scan metadata (timestamp, target, duration)
  - All findings with NIST control references and remediation steps
  - Magic byte validation results
  - Executive summary with severity counts

Reports are saved to the project's reports/ directory.  The JSON format
enables integration with SIEM tools, dashboards, or further automation.
"""

import json
from datetime import datetime, timezone
from pathlib import Path

from integrity_monitor.monitor import ScanResult
from integrity_monitor.config import NIST_CONTROLS, REPORTS_DIR


def generate_report(scan: ScanResult, report_name: str | None = None) -> Path:
    """Generate a structured JSON report from a scan result.

    The report includes an executive summary, detailed findings, NIST
    control descriptions, and a full magic byte audit trail.

    Args:
        scan: The completed :class:`ScanResult` to report on.
        report_name: Optional custom filename (without extension).

    Returns:
        Path to the saved report file.
    """
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    filename = f"{report_name or 'integrity_report'}_{timestamp}.json"
    report_path = REPORTS_DIR / filename

    # Collect all NIST controls referenced in findings
    referenced_controls: set[str] = set()
    for finding in scan.findings:
        referenced_controls.update(finding.nist_controls)

    # Build the control reference section
    control_details = {
        ctrl_id: NIST_CONTROLS[ctrl_id]
        for ctrl_id in sorted(referenced_controls)
        if ctrl_id in NIST_CONTROLS
    }

    report = {
        "report_metadata": {
            "title": "File Integrity Monitoring — Security Audit Report",
            "generated_utc": timestamp,
            "framework": "NIST SP 800-53 Rev. 5",
            "tool": "PySentinel Integrity Monitor",
            "target_directory": scan.target_directory,
        },
        "executive_summary": {
            "total_files_scanned": scan.total_files_scanned,
            "total_findings": len(scan.findings),
            "severity_breakdown": scan.finding_count_by_severity,
            "scan_duration_seconds": round(scan.scan_duration_seconds, 3),
            "verdict": (
                "PASS — No integrity violations detected."
                if not scan.findings
                else f"FAIL — {len(scan.findings)} finding(s) require attention."
            ),
        },
        "findings": [f.to_dict() for f in scan.findings],
        "nist_controls_referenced": control_details,
        "magic_byte_audit": scan.magic_byte_results,
    }

    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report_path
