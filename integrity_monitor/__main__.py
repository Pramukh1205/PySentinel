"""
CLI entry point for the PySentinel Integrity Monitor.

Usage:
    python -m integrity_monitor baseline  <directory>
    python -m integrity_monitor scan      <directory> --baseline <file>
    python -m integrity_monitor monitor   <directory> --baseline <file> [--interval 300]

Subcommands:
    baseline    Create a SHA-256 hash baseline of a directory.
    scan        One-time scan comparing current state against a baseline.
    monitor     Continuous monitoring loop with periodic scans.
"""

import argparse
import sys
from pathlib import Path

from integrity_monitor.hasher import create_baseline, save_baseline
from integrity_monitor.monitor import monitor_loop, run_scan
from integrity_monitor.reporter import generate_report
from integrity_monitor.config import DEFAULT_SCAN_INTERVAL_SECONDS


def cmd_baseline(args: argparse.Namespace) -> None:
    """Create and save a new baseline for the target directory."""
    target = Path(args.directory)
    if not target.is_dir():
        print(f"Error: '{target}' is not a valid directory.", file=sys.stderr)
        sys.exit(1)

    print(f"[*] Creating SHA-256 baseline for: {target.resolve()}")
    baseline = create_baseline(target)
    saved_path = save_baseline(baseline, target)
    print(f"[+] Baseline saved: {saved_path}")
    print(f"    Files hashed: {len(baseline)}")


def cmd_scan(args: argparse.Namespace) -> None:
    """Run a one-time integrity scan and generate a report."""
    target = Path(args.directory)
    baseline_path = Path(args.baseline) if args.baseline else None

    if not target.is_dir():
        print(f"Error: '{target}' is not a valid directory.", file=sys.stderr)
        sys.exit(1)
    if baseline_path and not baseline_path.is_file():
        print(f"Error: Baseline '{baseline_path}' not found.", file=sys.stderr)
        sys.exit(1)

    print(f"[*] Scanning: {target.resolve()}")
    if baseline_path:
        print(f"[*] Comparing against baseline: {baseline_path}")

    result = run_scan(target, baseline_path)

    # Print findings to console
    if result.findings:
        print(f"\n[!] {len(result.findings)} finding(s):\n")
        for f in result.findings:
            print(f"  [{f.severity}] {f.finding_type}")
            print(f"    File: {f.file_path}")
            print(f"    Detail: {f.detail}")
            print(f"    NIST: {', '.join(f.nist_controls)}")
            print(f"    Action: {f.remediation}")
            print()
    else:
        print("\n[OK] No integrity violations detected.")

    # Print spoofing results summary
    spoofed = [m for m in result.magic_byte_results if not m["is_match"]]
    if spoofed:
        print(f"[!] {len(spoofed)} file(s) with extension mismatch detected.")

    # Generate report
    report_path = generate_report(result)
    print(f"[+] Report saved: {report_path}")


def cmd_monitor(args: argparse.Namespace) -> None:
    """Start continuous integrity monitoring."""
    target = Path(args.directory)
    baseline_path = Path(args.baseline)

    if not target.is_dir():
        print(f"Error: '{target}' is not a valid directory.", file=sys.stderr)
        sys.exit(1)
    if not baseline_path.is_file():
        print(f"Error: Baseline '{baseline_path}' not found.", file=sys.stderr)
        sys.exit(1)

    print(f"[*] Starting continuous monitoring: {target.resolve()}")
    print(f"[*] Baseline: {baseline_path}")
    print(f"[*] Interval: {args.interval}s")
    print("[*] Press Ctrl+C to stop.\n")

    try:
        monitor_loop(target, baseline_path, args.interval)
    except KeyboardInterrupt:
        print("\n[*] Monitoring stopped by user.")


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="integrity-monitor",
        description="PySentinel — File Integrity Monitor with NIST SP 800-53 mapping",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # --- baseline ---
    p_baseline = subparsers.add_parser(
        "baseline",
        help="Create a SHA-256 hash baseline of a directory",
    )
    p_baseline.add_argument("directory", help="Directory to baseline")

    # --- scan ---
    p_scan = subparsers.add_parser(
        "scan",
        help="One-time integrity scan with report generation",
    )
    p_scan.add_argument("directory", help="Directory to scan")
    p_scan.add_argument(
        "--baseline", "-b",
        help="Path to a previously saved baseline JSON",
        default=None,
    )

    # --- monitor ---
    p_monitor = subparsers.add_parser(
        "monitor",
        help="Continuous integrity monitoring loop",
    )
    p_monitor.add_argument("directory", help="Directory to monitor")
    p_monitor.add_argument(
        "--baseline", "-b",
        required=True,
        help="Path to the reference baseline JSON",
    )
    p_monitor.add_argument(
        "--interval", "-i",
        type=int,
        default=DEFAULT_SCAN_INTERVAL_SECONDS,
        help=f"Seconds between scans (default: {DEFAULT_SCAN_INTERVAL_SECONDS})",
    )

    args = parser.parse_args()

    commands = {
        "baseline": cmd_baseline,
        "scan": cmd_scan,
        "monitor": cmd_monitor,
    }
    commands[args.command](args)


if __name__ == "__main__":
    main()
