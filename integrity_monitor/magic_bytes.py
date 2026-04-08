"""
Magic byte (file signature) validation for extension-spoofing detection.

Every binary file format begins with a fixed sequence of bytes — its "magic
number" or file signature.  For example, JPEG files always start with
``FF D8 FF`` and Windows executables start with ``MZ`` (the initials of
Mark Zbikowski, the DOS engineer who designed the format).

The file *extension* (e.g., .jpg, .exe) is just a label stored in the
filename string — it has zero effect on the file's actual content.  An
attacker can rename ``malware.exe`` to ``report.pdf``.  The operating
system displays a PDF icon, but the binary content is still an executable.

This module reads the first few bytes of each file and compares them
against known signatures from ``shared.config.MAGIC_BYTES``.  A mismatch
between the extension and the actual signature is flagged as **extension
spoofing** — a CRITICAL finding under NIST SI-7 and IR-4, because it is
a strong indicator of social engineering or malware delivery.
"""

from pathlib import Path

from integrity_monitor.config import (
    DANGEROUS_SIGNATURES,
    MAGIC_BYTES,
    MAGIC_READ_SIZE,
    SOFT_CHECK_EXTENSIONS,
)


class MagicByteResult:
    """Result of validating a single file's magic bytes."""

    __slots__ = (
        "file_path",
        "extension",
        "expected_signatures",
        "actual_header",
        "is_match",
        "detail",
    )

    def __init__(
        self,
        file_path: Path,
        extension: str,
        expected_signatures: list[bytes] | None,
        actual_header: bytes,
        is_match: bool,
        detail: str,
    ) -> None:
        self.file_path = file_path
        self.extension = extension
        self.expected_signatures = expected_signatures
        self.actual_header = actual_header
        self.is_match = is_match
        self.detail = detail

    def to_dict(self) -> dict:
        """Serialize to a JSON-safe dictionary for reporting."""
        return {
            "file": str(self.file_path),
            "extension": self.extension,
            "actual_header_hex": self.actual_header.hex(" ").upper(),
            "is_match": self.is_match,
            "detail": self.detail,
        }


def validate_magic_bytes(file_path: Path) -> MagicByteResult:
    """Check whether a file's binary header matches its extension.

    Workflow:
        1. Extract the file extension and normalize to lowercase.
        2. Look up expected magic byte signatures in the config.
        3. Read the first ``MAGIC_READ_SIZE`` bytes from the file.
        4. Check if the header starts with any of the expected signatures.

    Args:
        file_path: Path to the file to validate.

    Returns:
        A :class:`MagicByteResult` describing the validation outcome.
    """
    file_path = Path(file_path)
    extension = file_path.suffix.lower()

    # Read the file header
    try:
        with open(file_path, "rb") as f:
            header = f.read(MAGIC_READ_SIZE)
    except (PermissionError, OSError) as err:
        return MagicByteResult(
            file_path=file_path,
            extension=extension,
            expected_signatures=None,
            actual_header=b"",
            is_match=False,
            detail=f"Could not read file: {err}",
        )

    # If the extension isn't in our signature database, we can't validate
    if extension not in MAGIC_BYTES:
        return MagicByteResult(
            file_path=file_path,
            extension=extension,
            expected_signatures=None,
            actual_header=header,
            is_match=True,  # No mismatch if we can't check
            detail=f"Extension '{extension}' not in signature database — skipped.",
        )

    expected = MAGIC_BYTES[extension]

    # Compare the header against every valid signature for this extension
    matched = any(header.startswith(sig) for sig in expected)

    # Soft-check extensions (scripts): text files that often lack magic bytes.
    # Only flag if the header matches a known dangerous binary signature.
    if not matched and extension in SOFT_CHECK_EXTENSIONS:
        danger = _check_dangerous_header(header)
        if danger:
            return MagicByteResult(
                file_path=file_path,
                extension=extension,
                expected_signatures=expected,
                actual_header=header,
                is_match=False,
                detail=(
                    f"SPOOFING DETECTED: File has extension '{extension}' but "
                    f"its binary signature indicates it is actually {danger}. "
                    f"This is a strong indicator of social engineering or malware."
                ),
            )
        # Plain text without a shebang — normal for script files
        return MagicByteResult(
            file_path=file_path,
            extension=extension,
            expected_signatures=expected,
            actual_header=header,
            is_match=True,
            detail=(
                f"Script file '{extension}' has no shebang — normal for "
                f"text-based scripts. No dangerous binary signatures found."
            ),
        )

    if matched:
        return MagicByteResult(
            file_path=file_path,
            extension=extension,
            expected_signatures=expected,
            actual_header=header,
            is_match=True,
            detail="File signature matches extension — file is authentic.",
        )

    # MISMATCH: The file claims to be one type but is actually another.
    # Attempt to identify what the file actually is.
    actual_type = _identify_actual_type(header)

    return MagicByteResult(
        file_path=file_path,
        extension=extension,
        expected_signatures=expected,
        actual_header=header,
        is_match=False,
        detail=(
            f"SPOOFING DETECTED: File has extension '{extension}' but its "
            f"binary signature indicates it is actually {actual_type}. "
            f"This is a strong indicator of social engineering or malware."
        ),
    )


def _check_dangerous_header(header: bytes) -> str | None:
    """Check if a header matches a known dangerous binary signature.

    Used for soft-check extensions (scripts) where the absence of a
    shebang is normal, but the presence of an executable signature is not.

    Args:
        header: The first bytes of the file.

    Returns:
        Description of the dangerous type, or None if safe.
    """
    for signature, description in DANGEROUS_SIGNATURES:
        if header.startswith(signature):
            return description
    return None


def _identify_actual_type(header: bytes) -> str:
    """Attempt to identify the true file type from its header bytes.

    Iterates over all known signatures in the config and returns the
    first matching extension.  This tells the analyst what the file
    *really* is — e.g., "a .exe (Windows executable)".

    Args:
        header: The first bytes of the file.

    Returns:
        A human-readable description of the detected type, or
        'an unknown binary type' if no match is found.
    """
    for ext, signatures in MAGIC_BYTES.items():
        if any(header.startswith(sig) for sig in signatures):
            type_names = {
                ".exe": "a Windows executable (.exe)",
                ".dll": "a Windows DLL (.dll)",
                ".elf": "a Linux ELF executable",
                ".sh": "a shell script (.sh)",
                ".py": "a Python script (.py)",
                ".pdf": "a PDF document (.pdf)",
                ".zip": "a ZIP archive (.zip)",
                ".docx": "an Office OOXML document (.docx/.xlsx/.pptx)",
                ".jpg": "a JPEG image (.jpg)",
                ".png": "a PNG image (.png)",
                ".gif": "a GIF image (.gif)",
                ".mp3": "an MP3 audio file (.mp3)",
                ".gz": "a gzip archive (.gz)",
                ".rar": "a RAR archive (.rar)",
                ".7z": "a 7-Zip archive (.7z)",
            }
            return type_names.get(ext, f"a '{ext}' file")

    return "an unknown binary type"


def scan_directory(target_dir: Path) -> list[MagicByteResult]:
    """Validate magic bytes for every file in a directory tree.

    Args:
        target_dir: Root directory to scan recursively.

    Returns:
        List of :class:`MagicByteResult` objects, one per file.
    """
    results: list[MagicByteResult] = []
    target_dir = target_dir.resolve()

    for file_path in sorted(target_dir.rglob("*")):
        if not file_path.is_file():
            continue
        if any(part.startswith(".") for part in file_path.relative_to(target_dir).parts):
            continue
        results.append(validate_magic_bytes(file_path))

    return results
