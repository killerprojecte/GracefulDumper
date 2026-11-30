"""Render locator findings without inferring addresses or rewriting source files."""

from __future__ import annotations

import copy
import html
import json
import tempfile
from pathlib import Path
from typing import Any


_OUTPUT_NAMES = (
    "report.json",
    "report.html",
    "ffi.replace.rs",
    "proto-names.replace.rs",
)
_SOURCE_SUFFIXES = {".rs", ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".py"}
_SOURCE_DIRECTORY_NAMES = {"src", "source", "include"}


def _comment(value: Any) -> str:
    """Keep untrusted data on one // comment line, including Unicode controls."""
    text = str(value)
    safe = []
    for char in text:
        codepoint = ord(char)
        if char in "\r\n\t" or not char.isprintable():
            if codepoint <= 0xFF:
                safe.append(f"\\x{codepoint:02x}")
            elif codepoint <= 0xFFFF:
                safe.append(f"\\u{codepoint:04x}")
            else:
                safe.append(f"\\U{codepoint:08x}")
        else:
            safe.append(char)
    return "".join(safe)


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, indent=2)


def _escaped(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _has_source(entry: dict[str, Any]) -> bool:
    source = entry.get("replacement_source")
    return (
        entry.get("status") == "unique_candidate"
        and entry.get("compatibility") == "manual_review"
        and isinstance(source, str)
        and bool(source.strip())
    )


def _prepare(report: dict[str, Any]) -> dict[str, Any]:
    """Sanitize a private copy; callers retain their original analysis object."""
    result = copy.deepcopy(report)
    for group in ("functions", "layout", "protocol"):
        for entry in result.get(group, []):
            if _has_source(entry):
                continue
            source = entry.get("replacement_source")
            entry["replacement_source"] = None
            if source is not None:
                failures = []
                if entry.get("status") != "unique_candidate":
                    failures.append("status is not unique_candidate")
                if entry.get("compatibility") != "manual_review":
                    failures.append("compatibility is not manual_review")
                if not isinstance(source, str) or not source.strip():
                    failures.append("replacement_source is not a non-empty Rust block")
                diagnostics = entry.setdefault("replacement_diagnostics", [])
                if not isinstance(diagnostics, list):
                    diagnostics = [diagnostics]
                    entry["replacement_diagnostics"] = diagnostics
                diagnostics.append("Suppressed replacement_source: " + "; ".join(failures))
    return result


def _rust_header(title: str) -> list[str]:
    return [
        "// " + title,
        "// WARNING: Copy reviewed blocks individually; NEVER overwrite a whole source file.",
        "// A unique address does NOT establish ABI, layout, signature or protocol safety.",
        "// These blocks still require manual review against the exact input binary.",
        "",
    ]


def _rust_entry(entry: dict[str, Any], sha256: Any) -> list[str]:
    lines = []
    for name, value in (
        ("target_file", entry.get("target_file", "")),
        ("symbol", entry.get("symbol", "")),
        ("input_sha256", sha256),
        ("status", entry.get("status", "")),
        ("compatibility", entry.get("compatibility", "")),
        ("reason", entry.get("reason", "")),
    ):
        lines.append(f"// {name}: {_comment(value)}")
    for field in ("role", "abi"):
        if field in entry:
            lines.append(f"// {field}: " + _comment(_json(entry[field])))
    for evidence in entry.get("evidence", []):
        lines.append("// evidence: " + _comment(evidence))
    # Related wrappers describe different semantics, not alternate target entries.
    for index, related in enumerate(entry.get("related_candidates", [])):
        lines.append(f"// related_candidate[{index}]: " + _comment(_json(related)))
    candidates = entry.get("candidates", [])
    if not candidates:
        lines.append("// candidates: []")
    for index, candidate in enumerate(candidates):
        lines.append(f"// candidate[{index}]: " + _comment(_json(candidate)))
    for diagnostic in entry.get("replacement_diagnostics", []):
        lines.append("// diagnostic: " + _comment(diagnostic))
    if _has_source(entry):
        # Only the analysis core supplies Rust. Never synthesize it from a score/RVA.
        lines.append(entry["replacement_source"].rstrip("\r\n"))
    else:
        reason = entry.get("reason") or "; ".join(
            str(item) for item in entry.get("replacement_diagnostics", [])
        ) or "No approved replacement source supplied by analysis core"
        lines.append(
            "// UNRESOLVED: " + _comment(entry.get("symbol", "")) + " " + _comment(reason)
        )
    lines.append("")
    return lines


def _rust(report: dict[str, Any], groups: tuple[str, ...], title: str) -> str:
    lines = _rust_header(title)
    sha256 = report.get("input", {}).get("sha256", "")
    for group in groups:
        lines.append("// ----- " + group + " -----")
        lines.append("")
        for entry in report.get(group, []):
            lines.extend(_rust_entry(entry, sha256))
    return "\n".join(lines) + "\n"


def _html_report(report: dict[str, Any]) -> str:
    # Every dynamic value is escaped, even JSON nested in <pre> elements.
    parts = [
        "<!doctype html>",
        '<html lang="en"><head><meta charset="utf-8">',
        '<meta http-equiv="Content-Security-Policy" '
        'content="default-src &#39;none&#39;; style-src &#39;unsafe-inline&#39;">',
        "<title>ZZZ locator report</title>",
        "<style>body{font:15px system-ui,sans-serif;margin:2rem;max-width:100rem}"
        "table{border-collapse:collapse;width:100%;margin-bottom:1rem}"
        "th,td{border:1px solid #888;padding:.5rem;text-align:left;vertical-align:top}"
        "pre{white-space:pre-wrap;overflow-wrap:anywhere}"
        ".warning{border:2px solid #a60;padding:1rem}</style></head><body>",
        "<h1>ZZZ locator report</h1>",
        '<p class="warning">Manual review required. Copy Rust blocks individually, '
        "never overwrite complete source files. Unique candidates do not guarantee "
        "ABI, layout, signature or protocol compatibility.</p>",
        "<h2>Input</h2><pre>" + _escaped(_json(report.get("input", {}))) + "</pre>",
        "<h2>Analysis</h2><pre>" + _escaped(_json(report.get("analysis", {}))) + "</pre>",
    ]
    for group in ("functions", "layout", "protocol"):
        parts.append("<h2>" + group + "</h2>")
        parts.append(
            "<table><thead><tr><th>Symbol</th><th>Target file</th><th>Status</th>"
            "<th>Compatibility</th><th>Details</th></tr></thead><tbody>"
        )
        for entry in report.get(group, []):
            parts.append("<tr>")
            for field in ("symbol", "target_file", "status", "compatibility"):
                parts.append("<td>" + _escaped(entry.get(field, "")) + "</td>")
            parts.append("<td><pre>" + _escaped(_json(entry)) + "</pre></td></tr>")
        parts.append("</tbody></table>")
    parts.append("</body></html>\n")
    return "\n".join(parts)


def _check_destination(out_dir: Path, report: dict[str, Any]) -> None:
    """Conservatively refuse source trees and symlink-based file clobbering."""
    resolved = out_dir.resolve()
    for directory in (resolved, *resolved.parents):
        if directory.is_dir() and directory.name.lower() in _SOURCE_DIRECTORY_NAMES:
            raise ValueError(f"Report output must not be inside a source tree: {directory}")
    if out_dir.exists():
        if not out_dir.is_dir():
            raise ValueError(f"Report output is not a directory: {out_dir}")
        if any(
            path.is_file()
            and path.suffix.lower() in _SOURCE_SUFFIXES
            and path.name not in _OUTPUT_NAMES
            for path in out_dir.iterdir()
        ):
            raise ValueError(f"Report output directory contains source files: {out_dir}")
    input_path = report.get("input", {}).get("path")
    protected_paths = {Path(input_path).resolve()} if input_path else set()
    for group in ("functions", "layout", "protocol"):
        for entry in report.get(group, []):
            target = entry.get("target_file")
            if isinstance(target, str) and target and "\x00" not in target:
                protected_paths.add(Path(target).resolve())
    for name in _OUTPUT_NAMES:
        output = out_dir / name
        if output.is_symlink() or output.resolve() in protected_paths:
            raise ValueError(f"Report output aliases an input or source file: {output}")
        if output.exists() and not output.is_file():
            raise ValueError(f"Report output is not a regular file: {output}")


def write_report(report: dict, out_dir: Path | str) -> list[Path]:
    """Write JSON, self-contained HTML and two manual-copy Rust snippet files.

    Only unique_candidate/manual_review entries with non-blank source from the
    analysis core emit executable Rust. Disallowed source is replaced with None
    in a deep copy, with replacement_diagnostics explaining the suppression.
    The caller's report and all source files remain untouched. Existing report
    artifacts may be regenerated; source directories and symlink outputs fail.
    Returned paths follow the fixed JSON, HTML, FFI, protocol ordering.
    """
    destination = Path(out_dir)
    _check_destination(destination, report)
    prepared = _prepare(report)
    contents = (
        _json(prepared) + "\n",
        _html_report(prepared),
        _rust(prepared, ("functions", "layout"), "FFI/layout manual-copy replacement blocks"),
        _rust(prepared, ("protocol",), "Protocol-name manual-copy replacement blocks"),
    )
    destination.mkdir(parents=True, exist_ok=True)
    paths = []
    for name, content in zip(_OUTPUT_NAMES, contents):
        path = destination / name
        temporary_path = None
        try:
            # Replace directory entries instead of truncating existing files:
            # an old report artifact might be hard-linked to an unrelated file.
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", newline="\n", dir=destination,
                prefix=".zzz-report-", delete=False,
            ) as temporary:
                temporary_path = Path(temporary.name)
                temporary.write(content)
            temporary_path.replace(path)
        finally:
            if temporary_path is not None:
                temporary_path.unlink(missing_ok=True)
        paths.append(path)
    return paths
