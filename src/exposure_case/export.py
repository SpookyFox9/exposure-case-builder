"""Export cases and fix packages as Markdown, CSV and JSON, and write them to disk.

Markdown rendering lives in ``report_md`` and the text neutralizers in ``text_safety``; this module adds the
CSV and JSON forms and the file writers, and re-exports the public names so callers have one import.

Everything Tenable supplies is untrusted and is neutralized on the way out (see ``text_safety``). The JSON
export is the exact, unescaped copy; other markups (Slack, Jira) need their own escaping, so use the JSON for
those. Output is deterministic (no wall-clock time). File writes need ``confirm=True``, go only to the
directory given, and are atomic per file.
"""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from casekit.export import ExportError, safe_stem, to_csv, to_json, write_files

from .case import CaseFile, PackageView
from .fixes import HostLine
from .report_md import case_markdown, package_markdown
from .text_safety import csv_cell, md_cell, md_code, md_text

__all__ = [
    "ExportError",
    "case_hosts_csv",
    "case_json",
    "case_markdown",
    "csv_cell",
    "md_cell",
    "md_code",
    "md_text",
    "package_actions_csv",
    "package_hosts_csv",
    "package_json",
    "package_markdown",
    "write_case_export",
    "write_package_export",
]

_HOST_HEADER = [
    "asset_uuid",
    "hostname",
    "ipv4",
    "operating_system",
    "findings",
    "plugins",
    "worst_severity",
    "oldest_first_found",
]
_ACTION_HEADER = ["solution", "plugins", "findings", "hosts", "worst_severity", "critical_findings", "critical_share"]


_csv = to_csv  # formula cells defused by casekit.text.csv_cell, LF line endings
_json = to_json  # indent 2, sorted keys, raw UTF-8, trailing newline


def _host_csv_rows(hosts: Iterable[HostLine]) -> list[list[object]]:
    return [
        [
            h.asset_uuid,
            h.hostname,
            h.ipv4,
            h.operating_system,
            h.findings,
            h.plugins,
            h.worst_severity,
            h.oldest_first_found.isoformat(),
        ]
        for h in hosts
    ]


def package_hosts_csv(view: PackageView) -> str:
    return _csv(_HOST_HEADER, _host_csv_rows(view.package.hosts))


def package_actions_csv(view: PackageView) -> str:
    rows: list[list[object]] = [
        [a.solution, a.plugins, a.findings, a.hosts, a.worst_severity, a.critical_findings, round(a.critical_share, 4)]
        for a in view.package.actions
    ]
    return _csv(_ACTION_HEADER, rows)


def package_json(view: PackageView) -> str:
    return _json(view.to_dict())


def case_hosts_csv(cf: CaseFile) -> str:
    return _csv(_HOST_HEADER, _host_csv_rows(cf.hosts))


def case_json(cf: CaseFile) -> str:
    return _json(cf.to_dict())


# --- writing ---

# Existing export file names use 8 hex chars; casekit's default is 16. Ids come from Tenable plugin and
# product names, not free attacker input, and two ids that collide within one export call are refused.
STEM_HASH_CHARS = 8


def _write_all(files: dict[str, str], out_dir: Path, confirm: bool) -> tuple[Path, ...]:
    """casekit's confined, confirm-gated, atomic multi-file write (os.replace replaces a symlink, never follows
    it; CSV files get a UTF-8 BOM)."""
    return write_files(files, out_dir, confirm=confirm)


def write_package_export(view: PackageView, out_dir: Path, confirm: bool = False) -> tuple[Path, ...]:
    stem = safe_stem(view.package.package_id, "package", hash_chars=STEM_HASH_CHARS)
    return _write_all(
        {
            f"{stem}.md": package_markdown(view),
            f"{stem}.json": package_json(view),
            f"{stem}-hosts.csv": package_hosts_csv(view),
            f"{stem}-actions.csv": package_actions_csv(view),
        },
        out_dir,
        confirm,
    )


def write_case_export(cf: CaseFile, out_dir: Path, confirm: bool = False) -> tuple[Path, ...]:
    stem = safe_stem(cf.case_id, "case", hash_chars=STEM_HASH_CHARS)
    return _write_all(
        {f"{stem}.md": case_markdown(cf), f"{stem}.json": case_json(cf), f"{stem}-hosts.csv": case_hosts_csv(cf)},
        out_dir,
        confirm,
    )
