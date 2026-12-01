"""Neutralize untrusted text (Tenable plugin names, solutions, hostnames, advisory links) on its way out.

* Markdown is the supported target: backslashes are escaped first, then ``< > [ ]``, so no tag, link or image
  can form; bare URLs become inert code spans; advisory URLs and ids are rendered as code spans.
* CSV: formula-looking cells get a leading apostrophe.
* Invisible and bidirectional-override characters are removed everywhere.

The implementation lives in ``casekit.text`` (extracted from this module); the names are re-exported so callers
keep one import.
"""

from __future__ import annotations

from casekit.text import STRIPPED_CATEGORIES, csv_cell, md_cell, md_code, md_text, single_line, strip_invisible

__all__ = ["STRIPPED_CATEGORIES", "csv_cell", "md_cell", "md_code", "md_text", "single_line", "strip_invisible"]
