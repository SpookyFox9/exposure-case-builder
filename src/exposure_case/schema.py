"""The one core type every number in the tool is traced back through.

``Evidence`` is casekit's model: a pointer to a source record (a Tenable finding) that supports a case,
package or timeline entry. It is frozen, rejects blank or non-text fields (pydantic ``ValidationError``,
a ``ValueError``), and ``to_dict()`` gives ``{"source", "record_id"}``.
"""

from __future__ import annotations

from casekit.schema import Evidence

__all__ = ["Evidence"]
