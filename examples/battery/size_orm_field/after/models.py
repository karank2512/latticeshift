"""Battery fixture: ORM columns sized for classical keys, not ML-DSA-87."""

from __future__ import annotations


class KeyRecord:
    username = Column(String(64))  # type: ignore[name-defined]  # noqa: F821
    public_key = Column(String(1024))  # type: ignore[name-defined]  # noqa: F821
