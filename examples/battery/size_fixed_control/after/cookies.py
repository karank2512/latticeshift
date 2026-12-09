"""Battery fixture: only a short opaque session reference is stored in the cookie."""

from __future__ import annotations


def attach_session(response: object, opaque_session_ref: str) -> None:
    response.set_cookie("sid", opaque_session_ref, httponly=True, secure=True)  # type: ignore[attr-defined]
