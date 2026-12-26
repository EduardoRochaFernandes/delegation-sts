"""The syntax of a scope value (RFC 6749 s3.3).

One reading of it, used wherever a scope enters: a request, a delegation
assertion, the client registry. ``str.split()`` is not that reading: it also
splits on tabs, line breaks and every Unicode space, so one party's single
scope could be another party's two.
"""

from __future__ import annotations

import re

#: ``scope-token = 1*( %x21 / %x23-5B / %x5D-7E )``: visible ASCII, without the
#: double quote and the backslash.
_SCOPE_TOKEN = re.compile(r"[\x21\x23-\x5B\x5D-\x7E]+")


def is_scope_token(value: str) -> bool:
    return _SCOPE_TOKEN.fullmatch(value) is not None


def split_scope(value: str) -> frozenset[str] | None:
    """The scopes named in a space-delimited list, or ``None`` if it is not one.

    Repeated, leading and trailing spaces are tolerated: they can only be read
    one way. An empty list is an empty set, and what that means is the caller's
    question.
    """
    tokens = [token for token in value.split(" ") if token]
    if not all(is_scope_token(token) for token in tokens):
        return None
    return frozenset(tokens)
