"""An access review of a client registry.

    python -m sts.review clients.json
    python -m sts.review clients.json --as-of 2027-01-01 --expiring-within 30
    python -m sts.review clients.json --json --fail-on-findings

The registry is where every non-human identity in a deployment is defined: what
it may hold, how deep in a chain it may stand, which resources it is and which
it may reach. Somebody has to read that file from time to time and ask, for
each line, whether it should still be there. This prints the file as that
question: one block per client, then the things a reviewer would want to be
told without having to notice them.

It reads the same file the server does, with the server's own loader, so a
registry this tool cannot read is one the server would not start from. (The
reverse needs one more thing: a server run with ``require_client_governance``
also refuses a file in which a client has no owner, purpose or approver, which
here is a finding.) It contacts nothing and changes nothing.

What it cannot do
-----------------
It reports what the file says. Whether the named owner exists, still works
there, or knows they own this is for a person to find out; so is whether a scope
is still needed. A review is evidence that someone looked, and this is the list
they looked at.

Exit status: 0, or 1 with ``--fail-on-findings`` when there is at least one
finding, or 2 when the registry cannot be read.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .clients import Client, ClientRegistry, ClientRegistryError

#: Days before ``valid_until`` at which a client is reported as about to expire.
DEFAULT_EXPIRY_WARNING_DAYS = 30
#: An end date further away than this is reported: it is a date nobody will
#: reach while they still remember why the client exists.
MAX_REASONABLE_VALIDITY_DAYS = 2 * 365
#: The widest warning window accepted on the command line.
MAX_EXPIRY_WARNING_DAYS = 100 * 365


@dataclass(frozen=True)
class Finding:
    client_id: str
    #: A stable identifier for the kind of finding, for a script to match on.
    code: str
    message: str


def _findings(client: Client, now: datetime, warn_within: timedelta) -> list[Finding]:
    found: list[Finding] = []

    def note(code: str, message: str) -> None:
        found.append(Finding(client.client_id, code, message))

    # --- accountability --------------------------------------------------------
    if not client.owner:
        note("no-owner", "nobody is recorded as answering for this identity")
    if not client.purpose:
        note("no-purpose", "no reason for its existence is recorded")
    if not client.approved_by:
        note("no-approver", "nobody is recorded as having approved it")
    for field in ("owner", "purpose", "approved_by"):
        written = getattr(client, field)
        # "-", "?", "n/a": something typed to get past a required field.
        if written and sum(ch.isalnum() for ch in written) < MIN_MEANINGFUL_CHARACTERS:
            note(
                "placeholder",
                f"its {field} is {written!r}, which reads as a placeholder and not an answer",
            )

    # --- lifecycle ---------------------------------------------------------------
    if client.valid_until is None:
        note("no-end-date", "it has no end date, so nothing will ever force a second look")
    elif client.valid_until <= now:
        note(
            "expired",
            f"its registration ended on {_last_day(client.valid_until)}; the server "
            "already refuses it, and the entry can be removed",
        )
    elif client.valid_until - now <= warn_within:
        note(
            "expiring",
            f"its registration ends on {_last_day(client.valid_until)}; renew it or "
            "let it lapse, on purpose",
        )
    elif client.valid_until - now > timedelta(days=MAX_REASONABLE_VALIDITY_DAYS):
        note(
            "distant-end-date",
            f"its registration runs until {_last_day(client.valid_until)}, more than "
            f"{MAX_REASONABLE_VALIDITY_DAYS // 365} years away; an end date is there to "
            "force a second look",
        )
    if not client.active:
        note("inactive", "it is switched off but still registered")
    if len(client.jwks.keys) > 1:
        note(
            "several-keys",
            f"it has {len(client.jwks.keys)} keys; if a rotation is finished, the old one "
            "should go",
        )

    # --- least privilege ---------------------------------------------------------
    if client.may_introspect:
        note(
            "global-introspection",
            "it may introspect every client's tokens, for every resource; "
            "may_introspect_audiences limits that to the resources it serves",
        )
    if client.may_request_audiences is None:
        note(
            "any-audience-on-request",
            "it may ask for its own token for any configured resource "
            "(unless the server runs with require_audience_entitlements)",
        )
    if client.max_delegation_depth > 0 and client.may_target_audiences is None:
        note(
            "any-audience-on-exchange",
            "it may aim an exchanged token at any configured resource "
            "(unless the server runs with require_audience_entitlements)",
        )
    if client.max_delegation_depth > 0 and not client.serves_audiences:
        note(
            "depth-without-audience",
            "it may be delegated to, but serves no resource, so it can only ever exchange "
            "tokens of its own",
        )
    outside = client.may_introspect_audiences - client.serves_audiences
    if outside:
        note(
            "introspects-what-it-does-not-serve",
            f"it may introspect tokens addressed to {sorted(outside)}, which it does not serve",
        )
    return found


#: Fewer letters and digits than this in an owner, purpose or approver reads as
#: a placeholder.
MIN_MEANINGFUL_CHARACTERS = 3


def _last_day(end: datetime) -> str:
    """The last day a registration is valid on, as a reader would name it."""
    return (end - timedelta(microseconds=1)).date().isoformat()


def _describe(client: Client, now: datetime) -> dict[str, Any]:
    def listed(values: frozenset[str] | None, unwritten: str) -> list[str] | str:
        if values is None:
            return unwritten
        return sorted(values) or "none"

    return {
        "client_id": client.client_id,
        "name": client.name,
        "kind": client.kind.value,
        "usable": client.usable_at(now),
        "owner": client.owner or None,
        "purpose": client.purpose or None,
        "approved_by": client.approved_by or None,
        "valid_until": client.valid_until.isoformat() if client.valid_until else None,
        "last_valid_day": _last_day(client.valid_until) if client.valid_until else None,
        "allowed_scopes": sorted(client.allowed_scopes),
        "max_delegation_depth": client.max_delegation_depth,
        "serves_audiences": sorted(client.serves_audiences),
        "may_request_audiences": listed(client.may_request_audiences, "any"),
        "may_target_audiences": listed(client.may_target_audiences, "any"),
        "may_introspect": (
            "every token"
            if client.may_introspect
            else sorted(client.may_introspect_audiences) or "its own tokens only"
        ),
        "dpop": "required" if client.dpop_bound_access_tokens else "optional",
        "keys": [key.kid for key in client.jwks.keys],
    }


def review(
    registry: ClientRegistry,
    *,
    now: datetime | None = None,
    expiring_within_days: int = DEFAULT_EXPIRY_WARNING_DAYS,
) -> dict[str, Any]:
    """The review as data: every client described, and every finding."""
    now = now or datetime.now(UTC)
    warn_within = timedelta(days=max(0, expiring_within_days))
    clients: list[dict[str, Any]] = []
    findings: list[Finding] = []
    for client_id in sorted(registry.client_ids()):
        client = registry.get(client_id)
        if client is None:  # unreachable: the id came from the registry
            continue
        clients.append(_describe(client, now))
        findings.extend(_findings(client, now, warn_within))
    return {
        "as_of": now.isoformat(),
        "clients": clients,
        "findings": [
            {"client_id": f.client_id, "code": f.code, "message": f.message} for f in findings
        ],
    }


def _render(report: dict[str, Any]) -> str:
    lines = [f"Access review of {len(report['clients'])} clients, as of {report['as_of']}", ""]
    by_client: dict[str, list[dict[str, str]]] = {}
    for finding in report["findings"]:
        by_client.setdefault(finding["client_id"], []).append(finding)

    def printable(text: str) -> str:
        # The loader refuses these in every field it knows; a report read by a
        # person is not the place to rely on that.
        return "".join(
            ch if ch.isprintable() else ch.encode("unicode_escape").decode("ascii") for ch in text
        )

    def shown(value: Any) -> str:
        if isinstance(value, list):
            return " ".join(printable(str(item)) for item in value) if value else "(none)"
        return "(not recorded)" if value is None else printable(str(value))

    for client in report["clients"]:
        state = "" if client["usable"] else "   ** NOT USABLE: inactive or expired **"
        lines.append(
            f"{printable(client['client_id'])}  ({client['kind']}: "
            f"{printable(client['name'])}){state}"
        )
        for label, key in (
            ("owner", "owner"),
            ("purpose", "purpose"),
            ("approved by", "approved_by"),
            ("valid through", "last_valid_day"),
            ("scopes", "allowed_scopes"),
            ("chain depth", "max_delegation_depth"),
            ("serves", "serves_audiences"),
            ("may request", "may_request_audiences"),
            ("may target", "may_target_audiences"),
            ("may introspect", "may_introspect"),
            ("DPoP", "dpop"),
            ("keys", "keys"),
        ):
            lines.append(f"    {label + ':':16}{shown(client[key])}")
        for finding in by_client.get(client["client_id"], []):
            lines.append(f"    ! {finding['code']}: {printable(finding['message'])}")
        lines.append("")

    total = len(report["findings"])
    lines.append(
        f"{total} finding{'s' if total != 1 else ''}."
        if total
        else "No findings. That means the file is in order, not that the access is right."
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sts.review", description="Print an access review of a client registry."
    )
    parser.add_argument("registry", type=Path, help="the client registry file (clients.json)")
    parser.add_argument("--as-of", help="review as if it were this ISO date or time (default: now)")
    parser.add_argument(
        "--expiring-within",
        type=int,
        default=DEFAULT_EXPIRY_WARNING_DAYS,
        metavar="DAYS",
        help="report clients whose registration ends within this many days (default %(default)s)",
    )
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument(
        "--fail-on-findings", action="store_true", help="exit 1 if there is any finding"
    )
    args = parser.parse_args(argv)

    now: datetime | None = None
    if args.as_of is not None:
        try:
            now = datetime.fromisoformat(args.as_of)
        except ValueError:
            print(f"cannot parse --as-of {args.as_of!r}", file=sys.stderr)
            return 2
        now = now if now.tzinfo else now.replace(tzinfo=UTC)
    if not 0 <= args.expiring_within <= MAX_EXPIRY_WARNING_DAYS:
        print(
            f"--expiring-within must be between 0 and {MAX_EXPIRY_WARNING_DAYS} days",
            file=sys.stderr,
        )
        return 2
    try:
        registry = ClientRegistry.from_file(args.registry)
    except (ClientRegistryError, OSError, ValueError, RecursionError) as exc:
        # Anything the file can do wrong is "could not read it", status 2. An
        # uncaught exception would exit 1, which is what "there are findings"
        # means to the pipeline running this.
        print(f"cannot read the registry: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2

    report = review(registry, now=now, expiring_within_days=args.expiring_within)
    print(json.dumps(report, indent=2) if args.json else _render(report))
    return 1 if args.fail_on_findings and report["findings"] else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
