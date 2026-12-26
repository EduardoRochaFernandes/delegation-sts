"""Who answers for an identity, and the review of the file that says so.

The registry used to describe what a client could do and nothing about who
was responsible for it, why it existed, who agreed to it or when anybody would
look again. These pin the fields that record that, the two things the server
does with them, and ``sts.review``, which prints the file as an access review.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest

from sts.clients import ClientRegistry, ClientRegistryError
from sts.review import _render, main, review

from ..conftest import RESOURCE, SECOND_RESOURCE, RegisteredClient  # noqa: TID252

GOVERNED = {
    "owner": "inventory-platform",
    "purpose": "Serves stock levels",
    "approved_by": "identity-governance",
}


def _document(**clients: dict) -> dict:
    return {
        "clients": {
            name: RegisteredClient(client_id=name).registry_entry(**fields)
            for name, fields in clients.items()
        }
    }


def _registry(**clients: dict) -> ClientRegistry:
    return ClientRegistry.from_mapping(_document(**clients))


# --- the fields ------------------------------------------------------------------


def test_a_client_records_who_owns_it_why_and_who_approved_it() -> None:
    client = _registry(svc=GOVERNED | {"valid_until": "2027-06-30"}).get("svc")

    assert client.owner == "inventory-platform"
    assert client.purpose == "Serves stock levels"
    assert client.approved_by == "identity-governance"
    # A bare date means the whole of that day.
    assert client.valid_until == datetime(2027, 7, 1, tzinfo=UTC)


def test_the_fields_are_optional_so_an_existing_registry_still_loads() -> None:
    client = _registry(svc={}).get("svc")

    assert (client.owner, client.purpose, client.approved_by, client.valid_until) == (
        "",
        "",
        "",
        None,
    )


@pytest.mark.parametrize("field", ["owner", "purpose", "approved_by"])
@pytest.mark.parametrize(
    "value", ["", "   ", " padded ", "two\nlines", 7, None, ["a team"], "x" * 201]
)
def test_a_governance_field_is_one_line_of_text_or_it_is_refused(field, value) -> None:
    """A second line in an owner's name is a second line in whatever prints it."""
    with pytest.raises(ClientRegistryError, match=f"{field} must be a single line"):
        _registry(svc={field: value})


def test_the_owner_of_a_client_cannot_be_the_one_who_approved_it() -> None:
    """Separation of duties, as far as a file can hold it."""
    with pytest.raises(ClientRegistryError, match="same party"):
        _registry(svc=GOVERNED | {"approved_by": "Inventory-Platform"})

    # Two different parties is the ordinary case.
    assert _registry(svc=GOVERNED).get("svc").approved_by == "identity-governance"


def test_a_deployment_can_refuse_to_run_with_an_unowned_client() -> None:
    document = _document(owned=GOVERNED, orphan={"owner": "someone"})

    # Loads as before when nothing is required.
    assert len(ClientRegistry.from_mapping(document)) == 2

    with pytest.raises(ClientRegistryError, match="orphan: purpose, approved_by missing"):
        ClientRegistry.from_mapping(document, require_governance=True)

    complete = _document(owned=GOVERNED, other=GOVERNED | {"owner": "orders-platform"})
    assert len(ClientRegistry.from_mapping(complete, require_governance=True)) == 2


def test_the_requirement_reaches_a_registry_read_from_a_file(tmp_path) -> None:
    path = tmp_path / "clients.json"
    path.write_text(json.dumps(_document(orphan={})), encoding="utf-8")

    assert len(ClientRegistry.from_file(path)) == 1
    with pytest.raises(ClientRegistryError, match="owner, purpose, approved_by missing"):
        ClientRegistry.from_file(path, require_governance=True)


@pytest.mark.parametrize(
    ("written", "meaning"),
    [
        ("2027-06-30", datetime(2027, 7, 1, tzinfo=UTC)),
        ("2027-06-30T12:00:00", datetime(2027, 6, 30, 12, tzinfo=UTC)),
        ("2027-06-30T12:00:00+00:00", datetime(2027, 6, 30, 12, tzinfo=UTC)),
        ("2027-06-30T14:00:00+02:00", datetime(2027, 6, 30, 12, tzinfo=UTC)),
    ],
)
def test_an_end_date_is_read_as_utc_unless_it_says_otherwise(written, meaning) -> None:
    """A date and time is that moment. A bare date is the end of that day:
    "valid until 30 June" used to stop working as 30 June began."""
    assert _registry(svc={"valid_until": written}).get("svc").valid_until == meaning


def test_a_client_valid_until_a_date_still_works_on_that_date() -> None:
    client = _registry(svc={"valid_until": "2027-06-30"}).get("svc")

    assert client.usable_at(datetime(2027, 6, 30, 23, 59, 59, tzinfo=UTC)) is True
    assert client.usable_at(datetime(2027, 7, 1, tzinfo=UTC)) is False


@pytest.mark.parametrize("value", ["9999-12-31", "0001-01-01"])
def test_an_end_date_at_the_edge_of_the_calendar_is_refused_or_read_and_never_crashes(
    value,
) -> None:
    try:
        client = _registry(svc={"valid_until": value}).get("svc")
    except ClientRegistryError as refused:
        assert "valid_until must be an ISO 8601" in str(refused)
    else:
        assert client.valid_until is not None


@pytest.mark.parametrize("value", ["soon", "30/06/2027", "", 1798761600, None, True, ["2027"]])
def test_an_end_date_that_cannot_be_read_is_refused(value) -> None:
    """Not ignored: an identity someone meant to end would otherwise never end."""
    with pytest.raises(ClientRegistryError, match="valid_until must be an ISO 8601"):
        _registry(svc={"valid_until": value})


def test_a_client_is_usable_until_its_end_date_and_not_after() -> None:
    ends = datetime(2027, 6, 30, tzinfo=UTC)
    client = _registry(svc={"valid_until": ends.isoformat()}).get("svc")

    assert client.usable_at(ends - timedelta(seconds=1)) is True
    assert client.usable_at(ends) is False
    assert client.usable_at(ends + timedelta(days=1)) is False

    switched_off = _registry(svc={"active": False, "valid_until": ends.isoformat()}).get("svc")
    assert switched_off.usable_at(ends - timedelta(days=1)) is False


@pytest.mark.parametrize(
    "field", ["may_request_audiences", "may_introspect_audiences", "may_target_audiences"]
)
@pytest.mark.parametrize("value", ["https://api", [""], [7], {"a": 1}])
def test_an_audience_list_names_its_own_field_when_it_is_wrong(field, value) -> None:
    """The message used to say `serves_audiences` whichever list was at fault."""
    with pytest.raises(ClientRegistryError, match=field):
        _registry(svc={field: value})


# --- the review -------------------------------------------------------------------

NOW = datetime(2027, 1, 1, tzinfo=UTC)


def _codes(report: dict, client_id: str) -> set[str]:
    return {f["code"] for f in report["findings"] if f["client_id"] == client_id}


def test_a_well_kept_client_has_no_findings() -> None:
    registry = _registry(
        svc=GOVERNED
        | {
            "valid_until": "2027-06-30",
            "max_delegation_depth": 2,
            "serves_audiences": [RESOURCE],
            "may_request_audiences": [RESOURCE],
            "may_target_audiences": [SECOND_RESOURCE],
            "may_introspect_audiences": [RESOURCE],
        }
    )

    report = review(registry, now=NOW)

    assert report["findings"] == []
    (described,) = report["clients"]
    assert described["usable"] is True
    assert described["owner"] == "inventory-platform"
    assert described["may_introspect"] == [RESOURCE]


@pytest.mark.parametrize(
    ("fields", "code"),
    [
        ({"owner": None}, "no-owner"),
        ({"purpose": None}, "no-purpose"),
        ({"approved_by": None}, "no-approver"),
        ({"valid_until": None}, "no-end-date"),
        ({"valid_until": "2026-12-31"}, "expired"),
        ({"valid_until": "2027-01-20"}, "expiring"),
        ({"active": False}, "inactive"),
        ({"may_introspect": True}, "global-introspection"),
        ({"may_request_audiences": None}, "any-audience-on-request"),
        ({"may_target_audiences": None}, "any-audience-on-exchange"),
        ({"serves_audiences": None, "may_introspect_audiences": None}, "depth-without-audience"),
        ({"may_introspect_audiences": [SECOND_RESOURCE]}, "introspects-what-it-does-not-serve"),
    ],
)
def test_each_thing_a_reviewer_should_be_told_is_told(fields, code) -> None:
    """One departure from a well-kept entry at a time, and exactly its finding."""
    entry = GOVERNED | {
        "valid_until": "2027-06-30",
        "max_delegation_depth": 2,
        "serves_audiences": [RESOURCE],
        "may_request_audiences": [RESOURCE],
        "may_target_audiences": [SECOND_RESOURCE],
        "may_introspect_audiences": [RESOURCE],
    }
    for name, value in fields.items():
        if value is None:
            entry.pop(name)
        else:
            entry[name] = value

    report = review(_registry(svc=entry), now=NOW)

    assert code in _codes(report, "svc")
    # A departure in one place is not reported as a departure in another.
    assert _codes(report, "svc") == {code}


def test_two_keys_are_reported_so_a_finished_rotation_gets_cleaned_up() -> None:
    old, new = RegisteredClient(client_id="svc"), RegisteredClient(client_id="svc")
    registry = ClientRegistry.from_mapping(
        {"clients": {"svc": old.registry_entry(jwks=[old.public_jwk, new.public_jwk])}}
    )

    assert "several-keys" in _codes(review(registry, now=NOW), "svc")


def test_the_warning_window_for_an_end_date_can_be_set() -> None:
    registry = _registry(svc=GOVERNED | {"valid_until": "2027-03-01"})

    assert "expiring" not in _codes(review(registry, now=NOW), "svc")
    assert "expiring" in _codes(review(registry, now=NOW, expiring_within_days=90), "svc")


def test_the_command_prints_the_review_and_can_fail_on_findings(tmp_path, capsys) -> None:
    path = tmp_path / "clients.json"
    path.write_text(
        json.dumps(_document(orphan={}, kept=GOVERNED | {"valid_until": "2027-06-30"})),
        encoding="utf-8",
    )

    assert main([str(path), "--as-of", "2027-01-01"]) == 0
    text = capsys.readouterr().out
    assert "Access review of 2 clients" in text
    assert "! no-owner: nobody is recorded as answering for this identity" in text
    assert "inventory-platform" in text

    assert main([str(path), "--as-of", "2027-01-01", "--fail-on-findings"]) == 1
    capsys.readouterr()

    assert main([str(path), "--as-of", "2027-01-01", "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert [client["client_id"] for client in report["clients"]] == ["kept", "orphan"]
    assert "no-owner" in {finding["code"] for finding in report["findings"]}


def test_the_command_says_a_past_end_date_makes_a_client_unusable(tmp_path, capsys) -> None:
    path = tmp_path / "clients.json"
    path.write_text(
        json.dumps(_document(gone=GOVERNED | {"valid_until": "2026-06-30"})), encoding="utf-8"
    )

    assert main([str(path), "--as-of", "2027-01-01"]) == 0
    text = capsys.readouterr().out

    assert "** NOT USABLE: inactive or expired **" in text
    assert "! expired: its registration ended on 2026-06-30" in text


def test_the_command_reports_a_registry_it_cannot_read(tmp_path, capsys) -> None:
    path = tmp_path / "clients.json"
    path.write_text(json.dumps(_document(svc={"owner": "a", "approved_by": "A"})), encoding="utf-8")

    assert main([str(path)]) == 2
    assert "same party" in capsys.readouterr().err
    assert main([str(tmp_path / "missing.json")]) == 2
    assert main([str(path), "--as-of", "next tuesday"]) == 2


def test_a_registry_with_no_findings_does_not_claim_the_access_is_right(tmp_path, capsys) -> None:
    path = tmp_path / "clients.json"
    path.write_text(
        json.dumps(
            _document(
                svc=GOVERNED
                | {
                    "valid_until": "2027-06-30",
                    "max_delegation_depth": 0,
                    "may_request_audiences": [RESOURCE],
                }
            )
        ),
        encoding="utf-8",
    )

    assert main([str(path), "--as-of", "2027-01-01", "--fail-on-findings"]) == 0
    assert "not that the access is right" in capsys.readouterr().out


def test_the_example_registry_in_the_repository_reviews_cleanly_apart_from_what_it_shows(
    capsys,
) -> None:
    """The example is meant to be read. It should show a kept registry, and one
    decommissioned client, not a list of oversights."""
    from pathlib import Path

    example = Path(__file__).resolve().parents[2] / "clients.example.json"

    report = review(ClientRegistry.from_file(example), now=NOW)

    assert {f["client_id"] for f in report["findings"]} == {"decommissioned-bot"}
    assert _codes(report, "decommissioned-bot") == {"expired", "inactive"}


def test_the_review_tells_a_list_nobody_wrote_from_a_list_that_is_empty() -> None:
    registry = _registry(
        undecided={},
        decided={"may_request_audiences": [], "may_target_audiences": []},
    )

    report = review(registry, now=NOW)
    described = {client["client_id"]: client for client in report["clients"]}

    assert described["undecided"]["may_request_audiences"] == "any"
    assert described["decided"]["may_request_audiences"] == "none"
    assert described["decided"]["may_target_audiences"] == "none"
    assert "any-audience-on-request" in _codes(report, "undecided")
    assert "any-audience-on-request" not in _codes(report, "decided")


# --- what the adversarial review of these found ------------------------------------


#: An entry the review has nothing to say about, apart from its end date, which
#: each test below sets for itself.
LEAF = GOVERNED | {"max_delegation_depth": 0, "may_request_audiences": []}


def test_a_resource_server_that_only_receives_tokens_reviews_clean() -> None:
    """It serves a resource, looks up the tokens addressed to it, and never
    calls onward. The review used to report that as a fault, and the only
    entry it passed was one with more privilege."""
    registry = _registry(
        leaf=GOVERNED
        | {
            "valid_until": "2027-06-30",
            "max_delegation_depth": 0,
            "serves_audiences": [RESOURCE],
            "may_request_audiences": [],
            "may_introspect_audiences": [RESOURCE],
        }
    )

    assert review(registry, now=NOW)["findings"] == []


@pytest.mark.parametrize("field", ["owner", "purpose", "approved_by"])
@pytest.mark.parametrize("value", ["-", "?", "n/a", "...", "x"])
def test_something_typed_to_get_past_a_required_field_is_reported(field, value) -> None:
    entry = LEAF | {"valid_until": "2027-06-30", field: value}

    report = review(_registry(svc=entry), now=NOW)

    assert _codes(report, "svc") == {"placeholder"}
    # And the server's own requirement is met by it, which is why a person reads this.
    document = _document(svc=entry)
    assert len(ClientRegistry.from_mapping(document, require_governance=True)) == 1


def test_an_end_date_decades_away_is_reported() -> None:
    entry = dict(LEAF)

    far = review(_registry(svc=entry | {"valid_until": "2099-12-31"}), now=NOW)
    near = review(_registry(svc=entry | {"valid_until": "2028-06-30"}), now=NOW)

    assert _codes(far, "svc") == {"distant-end-date"}
    assert _codes(near, "svc") == set()


def test_the_edges_of_expired_and_expiring() -> None:
    """A registration that ends at this very instant has ended; one that ends
    exactly at the edge of the warning window is inside it."""
    entry = dict(LEAF)

    def codes(valid_until: datetime, **options: int) -> set[str]:
        registry = _registry(svc=entry | {"valid_until": valid_until.isoformat()})
        return _codes(review(registry, now=NOW, **options), "svc")

    assert codes(NOW) == {"expired"}
    assert codes(NOW + timedelta(microseconds=1)) == {"expiring"}
    assert codes(NOW + timedelta(days=30)) == {"expiring"}
    assert codes(NOW + timedelta(days=30, microseconds=1)) == set()
    assert codes(NOW + timedelta(days=45), expiring_within_days=45) == {"expiring"}
    assert codes(NOW + timedelta(days=1), expiring_within_days=0) == set()


def test_the_review_names_the_last_day_a_registration_is_good_for(tmp_path, capsys) -> None:
    path = tmp_path / "clients.json"
    path.write_text(
        json.dumps(_document(svc=GOVERNED | {"valid_until": "2026-06-30"})), encoding="utf-8"
    )

    assert main([str(path), "--as-of", "2027-01-01"]) == 0
    text = capsys.readouterr().out

    assert "valid through:  2026-06-30" in text
    assert "ended on 2026-06-30" in text


def test_the_warning_window_on_the_command_line_reaches_the_review(tmp_path, capsys) -> None:
    path = tmp_path / "clients.json"
    path.write_text(
        json.dumps(_document(svc=LEAF | {"valid_until": "2027-03-01"})),
        encoding="utf-8",
    )
    base = [str(path), "--as-of", "2027-01-01", "--fail-on-findings"]

    assert main(base) == 0
    assert main([*base, "--expiring-within", "90"]) == 1
    assert "expiring" in capsys.readouterr().out


@pytest.mark.parametrize(
    "arguments",
    [
        ["--expiring-within", "-1"],
        ["--expiring-within", "9999999999999999999999"],
        ["--as-of", ""],
        ["--as-of", "next tuesday"],
    ],
)
def test_an_argument_the_command_cannot_use_is_a_usage_error_not_a_crash(
    tmp_path, arguments
) -> None:
    path = tmp_path / "clients.json"
    path.write_text(json.dumps(_document(svc=GOVERNED)), encoding="utf-8")

    assert main([str(path), *arguments]) == 2


@pytest.mark.parametrize(
    "content",
    [
        b"\xff\xfe{\x00}\x00",  # UTF-16, as Windows PowerShell's `>` writes
        b"\x80\x81 not text",
        b"[" * 100_000,
        b"",
        b"null",
    ],
    ids=["UTF-16", "not text", "nested too deeply", "empty", "not an object"],
)
def test_a_file_that_is_not_a_registry_is_unreadable_and_never_a_finding(
    tmp_path, content, capsys
) -> None:
    """An uncaught exception exits 1, which is what "there are findings" means
    to the pipeline running this."""
    path = tmp_path / "clients.json"
    path.write_bytes(content)

    assert main([str(path), "--fail-on-findings"]) == 2
    assert "cannot read the registry" in capsys.readouterr().err


def test_a_registry_saved_with_a_byte_order_mark_still_loads(tmp_path) -> None:
    path = tmp_path / "clients.json"
    path.write_text(json.dumps(_document(svc=GOVERNED)), encoding="utf-8-sig")

    assert len(ClientRegistry.from_file(path)) == 1


def test_a_client_written_twice_in_the_file_is_refused(tmp_path) -> None:
    """The parser keeps the second and says nothing. In the file that is the
    whole inventory, that is an identity silently replaced."""
    first = json.dumps(RegisteredClient(client_id="svc").registry_entry(allowed_scopes=["read"]))
    second = json.dumps(RegisteredClient(client_id="svc").registry_entry(allowed_scopes=["admin"]))
    path = tmp_path / "clients.json"
    path.write_text(f'{{"clients": {{"svc": {first}, "svc": {second}}}}}', encoding="utf-8")

    with pytest.raises(ClientRegistryError, match="'svc' appears twice"):
        ClientRegistry.from_file(path)


def test_a_field_written_twice_in_one_client_is_refused(tmp_path) -> None:
    entry = json.dumps(RegisteredClient(client_id="svc").registry_entry())
    doubled = entry[:-1] + ', "active": false, "active": true}'
    path = tmp_path / "clients.json"
    path.write_text(f'{{"clients": {{"svc": {doubled}}}}}', encoding="utf-8")

    with pytest.raises(ClientRegistryError, match="'active' appears twice"):
        ClientRegistry.from_file(path)


@pytest.mark.parametrize(
    "field", ["serves_audiences", "may_target_audiences", "may_request_audiences"]
)
def test_a_list_written_as_null_is_a_list_nobody_wrote(field) -> None:
    """`null` is how some tools write "nothing here". It loaded before these
    lists meant anything, and it still does."""
    client = _registry(svc={field: None}).get("svc")

    assert getattr(client, field) in (None, frozenset())
    assert client.may_request("https://api.example.com/x", strict=False) is True


@pytest.mark.parametrize(
    "field",
    [
        "serves_audiences",
        "may_target_audiences",
        "may_request_audiences",
        "may_introspect_audiences",
    ],
)
@pytest.mark.parametrize(
    "value", ["https://api.example.com/a b", "https://api.example.com/a\nsecond", "https://a\tb"]
)
def test_a_resource_with_a_space_or_a_line_break_in_it_is_refused(field, value) -> None:
    """Printed in a list, it reads as two resources, or as a line of its own."""
    with pytest.raises(ClientRegistryError, match="whitespace or a character"):
        _registry(svc={field: [value]})


@pytest.mark.parametrize("name", ["two\nlines", "", " padded", 7, "x" * 201])
def test_a_client_name_is_one_line_of_text(name) -> None:
    with pytest.raises(ClientRegistryError, match="name must be a single line"):
        _registry(svc={"name": name})


def test_a_client_id_that_cannot_be_printed_is_refused() -> None:
    entry = RegisteredClient(client_id="svc").registry_entry()

    with pytest.raises(ClientRegistryError, match="cannot be printed"):
        ClientRegistry.from_mapping({"clients": {"svc\nzz-clean (service: All good)": entry}})


def test_the_report_escapes_what_it_prints_even_if_the_loader_is_bypassed() -> None:
    """The loader refuses a line break in every field. A report a person reads
    does not rely on that."""
    forged = "x\nzz-clean  (service: All good)\n    owner:          security"
    report = {
        "as_of": NOW.isoformat(),
        "clients": [
            {
                "client_id": "svc",
                "name": forged,
                "kind": "service",
                "usable": True,
                "owner": forged,
                "purpose": None,
                "approved_by": None,
                "valid_until": None,
                "last_valid_day": None,
                "allowed_scopes": [forged],
                "max_delegation_depth": 0,
                "serves_audiences": [],
                "may_request_audiences": "any",
                "may_target_audiences": "any",
                "may_introspect": "its own tokens only",
                "dpop": "optional",
                "keys": ["k"],
            }
        ],
        "findings": [{"client_id": "svc", "code": "no-purpose", "message": forged}],
    }

    text = _render(report)

    assert "\nzz-clean" not in text
    assert text.count("\\nzz-clean") == 4


@pytest.mark.parametrize(
    ("owner", "approver"),
    [
        ("Inventory  Platform", "inventory platform"),
        ("ｉｎｖｅｎｔｏｒｙ-platform", "inventory-platform"),
        ("cafe\u0301-team", "caf\u00e9-team"),
        ("STRASSE", "stra\u00dfe"),
    ],
    ids=["spacing and case", "full-width letters", "composed and decomposed accent", "sharp s"],
)
def test_the_same_party_written_two_ways_is_still_the_same_party(owner, approver) -> None:
    with pytest.raises(ClientRegistryError, match="same party"):
        _registry(svc={"owner": owner, "approved_by": approver})


@pytest.mark.parametrize(
    ("owner", "approver"),
    [("alice", "\u0430lice"), ("platform-team", "platform-team.")],
    ids=["a look-alike from another alphabet", "a full stop added"],
)
def test_what_the_comparison_of_owner_and_approver_does_not_catch(owner, approver) -> None:
    """The boundary, pinned: two strings that differ are what a file can show.
    That they are two people is for whoever reviews the change."""
    assert _registry(svc={"owner": owner, "approved_by": approver}).get("svc").owner == owner
