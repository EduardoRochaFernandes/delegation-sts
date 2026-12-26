"""An operator's mistake is found at start-up, and said in one line.

An outside audit set ``STS_REQUIRE_DPOPS=true``, and got a server that issued
bearer tokens and said nothing. It named a registry file that did not exist, and
got sixty lines of traceback with the cause at the end.
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest
from pydantic import ValidationError

import sts
from sts.app import _default_app
from sts.config import Settings, explain, unknown_variables

ROOT = Path(__file__).resolve().parents[2]
API = "https://api.example.com"


@pytest.fixture
def clean_environment(monkeypatch, tmp_path, caplog):
    """No ``STS_*`` variable, no ``.env``, and the ``sts`` logger where caplog
    can hear it and as it was afterwards."""
    for name in list(os.environ):
        if name.upper().startswith("STS_"):
            monkeypatch.delenv(name)
    monkeypatch.chdir(tmp_path)
    logger = logging.getLogger("sts")
    before = (list(logger.handlers), logger.propagate, logger.level)
    logger.handlers[:] = [logging.NullHandler()]
    logger.propagate = True
    yield monkeypatch
    logger.handlers[:] = before[0]
    logger.propagate, logger.level = before[1], before[2]


def test_the_version_is_one_number() -> None:
    declared = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert sts.__version__ == declared["project"]["version"]


# --- a name that is not a setting ----------------------------------------------------


def test_a_misspelt_setting_is_reported_with_the_one_that_was_meant(tmp_path) -> None:
    dotenv = tmp_path / ".env"
    dotenv.write_text("STS_CLIENT_REGISTRY=clients.json\nDATABASE_URL=x\n", encoding="utf-8")

    found = unknown_variables(
        {
            "STS_REQUIRE_DPOPS": "true",
            "sts_issuer": "https://sts.example.com",
            "STS_NOTHING_LIKE_IT_AT_ALL": "1",
            "STS_KEYCLOAK_URL": "for the interoperability tests",
            "PATH": "/bin",
        },
        dotenv,
    )

    assert found == {
        "STS_CLIENT_REGISTRY": "STS_CLIENT_REGISTRY_PATH",
        "STS_NOTHING_LIKE_IT_AT_ALL": None,
        "STS_REQUIRE_DPOPS": "STS_REQUIRE_DPOP",
    }


def test_the_server_warns_about_it_and_says_what_it_enforces(clean_environment, caplog) -> None:
    clean_environment.setenv("STS_REQUIRE_DPOPS", "true")
    clean_environment.setenv("STS_REQUIRE_CLIENT_GOVERNANCE", "true")

    _default_app()

    said = [(r.levelname, r.getMessage()) for r in caplog.records if r.name == "sts"]
    assert said[0][0] == "WARNING"
    assert "STS_REQUIRE_DPOPS" in said[0][1]
    assert "did you mean STS_REQUIRE_DPOP?" in said[0][1]
    assert said[1][1] == (
        "STS requires: delegation_assertions client_governance; does not require: "
        "token_bound_delegation audience_entitlements dpop"
    )


# --- one line, and an exit -------------------------------------------------------------


@pytest.mark.parametrize(
    ("variables", "said"),
    [
        ({"STS_CLIENT_REGISTRY_PATH": "missing.json"}, "client registry not found"),
        ({"STS_RESOURCE_AUDIENCES": API}, "STS_RESOURCE_AUDIENCES must be a JSON list"),
        ({"STS_ACCESS_TOKEN_TTL_SECONDS": "soon"}, "STS_ACCESS_TOKEN_TTL_SECONDS: "),
        ({"STS_ISSUER": "http://example.com"}, "issuer must use https"),
    ],
)
def test_a_configuration_error_is_one_line_and_an_exit(clean_environment, variables, said) -> None:
    for name, value in variables.items():
        clean_environment.setenv(name, value)

    with pytest.raises(SystemExit) as stopped:
        _default_app()

    message = str(stopped.value)
    assert message.startswith("STS cannot start: ")
    assert said in message
    assert "\n" not in message
    assert "pydantic" not in message


def test_the_real_server_exits_with_that_line_and_no_traceback(tmp_path) -> None:
    """Under uvicorn, which turns some exceptions into a restart or a dump."""
    environment = {k: v for k, v in os.environ.items() if not k.upper().startswith("STS_")}
    ended = subprocess.run(  # noqa: S603 - fixed argv
        [sys.executable, "-m", "uvicorn", "sts.app:app", "--port", "0"],
        cwd=tmp_path,
        env=environment | {"PYTHONPATH": str(ROOT), "STS_CLIENT_REGISTRY_PATH": "missing.json"},
        capture_output=True,
        text=True,
        errors="replace",
        timeout=60,
        check=False,
    )
    assert ended.returncode != 0
    assert "STS cannot start: client registry not found: missing.json" in ended.stderr
    assert "Traceback" not in ended.stderr + ended.stdout


def test_several_errors_are_all_reported() -> None:
    with pytest.raises(ValidationError) as refused:
        Settings(access_token_ttl_seconds="soon", clock_skew_seconds="later")
    said = explain(refused.value)
    assert "STS_ACCESS_TOKEN_TTL_SECONDS" in said
    assert "STS_CLOCK_SKEW_SECONDS" in said


# --- the issuer and the audiences are compared byte for byte ------------------------------


@pytest.mark.parametrize(
    "issuer",
    [
        " https://sts.example.com",
        "https://sts.example.com\n",
        "https://sts.exam\tple.com",
        "https://sts.example.com:port",
        "https://sts.example.com:99999",
        "https://sts.example.com?",
        "https://sts.example.com/#",
        "https://sts.example.com:0",
        "https://sts..example.com",
        "https://-",
        "https://%20",
        "https://sts\\example.com",
        "https://[::1",
    ],
)
def test_an_issuer_the_url_parser_would_tidy_up_is_refused(issuer) -> None:
    with pytest.raises(ValidationError):
        Settings(issuer=issuer)


@pytest.mark.parametrize(
    "audience",
    [
        "https://sts.example.com",
        "https://sts.example.com/",
        "HTTPS://STS.example.com",
        "https://sts.example.com:443",
        "https://sts.example.com/token",
        "https://sts.example.com/token/",
        "https://sts.example.com/evidence",
        "https://sts.example.com/healthz",
        "https://sts.example.com/.well-known/oauth-authorization-server",
        "https://api.example.com/a b",
        "https://api.example.com/a\n",
        "https://api.example.com/a#part",
        "https://",
        "https:///a",
        "http://[api",
        "https://api.example.com:99999",
        "https://-/a",
        "",
    ],
)
def test_an_audience_that_is_this_server_or_is_not_an_identifier(audience) -> None:
    with pytest.raises(ValidationError):
        Settings(issuer="https://sts.example.com", resource_audiences=(audience,))


@pytest.mark.parametrize(
    "issuer",
    ["https://bob:hunter2@sts.example.com", "https://bob:hunter2@h ost", "https://bob:hunter2@h:x"],
)
def test_a_password_in_the_issuer_is_not_printed(issuer) -> None:
    with pytest.raises(ValidationError) as caught:
        Settings(issuer=issuer)
    assert "userinfo" in explain(caught.value)
    assert "hunter2" not in explain(caught.value)


@pytest.mark.parametrize(
    "name",
    [
        "token_store_max",
        "token_store_max_per_client",
        "replay_cache_max_entries",
        "replay_cache_max_entries_per_client",
    ],
)
def test_a_limit_of_zero_is_refused_by_the_name_the_operator_wrote(name) -> None:
    with pytest.raises(ValidationError, match=f"{name} must be at least 1"):
        Settings(**{name: 0})


@pytest.mark.parametrize(
    "audience",
    [
        API,
        "backend",
        "urn:example:api",
        "http://[::1]:9000/a",
        "https://sts.example.com:8443/token",
    ],
)
def test_an_audience_that_is_fine(audience) -> None:
    """A logical name included: RFC 8693 has ``audience`` for those, and a
    deployment that uses one is not wrong about its own resources."""
    settings = Settings(issuer="https://sts.example.com", resource_audiences=(audience,))
    assert settings.resource_audiences == (audience,)


def test_the_registry_error_names_the_file(clean_environment, tmp_path) -> None:
    path = tmp_path / "clients.json"
    entry = {"allowed_scopes": ["read"], "jwks": [], "typo": 1}
    path.write_text(json.dumps({"clients": {"agent": entry}}), encoding="utf-8")
    clean_environment.setenv("STS_CLIENT_REGISTRY_PATH", str(path))
    with pytest.raises(SystemExit, match="agent"):
        _default_app()
