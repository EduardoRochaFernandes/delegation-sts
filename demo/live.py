"""The demo over real HTTP, with real processes.

    python -m demo.live

Where ``demo.run_demo`` drives the application in-process, this one behaves like
an operator would:

1. generates three client keypairs and writes a registry file of their public
   keys;
2. starts the STS with ``uvicorn`` as a **separate process**, configured only
   through environment variables;
3. runs a three-hop delegation chain against it over HTTP;
4. asks the server for the evidence bundle (``POST /evidence``);
5. runs the offline verifier as **another separate process**, giving it the
   registry file as its trust anchor;
6. tampers with the bundle and runs the verifier again;
7. stops the server.

Exit status is 0 only if the genuine bundle verifies and the tampered one does
not. Nothing is left running, and everything it writes goes to a temporary
directory that is printed at the end.
"""

from __future__ import annotations

import base64
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx

from demo.parties import R1, R2, R3, Party, claims_of
from sts.config import TOKEN_EXCHANGE_GRANT, Settings
from sts.metadata import ACCESS_TOKEN_TYPE


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _wait_until_up(base: str, process: subprocess.Popen, seconds: float = 30.0) -> None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"the server exited early with status {process.returncode}")
        try:
            if httpx.get(f"{base}/healthz", timeout=1.0).status_code == 200:
                return
        except httpx.HTTPError:
            time.sleep(0.2)
    raise RuntimeError("the server did not become ready in time")


def _verify(bundle: Path, registry: Path, issuer: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - fixed argv, this interpreter, no shell
        [
            sys.executable,
            "-m",
            "verifier.verify_chain",
            str(bundle),
            "--registry",
            str(registry),
            "--issuer",
            issuer,
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )


def main() -> int:  # noqa: PLR0915 - a walkthrough reads best top to bottom
    workdir = Path(tempfile.mkdtemp(prefix="delegation-sts-demo-"))
    port = _free_port()
    base = f"http://127.0.0.1:{port}"
    # Client-side view of the server's endpoints; nothing here is sent to it.
    settings = Settings(issuer=base, resource_audiences=(R1, R2, R3))

    agent, frontend, backend = Party("agent"), Party("frontend"), Party("backend")
    registry_path = workdir / "clients.json"
    registry_path.write_text(
        json.dumps(
            {
                "clients": {
                    "agent": {
                        "name": "Reconciliation agent",
                        "kind": "agent",
                        "allowed_scopes": ["inventory.read", "inventory.write"],
                        "max_delegation_depth": 0,
                        "jwks": [agent.public_jwk()],
                    },
                    "frontend": {
                        "name": "Inventory API",
                        "kind": "service",
                        "allowed_scopes": ["inventory.read", "inventory.write"],
                        "max_delegation_depth": 4,
                        "serves_audiences": [R1],
                        "jwks": [frontend.public_jwk()],
                    },
                    "backend": {
                        "name": "Orders service",
                        "kind": "service",
                        "allowed_scopes": ["inventory.read"],
                        "max_delegation_depth": 4,
                        "serves_audiences": [R2],
                        "jwks": [backend.public_jwk()],
                    },
                }
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    print("=" * 72)
    print("1. Registry of PUBLIC keys written; each party keeps its private key.")
    print(f"     {registry_path}")

    env = os.environ | {
        "STS_ISSUER": base,
        "STS_CLIENT_REGISTRY_PATH": str(registry_path),
        "STS_RESOURCE_AUDIENCES": json.dumps([R1, R2, R3]),
    }
    server = subprocess.Popen(  # noqa: S603 - fixed argv, this interpreter, no shell
        [
            sys.executable,
            "-m",
            "uvicorn",
            "sts.app:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--log-level",
            "warning",
        ],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        _wait_until_up(base, server)
        print(f"\n2. STS running as its own process at {base} (pid {server.pid}).")

        def post(path: str, data: dict) -> httpx.Response:
            return httpx.post(f"{base}{path}", data=data, timeout=10.0)

        r = post(
            "/token", agent.auth(settings) | {"grant_type": "client_credentials", "resource": R1}
        )
        t1 = r.json()["access_token"]
        print(f"\n3. agent obtains a token              -> HTTP {r.status_code}")

        r = post(
            "/token",
            frontend.auth(settings)
            | {
                "grant_type": TOKEN_EXCHANGE_GRANT,
                "subject_token": t1,
                "subject_token_type": ACCESS_TOKEN_TYPE,
                "resource": R2,
            },
        )
        print(
            f"4. exchange WITHOUT a hop proof        -> HTTP {r.status_code} "
            f"{r.json().get('error')}"
        )

        hop1 = agent.delegate(
            settings, to="frontend", subject="agent", scope="inventory.read", parent_hash=None
        )
        r = post(
            "/token",
            frontend.auth(settings)
            | {
                "grant_type": TOKEN_EXCHANGE_GRANT,
                "subject_token": t1,
                "subject_token_type": ACCESS_TOKEN_TYPE,
                "resource": R2,
                "delegation_assertion": hop1,
            },
        )
        t2 = r.json()["access_token"]
        print(
            f"5. agent delegates to frontend         -> HTTP {r.status_code}  "
            f"act={json.dumps(claims_of(t2)['act'])}"
        )

        hop2 = frontend.delegate(
            settings,
            to="backend",
            subject="agent",
            scope="inventory.read",
            parent_hash=claims_of(t2)["chain_hash"],
        )
        r = post(
            "/token",
            backend.auth(settings)
            | {
                "grant_type": TOKEN_EXCHANGE_GRANT,
                "subject_token": t2,
                "subject_token_type": ACCESS_TOKEN_TYPE,
                "resource": R3,
                "delegation_assertion": hop2,
            },
        )
        t3 = r.json()["access_token"]
        print(
            f"6. frontend delegates to backend       -> HTTP {r.status_code}  "
            f"act={json.dumps(claims_of(t3)['act'])}"
        )

        r = post("/evidence", backend.auth(settings) | {"token": t3})
        bundle_path = workdir / "bundle.json"
        bundle_path.write_text(json.dumps(r.json(), indent=2), encoding="utf-8")
        print(
            f"\n7. evidence exported by the server     -> HTTP {r.status_code}, "
            f"{len(r.json()['hops'])} records"
        )
        print(f"     {bundle_path}")
    finally:
        server.terminate()
        try:
            server.wait(timeout=10)
        except subprocess.TimeoutExpired:
            server.kill()
    print("\n8. Server stopped. Everything from here on is offline.")

    genuine = _verify(bundle_path, registry_path, base)
    print("\n9. Verifier (separate process, PyJWT, registry file as trust anchor):\n")
    print("\n".join("     " + line for line in genuine.stdout.strip().splitlines()))

    tampered = json.loads(bundle_path.read_text(encoding="utf-8"))
    victim = tampered["hops"][1]
    header, _, signature = victim["assertion"].split(".")
    forged = claims_of(victim["assertion"])
    forged["dlg"]["scope"] = "inventory.read inventory.write"
    payload = base64.urlsafe_b64encode(json.dumps(forged).encode()).rstrip(b"=").decode()
    victim["assertion"] = f"{header}.{payload}.{signature}"
    tampered_path = workdir / "bundle-tampered.json"
    tampered_path.write_text(json.dumps(tampered, indent=2), encoding="utf-8")

    bad = _verify(tampered_path, registry_path, base)
    print("\n10. The same bundle with one assertion's scope widened by hand:\n")
    print("\n".join("     " + line for line in bad.stdout.strip().splitlines()))

    print(f"\nFiles kept in {workdir}")
    print("=" * 72)
    return 0 if (genuine.returncode == 0 and bad.returncode == 1) else 1


if __name__ == "__main__":
    sys.exit(main())
