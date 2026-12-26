# Using the pieces by hand

`demo.live` does these steps for you. To do them yourself, with two terminals:

```powershell
# 1. Three throwaway client key pairs. Writes demo-data\clients.json (the public
#    halves, for the server) and demo-data\demo-private-keys.json (for step 3).
.\.venv\Scripts\python.exe -m demo.live prepare --registry-dir demo-data --keys-dir demo-data

# 2. The server. It refuses to issue anything until it knows its clients and its resources.
$env:STS_ISSUER = "http://127.0.0.1:8000"
$env:STS_CLIENT_REGISTRY_PATH = "demo-data\clients.json"
$env:STS_RESOURCE_AUDIENCES = '["https://api.local/inventory","https://api.local/orders","https://api.local/billing"]'
.\.venv\Scripts\python.exe -m uvicorn sts.app:app --port 8000
```

```powershell
# 3. In the second terminal: run the chain against it and keep the evidence.
.\.venv\Scripts\python.exe -m demo.live run --server http://127.0.0.1:8000 --registry-dir demo-data --keys-dir demo-data --out demo-data

# 4. Verify the evidence yourself. --issuer is the deployment you are auditing.
.\.venv\Scripts\python.exe -m verifier.verify_chain demo-data\bundle.json --registry demo-data\clients.json --issuer http://127.0.0.1:8000

# 5. The same, checked against the token the service signed. Step 3 kept the
#    newest token and a copy of the service's published keys next to the bundle.
.\.venv\Scripts\python.exe -m verifier.verify_chain demo-data\bundle.json --registry demo-data\clients.json --issuer http://127.0.0.1:8000 --token demo-data\newest-token.jwt --server-keys demo-data\server-jwks.json
```

While the server runs, `http://127.0.0.1:8000/.well-known/oauth-authorization-server`,
`/jwks.json` and `/healthz` show what it publishes, and its terminal shows the
audit log: a line for each token issued, looked up or revoked and for each
request refused, with the reason that the HTTP response deliberately leaves out.

To write a client of your own, [docs/protocol.md](protocol.md) lists every
parameter and claim, and `demo/parties.py` is a working one in about 140
lines. [docs/operating.md](operating.md) covers the settings and the
failure modes.
