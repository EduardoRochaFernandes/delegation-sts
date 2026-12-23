# Threat model

Scope: what this STS defends against, and — more importantly — what it does not.
Kept current as phases land. Anything in "Not defended" must stay visible in the
README rather than be quietly dropped.

## Assets

| Asset | Why it matters |
|---|---|
| STS signing private keys | Possession allows minting any token, as any subject, with any chain |
| Client private keys | Possession allows impersonating that client and delegating as it |
| Delegation assertions | The evidence that a hop was authorised; forgery breaks the audit trail |
| Evidence bundles | What an auditor takes away; they must not contain credentials, and what they do not prove must be stated |

## Defended

| Threat | Control | Test |
|---|---|---|
| Private key material served in the JWKS | `public_jwks()` re-checks every published JWK for private members and refuses to serve them | `tests/negative/test_no_private_key_leak.py` |
| Private material reachable through a snapshot, `repr()` or an error page | `KeyRecord` is frozen and holds a public-only key; `signing_key()` and `signing_material()` are the only private accessors; the 500 path is asserted clean | same file |
| Key ids assigned arbitrarily or collided | `kid` is the RFC 7638 thumbprint, recomputed independently in tests against the RFC's published vector; a collision raises | `test_kid_is_an_independently_recomputed_rfc7638_thumbprint` |
| **Rotation breaking verifiers with a cached JWKS** | Staged rotation: a key is published as `PENDING` for at least the JWKS cache lifetime before it signs anything | `test_published_key_does_not_sign_until_promoted` |
| **Rotation stranding tokens that have not expired** | `key_retirement_grace_seconds >= access_token_ttl + clock_skew`, enforced in `Settings` | `test_grace_shorter_than_a_token_lifetime_is_rejected` |
| **Trusting a key past its grace period** | `published()` filters on `retiring_until` itself, so publication never depends on a sweep having run | `test_expired_key_is_unpublished_even_without_calling_expire_due` |
| **Unbounded JWKS growth under frequent rotation** | `max_published_keys` caps the document; oldest `RETIRING` evicted first, active and staged never | `test_published_key_count_is_capped` |
| Losing the ability to sign by retiring the wrong key | `retire()` refuses the active key; `expire_due()` cannot touch it | `test_cannot_retire_the_active_key` |
| Symmetric or `none` algorithms being advertised or used | Closed allowlist in config; metadata asserts no `HS*` and no `none` | `test_unsafe_signing_algorithms_are_rejected` |
| Shared client secrets | Only `private_key_jwt` is advertised; no `client_secret_*` method exists | `test_no_shared_secret_auth_method_is_ever_offered` |
| **Issuer spoofing via a prefix match** | Issuer parsed with `urlparse`; hostname matched exactly, userinfo and paths rejected | `tests/unit/test_config.py` |
| **Advertising endpoints that do not exist** | Metadata built only from registered routes; every advertised URL is requested in a test | `tests/negative/test_metadata_honesty.py` |
| Store corruption under concurrent rotation | One lock, held across every multi-entry mutation; snapshots prevent external mutation | `tests/unit/test_concurrency.py` |
| Unsigned or HMAC-signed client assertions | `typ` and `alg` rejected from the header before any key is touched | `test_alg_none_is_refused`, `test_symmetric_algorithm_is_refused` |
| An access token presented as a client assertion | `typ` must be absent or `JWT`; `at+jwt` is refused | `test_an_access_token_type_is_refused_as_a_client_assertion` |
| Verifying against a key the claimed client does not own | `kid` is required and selects exactly one of that client's registered keys; nothing else is tried | `test_an_unknown_kid_is_refused`, `test_a_multi_key_client_is_verified_against_the_named_key` |
| **Replay of an assertion during the clock-skew window after `exp`** | The `jti` is retained until `exp + skew`, not `exp` | `test_an_expired_assertion_inside_the_skew_window_cannot_be_replayed` |
| **One client filling the replay cache and locking out the rest** | Per-client quota, capped by the global limit and released as entries expire | `test_one_client_cannot_lock_out_another` |
| Replay cache exhaustion by oversized nonces | `jti` capped at 128 characters | `test_an_oversized_jti_is_refused` |
| Client enumeration by response content | Every client-identity failure returns an identical `invalid_client` body | `test_every_client_identity_failure_looks_identical_on_the_wire` |
| Client enumeration by latency | An unknown client still pays for a signature verification against a throwaway key | `test_an_unknown_client_still_pays_for_a_signature_verification` |
| A `client_id` parameter contradicting the assertion | RFC 7521 §4.2 mismatch is rejected | `test_a_mismatched_client_id_parameter_is_refused` |
| Private client keys in the registry file | Load refuses any JWK carrying private members | `test_registry_keys_must_be_public` |
| Unexpected failures escaping as a differently-shaped 500 | One exception boundary maps anything unexpected to `invalid_client` | `test_malformed_audience_arrays_reject_cleanly` |
| A client widening its own scope | Scope narrows only, against the registry's `allowed_scopes`; RFC 6749 §3.3 syntax enforced | `test_requesting_a_scope_the_client_lacks_is_refused` |
| A token replayable at a service it was not meant for | `aud` comes from a configured allowlist; the server refuses to guess (ADR 0004) | `test_an_unknown_resource_is_refused`, PyJWT audience test |
| **Reading another client's token through introspection** | Only the token's owner, or a client explicitly flagged `may_introspect`, sees anything; everyone else gets `{"active": false}` | `test_another_client_cannot_introspect_your_token` |
| **Destroying another client's token through revocation** | Only the owner's revocation takes effect; others get 200 without any change, so existence is not confirmed either | `test_another_client_cannot_revoke_your_token` |
| Reading permission escalating into destruction | `may_introspect` does not grant revocation | `test_a_client_flagged_for_introspection_still_cannot_revoke` |
| A forged or foreign JWT introspecting as active | Signature is verified against the STS's own keys and `iss` is checked before any claim is trusted | `test_a_token_signed_by_someone_else_is_not_recognised`, `test_a_token_from_a_different_issuer_is_not_recognised` |
| Issuing a token that could never be revoked | Recorded in the store before it reaches the wire; issuance fails closed when it cannot be | `test_an_exhausted_token_quota_fails_closed_...` |
| One client exhausting token issuance for everyone | Per-client token quota as well as a global one | `test_one_clients_token_quota_does_not_block_another` |
| Introspection distinguishing expired from never-existed | Both answer `{"active": false}` and nothing else (RFC 7662 §4) | `test_an_inactive_token_reveals_nothing_but_its_state` |
| **A forged token carrying a real `jti`** | Signature, issuer and `typ` are all checked before the store is consulted; proven by mutation, not just asserted | `tests/negative/test_token_verification.py` |
| **A token signed by a key that has left the JWKS becoming unrevocable** | Verification uses every remembered key, not only published ones | `test_a_token_signed_by_a_retired_key_stays_revocable` |
| A token whose `kid` names a different key than signed it | kid, alg and key are read in one lock acquisition | `test_the_header_kid_always_matches_the_key_that_signed` |
| An access token introspecting as something else, or vice versa | `typ` must be `at+jwt` (RFC 9068 §2.1) | `test_a_real_jti_without_the_access_token_type_is_rejected` |
| A quoted `"false"` re-enabling a disabled client or granting introspection | Registry booleans are not coerced | `test_a_quoted_false_does_not_enable_a_disabled_client` |
| A caller of the scope logic passing an empty scope and getting the full default | `resolve_scope` refuses an empty string. Over HTTP an empty `scope=` is, per RFC 6749 §3.2, the same as no `scope`, and gets the default | `test_a_supplied_but_empty_scope_is_an_error_not_the_default` |
| **A client acting on a token merely handed to it (confused deputy)** | It must either own the token or serve its `aud` (`serves_audiences`); refusal is identical to an invalid token | `test_a_client_that_serves_nothing_cannot_act_on_a_handed_token` |
| **Scope regained across a delegation chain** | Bounded at every hop by the subject token's scope *and* the acting client's registration | `test_an_exchanged_token_cannot_regain_scope` |
| **A chain extended indefinitely by two services passing a token back and forth** | A client may not appear twice in one chain | `test_a_client_cannot_appear_twice_in_one_chain` |
| An unbounded chain | Per-client `max_delegation_depth` plus a hard ceiling of 10 | `test_the_chain_depth_limit_is_enforced` |
| A credential's life extended by chaining | An exchanged token never outlives its subject | `test_an_exchanged_token_never_outlives_its_subject` |
| The actor erased from the record (impersonation) | Only delegation is implemented; there is no code path that omits `act` (ADR 0005) | `test_an_exchange_records_the_actor_and_keeps_the_subject` |
| **A hop that nobody authorised** | An exchange requires a `delegation_assertion` signed by the party the chain says must authorise it | `test_an_exchange_without_a_hop_proof_is_refused` |
| **A client signing its own authorisation** | The expected delegator comes from the chain, never from the request | `test_a_client_cannot_sign_its_own_authorisation` |
| **A hop proof replayed onto another chain** | `parent_hash` binds it to one chain position; `jti` makes it single-use | `test_an_assertion_cannot_be_replayed_onto_another_chain` |
| A forged signature under the delegator's real `kid` | Verified against that client's registered key | `test_a_signature_from_another_key_under_the_delegators_kid_is_refused` |
| Scope beyond what was actually delegated | A third ceiling, on top of the subject token and the actor's registration | `test_scope_is_bounded_by_what_was_actually_delegated` |
| An altered chain passing an audit | Recomputed offline by `verifier/`, with PyJWT and its own hash implementation | `tests/unit/test_verifier.py` |
| A client nominating someone else as the actor | `actor_token`, when present, must name the authenticated client and be live | `test_an_actor_token_naming_another_client_is_refused`, `test_a_revoked_actor_token_is_refused` |
| **Delegated authority surviving revocation of the token it came from** | Records carry `parent_jti`; a revoked or expired ancestor makes the whole subtree inactive, for introspection **and for any further exchange**. The second half was missing until a cold read tried it | `test_revoking_a_subject_token_withdraws_everything_delegated_from_it`, `test_a_token_derived_from_a_revoked_one_cannot_be_exchanged` |
| A registry mistake allowing an unbounded chain | `MAX_CHAIN_DEPTH` caps any per-client allowance at 10 | `test_the_hard_ceiling_bounds_a_registry_that_allows_too_much` |
| The subject reappearing as an actor on its own chain | Refused once the token has been delegated | `test_the_subject_cannot_reappear_as_an_actor_on_its_own_chain` |
| An exchanged token aimed at an unrelated service | Opt-in `may_target_audiences` per client | `test_a_client_can_be_held_to_a_set_of_downstream_audiences` |
| **Reading another client's chain of custody through the evidence endpoint** | `POST /evidence` follows the introspection rule: the token's holder, or a client flagged `may_introspect`. A refusal is byte-identical to the answer for an unknown token | `tests/negative/test_evidence_export.py` |
| A bearer token or private key leaking through an evidence bundle | The bundle holds records, signed assertions and public keys only | `test_the_exported_bundle_contains_no_access_token`, `test_the_exported_bundle_contains_no_private_key_material` |
| **A forged chain verifying because the verifier trusted the bundle's own keys** | The trust anchor is supplied by the auditor and is mandatory; the bundle's keys are compared, never used | `test_a_bundle_forged_from_scratch_does_not_verify`, `test_the_cli_refuses_to_run_without_a_trust_anchor` |
| A bundle for one chain passed off as evidence for another token | `subject_jti` must be the bundle's newest record | `test_a_bundle_cannot_be_relabelled_as_evidence_for_another_token` |
| A record with an unreadable time switching off the "valid when issued" check | Every record must carry usable times, and may not outlive the token it came from | `test_no_record_with_an_unreadable_time_verifies` |
| Any altered byte of any signed assertion verifying | Covered by the signature, and by the chain hash for the bits base64 leaves unused | `test_no_single_character_change_to_an_assertion_verifies` (property-based) |
| A malformed token, assertion or bundle crashing the server or the verifier | Stated as rules and attacked with generated input | `tests/negative/test_properties.py` |
| **An unauthenticated health probe discarding audit records** | `/healthz` is read-only | `test_a_health_probe_does_not_discard_expired_records` |
| **One client erasing every client's evidence by filling its own quota** | A store gives up only its oldest expired record, and a client's own quota displaces only that client's records | `test_a_client_filling_its_own_quota_does_not_discard_anyone_elses_records` |
| A client assertion acceptable at more than one server (audience injection) | `aud` must be the issuer identifier and nothing else; the token endpoint URL is refused (RFC 10070, ADR 0009). Same rule for hop assertions | `test_wrong_audience_is_refused`, `test_the_issuer_alone_is_the_accepted_audience` |
| A refused request spending the delegator's single-use signature | The assertion is marked used last, after the target and the scope have been accepted. If the token then cannot be issued — a store or a quota is full — the claim is released and any recorded assertion removed, so a 503 costs the client nothing and leaves no evidence of a hop that did not happen | `test_a_request_refused_for_another_reason_leaves_the_assertion_usable`, `test_a_503_from_a_full_token_quota_spends_nothing_and_records_nothing` |
| An outsider learning whether someone else's token is live | Entitlement is decided before the actor token is examined; the answers are identical | `test_an_actor_token_does_not_reveal_whether_someone_elses_token_is_live` |
| Two readers of one request disagreeing about what it named | A parameter sent twice is refused (RFC 6749 §3.2) | `test_a_parameter_sent_twice_is_refused` |
| A misspelt or mistyped registry entry leaving a client with a default nobody chose | Unknown fields refused; depth must be a whole number; RSA keys at least 2048 bits | `tests/negative/test_server_hardening.py` |
| A real client id recognisable by how fast a bad `kid` is rejected | An unknown `kid` costs a signature verification, like an unknown client | `test_a_known_client_with_an_unknown_kid_also_pays_for_a_verification` |
| The verifier failing genuine evidence over ordinary clock drift | It applies the server's own tolerance per hop | `test_evidence_the_server_accepted_within_its_clock_tolerance_verifies` |
| A bundle from another deployment verifying | The expected issuer is mandatory, in the library and on the command line | `test_the_cli_will_not_run_without_being_told_which_deployment` |
| A hop signed by a client the registry has disabled verifying | With the registry as anchor, an inactive client is not a trusted signer unless the auditor says so | `test_a_signer_the_registry_has_disabled_is_not_trusted` |
| A record claiming a scope its client could never hold | With the registry as anchor, checked against `allowed_scopes` | `test_a_record_cannot_give_a_client_more_than_the_registry_allows` |
| Records with missing or shared identifiers matching each other by absence | Every record needs a real `jti`, `client_id` and `subject`; identifiers are unique | `test_every_record_needs_real_identifiers`, `test_two_records_cannot_share_an_identifier` |
| A bundle with no delegation in it reading as a PASS | A root-only bundle has nothing signed and is reported as such, not passed | `test_a_bundle_with_no_delegation_in_it_is_not_a_pass` |
| A chain over a subject who never signed | A root record's subject must be its own client, so the first signer cannot be chosen by whoever wrote the bundle | `test_a_chain_over_a_subject_who_never_signed_does_not_verify` |
| A hop assertion used before the time its delegator set | `nbf` is honoured by the server and re-checked by the verifier | `test_a_hop_assertion_is_not_accepted_before_its_not_before_time`, `test_an_assertion_used_before_its_not_before_time_fails_the_hop` |
| A delegated token that authorises nothing | An exchange whose scope would be empty is refused | `test_an_exchange_that_would_carry_no_scope_at_all_is_refused` |
| An unauthenticated caller making the server read an upload of any size | Only `application/x-www-form-urlencoded` bodies of at most 64 KiB are read; the rest is refused first, in OAuth form | `test_a_multipart_upload_is_refused_before_it_is_read`, `test_an_oversized_body_is_refused_on_every_endpoint` |
| Two clients able to sign as each other; a client key the server can never verify with | A key belongs to one client; only EC P-256 and RSA signature keys load | `test_two_clients_cannot_be_registered_with_the_same_key`, `test_a_key_the_server_could_never_verify_with_is_refused` |
| Rotation pushing a key out of the JWKS while its tokens are valid | The rotation interval is validated against the token lifetime, and the published set is capped on publication as well as promotion | `test_rotating_faster_than_tokens_expire_is_refused`, `test_the_published_key_set_never_exceeds_its_cap_during_rotation` |
| A crash in the verifier being read as a pass | Any check that raises is reported as a failure; the property tests fail if that net is what caught it | `test_a_check_that_raises_is_reported_as_a_failure_not_a_pass` |
| The assertion store filling up and refusing every exchange for ever | The oldest assertion whose token has expired is discarded when, and only when, the store is full; live evidence is never dropped to make room, and a store full of it answers 503 without spending the assertion | `test_a_full_assertion_store_discards_only_what_has_expired`, `test_a_store_full_of_live_evidence_answers_503_and_spends_nothing` |

## Not defended — current gaps

These are real and must not be presented as solved.

| Gap | Consequence | Status |
|---|---|---|
| **Private keys live in process memory and are regenerated on restart** | Every restart invalidates all issued tokens. No persistence, no KMS, no HSM. | Out of scope for this project. Documented, not fixed |
| **Multiple worker processes each hold different keys** | The JWKS a client fetches may come from one worker and the token it must verify from another. `_warn_if_multiprocess()` raises on `WEB_CONCURRENCY`, `UVICORN_WORKERS` and `GUNICORN_WORKERS` above 1, but **cannot detect `uvicorn --workers`**: started that way the server runs, and answers from two different keys | Best-effort guard; run one worker |
| **No rate limiting** | Nothing bounds request rate as such. The replay quota bounds it indirectly and bluntly: every authenticated request holds a slot for its assertion's remaining life, so a client is capped at about 2000 ÷ (assertion lifetime + 60) requests a second and then gets 503 until slots free up. Key generation and signature verification are CPU-bound | Not planned; noted |
| **Replay cache is in-memory and single-process** | A restart inside an assertion's lifetime permits one replay of each outstanding assertion | Accepted, consistent with the signing keys |
| **A revoked token keeps a valid signature until it expires** | A resource server that only checks the signature keeps accepting it. Anything needing prompt revocation must introspect. This is inherent to self-contained tokens, not a bug | Documented; asserted by `test_a_revoked_token_still_verifies_cryptographically` |
| **No per-client audience entitlement** | Any authenticated client may request a root token for any configured resource. `resource_audiences` is a server-wide list, **not an authorization boundary**. `serves_audiences` limits who may act on a token afterwards, not who may obtain one | Noted in ADR 0004, ADR 0006 and review 0003; gap, not a bug |
| **`may_introspect` is global, not per-audience** | A flagged resource server sees the jti, client_id, scope and audience of every token, for every resource | Review 0003 finding 5; the right next step, not implemented |
| `/healthz` is unauthenticated | Exposes counters and the active `kid`, and counts live tokens in O(n) under the store lock. It no longer modifies anything | Noted, not fixed |
| **A PASS is about authorisation, not about events** | The verifier shows that the delegators signed for a chain of this shape. It cannot show that the server issued the tokens a bundle describes: a bundle can be typed by hand around one genuine assertion and it verifies | Inherent to the mechanism as built. Narrowing it needs the assertion bound to the token it authorised and the server signing its records; neither is implemented |
| **A bundle's unsigned fields** | No delegator signs: that a token existed, or its identifier; its audience; its timestamps; whether it was revoked; the first token's scope; or a later token's exact scope anywhere inside the grant. They are the server's records; someone who can write a bundle can change them and it still verifies. The verifier prints this with every PASS | Inherent to the mechanism; pinned by `test_what_a_bundle_takes_on_the_servers_word` and `test_the_pass_text_says_what_is_not_proven` |
| **A first-hop assertion is not bound to a specific token** | It names a delegator, a delegatee and a subject, so within its life it can be spent on any token that delegator holds for that subject | Accepted; ADR 0007. Binding it to a token digest would close this |
| **The delegator cannot constrain the target** | `dlg` bounds scope and depth, not audience. Where a delegatee takes the authority is limited only by `may_target_audiences`, which is off by default | Accepted; a `dlg` audience member is the obvious extension |
| **A client exchanging its own root token authorises itself** | It holds the token and it is the party that must sign, so `sub` and `act` name the same client. It gains nothing it could not request directly | Accepted; ADR 0006 |
| **Revoking someone else's token answers 200** | RFC 7009 §2.1 says such a request is refused and the client informed. Here it is silently ignored, because saying so confirms the token exists | Deliberate deviation |
| **Disabling a client destroys the evidence about it** | The registry is read at start-up, so taking a compromised client out means a restart, which loses keys, tokens and assertion records at the moment they matter most. There is no operator-side revocation | Not done; follows from having no persistence |
| **Supply chain** | No lock file: dependencies are lower bounds, so a fresh install may get versions never tested here, and warnings-as-errors means a new upstream deprecation can turn the suite red. CI actions and container images are pinned by tag, not digest. No dependency audit runs | Not done |
| **Evidence does not survive a restart, or sustained pressure** | Records are in process memory. A restart loses them, and once a store is full the oldest expired records go first. A bundle must be exported while the issuing process is alive and before then | Consistent with the signing keys; documented in `operating.md` |
| **An auditor needs a client's token-holder, or a `may_introspect` client, to obtain a bundle** | There is no separate auditor role or audit-only credential | Accepted; ADR 0008 |
| Only one `aud` value per token | A client needing two services requests two tokens | Deliberate narrowing, ADR 0004 |
| **A rewritten store that rewrites every link after it** | Hash-linking makes tampering *detectable*, not impossible. Someone with write access can alter an assertion and recompute every later `chain_hash` so the chain agrees with itself. They cannot forge a delegator's signature, so an auditor holding independent copies of the assertions still catches it. Publishing the head hash outside the STS would close this and is **not implemented** | Accepted; ADR 0007 |
| **`require_delegation_assertions` can be switched off** | Returns the server to RFC 8693's unproven chain. Defaults to on; this is a weakening, not a neutral option | Accepted; ADR 0007 |
| **A compromised client key forges that client's hops** | The delegator's key is the entire trust anchor for its own delegations | Accepted; ADR 0007 |
| `dlg+jwt` is not an IETF-specified mechanism | It is this project's invention, informed by the agent-delegation drafts but conformant to none of them. Never describe it as a standard | Accepted; ADR 0007 |
| **`serves_audiences` is trusted registry input** | A registry listing every audience against every client restores the confused deputy, and the server cannot detect that mistake | Accepted; ADR 0006 |
| The cycle rule is per-chain, not global | A client can still appear in two different chains derived from the same subject token | Accepted; ADR 0006 |
| **`may_target_audiences` is off by default** | Empty means "any configured audience". A deployment that does not populate it gets the previous, permissive behaviour — this is opt-in tightening, not a default protection | Accepted; review 0004 finding 4 |
| `actor_token` has no effect on the issued token | It is validated and discarded; the actor is always the authenticated client. Asserted in a test so the no-op is deliberate | Accepted; review 0004 finding 6 |
| The audit log is ordinary process logging | `sts.audit` records every decision with a `reason_code`, to stderr, once `configure_logging()` has run (the bundled `sts.app:app` does it). It is not signed, not hash-linked and not shipped anywhere. Only the delegation chain is tamper-evident | Not planned; the chain, not the log, is the evidence |
| Transport is plain HTTP in development | Tokens observable on the wire | `http://` is permitted only for localhost, 127.0.0.1 and ::1 |
| Developed on Python 3.13 | 3.12 is exercised only by CI, on Linux | CI runs the whole suite on both |
| No coverage threshold, no type checking in the gate | Untested branches and type errors can land. Mutation testing covers the security checks specifically, not every line | Accepted |

## Assumptions

- Clients register out of band; there is no dynamic registration, so the client registry is trusted input.
- Clock skew between clients and the STS is bounded by `clock_skew_seconds` (default 60s).
- The offline verifier trusts the **client public keys the auditor supplies** and nothing else. It does not trust the STS's claims about who authorised a hop, and it does not use keys found in the bundle. That distinction is the whole point.
