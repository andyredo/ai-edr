# ai-edr server (control plane)

Single Go binary: agent API (mTLS), analyst REST API + web console, telemetry sink
(ClickHouse or rotating NDJSON), server-side Sigma and correlation, SIEM exporters, AI analysis.
Follows `docs/CONTRACTS.md`. Go 1.24, module `github.com/andyredo/ai-edr/server`.

## Quick start (dev, no ClickHouse)

```sh
go build -o edr-server ./cmd/edr-server
cat > dev.yaml <<'Y'
data_dir: ./data
listen: "127.0.0.1:8443"
Y
./edr-server keygen -config dev.yaml                       # rule-signing keypair -> data/rules.{key,pub}
./edr-server sign-rules -config dev.yaml --dir ../rules --out bundle.json
./edr-server load-rules -config dev.yaml -file bundle.json  # or POST it to /api/v1/console/rules
./edr-server token create -config dev.yaml -ttl 24h -uses 5   # enrollment token (printed once)
EDR_ADMIN_API_KEY=$(openssl rand -hex 24) ./edr-server serve -config dev.yaml
```

Open `https://127.0.0.1:8443/` (the internal CA is `data/pki/ca.crt`; trust it or use `curl --cacert`).
Production: `deploy/docker-compose.yml` (server + ClickHouse) and `deploy/config.example.yaml`.

Config is YAML plus environment overrides: any scalar `a.b_c` is `EDR_A_B_C`
(`EDR_AGENT_API_DEV_AUTH=true`), `${VAR}` inside the YAML expands from the environment, unknown keys are errors.

## Rule bundle signing (the part the Rust agent must match)

Bundle (contract section 3):

```json
{"version": 1700000000, "signed_at": "2025-01-01T00:00:00Z",
 "sigma": [{"id": "...", "yaml": "..."}], "yara": [{"id": "...", "source": "..."}],
 "ioc": {"sha256": [], "domains": [], "ips": []},
 "signature": "base64(ed25519 signature)"}
```

* `version` is a JSON **integer** (default: unix seconds at signing; agents compare numerically for rollback protection).
* The signed document may contain **no non-integer numbers** (the signer and verifier reject floats).
* **Signed message** = canonical JSON of the whole document with the top-level `signature` key removed.
* **Canonical JSON**:
  1. parse the JSON; remove the top-level `signature` member;
  2. serialise with no whitespace at all (`{"a":1,"b":[1,2]}`);
  3. object members sorted by key, comparing the UTF-8 bytes (bytewise, which is also codepoint order);
     applies recursively to every nested object; array order is preserved;
  4. strings: escape only `"` as `\"`, `\` as `\\`, and control bytes below 0x20 as `\b \f \n \r \t`
     or otherwise `\u00xx` with **lowercase** hex. Everything else is written as raw UTF-8: no escaping of
     `/`, `<`, `>`, `&`, U+007F, U+2028/2029 or non-ASCII;
  5. integers as their plain decimal literal; `true`, `false`, `null` literally.
* This is byte-for-byte what Rust `serde_json::to_vec(&Value)` produces for a `Value` parsed **without** the
  `preserve_order` feature (keys in a `BTreeMap`); a Rust verifier is therefore:

  ```rust
  let mut v: serde_json::Value = serde_json::from_slice(&body)?;
  let sig = base64::decode(v.as_object_mut().unwrap().remove("signature").unwrap().as_str().unwrap())?;
  let msg = serde_json::to_vec(&v)?;               // canonical form
  ed25519_dalek::VerifyingKey::from_bytes(&pubkey)?.verify_strict(&msg, &Signature::from_slice(&sig)?)?;
  ```
  Do not enable serde_json `preserve_order` or `arbitrary_precision` in the agent.
* `signature` = standard base64 (with padding) of the raw 64-byte Ed25519 signature (pure Ed25519, no prehash).
* Key files: `rules.pub` = base64 of the **32 raw public-key bytes** (one line); `rules.key` = base64 of the
  32-byte private seed. Agents pin `rules.pub` (contract: `/etc/sentinel/rules.pub`).
* Golden vector: `internal/bundle/bundle_test.go` (`TestCanonicalGolden`, `TestSignVerifyRoundTrip`).

`sign-rules --dir DIR` reads `DIR/sigma/**/*.yml|yaml` (each compiled; invalid rules abort), `DIR/yara/**/*.yar|yara`
(id = file stem), `DIR/ioc.json` and `DIR/ioc/*.json` (`{"sha256":[],"domains":[],"ips":[]}`; lowercased, deduped, sorted).
Sigma/YARA entries are sorted by id so output is deterministic.

## Agent API (`/api/v1`)

| Endpoint | Notes |
|---|---|
| `POST /enroll` | `Authorization: Bearer <token>`; body per contract. Returns `{agent_id, cert_pem, ca_pem, policy}` (+ `agent_key` only when `dev_auth`). Client cert: ECDSA/RSA/Ed25519 CSR, CN=agent_id, 90 d, EKU clientAuth. |
| `POST /events` | NDJSON, `Content-Encoding: zstd\|gzip\|identity`. Returns `{accepted, rejected?, errors?}`. 503 + `Retry-After` when the sink is saturated, 429 on rate limit, 413 on size/event-count limits. |
| `POST /heartbeat` | returns `{policy_version, rules_version, commands[]}` and, when the request's optional `policy_version` differs, a `policy` object. |
| `GET /rules/bundle?current=N` | `204` if `N >=` active version (or no bundle), else the signed bundle exactly as stored. |
| `GET /policy` | additive; current policy object. |
| `POST /commands/{id}/result` | `{status: success\|failed, output}`; only the owning agent may report. `isolate_host`/`release_host` success updates the agent's `isolated` flag. |

Auth: mTLS (TLS 1.3 only; client cert verified against the internal CA; CN = agent id; the cert serial must be the
one issued at enrollment; revoked agents get 403). With `agent_api.dev_auth: true` the headers `X-Agent-Id` + `X-Agent-Key` are
also accepted (key compared in constant time against a stored sha256). Never enable in production.

Limits: compressed body (`max_body_bytes`), decompressed size, events per request, 256 KiB per event line,
per-field caps (cmd_line 32 KiB, paths 4 KiB, script excerpt 8 KiB, lineage 16...), per-agent token bucket, per-IP enroll limiter.
Events are rejected individually for unknown `class`/`activity`/`os`, bad `time`, `agent_id` not matching the
authenticated agent, severity outside 0-4, or oversized fields.

## Console API (`/api/v1/console`, `Authorization: Bearer <api key>`)

Roles: `viewer` (read), `analyst` (+ ack/close, commands, AI), `admin` (+ rules upload, tokens, revoke).
Keys are configured as plaintext or `key_sha256`, compared in constant time over SHA-256 digests.

```
GET  /status
GET  /agents            GET /agents/{id}        POST /agents/{id}/revoke
GET  /events?from=&to=&q=&limit=&agent_id=&class=&hostname=&min_severity=&filter=field:op:value (repeatable)
POST /events/search     {"from","to","text","filters":[{"field","op","value"|"values"}],"limit"}
GET  /alerts?status=&min_severity=&agent_id=&limit=   GET /alerts/{id}
POST /alerts/{id}/ack|close                           POST /alerts/{id}/triage        (AI, advisory)
POST /agents/{id}/commands {"type","args","ttl_s"}    GET /agents/{id}/commands    GET /commands/{id}
GET  /rules             POST /rules[?sign=true]       (signed bundle; ?sign=true signs with the server key)
GET  /tokens  POST /tokens {"ttl_hours","max_uses","note"}
POST /ai/script {"kind","interpreter","text"}         POST /ai/hunt {"question","run"}
```

Search filter fields are a fixed whitelist (`store.SearchFields`); ops: `eq ne contains startswith endswith in gte lte`
(`gte/lte` only for `severity`, `network.dst_port`). All values are bound as parameters; ClickHouse column names come only from the whitelist.

Commands: `kill_process{pid,uid?,start_time?}`, `quarantine_file{path}`, `isolate_host{allowlist?}`, `release_host`,
`collect_file{path,max_bytes<=2MiB}` (file content comes back base64 in the result `output`), `update_rules`.
Unknown args are rejected. Delivered on the next heartbeat; default TTL 1 h, max 24 h; expired commands are never delivered.

## Server-side detection

* Agent `detection_finding` events become alerts (deduped per agent+rule+process+hash within `dedupe_window`).
* Sigma rules in the active bundle with a top-level **`server_side: true`** (our extension; the agent ignores it, or may
  skip such rules) are evaluated by the Go engine on every non-finding event. Matches create alerts and a synthetic
  `detection_finding` event (`rule_source: "sigma"`) that is stored and exported.
* Correlation: (a) `host_threshold` detections on one host within `host_window` -> high incident `corr.host.multi_detection`;
  (b) the same sha256 flagged on `>= hash_hosts` hosts within `hash_window` -> high incident `corr.sha256.multi_host`
  (`rule_source: "correlation"`). In-memory, bounded, per server instance.

Sigma engine semantics: case-insensitive by default (`cased` to override); list value = OR, `|all` = AND;
selection given as a list of maps = OR of ANDs; `*` and `?` wildcards in plain (modifier-less) equality values, `\*` `\?` `\\` escape
them; `re` uses RE2 (`(?i)` added unless `cased`); `exists`, `gt/gte/lt/lte` numeric; a field that is an array matches if any element matches;
`null` matches missing/empty; keyword-only selections are not supported.

## Exporters

`splunk_hec`, `syslog` (RFC 5424 over tcp/tls, `format: rfc5424|cef`, octet-counting or newline framing), `kafka` (franz-go,
keyed by agent_id), `webhook`, `elasticsearch` (also OpenSearch; `_bulk` with `_id` = event id so retries are idempotent;
per-item 429/5xx retried, other 4xx dead-lettered), `sentinel` (Logs Ingestion API, OAuth2 client credentials, <= 900 KB per call; custom
table columns `TimeGenerated, EventId, AgentId, Computer, OS, Class, Activity, Severity, RawEvent`), `s3` (SigV4 implemented in-tree; NDJSON.gz under
`prefix/dt=YYYY-MM-DD/hour=HH/<uuid>.ndjson.gz`; custom `endpoint` = path-style for MinIO/R2), `ocsf` (NDJSON of OCSF 1.1-style events over HTTP).
`format: ocsf` is also accepted by splunk, webhook, elasticsearch, kafka and s3.

Each exporter: bounded queue (overflow goes to its dead-letter file), batching by count/bytes/time, retry with exponential
backoff and jitter, permanent errors (HTTP 4xx) straight to `<dead_letter_dir>/<name>.dlq.ndjson` (rotated at `dead_letter_max_mb`; one raw event per line, so it can be replayed),
filter by `classes` and `min_severity`.

Webhook signature: headers `X-EDR-Timestamp: <unix seconds>` and `X-EDR-Signature: sha256=<hex>` where
`hex = HMAC-SHA256(secret, timestamp + "." + raw_request_body)`; body `{"events":[...]}`. Reject old timestamps on the receiver.

## AI

Providers: `anthropic` (Messages API, default model `claude-sonnet-5-5`, key from `ANTHROPIC_API_KEY`), `openai` (any
OpenAI-compatible `/chat/completions`, e.g. Ollama/vLLM), `none` (heuristics only). Features: alert triage, script/command-line
intent analysis, natural-language hunt (returns console filter JSON only, never SQL).

Defences: endpoint text is stripped of control/bidi/zero-width characters, capped, and wrapped in
`<untrusted_data label=... nonce=...>` blocks whose per-request random nonce appears only in the trusted system prompt; look-alike tags in the data are
defanged; the system prompt orders the model to treat blocks as data only; replies must be a single JSON object that passes a strict schema
(unknown fields, wrong types, out-of-range values, bad MITRE ids, unknown filter fields/ops are all rejected -> HTTP 502); results are cached by content hash;
the code path from AI output to the command API does not exist: the model can only recommend, a human issues commands. A local
heuristic scorer (entropy, base64 blobs with decoding, LOLBin flags, `-enc`, IEX, FromBase64String, `curl|sh`...) runs first; scripts scoring below `llm_min_score` skip the LLM, and with provider `none` triage falls back to heuristics.

## Not done / stubs

* ClickHouse sink and Kafka/Splunk/Elastic/Sentinel/S3 exporters are exercised by unit tests only against fakes (no live ClickHouse/Kafka in CI here).
* Client certificate renewal (a second enrollment is required after 90 days), CRL/OCSP (revocation = agent status check), multi-node HA (correlation state and AI cache are per process).
* YARA is shipped to agents in the bundle but not evaluated server-side.
* `run_query` command type exists in the contract but is not exposed by the console.
