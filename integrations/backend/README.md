# Game backend example: issue a telemetry session

> **Example, not a production SDK.** Python 3.9+, standard library only.

[`game_backend.py`](game_backend.py) is the server half of the engine
examples. It shows the three receiver calls a game backend makes, with the
credential each one needs:

| Call | Route | Credential |
| --- | --- | --- |
| Reserve a session for a player | `POST /v1/attestations/challenges` | endpoint (`AC_RECEIVER_TOKEN`) |
| Check that the client delivered telemetry | `GET /v1/sessions/{session_id}` | endpoint (`AC_RECEIVER_TOKEN`) |
| Read audit-only correlation decisions | `GET /v1/sessions/{session_id}/decisions` | operator (`AC_RECEIVER_OPERATOR_TOKEN`) |

The operator token stays on your servers. The endpoint token is also held by
every shipper, so treat it as readable by players: it cannot read decisions or
change rules.

## Try it against a local receiver

```sh
export AC_RECEIVER_TOKEN=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
export AC_RECEIVER_OPERATOR_TOKEN=$(python3 -c 'import secrets; print(secrets.token_hex(32))')

# The receiver only issues challenges to registered collector releases. Use the
# digests printed by `anticheat.exe --print-attestation-digest` for real builds;
# any 64-hex values work for this local try-out.
python3 tools/reference_receiver.py --allow-insecure-http --port 8443 \
  --database /tmp/receiver.sqlite3 \
  --trusted-collector mygame-win64:$(printf 'a%.0s' {1..64}):$(printf 'b%.0s' {1..64}) &

python3 integrations/backend/game_backend.py \
  --receiver http://127.0.0.1:8443 --allow-insecure-http \
  issue --collector-id mygame-win64
# {"challenge_id": "…", "collector_id": "mygame-win64", "expires_at_ms": …, "nonce": "…", "session_id": "…"}

python3 integrations/backend/game_backend.py \
  --receiver http://127.0.0.1:8443 --allow-insecure-http \
  verdict --session-id <session_id from above>
# {"verdict": "missing"}   (no client has registered the session yet)
```

`serve` runs a toy `POST /anticheat/ticket` endpoint that engine clients can
call during development. A real backend authenticates the player first, stores
`session_id` with the player and match, and rate-limits ticket issuance.

## Verdicts

`verdict` reduces the session state to one word for your own policy:

- `missing`: the client never registered the reserved session (collector or
  shipper not started, blocked, or the ticket expired);
- `awaiting_attestation`: telemetry arrived but the collector's attestation has
  not been anchored yet;
- `verified`: active and attested;
- a terminal state such as `heartbeat_timeout` or `target_exit`.

What to do with each is your decision, made on the server: for example keep a
match unranked until `verified`, or queue a review on `heartbeat_timeout`.
Telemetry is evidence, not proof; see
[adversarial analysis](../../docs/adversarial-analysis.md).

`tests/test_integrations.py` runs this script against a real
`tools/reference_receiver.py` on every CI build.
