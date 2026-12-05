# Local Stripe-format Checkout Webhook Listener

A secure Python webhook listener that receives Stripe-format
`checkout.session.completed` events, verifies their HMAC-SHA256 signatures,
reconciles successful payments against a reference CSV, prevents duplicate
processing, and forwards a five-field JSON notification to a local internal
logging receiver.

> **Local test integration only.** No live Stripe account, real payments,
> Stripe API keys or Stripe CLI are used. All data is fictional fixture data.

Python 3.9+ and the **standard library only** (no `pip install` needed).

## Repository layout

| Path | Purpose |
|---|---|
| `listener.py` | **The completed webhook listener** (`POST http://127.0.0.1:8765/webhook`) |
| `receiver.py` | Supplied local notification receiver (`POST http://127.0.0.1:8766/notify`), unmodified |
| `sign_and_send.py` | Supplied signed-event sender used for the 12 test cases, unmodified |
| `events/` | Supplied Stripe-format event fixtures |
| `checkout_transactions.csv` | Reference transaction records used for reconciliation |
| `API_CONTRACT.md` | Supplied endpoint contract |
| `tests/test_listener.py` | Unit tests (signature, validation, reconciliation, dedup, concurrency) |
| `tools/run_matrix.py` | Runs all 12 matrix cases and the extra checks against the real servers and writes the evidence |
| `Test_Case_Matrix.csv` | Completed 12-case test matrix |
| `testing_logs.txt` | Evidence from the local test run (UTC timestamps, HTTP responses, receipts) |
| `.env.example` | List of configuration variables (no values) |

## Configuration

All configuration comes from environment variables. No secrets are stored in the code.

| Variable | Required | Description |
|---|---|---|
| `STRIPE_WEBHOOK_SECRET` | yes | Shared HMAC secret used to verify `Stripe-Signature` |
| `RECEIVER_TOKEN` | yes | Bearer token sent to the receiver |
| `RECEIVER_URL` | yes | `http://127.0.0.1:8766/notify` |
| `DEDUP_DB_PATH` | no | Deduplication database (default `./dedup_state.sqlite3`) |
| `TRANSACTIONS_CSV` | no | Reference CSV (default `./checkout_transactions.csv`) |

`listener.py` also reads an optional git-ignored `.env` file. Values already
set in the shell take precedence. `receiver.py` and `sign_and_send.py` read only
the real environment, so set the variables in every terminal.

**PowerShell** (run in each of three terminals, from this folder):

```powershell
$env:STRIPE_WEBHOOK_SECRET = '<your random value>'
$env:RECEIVER_TOKEN        = '<your other random value>'
$env:RECEIVER_URL          = 'http://127.0.0.1:8766/notify'
```

**Bash:**

```bash
export STRIPE_WEBHOOK_SECRET='<your random value>'
export RECEIVER_TOKEN='<your other random value>'
export RECEIVER_URL=http://127.0.0.1:8766/notify
```

Generate random values with `python -c "import secrets;print(secrets.token_hex(24))"`.

## Running manually

```text
terminal 1:  python receiver.py
terminal 2:  python listener.py
terminal 3:  python sign_and_send.py valid
             python sign_and_send.py duplicate
             ... (all 12 cases in Test_Case_Matrix.csv order)
             python sign_and_send.py receiver_failure --retry
             (wait 5 seconds after the timeout case)
             python sign_and_send.py timeout --retry
```

Run every command from this folder. The receiver writes `receipts.jsonl`, and the
sender creates its fault flags in the current directory.

## Running the full matrix automatically

```bash
python tools/run_matrix.py              # 12 cases + restart-duplicate check + 2 retries
python -m unittest discover -s tests -v # unit tests
```

`run_matrix.py` refuses to start if ports 8765/8766 are busy. It then resets
the runtime state and creates fresh random secrets that are held only in memory.
It starts both servers, runs the exact matrix commands, and checks the receipt
count before and after each one. Finally it scans all output for the secret and
token values and writes `testing_logs.txt` and `Test_Case_Matrix.csv`.

## Processing pipeline

1. **Signature (401):** parse `Stripe-Signature: t=<unix>,v1=<hex>`. Compute
   `HMAC-SHA256(secret, "<t>." + original body bytes)` and compare it with
   `hmac.compare_digest`. Require `|now - t| <= 300` seconds. This check runs
   *before* any JSON parsing.
2. **Parsing (400):** the body must be UTF-8 JSON containing an object. A non-empty `id` and `type` are required.
3. **Event type (200 ignored):** anything other than `checkout.session.completed` is acknowledged and not forwarded.
4. **Field validation (400):** `data.object.id`, `customer_email`, `currency` and
   `payment_status` must be non-empty strings. `amount_total` must be a positive
   integer (booleans are rejected).
5. **Duplicate check (200 duplicate):** event IDs that were already delivered are acknowledged without being forwarded.
6. **Reconciliation (422):** `payment_status` must be `paid`. The session must exist
   in the CSV with status `paid` and an exact email/amount/currency match.
7. **Forwarding:** POST exactly `event_id, session_id, customer_email,
   amount_total, currency` with `Authorization: Bearer $RECEIVER_TOKEN` and a
   2-second timeout. A receiver `200` gives a `200` response and the event ID is recorded. Any other
   status or network error gives `502`, and a timeout gives `504`. Failures are **not** recorded, so
   the same event can be retried safely.

### Field mapping

| Forwarded field | Source in event |
|---|---|
| `event_id` | top-level `id` |
| `session_id` | `data.object.id` |
| `customer_email` | `data.object.customer_email` |
| `amount_total` | `data.object.amount_total` (integer, minor units) |
| `currency` | `data.object.currency` |

## Duplicate prevention and resetting state

* Completed event IDs are stored in the SQLite table `processed_events` at
  `DEDUP_DB_PATH` (default `./dedup_state.sqlite3`), so they survive listener restarts.
* A per-event-ID lock serialises concurrent requests for the same event. The
  second request waits and then returns `duplicate`. This is covered by a unit test with 8 parallel requests.
* **Reset before a new test run:** stop both servers, then delete
  `dedup_state.sqlite3`, `receipts.jsonl` and any `*.flag` files.
  `tools/run_matrix.py` does this automatically.

## Test results

The latest local run passed 12/12 primary cases and 3/3 extra checks
(the duplicate check after a restart, and both retries). The secret scan was clean.
See `testing_logs.txt` and `Test_Case_Matrix.csv`.

## Security notes

* Both servers bind to `127.0.0.1` only. The request body size is limited to 64 KiB.
* Signature header values, the webhook secret and the receiver token are never
  logged or returned. Error responses are descriptive JSON without internal details.
* `.env`, the dedup database, `receipts.jsonl`, flags and `logs/` are git-ignored.

## Limitations

* This is a single-node design. The dedup store is a local SQLite file, and the per-event locks are in-process.
* Delivery is at-least-once. If the receiver records a notification but the response is
  lost (for example, a timeout after the receiver writes), a retry could deliver it again.
  True end-to-end exactly-once delivery needs receiver-side idempotency keyed on `event_id`.
* The reference CSV is loaded at startup. Restart the listener after editing it.
* The supplied `receiver.py` prints a harmless `ConnectionAbortedError` traceback
  on Windows after the timeout scenario, because it writes to a socket the listener already closed.
