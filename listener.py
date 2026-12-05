"""Local Stripe-format webhook listener for checkout.session.completed events.

Pipeline for every POST /webhook request (see API_CONTRACT.md):

  1. Verify the Stripe-Signature header (HMAC-SHA256 over "<t>.<raw body>")
     using the ORIGINAL request bytes, a constant-time comparison and a
     300-second timestamp tolerance.  Failures -> 401, before any JSON parsing.
  2. Parse the JSON body and validate field presence/types.        -> 400
  3. Ignore event types other than checkout.session.completed.     -> 200
  4. Skip event IDs that were already delivered (persistent SQLite) -> 200
  5. Require payment_status == "paid" and an exact match against
     checkout_transactions.csv.                                     -> 422
  6. Forward exactly five fields to RECEIVER_URL with a Bearer token
     (2-second timeout).  Receiver 200 -> 200 and the event ID is recorded
     as completed; other status / network error -> 502; timeout -> 504.
     Failed deliveries are NOT recorded, so the same event can be retried.

Configuration comes only from environment variables (optionally a local,
git-ignored .env file).  Secrets, tokens and signatures are never logged.
Standard library only; Python 3.9+.
"""
import contextlib
import csv
import hashlib
import hmac
import json
import logging
import os
import socket
import sqlite3
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BASE = Path(__file__).resolve().parent

HOST, PORT = '127.0.0.1', 8765          # loopback only
MAX_BODY_BYTES = 65536
SIGNATURE_TOLERANCE_SECONDS = 300
RECEIVER_TIMEOUT_SECONDS = 2
TARGET_EVENT_TYPE = 'checkout.session.completed'
FORWARDED_FIELDS = ('event_id', 'session_id', 'customer_email', 'amount_total', 'currency')


# --------------------------------------------------------------------------
# Logging (UTC timestamps; callers must never pass secrets/signatures/tokens)
# --------------------------------------------------------------------------
logging.Formatter.converter = time.gmtime
logging.basicConfig(level=logging.INFO,
                    format='%(asctime)s.%(msecs)03dZ %(levelname)s %(message)s',
                    datefmt='%Y-%m-%dT%H:%M:%S')
log = logging.getLogger('listener')


def load_dotenv(path=BASE / '.env'):
    """Load KEY=VALUE pairs from an optional local .env file.

    Values already present in the real environment take precedence, so the
    shell configuration documented in README_SETUP.md keeps working.
    """
    if not path.is_file():
        return
    for line in path.read_text(encoding='utf-8').splitlines():
        line = line.strip()
        if not line or line.startswith('#') or '=' not in line:
            continue
        key, value = line.split('=', 1)
        value = value.strip().strip('"').strip("'")
        if value:
            os.environ.setdefault(key.strip(), value)


class WebhookError(Exception):
    """Carries an HTTP status and a client-safe JSON error body."""

    def __init__(self, status, error, detail=''):
        super().__init__(error)
        self.status = status
        self.body = {'error': error, 'detail': detail} if detail else {'error': error}


# --------------------------------------------------------------------------
# Step 1: signature verification
# --------------------------------------------------------------------------
def verify_signature(raw, header, secret, now=None):
    """Validate a header of the form 't=<unix seconds>,v1=<hex>[,v1=<hex>...]'.

    Raises WebhookError(401) on any problem.  Works on the raw bytes exactly
    as received so re-serialised JSON can never pass verification.
    """
    if not header:
        raise WebhookError(401, 'invalid_signature', 'missing Stripe-Signature header')
    timestamp, candidates = None, []
    for part in header.split(','):
        key, sep, value = part.strip().partition('=')
        if not sep:
            continue
        if key == 't':
            timestamp = value
        elif key == 'v1':
            candidates.append(value)
    if timestamp is None or not timestamp.isdigit() or not candidates:
        raise WebhookError(401, 'invalid_signature', 'malformed Stripe-Signature header')

    now = time.time() if now is None else now
    if abs(now - int(timestamp)) > SIGNATURE_TOLERANCE_SECONDS:
        raise WebhookError(401, 'invalid_signature', 'timestamp outside 300-second tolerance')

    signed_payload = timestamp.encode('ascii') + b'.' + raw
    expected = hmac.new(secret.encode('utf-8'), signed_payload, hashlib.sha256).hexdigest()
    # compare_digest on every candidate keeps the comparison constant-time.
    if not any(hmac.compare_digest(expected, c.strip().lower()) for c in candidates):
        raise WebhookError(401, 'invalid_signature', 'signature mismatch')


# --------------------------------------------------------------------------
# Step 2: parsing and field validation
# --------------------------------------------------------------------------
def _nonempty_str(value):
    return isinstance(value, str) and value.strip() != ''


def parse_event(raw):
    """Return the decoded event dict or raise WebhookError(400)."""
    try:
        event = json.loads(raw.decode('utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise WebhookError(400, 'malformed_json', 'request body is not valid UTF-8 JSON')
    if not isinstance(event, dict):
        raise WebhookError(400, 'malformed_json', 'top-level JSON value must be an object')
    if not _nonempty_str(event.get('id')):
        raise WebhookError(400, 'missing_field', 'id must be a non-empty string')
    if not _nonempty_str(event.get('type')):
        raise WebhookError(400, 'missing_field', 'type must be a non-empty string')
    return event


def extract_session(event):
    """Validate data.object of a checkout.session.completed event.

    Returns the five-field notification plus payment_status.
    """
    data = event.get('data')
    obj = data.get('object') if isinstance(data, dict) else None
    if not isinstance(obj, dict):
        raise WebhookError(400, 'missing_field', 'data.object must be an object')
    for field in ('id', 'customer_email', 'currency', 'payment_status'):
        if field not in obj:
            raise WebhookError(400, 'missing_field', f'data.object.{field} is required')
        if not _nonempty_str(obj[field]):
            raise WebhookError(400, 'invalid_field', f'data.object.{field} must be a non-empty string')
    amount = obj.get('amount_total')
    if 'amount_total' not in obj:
        raise WebhookError(400, 'missing_field', 'data.object.amount_total is required')
    # bool is a subclass of int in Python, so reject it explicitly.
    if type(amount) is not int or amount <= 0:
        raise WebhookError(400, 'invalid_field', 'data.object.amount_total must be a positive integer')
    notification = {
        'event_id': event['id'],
        'session_id': obj['id'],
        'customer_email': obj['customer_email'],
        'amount_total': amount,
        'currency': obj['currency'],
    }
    return notification, obj['payment_status']


# --------------------------------------------------------------------------
# Step 5: reconciliation against checkout_transactions.csv
# --------------------------------------------------------------------------
def load_reference(path):
    """Index the reference CSV by session_id."""
    records = {}
    with open(path, newline='', encoding='utf-8') as fh:
        for row in csv.DictReader(fh):
            row = {k: (v or '').strip() for k, v in row.items()}
            records[row['session_id']] = {
                'customer_email': row['customer_email'],
                'amount_total': int(row['amount_total']),
                'currency': row['currency'],
                'payment_status': row['payment_status'],
            }
    return records


def reconcile(notification, payment_status, reference):
    """Only paid sessions that match the reference record exactly may proceed."""
    if payment_status != 'paid':
        raise WebhookError(422, 'payment_not_paid', f'payment_status is {payment_status!r}')
    record = reference.get(notification['session_id'])
    if record is None:
        raise WebhookError(422, 'reference_mismatch', 'session_id not found in reference records')
    if record['payment_status'] != 'paid':
        raise WebhookError(422, 'reference_mismatch', 'reference record is not paid')
    for field in ('customer_email', 'amount_total', 'currency'):
        if notification[field] != record[field]:
            raise WebhookError(422, 'reference_mismatch', f'{field} does not match reference record')


# --------------------------------------------------------------------------
# Step 4: persistent duplicate prevention
# --------------------------------------------------------------------------
class DedupStore:
    """SQLite-backed set of successfully delivered event IDs.

    * Only successful deliveries are inserted, so failed events stay retryable.
    * A per-event lock serialises concurrent requests for the same event ID:
      the second request waits, then sees the completed record and returns
      "duplicate" instead of forwarding twice.
    """

    def __init__(self, path):
        self.path = str(path)
        with self._connect() as conn:
            conn.execute('CREATE TABLE IF NOT EXISTS processed_events ('
                         'event_id TEXT PRIMARY KEY, session_id TEXT NOT NULL, '
                         'processed_at TEXT NOT NULL)')
        self._guard = threading.Lock()
        self._locks = {}        # event_id -> [lock, waiter count]

    @contextlib.contextmanager
    def _connect(self):
        # A fresh connection per call is simple and thread-safe for this load.
        # `with conn:` commits (or rolls back); closing() releases the file.
        with contextlib.closing(sqlite3.connect(self.path, timeout=10)) as conn:
            with conn:
                yield conn

    def event_lock(self, event_id):
        store = self

        class _Ctx:
            def __enter__(self):
                with store._guard:
                    entry = store._locks.setdefault(event_id, [threading.Lock(), 0])
                    entry[1] += 1
                entry[0].acquire()

            def __exit__(self, *exc):
                with store._guard:
                    entry = store._locks[event_id]
                    entry[0].release()
                    entry[1] -= 1
                    if entry[1] == 0:
                        del store._locks[event_id]
        return _Ctx()

    def is_processed(self, event_id):
        with self._connect() as conn:
            row = conn.execute('SELECT 1 FROM processed_events WHERE event_id = ?',
                               (event_id,)).fetchone()
        return row is not None

    def mark_processed(self, event_id, session_id):
        with self._connect() as conn:
            conn.execute('INSERT OR IGNORE INTO processed_events VALUES (?, ?, ?)',
                         (event_id, session_id, datetime.now(timezone.utc).isoformat()))


# --------------------------------------------------------------------------
# Step 6: authenticated forwarding
# --------------------------------------------------------------------------
def _is_timeout(exc):
    return isinstance(exc, (socket.timeout, TimeoutError)) or (
        isinstance(exc, urllib.error.URLError)
        and isinstance(exc.reason, (socket.timeout, TimeoutError)))


def forward(notification, url, token):
    """POST the five-field payload; raise WebhookError(502/504) on failure."""
    payload = {field: notification[field] for field in FORWARDED_FIELDS}
    request = urllib.request.Request(
        url, data=json.dumps(payload).encode('utf-8'), method='POST',
        headers={'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token})
    try:
        with urllib.request.urlopen(request, timeout=RECEIVER_TIMEOUT_SECONDS) as response:
            status = response.status
            response.read()
    except urllib.error.HTTPError as exc:          # non-2xx from the receiver
        exc.close()
        raise WebhookError(502, 'delivery_failed', f'receiver responded with HTTP {exc.code}')
    except Exception as exc:                       # network errors and timeouts
        if _is_timeout(exc):
            raise WebhookError(504, 'delivery_timeout',
                               f'receiver did not respond within {RECEIVER_TIMEOUT_SECONDS} seconds')
        if isinstance(exc, (urllib.error.URLError, OSError)):
            raise WebhookError(502, 'delivery_failed', f'receiver unreachable ({type(exc).__name__})')
        raise
    if status != 200:
        raise WebhookError(502, 'delivery_failed', f'receiver responded with HTTP {status}')


# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------
class WebhookProcessor:
    def __init__(self, secret, receiver_url, receiver_token, reference, dedup):
        self.secret = secret
        self.receiver_url = receiver_url
        self.receiver_token = receiver_token
        self.reference = reference
        self.dedup = dedup

    def process(self, raw, signature_header):
        """Return (http_status, json_body) for one webhook delivery."""
        event_id = '-'
        try:
            verify_signature(raw, signature_header, self.secret)
            event = parse_event(raw)
            event_id = event['id']
            if event['type'] != TARGET_EVENT_TYPE:
                log.info('event=%s type=%s outcome=ignored status=200', event_id, event['type'])
                return 200, {'status': 'ignored', 'event_id': event_id,
                             'reason': f"event type {event['type']} is not handled"}
            notification, payment_status = extract_session(event)

            with self.dedup.event_lock(event_id):
                if self.dedup.is_processed(event_id):
                    log.info('event=%s outcome=duplicate status=200', event_id)
                    return 200, {'status': 'duplicate', 'event_id': event_id,
                                 'reason': 'event already delivered; not forwarded again'}
                reconcile(notification, payment_status, self.reference)
                forward(notification, self.receiver_url, self.receiver_token)
                self.dedup.mark_processed(event_id, notification['session_id'])

            log.info('event=%s session=%s outcome=delivered status=200',
                     event_id, notification['session_id'])
            return 200, {'status': 'delivered', 'event_id': event_id,
                         'forwarded_fields': list(FORWARDED_FIELDS)}
        except WebhookError as exc:
            log.warning('event=%s outcome=rejected status=%d error=%s detail=%s',
                        event_id, exc.status, exc.body['error'], exc.body.get('detail', ''))
            return exc.status, exc.body


PROCESSOR = None  # initialised in main()


def process_event(raw, signature):
    return PROCESSOR.process(raw, signature)


class Handler(BaseHTTPRequestHandler):
    server_version = 'LocalWebhookListener/1.0'

    def do_POST(self):
        if self.path != '/webhook':
            code, result = 404, {'error': 'route'}
        else:
            try:
                size = int(self.headers.get('Content-Length', '0'))
                if not 0 < size <= MAX_BODY_BYTES:
                    raise ValueError()
                code, result = process_event(self.rfile.read(size),
                                             self.headers.get('Stripe-Signature', ''))
            except ValueError:
                code, result = 400, {'error': 'body length'}
            except Exception:  # never leak internals or secrets to the client
                log.exception('unexpected error while processing webhook')
                code, result = 500, {'error': 'internal_error'}
        data = json.dumps(result).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt, *args):
        # Access log without headers (so the Stripe-Signature is never printed).
        log.info('access %s "%s" %s', self.client_address[0], self.requestline, args[1] if len(args) > 1 else '')


def main():
    global PROCESSOR
    load_dotenv()
    env = {k: os.environ.get(k) for k in ('STRIPE_WEBHOOK_SECRET', 'RECEIVER_TOKEN', 'RECEIVER_URL')}
    if not all(env.values()):
        raise SystemExit('Configure environment first: STRIPE_WEBHOOK_SECRET, RECEIVER_TOKEN, RECEIVER_URL')
    dedup_path = Path(os.environ.get('DEDUP_DB_PATH') or BASE / 'dedup_state.sqlite3')
    reference_path = Path(os.environ.get('TRANSACTIONS_CSV') or BASE / 'checkout_transactions.csv')
    PROCESSOR = WebhookProcessor(env['STRIPE_WEBHOOK_SECRET'], env['RECEIVER_URL'],
                                 env['RECEIVER_TOKEN'], load_reference(reference_path),
                                 DedupStore(dedup_path))
    log.info('listening on http://%s:%d/webhook receiver_url=%s dedup_db=%s reference=%s',
             HOST, PORT, env['RECEIVER_URL'], dedup_path, reference_path.name)
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()


if __name__ == '__main__':
    main()
