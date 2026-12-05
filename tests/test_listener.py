"""Unit tests for listener.py (standard library only).

Run from the repository root:  python -m unittest discover -s tests -v
These complement the end-to-end matrix (tools/run_matrix.py) by covering edge
cases the supplied sender cannot produce, e.g. concurrent duplicate requests.
"""
import hashlib
import hmac
import json
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import listener  # noqa: E402

SECRET = 'unit-test-secret-not-real'
BASE = Path(__file__).resolve().parent.parent


def sign(raw, ts=None, secret=SECRET):
    ts = int(time.time()) if ts is None else ts
    sig = hmac.new(secret.encode(), str(ts).encode() + b'.' + raw, hashlib.sha256).hexdigest()
    return f't={ts},v1={sig}'


def event(**overrides):
    obj = {'id': 'cs_local_001', 'customer_email': 'contact1@example.invalid',
           'amount_total': 15000, 'currency': 'inr', 'payment_status': 'paid'}
    obj.update(overrides)
    return {'id': 'evt_unit_001', 'type': 'checkout.session.completed', 'data': {'object': obj}}


class SignatureTests(unittest.TestCase):
    def test_valid_signature_passes(self):
        raw = b'{"a":1}'
        listener.verify_signature(raw, sign(raw), SECRET)

    def test_modified_body_fails(self):
        with self.assertRaises(listener.WebhookError) as cm:
            listener.verify_signature(b'{"a":2}', sign(b'{"a":1}'), SECRET)
        self.assertEqual(cm.exception.status, 401)

    def test_missing_and_malformed_headers_fail(self):
        for header in ('', 'garbage', 't=abc,v1=00', 't=123', 'v1=00'):
            with self.assertRaises(listener.WebhookError):
                listener.verify_signature(b'{}', header, SECRET)

    def test_tolerance_boundary(self):
        raw, now = b'{}', 1_800_000_000
        listener.verify_signature(raw, sign(raw, now - 300), SECRET, now=now)
        listener.verify_signature(raw, sign(raw, now + 300), SECRET, now=now)
        for ts in (now - 301, now + 301):
            with self.assertRaises(listener.WebhookError):
                listener.verify_signature(raw, sign(raw, ts), SECRET, now=now)

    def test_any_matching_v1_accepted(self):
        raw = b'{}'
        header = sign(raw).replace('v1=', 'v1=' + '0' * 64 + ',v1=')
        listener.verify_signature(raw, header, SECRET)


class ValidationTests(unittest.TestCase):
    def test_wrong_types_rejected(self):
        for bad in ({'amount_total': '15000'}, {'amount_total': True}, {'amount_total': 0},
                    {'amount_total': 1.5}, {'currency': ''}, {'customer_email': None}):
            with self.assertRaises(listener.WebhookError) as cm:
                listener.extract_session(event(**bad))
            self.assertEqual(cm.exception.status, 400, bad)

    def test_non_object_json_rejected(self):
        for raw in (b'[]', b'"x"', b'\xff\xfe', b'{"type":"x"}'):
            with self.assertRaises(listener.WebhookError) as cm:
                listener.parse_event(raw)
            self.assertEqual(cm.exception.status, 400)

    def test_reconcile_rules(self):
        ref = listener.load_reference(BASE / 'checkout_transactions.csv')
        note, status = listener.extract_session(event())
        listener.reconcile(note, status, ref)  # exact match passes
        for bad in ({'customer_email': 'other@example.invalid'}, {'currency': 'usd'},
                    {'id': 'cs_unknown'}, {'payment_status': 'unpaid'}):
            note, status = listener.extract_session(event(**bad))
            with self.assertRaises(listener.WebhookError) as cm:
                listener.reconcile(note, status, ref)
            self.assertEqual(cm.exception.status, 422, bad)


class ProcessorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / 'dedup.sqlite3'
        self.processor = listener.WebhookProcessor(
            SECRET, 'http://127.0.0.1:9/notify', 'tok',
            listener.load_reference(BASE / 'checkout_transactions.csv'),
            listener.DedupStore(self.db))

    def tearDown(self):
        self.tmp.cleanup()

    def send(self, payload):
        raw = json.dumps(payload).encode()
        return self.processor.process(raw, sign(raw))

    def test_forwards_exactly_five_fields_and_dedups(self):
        sent = []
        with mock.patch.object(listener, 'forward', side_effect=lambda n, u, t: sent.append(n)):
            self.assertEqual(self.send(event())[0], 200)
            code, body = self.send(event())
        self.assertEqual((code, body['status']), (200, 'duplicate'))
        self.assertEqual(len(sent), 1)
        self.assertEqual(set(sent[0]), set(listener.FORWARDED_FIELDS))

    def test_failed_delivery_not_marked_and_retry_succeeds(self):
        fail = listener.WebhookError(502, 'delivery_failed')
        with mock.patch.object(listener, 'forward', side_effect=fail):
            self.assertEqual(self.send(event())[0], 502)
        self.assertFalse(self.processor.dedup.is_processed('evt_unit_001'))
        with mock.patch.object(listener, 'forward'):
            self.assertEqual(self.send(event())[1]['status'], 'delivered')

    def test_dedup_persists_across_restart(self):
        with mock.patch.object(listener, 'forward'):
            self.send(event())
        reopened = listener.DedupStore(self.db)  # simulates a listener restart
        self.assertTrue(reopened.is_processed('evt_unit_001'))

    def test_concurrent_duplicates_forward_once(self):
        calls = []

        def slow_forward(n, u, t):
            calls.append(n)
            time.sleep(0.2)
        results = []
        with mock.patch.object(listener, 'forward', side_effect=slow_forward):
            threads = [threading.Thread(target=lambda: results.append(self.send(event())))
                       for _ in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        self.assertEqual(len(calls), 1)
        statuses = sorted(body['status'] for _, body in results)
        self.assertEqual(statuses, ['delivered'] + ['duplicate'] * 7)

    def test_unreachable_receiver_returns_502(self):
        note, _ = listener.extract_session(event())
        with self.assertRaises(listener.WebhookError) as cm:
            listener.forward(note, 'http://127.0.0.1:9/notify', 'tok')
        self.assertIn(cm.exception.status, (502, 504))


if __name__ == '__main__':
    unittest.main()
