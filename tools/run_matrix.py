"""Run the 12-case test matrix plus the extra checks against the real servers.

What it does (all local, loopback only, standard library only):
  * resets runtime state (receipts.jsonl, dedup DB, *.flag) -- servers stopped first
  * generates fresh random STRIPE_WEBHOOK_SECRET / RECEIVER_TOKEN values that
    live only in memory and in the child processes' environments
  * starts receiver.py and listener.py exactly as documented
  * runs every `python sign_and_send.py <case>` command in matrix order,
    counting receipts.jsonl lines before/after each command
  * extra check R0: restart ONLY the listener (keeping its dedup DB) and resend
    the duplicate case -> must return 200 with no new receipt
  * retry regression: receiver_failure --retry, then (5 s after the timeout
    case) timeout --retry -> both must deliver exactly one receipt
  * scans every captured output for the secret/token values (must be absent)
  * writes testing_logs.txt and the completed Test_Case_Matrix.csv

Usage (from the repository root):  python tools/run_matrix.py
"""
import csv
import json
import os
import platform
import secrets
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LOGS = ROOT / 'logs'
RECEIPTS = ROOT / 'receipts.jsonl'
DEDUP_DB = ROOT / 'dedup_state.sqlite3'
PY = sys.executable

MATRIX = [  # case, expected HTTP, expected new receipts
    ('valid', 200, 1), ('duplicate', 200, 0), ('bad_signature', 401, 0),
    ('stale', 401, 0), ('future', 401, 0), ('malformed', 400, 0),
    ('wrong_type', 200, 0), ('unpaid', 422, 0), ('mismatch', 422, 0),
    ('missing', 400, 0), ('receiver_failure', 502, 0), ('timeout', 504, 0),
]


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec='milliseconds')


def receipt_count():
    if not RECEIPTS.exists():
        return 0
    return sum(1 for line in RECEIPTS.read_text(encoding='utf-8').splitlines() if line.strip())


def wait_for_port(port, timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        with socket.socket() as s:
            if s.connect_ex(('127.0.0.1', port)) == 0:
                return
        time.sleep(0.1)
    raise RuntimeError(f'port {port} did not open')


def wait_port_closed(port, timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        with socket.socket() as s:
            if s.connect_ex(('127.0.0.1', port)) != 0:
                return
        time.sleep(0.1)
    raise RuntimeError(f'port {port} still open')


def start(script, logfile, env, port):
    fh = open(logfile, 'a', encoding='utf-8')
    proc = subprocess.Popen([PY, '-u', script], cwd=ROOT, env=env,
                            stdout=fh, stderr=subprocess.STDOUT)
    wait_for_port(port)
    return proc, fh


def stop(proc_fh, port):
    proc, fh = proc_fh
    proc.terminate()
    proc.wait(timeout=10)
    fh.close()
    wait_port_closed(port)


def send(case, env, retry=False):
    cmd = ['python', 'sign_and_send.py', case] + (['--retry'] if retry else [])
    before = receipt_count()
    started = utc_now()
    out = subprocess.run([PY, 'sign_and_send.py', case] + (['--retry'] if retry else []),
                         cwd=ROOT, env=env, capture_output=True, text=True, timeout=60)
    after = receipt_count()
    line = out.stdout.strip()
    try:
        parsed = json.loads(line)
        status = parsed['http_status']
    except (ValueError, KeyError):
        parsed, status = None, None
    return {'command': ' '.join(cmd), 'started_utc': started, 'stdout': line,
            'stderr': out.stderr.strip(), 'sender': parsed, 'http_status': status,
            'receipts_before': before, 'receipts_after': after, 'delta': after - before}


def main():
    LOGS.mkdir(exist_ok=True)
    for port in (8765, 8766):
        with socket.socket() as s:
            if s.connect_ex(('127.0.0.1', port)) == 0:
                raise SystemExit(f'port {port} is busy: stop running servers before a fresh run')

    # Fresh state (servers are confirmed stopped above).
    for path in [RECEIPTS, DEDUP_DB, *ROOT.glob('*.flag'), *LOGS.glob('*.log')]:
        path.unlink(missing_ok=True)

    secret, token = secrets.token_hex(24), secrets.token_hex(24)
    env = dict(os.environ, STRIPE_WEBHOOK_SECRET=secret, RECEIVER_TOKEN=token,
               RECEIVER_URL='http://127.0.0.1:8766/notify', DEDUP_DB_PATH=str(DEDUP_DB),
               PYTHONIOENCODING='utf-8')

    run_started = utc_now()
    receiver = start('receiver.py', LOGS / 'receiver.log', env, 8766)
    listener = start('listener.py', LOGS / 'listener.log', env, 8765)

    rows, extras = [], []
    try:
        for index, (case, exp_http, exp_delta) in enumerate(MATRIX, 1):
            result = send(case, env)
            result.update(id=f'T{index:02d}', case=case, expected_http=exp_http, expected_delta=exp_delta)
            result['passed'] = result['http_status'] == exp_http and result['delta'] == exp_delta
            rows.append(result)

            if case == 'duplicate':
                # R0: restart only the listener, keep its dedup DB, resend duplicate.
                stop(listener, 8765)
                restart_utc = utc_now()
                listener = start('listener.py', LOGS / 'listener.log', env, 8765)
                r0 = send('duplicate', env)
                r0.update(id='R0', case='duplicate after listener restart', expected_http=200,
                          expected_delta=0, note=f'listener restarted at {restart_utc}; '
                          f'dedup DB preserved ({DEDUP_DB.name})')
                r0['passed'] = r0['http_status'] == 200 and r0['delta'] == 0
                extras.append(r0)

            if case == 'timeout':
                time.sleep(5)  # README: wait five seconds after the timeout sender returns

        for rid, case in (('R1', 'receiver_failure'), ('R2', 'timeout')):
            r = send(case, env, retry=True)
            r.update(id=rid, case=f'{case} --retry', expected_http=200, expected_delta=1,
                     note='fault flag cleared; same event ID re-sent')
            r['passed'] = r['http_status'] == 200 and r['delta'] == 1
            extras.append(r)
    finally:
        stop(listener, 8765)
        stop(receiver, 8766)
    run_finished = utc_now()

    receipts_text = RECEIPTS.read_text(encoding='utf-8') if RECEIPTS.exists() else ''
    listener_log = (LOGS / 'listener.log').read_text(encoding='utf-8')
    receiver_log = (LOGS / 'receiver.log').read_text(encoding='utf-8')
    captured = '\n'.join([receipts_text, listener_log, receiver_log] +
                         [r['stdout'] + r['stderr'] for r in rows + extras])
    secret_scan_ok = secret not in captured and token not in captured

    write_logs(rows, extras, run_started, run_finished, receipts_text,
               listener_log, receiver_log, secret_scan_ok)
    write_matrix(rows)

    total = rows + extras
    print(f"{sum(r['passed'] for r in total)}/{len(total)} checks passed; "
          f"secret scan {'PASS' if secret_scan_ok else 'FAIL'}; receipts={receipt_count()}")
    return 0 if all(r['passed'] for r in total) and secret_scan_ok else 1


def describe(r):
    body = r['sender']['body'] if r['sender'] else ''
    return '\n'.join([
        f"[{r['id']}] case={r['case']}",
        f"  command           : {r['command']}",
        f"  sent_at_utc       : {r['started_utc']}",
        f"  sender_output     : {r['stdout']}",
        *( [f"  sender_stderr     : {r['stderr']}"] if r['stderr'] else [] ),
        f"  http_status       : {r['http_status']} (expected {r['expected_http']})",
        f"  response_body     : {body}",
        f"  receipts          : {r['receipts_before']} -> {r['receipts_after']} "
        f"(delta {r['delta']:+d}, expected {r['expected_delta']:+d})",
        *( [f"  note              : {r['note']}"] if r.get('note') else [] ),
        f"  result            : {'PASS' if r['passed'] else 'FAIL'}",
    ])


def write_logs(rows, extras, started, finished, receipts_text, listener_log,
               receiver_log, secret_scan_ok):
    sep = '=' * 78
    parts = [
        sep, 'TESTING LOG - Local Stripe-format checkout webhook integration', sep,
        f'Run started (UTC)  : {started}',
        f'Run finished (UTC) : {finished}',
        f'Host               : {platform.system()} {platform.release()} / Python {platform.python_version()}',
        'Listener endpoint  : POST http://127.0.0.1:8765/webhook (loopback only)',
        'Receiver endpoint  : POST http://127.0.0.1:8766/notify (loopback only)',
        'Environment        : STRIPE_WEBHOOK_SECRET=<redacted, 48 hex chars, random per run>',
        '                     RECEIVER_TOKEN=<redacted, 48 hex chars, random per run>',
        '                     RECEIVER_URL=http://127.0.0.1:8766/notify',
        f'                     DEDUP_DB_PATH=<repo>/{DEDUP_DB.name}',
        'State              : fresh (receipts.jsonl, dedup DB and *.flag deleted with servers stopped)',
        'Runner             : python tools/run_matrix.py (executes the exact matrix commands)',
        '', sep, 'PRIMARY MATRIX (12 cases, listed order)', sep,
    ]
    parts += [describe(r) + '\n' for r in rows]
    parts += [sep, 'EXTRA CHECKS (kept separate from the 12 primary rows)', sep]
    parts += [describe(r) + '\n' for r in extras]
    total = rows + extras
    parts += [
        sep, 'SUMMARY', sep,
        f"Primary matrix : {sum(r['passed'] for r in rows)}/{len(rows)} PASS",
        f"Extra checks   : {sum(r['passed'] for r in extras)}/{len(extras)} PASS",
        f"Final receipts.jsonl lines : {len([l for l in receipts_text.splitlines() if l.strip()])} "
        '(expected 3: valid, receiver_failure retry, timeout retry)',
        f"Secret scan (secret/token values searched in all captured output): "
        f"{'PASS - not found' if secret_scan_ok else 'FAIL - FOUND'}",
        f"Overall        : {'PASS' if all(r['passed'] for r in total) and secret_scan_ok else 'FAIL'}",
        '', sep, 'NOTES', sep,
        '1. Chronological execution order: T01, T02, R0 (listener restarted, dedup DB kept),',
        '   T03 ... T12, 5-second wait after the timeout sender returned, R1, R2.',
        '   R0 is listed under EXTRA CHECKS so the 12 primary rows stay separate.',
        '2. Fault injection: sign_and_send.py creates receiver_fail.flag / receiver_timeout.flag',
        '   in the working directory and deletes them on exit; --retry runs send the same event',
        '   ID with no flag. Failed deliveries are not recorded as completed, so retries deliver.',
        '3. Timeout case: the receiver sleeps 4 s; the listener aborts at its 2-second timeout',
        '   and answers 504. When the receiver later writes its delayed 503 to the closed socket,',
        '   Windows raises ConnectionAbortedError (WinError 10053), which the supplied receiver.py',
        '   does not catch (it only catches BrokenPipeError/ConnectionResetError), so a traceback',
        '   appears in the receiver log below. This is expected evidence of the timeout, not a',
        '   listener defect; no receipt was written. The supplied receiver was left unmodified.',
        '4. Receipt delta = receipts.jsonl line count after the command minus before it.',
        '5. Response bodies contain no secrets; signature header values are never logged.',
        '', sep, 'DELIVERY RECEIPTS (receipts.jsonl written by receiver.py)', sep,
        receipts_text.rstrip() or '(none)',
        '', sep, 'LISTENER LOG (UTC; signatures and tokens are never logged)', sep,
        listener_log.rstrip(),
        '', sep, 'RECEIVER LOG (supplied receiver.py, stdlib access log, local time)', sep,
        receiver_log.rstrip() or '(empty)', '',
    ]
    (ROOT / 'testing_logs.txt').write_text('\n'.join(parts), encoding='utf-8')


def write_matrix(rows):
    with open(ROOT / 'Test_Case_Matrix.csv', 'w', newline='', encoding='utf-8') as fh:
        w = csv.writer(fh)
        w.writerow(['Case', 'Command', 'Expected HTTP', 'Expected new receipts', 'Actual HTTP',
                    'Actual receipt delta', 'Timestamp', 'Result', 'Evidence'])
        for r in rows:
            ts = r['sender']['timestamp_utc'] if r['sender'] else r['started_utc']
            w.writerow([r['case'], r['command'], r['expected_http'], r['expected_delta'],
                        r['http_status'], r['delta'], ts, 'PASS' if r['passed'] else 'FAIL',
                        f"testing_logs.txt [{r['id']}]; response: {r['sender']['body'] if r['sender'] else ''}"])


if __name__ == '__main__':
    sys.exit(main())
