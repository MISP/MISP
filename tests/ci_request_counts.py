#!/usr/bin/env python3
"""Per CI suite, the requests that pay for a bcrypt hash or check.

Reads the Apache access log (combined format) on stdin, the suite start
markers the workflow writes ("<epoch> <suite>" per line) and, if present,
the seconds per bcrypt hash measured in "PHP diagnostics".

The bcrypt count is an estimate: a user creation hashes a password and a key
and the key's first use checks it; a key creation hashes and is checked once;
a password login checks once; a password change checks the old and hashes the
new. User edits are listed but not counted: most carry no password.
"""
import re
import sys
from datetime import datetime

KINDS = [
    ('users', r'/(admin/users/add|users/add|users/register|users/acceptRegistrations)'),
    ('keys', r'/(authKeys/add|auth_keys/add|users/resetauthkey)'),
    ('logins', r'/users/login'),
    ('pw', r'/users/(change_pw|password_reset|initiatePasswordReset)'),
    ('edits', r'/(admin/)?users/edit'),
]
KINDS = [(name, re.compile(pattern, re.I)) for name, pattern in KINDS]
BCRYPT_PER = {'users': 3, 'keys': 2, 'logins': 1, 'pw': 2, 'edits': 0}
LINE = re.compile(r'^\S+ \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{3})')


def read_marks(path):
    marks = []
    with open(path) as f:
        for line in f:
            epoch, _, name = line.strip().partition(' ')
            if epoch:
                marks.append((int(epoch), name))
    # Suites that start in the same second keep the workflow's order
    return sorted(marks, key=lambda mark: mark[0])


def main():
    marks = read_marks(sys.argv[1])
    try:
        with open(sys.argv[2]) as f:
            bcrypt_seconds = float(f.read())
    except (IndexError, OSError, ValueError):
        bcrypt_seconds = None

    names = ['before suites'] + [name for _, name in marks]
    rows = {name: {'requests': 0, 'last': None, **{k: 0 for k, _ in KINDS}} for name in names}
    for line in sys.stdin:
        m = LINE.match(line)
        if not m:
            continue
        when = datetime.strptime(m.group(1), '%d/%b/%Y:%H:%M:%S %z').timestamp()
        method, path = m.group(2), m.group(3).split('?', 1)[0]
        suite = 'before suites'
        for epoch, name in marks:
            if epoch <= when:
                suite = name
        row = rows[suite]
        row['requests'] += 1
        row['last'] = when
        if method not in ('POST', 'PUT'):
            continue
        for kind, pattern in KINDS:
            if pattern.match(path):
                row[kind] += 1
                break

    header = '%-28s %6s %8s %6s %6s %7s %4s %6s %8s' % (
        'suite', 'secs', 'requests', 'users', 'keys', 'logins', 'pw', 'edits', '~bcrypt')
    if bcrypt_seconds is not None:
        header += '  ~bcrypt s (%.3f s each)' % bcrypt_seconds
    print(header)
    starts = dict((name, epoch) for epoch, name in marks)
    following = dict(zip(names[1:], [epoch for epoch, _ in marks[1:]] + [None]))
    totals = {k: 0 for k in ['requests', 'bcrypt'] + [k for k, _ in KINDS]}
    for name in names:
        row = rows[name]
        if name in starts:
            end = following[name] or row['last'] or starts[name]
            secs = '%6d' % (end - starts[name])
        else:
            secs = '%6s' % '-'
        bcrypt = sum(row[k] * BCRYPT_PER[k] for k, _ in KINDS)
        line = '%-28s %s %8d %6d %6d %7d %4d %6d %8d' % (
            name[:28], secs, row['requests'], row['users'], row['keys'],
            row['logins'], row['pw'], row['edits'], bcrypt)
        if bcrypt_seconds is not None:
            line += '  %8.1f' % (bcrypt * bcrypt_seconds)
        print(line)
        totals['requests'] += row['requests']
        totals['bcrypt'] += bcrypt
        for k, _ in KINDS:
            totals[k] += row[k]
    line = '%-28s %6s %8d %6d %6d %7d %4d %6d %8d' % (
        'total', '', totals['requests'], totals['users'], totals['keys'],
        totals['logins'], totals['pw'], totals['edits'], totals['bcrypt'])
    if bcrypt_seconds is not None:
        line += '  %8.1f' % (totals['bcrypt'] * bcrypt_seconds)
    print(line)


if __name__ == '__main__':
    main()
