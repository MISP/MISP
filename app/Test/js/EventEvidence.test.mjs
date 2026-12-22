import { test } from 'node:test';
import assert from 'node:assert/strict';
import { lines, run } from './browserScript.mjs';

const { filterQueue } = run(lines('event-evidence.js', '    function filterQueue(', '    }'));
const kinds = { '': 'All records', Object: 'Object', Attribute: 'Attribute' };
const rows = [
    { kind: 'Object', object: 'file', status: 'pending', label: 'File' },
    { kind: 'Attribute', object: 'file', attribute: 'text', status: 'reviewed', label: 'Archive A' },
    { kind: 'Attribute', object: 'file', attribute: 'text', status: 'pending', label: 'Archive B' },
    { kind: 'Attribute', attribute: 'text', status: 'pending', label: 'Archive C' },
];

test('counts include both statuses, restricted by search and type filters', () => {
    const state = { q: ' ARCHIVE ', attribute: 'text', object: 'file', kind: 'Attribute', status: 'reviewed' };
    const { counts, matches, index, pending } = filterQueue(rows, kinds, rows[0], state);
    assert.equal(counts[''][''], 2);
    assert.equal(counts.Attribute.pending, 1);
    assert.equal(counts.Attribute.reviewed, 1);
    assert.equal(counts.Object[''], 0);
    assert.equal(matches.length, 1);
    assert.equal(matches[0], rows[1]);
    assert.equal(index, -1);
    assert.equal(pending, undefined);
});

test('next pending wraps within the selected kind and skips the current record', () => {
    const state = { kind: 'Attribute', q: '' };
    assert.equal(filterQueue(rows, kinds, rows[3], state).pending, rows[2]);
    assert.equal(filterQueue(rows, kinds, rows[0], state).pending, rows[2]);
    assert.equal(filterQueue(rows, kinds, rows[2], { ...state, object: 'file' }).pending, undefined);
});

test('a pending search finds records beyond the first page and updates after a save', () => {
    const event = Array.from({ length: 1100 }, (_, i) => ({ ...rows[2], label: 'Record ' + i }));
    const current = event[1099];
    const state = { status: 'pending', q: '1099' };
    assert.equal(filterQueue(event, kinds, current, state).matches[0], current);
    current.status = 'reviewed';
    const result = filterQueue(event, kinds, current, state);
    assert.equal(result.matches.length, 0);
    assert.equal(result.counts[''].reviewed, 1);
    assert.equal(result.index, -1);
    assert.equal(result.pending, undefined);
});

test('saving a middle row advances to the following pending match before wrapping', () => {
    const event = [rows[0], rows[1], rows[2]];
    const result = filterQueue(event, kinds, rows[1], { q: '', status: 'pending' });
    assert.equal(result.index, -1);
    assert.equal(result.pending, rows[2]);
});
