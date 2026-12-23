import { test } from 'node:test';
import assert from 'node:assert/strict';
import { lines, run } from './browserScript.mjs';

const { buildQuery, recordAddress } = run(
    lines('event-evidence.js', '    function buildQuery(', '    }') + '\n'
        + lines('event-evidence.js', '    function recordAddress(', '    }'),
    { URLSearchParams }
);

test('a request carries the filters in use and leaves the empty ones out', () => {
    const query = new URLSearchParams(buildQuery('record', { kind: '', q: 'a&b/c', page: 1 }, { record: 'u', next: '' }));
    assert.deepEqual([...query], [['part', 'record'], ['q', 'a&b/c'], ['page', '1'], ['record', 'u']]);
});

test('the address names the open record once and keeps the previewed user', () => {
    assert.equal(recordAddress('/events/view/4', 'b'), '/events/view/4/reviewTarget:b');
    assert.equal(recordAddress('/events/view/4/reviewTarget:a/viewAs:2', 'b'), '/events/view/4/viewAs:2/reviewTarget:b');
});
