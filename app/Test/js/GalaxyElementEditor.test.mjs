// The galaxy element editor's pure helpers: the JSON document <-> rows
// conversion and the change accounting behind the Save button.
//
// Run with:
//   node --test app/Test/js/GalaxyElementEditor.test.mjs

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';

import { file, run } from './browserScript.mjs';

const editor = run(file('galaxy-element-editor.js')).GalaxyElementEditor;
// Values built in the script's own realm: compare them as plain data
const plain = value => JSON.parse(JSON.stringify(value));
const rows = list => list.map(([key, value]) => ({ key, value }));

describe('flattenDocument', () => {
    test('the JSON tab document gives one row per value', () => {
        assert.deepEqual(plain(editor.flattenDocument({
            synonyms: ['Fancy Bear', 'Sofacy'],
            country: ['RU'],
        })), rows([['synonyms', 'Fancy Bear'], ['synonyms', 'Sofacy'], ['country', 'RU']]));
    });

    test('scalars become text, null is nothing', () => {
        assert.deepEqual(plain(editor.flattenDocument({ country: 'RU', score: 5, flag: true, none: null })),
            rows([['country', 'RU'], ['score', '5'], ['flag', 'true']]));
    });

    test('nested keys join with a dot', () => {
        assert.deepEqual(plain(editor.flattenDocument({ meta: { type: ['x'], deep: { k: 'v' } } })),
            rows([['meta.type', 'x'], ['meta.deep.k', 'v']]));
    });

    test('numeric object keys are values of the key above them', () => {
        assert.deepEqual(plain(editor.flattenDocument({ a: { 0: 'v', b: ['z'] } })),
            rows([['a', 'v'], ['a.b', 'z']]));
    });

    test('a list of lists stays under its key', () => {
        assert.deepEqual(plain(editor.flattenDocument({ refs: [['a'], 'b'] })),
            rows([['refs', 'a'], ['refs', 'b']]));
    });

    test('only an object is a document', () => {
        for (const doc of [[], ['a'], 'a', 1, null]) {
            assert.throws(() => editor.flattenDocument(doc));
        }
    });
});

describe('expandRows', () => {
    test('matches Hash::expand() of key => [values]', () => {
        // PHP: Hash::expand(['synonyms' => ['a', 'b'], 'a.b' => ['z'], 'kill_chain' => ['x:y']])
        assert.deepEqual(plain(editor.expandRows(rows([
            ['synonyms', 'a'], ['a.b', 'z'], ['synonyms', 'b'], ['kill_chain', 'x:y'],
        ]))), { synonyms: ['a', 'b'], a: { b: ['z'] }, kill_chain: ['x:y'] });
    });

    test('a key holding values and dotted keys numbers its values', () => {
        assert.deepEqual(plain(editor.expandRows(rows([['a', 'v'], ['a.b', 'z']]))),
            { a: { 0: 'v', b: ['z'] } });
        assert.deepEqual(plain(editor.expandRows(rows([['a.b', 'z'], ['a', 'v'], ['a', 'w']]))),
            { a: { b: ['z'], 0: 'v', 1: 'w' } });
    });

    test('a key named like an object property is still a key', () => {
        const doc = plain(editor.expandRows(rows([['__proto__', 'x'], ['constructor', 'y']])));
        assert.deepEqual(Object.keys(doc).sort(), ['__proto__', 'constructor']);
    });

    test('flattening the expanded document gives the rows back', () => {
        const input = rows([
            ['synonyms', 'APT28'], ['synonyms', 'Sofacy'], ['country', 'RU'],
            ['cfr.type', 'Espionage'], ['cfr', 'loose'], ['refs', 'https://example.com/a.b'],
        ]);
        const back = plain(editor.flattenDocument(plain(editor.expandRows(input))));
        const sort = list => list.map(r => r.key + '=' + r.value).sort();
        assert.deepEqual(sort(back), sort(input));
    });
});

describe('reconcile', () => {
    test('pairs tie to the originals they repeat, the rest come back removed', () => {
        const original = rows([['s', 'a'], ['s', 'b'], ['c', 'RU']]);
        const result = plain(editor.reconcile(original, rows([['s', 'a'], ['c', 'RU'], ['s', 'new']])));
        assert.deepEqual(result, [
            { key: 's', value: 'a', origin: 0, removed: false },
            { key: 'c', value: 'RU', origin: 2, removed: false },
            { key: 's', value: 'new', origin: null, removed: false },
            { key: 's', value: 'b', origin: 1, removed: true },
        ]);
    });

    test('whitespace around an original does not make it new', () => {
        const result = plain(editor.reconcile(rows([['s', 'a ']]), rows([['s', 'a']])));
        assert.equal(result.length, 1);
        assert.equal(result[0].origin, 0);
    });
});

describe('payload', () => {
    test('live rows, trimmed, empty values out, each pair once', () => {
        assert.deepEqual(plain(editor.payload([
            { key: ' s ', value: ' a ' },
            { key: 's', value: 'a' },
            { key: 's', value: '   ' },
            { key: 's', value: 'gone', removed: true },
            { key: 'c', value: 'RU' },
        ])), rows([['s', 'a'], ['c', 'RU']]));
    });
});

describe('changes', () => {
    const original = rows([['s', 'a'], ['s', 'b'], ['c', 'RU']]);
    const keep = (i, extra = {}) => ({ ...original[i], origin: i, removed: false, ...extra });

    test('nothing touched is not dirty', () => {
        const c = plain(editor.changes(original, [keep(0), keep(1), keep(2)]));
        assert.equal(c.dirty, false);
    });

    test('counts added, removed and edited rows', () => {
        const c = plain(editor.changes(original, [
            keep(0, { value: 'A' }),
            keep(1, { removed: true }),
            keep(2),
            { key: 's', value: 'new', origin: null, removed: false },
            { key: 's', value: '', origin: null, removed: false },
        ]));
        assert.deepEqual(c, { added: 1, removed: 1, edited: 1, dirty: true });
    });

    test('an emptied value counts as removed', () => {
        const c = plain(editor.changes(original, [keep(0, { value: ' ' }), keep(1), keep(2)]));
        assert.equal(c.removed, 1);
        assert.equal(c.dirty, true);
    });

    test('a change undone by hand is no change', () => {
        const c = plain(editor.changes(original, [
            keep(0, { removed: true }),
            keep(1),
            keep(2),
            { key: 's', value: 'a', origin: null, removed: false },
        ]));
        assert.equal(c.dirty, false);
    });
});
