// Event report mermaid diagrams are escaped before mermaid parses them:
// every < that could open markup becomes &lt;, while the < of diagram
// arrows and of <br> is kept so diagrams still parse.
//
// Run with:
//   node --test app/Test/js/MermaidSourceEscaping.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { lines, run } from './browserScript.mjs';

const { partialEscapeHtml } = run(lines(
    'markdownEditor/markdownEditor.js',
    '    function partialEscapeHtml(',
    '    }',
));

test('diagram arrows pass unchanged', () => {
    const arrows = [
        '->>', '-->>', '->', '-->', '<--', '==>', '-.->', '<-->', '<<->>',
        '<|--', '--|>', '<..', '<==>',
    ];
    for (const arrow of arrows) {
        const source = `A${arrow}B: label`;
        assert.equal(partialEscapeHtml(source), source, arrow);
    }
});

test('<br> passes unchanged in its three spellings, in any case', () => {
    for (const br of ['<br>', '<br/>', '<br />', '<BR>', '<Br />']) {
        const source = `A["one${br}two"]`;
        assert.equal(partialEscapeHtml(source), source, br);
    }
});

test('a < that can open markup is escaped', () => {
    const openers = [
        '<a', '<A', '<img', '<svg', '</', '<!', '<?', '< ', '<1',
        '<br x>', '<BR onclick>',
    ];
    for (const opener of openers) {
        const source = `A["${opener}"]`;
        assert.equal(
            partialEscapeHtml(source),
            `A["&lt;${opener.slice(1)}"]`,
            opener,
        );
    }
});

test('& is left alone: mermaid uses it to chain nodes', () => {
    assert.equal(partialEscapeHtml('A & B --> C'), 'A & B --> C');
    assert.equal(partialEscapeHtml('&lt;img'), '&lt;img');
});

test('> and quotes are left alone', () => {
    const source = `A["it's > \\"this\\""] --> B['x']`;
    assert.equal(partialEscapeHtml(source), source);
});
