// The Overmind report reader (event-report-reader.js) hands a report's
// mermaid blocks to mermaid, whose SVG it puts in the page. A report's author
// writes those blocks, so a < that could open markup has to reach mermaid as
// text, while the arrows and line breaks mermaid parses stay intact.
//
// Run with:
//   node --test app/Test/js/EventReportReaderMermaid.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { file, run } from './browserScript.mjs';

function page() {
    const calls = [];
    const configs = [];
    const replaced = [];

    function render(api) {
        return (id, text) => {
            calls.push({ api, text });
            return Promise.resolve({ svg: '<svg id="' + id + '"></svg>' });
        };
    }

    // The fenced block MispReportMarkdown rendered, as the reader reads it.
    function codeBlock(text) {
        return {
            classList: { contains: name => name === 'language-mermaid' },
            textContent: text,
            parentNode: { replaceWith: node => replaced.push(node) },
        };
    }

    const globals = {
        document: {
            readyState: 'complete',
            documentElement: { getAttribute: () => null },
            addEventListener() {},
            getElementById: () => null,
            querySelectorAll: () => [],
            createElement: () => ({ className: '', innerHTML: '' }),
        },
        mermaid: {
            initialize: config => configs.push({ ...config }),
            render: render('mermaid.render'),
            mermaidAPI: { render: render('mermaid.mermaidAPI.render') },
        },
        MispReportMarkdown: {
            create: () => ({
                ready: Promise.resolve(),
                render(content, target) {
                    target.blocks = [codeBlock(content)];
                },
            }),
        },
    };
    globals.window = globals;
    const context = run(file('event-report-reader.js'), globals);

    async function draw(source) {
        const target = {
            querySelectorAll(selector) {
                assert.equal(selector, 'pre > code');
                return this.blocks;
            },
        };
        const before = calls.length;
        await context.MispReportReader.render(
            { id: '1', eventId: '2', content: source }, target);
        assert.equal(calls.length, before + 1, 'mermaid renders the block');
        return calls[calls.length - 1];
    }

    return { draw, configs, replaced };
}

test('markup in a diagram reaches mermaid as text', async () => {
    const { draw, replaced } = page();
    const source = 'graph TD\n'
        + '    A["<img src=x onerror=alert(1)>"] --> B["<b>bold</b>"]';

    const { text } = await draw(source);

    assert.equal(text, 'graph TD\n'
        + '    A["&lt;img src=x onerror=alert(1)>"] --> '
        + 'B["&lt;b>bold&lt;/b>"]');
    assert.equal(replaced.length, 1, 'the SVG replaces the block');
    assert.match(replaced[0].innerHTML, /^<svg /);
});

test('an entity in a diagram passes through as typed', async () => {
    const { draw } = page();

    const { text } = await draw('graph LR\n    A["&lt;img & co"] --> B');

    assert.equal(text, 'graph LR\n    A["&lt;img & co"] --> B');
});

test('a tag next to an arrow is escaped', async () => {
    const { draw } = page();

    const { text } = await draw('graph LR\n    A --><svg onload=alert(1)> B');

    assert.equal(text, 'graph LR\n    A -->&lt;svg onload=alert(1)> B');
});

const OPENERS = ['<a', '<A', '<img', '<svg', '</', '<!', '<?', '< ', '<1',
    '<br x>', '<BR onclick>'];

for (const opener of OPENERS) {
    test(`${JSON.stringify(opener)} reaches mermaid escaped`, async () => {
        const { draw } = page();

        const { text } = await draw(`graph LR\n    A["x${opener}y"] --> B`);

        assert.equal(text,
            `graph LR\n    A["x&lt;${opener.slice(1)}y"] --> B`);
    });
}

const ARROWS = ['-->', '<--', '-->|label|', '->>', '-->>', '->', '==>', '-.->',
    '<-->', '<<->>', '<|--', '--|>', '<..', '<==>'];

for (const arrow of ARROWS) {
    test(`the arrow ${arrow} reaches mermaid unchanged`, async () => {
        const { draw } = page();
        const source = `graph LR\n    A ${arrow} B`;

        const { text } = await draw(source);

        assert.equal(text, source);
    });
}

for (const br of ['<br>', '<br/>', '<br />', '<BR>']) {
    test(`the line break ${br} reaches mermaid unchanged`, async () => {
        const { draw } = page();
        const source = `graph LR\n    A["one${br}two"] --> B`;

        const { text } = await draw(source);

        assert.equal(text, source);
    });
}

test('the reader uses mermaid.render, not the deprecated mermaidAPI',
    async () => {
        const { draw } = page();

        const { api } = await draw('graph LR\n    A --> B');

        assert.equal(api, 'mermaid.render');
    });

test('mermaid draws no error graphic into the page', async () => {
    const { draw, configs } = page();

    await draw('graph LR\n    A --> B');

    assert.ok(configs.length > 0, 'the reader configures mermaid');
    for (const config of configs) {
        assert.equal(config.suppressErrorRendering, true);
    }
});
