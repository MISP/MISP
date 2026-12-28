// The tab and modal loaders in mispOvermind.js put a fetched answer into the
// page as markup. Only a text/html answer is markup: JSON that echoes remote
// data must be shown as text.
//
// Run with:
//   node --test app/Test/js/LoaderContentType.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { file, lines, run } from './browserScript.mjs';

const settled = () => new Promise(resolve => setImmediate(resolve));
const fn = name => lines('mispOvermind.js', `function ${name}(`, '}');
const answer = (type, body) => () => Promise.resolve({
    ok: true,
    redirected: false,
    headers: { get: name => (name.toLowerCase() === 'content-type' ? type : null) },
    text: () => Promise.resolve(body),
});

const REMOTE = '{"info":"<b>remote</b>"}';
const AS_TEXT = '&lt;b&gt;remote&lt;/b&gt;';

async function tab(type, body) {
    const container = {
        dataset: { url: '/servers/previewEventObjects/3/7' },
        classList: { remove: () => {} },
        innerHTML: '',
        querySelectorAll: () => [],
        closest: () => null,
        dispatchEvent: () => {},
    };
    const names = ['escapeHtml', 'responseHtml', 'fetchAjaxContainerHtml', 'loadAjaxContainer']
        .filter(name => file('mispOvermind.js').includes(`function ${name}(`));
    const context = run('let ajaxLoadToken = 0; const sharedAjaxResponses = new Map();\n'
        + names.map(fn).join('\n') + '\nthis.loadAjaxContainer = loadAjaxContainer;', {
        fetch: answer(type, body),
        bindAjaxTabIndexNav: () => {},
        initTopbarFilterSelects: () => {},
        CustomEvent: class {},
    });
    context.loadAjaxContainer(container);
    await settled();
    await settled();
    return container.innerHTML;
}

async function responseHtml(type, body) {
    const context = run([fn('escapeHtml'), fn('responseHtml')].join('\n') + '\nthis.responseHtml = responseHtml;');
    return context.responseHtml(await answer(type, body)());
}

test('a tab shows a JSON answer as text', async () => {
    const html = await tab('application/json; charset=UTF-8', REMOTE);
    assert.ok(html.includes(AS_TEXT), html);
    assert.ok(!html.includes('<b>'), html);
});

test('a tab still takes an HTML answer as markup', async () => {
    assert.equal(await tab('text/html; charset=UTF-8', '<p>rows</p>'), '<p>rows</p>');
});

test('only text/html is markup', async () => {
    for (const type of ['application/json', 'text/plain', 'text/csv', 'text/html-x', '', null]) {
        const html = await responseHtml(type, REMOTE);
        assert.ok(html.includes(AS_TEXT) && !html.includes('<b>'), String(type));
    }
    for (const type of ['text/html', 'text/html; charset=UTF-8', 'Text/HTML;charset=utf-8']) {
        assert.equal(await responseHtml(type, '<p>x</p>'), '<p>x</p>', type);
    }
});

test('every modal loader reads its answer through responseHtml()', () => {
    for (const name of ['openModal', 'openModalPostChained', 'openModalPostForm']) {
        if (!file('mispOvermind.js').includes(`function ${name}(`)) continue;
        const code = fn(name);
        assert.ok(code.includes('responseHtml'), name);
        assert.ok(!code.includes('.text()'), name);
    }
});
