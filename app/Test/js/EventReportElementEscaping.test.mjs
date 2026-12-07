// Event report elements (@[attribute](uuid), @[tag](name), ...) are rendered
// by app/webroot/js/misp-report-markdown.js from data the report's author
// controls. A value with quotes must stay inside its quoted HTML attribute
// and markup in it must come out escaped.
//
// Run with:
//   node --test app/Test/js/EventReportElementEscaping.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { file, run } from './browserScript.mjs';

const QUOTES = `report.exe" data-planted="1' onerror='x`;
const MARKUP = `<img src=x onerror=alert(1)>&amp;<script>alert(1)</script>`;
const UUID = '5f1e2d3c-4b5a-4c6d-8e7f-0a1b2c3d4e5f';

const noop = () => {};
const window = { document: { querySelector: () => null, addEventListener: noop } };
window.window = window;
window.document.createElement = () => ({});
const page = run([
    file('markdown-it.js'),
    file('tag-chips.js'),
    file('misp-report-markdown.js'),
].join('\n'), window);

function renderer({ chips = false, proxy = {}, rules = {} } = {}) {
    const savedChips = page.TagChips;
    if (!chips) delete page.TagChips;
    const r = page.MispReportMarkdown.create({});
    page.TagChips = savedChips;
    r.proxy = proxy;
    for (const [name, on] of Object.entries(rules)) r.setRenderingRule(name, on);
    return r;
}

function decode(value) {
    return value
        .replace(/&#(x[0-9a-f]+|\d+);/gi, (_, n) =>
            String.fromCodePoint(n[0] === 'x' || n[0] === 'X' ? parseInt(n.slice(1), 16) : Number(n)))
        .replace(/&quot;/g, '"')
        .replace(/&lt;/g, '<')
        .replace(/&gt;/g, '>')
        .replace(/&amp;/g, '&');
}

function escaped(value) {
    return value.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

/** Every opening tag in html with its attributes, decoded as a browser would. */
function elements(html) {
    const found = [];
    for (const [, tag, rest] of html.matchAll(/<([a-z]+)((?:\s+[\w-]+(?:="[^"]*")?)*)\s*>/g)) {
        const attrs = {};
        for (const [, name, value = ''] of rest.matchAll(/\s+([\w-]+)(?:="([^"]*)")?/g)) {
            attrs[name] = decode(value);
        }
        found.push({ tag, attrs });
    }
    return found;
}

/** Fails on an injected attribute or raw markup, and returns the elements. */
function assertSafe(html) {
    const found = elements(html);
    for (const { attrs } of found) {
        for (const name of Object.keys(attrs)) {
            assert.ok(!/^(on|data-planted)/.test(name), `injected ${name} in ${html}`);
        }
    }
    assert.ok(!/<img src=x|<script/i.test(html), `raw markup in ${html}`);
    return found;
}

const withAttr = (found, name) => found.find(({ attrs }) => name in attrs);

for (const [label, probe] of [['quotes', QUOTES], ['markup', MARKUP]]) {
    test(`an attribute pill keeps ${label} in type and value`, () => {
        const html = renderer({
            proxy: { attribute: { [UUID]: { id: 1, type: probe, value: probe } } },
        }).toHtml(`@[attribute](${UUID})`);
        const found = assertSafe(html);

        assert.equal(withAttr(found, 'data-scope').attrs['data-elementid'], UUID);
        assert.ok(html.includes('ov-md-el-v">' + escaped(probe) + '</span>'));
    });

    test(`an object attribute pill keeps ${label} in object name and relation`, () => {
        const html = renderer({
            proxy: {
                attribute: { [UUID]: { id: 1, type: 'x', value: probe, object_uuid: 'o', object_relation: probe } },
                object: { o: { name: probe } },
            },
        }).toHtml(`@[attribute](${UUID})`);
        assertSafe(html);
        assert.ok(html.includes('ov-md-objattr'));
    });

    test(`an object pill keeps ${label} in name and top value`, () => {
        const html = renderer({
            proxy: { object: { [UUID]: { name: probe, Attribute: [{ object_relation: 'a', value: probe }] } } },
        }).toHtml(`@[object](${UUID})`);
        assertSafe(html);
        assert.ok(html.includes('ov-md-obj'));
    });

    test(`a picture keeps ${label} in alt and title`, () => {
        const html = renderer({
            proxy: { attribute: { [UUID]: { id: 7, type: 'attachment', value: probe } } },
        }).toHtml(`@![attribute](${UUID})`);
        const img = assertSafe(html).find(({ tag }) => tag === 'img');

        assert.deepEqual(Object.keys(img.attrs).sort(), ['alt', 'src', 'title']);
        assert.equal(img.attrs.alt, `attachment ${probe}`);
        assert.equal(img.attrs.title, `attachment ${probe}`);
    });

    test(`a galaxy card keeps ${label} in name and icon`, () => {
        const html = renderer({
            proxy: { galaxymatrix: { [UUID]: { id: 3, name: probe, icon: probe } } },
        }).toHtml(`@[galaxymatrix](${UUID})`);
        const found = assertSafe(html);

        assert.equal(withAttr(found, 'class') && found.find(({ tag }) => tag === 'i').attrs.class, `fas fa-${probe}`);
        assert.equal(found.find(({ tag }) => tag === 'a').attrs.href, '/galaxies/view/3');
    });

    test(`a rule switched off still escapes ${label}`, () => {
        const proxy = { attribute: { [UUID]: { id: 1, type: 'x', value: probe } } };
        const html = renderer({ proxy, rules: { attribute: false } }).toHtml(`@[attribute](${UUID})`);
        const found = assertSafe(html);

        assert.equal(withAttr(found, 'data-scope').attrs['data-elementid'], UUID);
        assert.ok(html.includes('ov-md-plain'));
    });

    test(`a suggestion keeps ${label} in its text`, () => {
        const r = renderer();
        r.setSuggestionSource(() => ({ key: probe, value: probe, checked: true }));
        const html = r.toHtml('@[suggestion](0)');
        const found = assertSafe(html);

        assert.equal(withAttr(found, 'data-suggestion').attrs['data-suggestion'], '0');
        assert.ok(decode(html).includes(probe));
    });
}

for (const chips of [false, true]) {
    const mode = chips ? 'with TagChips' : 'without TagChips';

    test(`a tag keeps a name with quotes inside its attribute, ${mode}`, () => {
        const html = renderer({ chips }).toHtml(`@[tag](${QUOTES})`);
        const tag = assertSafe(html).find(({ attrs }) => 'data-tagname' in attrs);

        assert.equal(tag.attrs['data-tagname'], QUOTES);
        assert.equal(tag.attrs['data-scope'], 'tag');
    });

    test(`a tag keeps markup in its name and colour escaped, ${mode}`, () => {
        const name = `a<img src=x onerror=x>b`;
        const html = renderer({
            chips,
            proxy: { tagname: { [name]: { name, colour: `#fff" onerror="alert(1)` } } },
        }).toHtml(`@[tag](${name})`);
        const tag = assertSafe(html).find(({ attrs }) => 'data-tagname' in attrs);

        assert.equal(tag.attrs['data-tagname'], name);
    });
}

test('a galaxy cluster tag keeps markup in type and value escaped', () => {
    for (const chips of [false, true]) {
        const html = renderer({
            chips,
            proxy: { tagname: { t: { name: 't' } } },
        });
        html.tagData.t = { Tag: { name: 't' }, GalaxyCluster: { type: MARKUP, value: QUOTES, Galaxy: { icon: QUOTES, name: MARKUP } }, resolved: true };
        const out = html.toHtml('@[tag](t)');
        assertSafe(out);
        assert.ok(out.includes(escaped(QUOTES)) || out.includes(escaped(QUOTES).replace(/&#39;/g, '&#039;')));
    }
});
