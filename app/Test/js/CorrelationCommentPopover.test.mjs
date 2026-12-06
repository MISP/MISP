// The beta event view lists a correlating attribute's comment, which another
// organisation wrote. A long one gets a click popover: its HTML is parsed once
// when the correlations are inserted, then popoverStartup() (misp.js) renders
// data-content as HTML, so the comment has to survive both as text.
//
// Run with:
//   node --test app/Test/js/CorrelationCommentPopover.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { lines, run } from './browserScript.mjs';

const VIEW = '../../View/Themed/UiBeta/Events/view_legacy.ctp';

// jQuery's $('<div/>').text(value).html(): escapes & < > only.
function $() {
    let text = '';
    return {
        text(value) { text = String(value); return this; },
        html() {
            return text.replace(/&/g, '&amp;')
                .replace(/</g, '&lt;')
                .replace(/>/g, '&gt;');
        },
    };
}

const page = run([
    lines(VIEW, '    function escapeHtml(', '    }'),
    lines(VIEW, '    function buildCorrelationCommentHtml(', '    }'),
].join('\n'), { $ });

const escape = value => $().text(value).html();

/** An attribute's value as the browser hands it back, decoded once. */
function decode(value) {
    return value
        .replace(/&quot;|&#34;/g, '"')
        .replace(/&#0?39;/g, "'")
        .replace(/&lt;|&#60;/g, '<')
        .replace(/&gt;|&#62;/g, '>')
        .replace(/&amp;|&#38;/g, '&');
}

const COMMENT = `x'"<img src=x onerror=alert(1)>&amp;`.padEnd(60, 'c');

test('a long comment is text in its popover', () => {
    const html = page.buildCorrelationCommentHtml(COMMENT);
    const contents = [...html.matchAll(/data-content="([^"]*)"/g)];

    assert.equal(contents.length, 1, html);
    const content = decode(contents[0][1]);
    assert.equal(content, escape(COMMENT));
    assert.ok(!content.includes('<'), content);
});

test('the shown part of a comment is escaped once', () => {
    const html = page.buildCorrelationCommentHtml(COMMENT);
    const shown = escape(COMMENT.substring(0, 50));
    assert.ok(html.includes('<span>' + shown + '...</span>'), html);

    const short = `x'"<i>y</i>`;
    const shortHtml = page.buildCorrelationCommentHtml(short);
    assert.ok(shortHtml.includes('<span>' + escape(short) + '</span>'));
    assert.ok(!shortHtml.includes('data-content'), shortHtml);
});
