// The #mainModal loaders in mispOvermind.js fetch() their content. A request
// that gets no answer, such as an upload the browser abandons, must be
// reported: openModalPostChained() has already hidden the open modal by then,
// and the others would otherwise leave the page as if nothing was clicked.
//
// Run with:
//   node --test app/Test/js/ModalNoAnswer.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { lines, run } from './browserScript.mjs';

const settled = () => new Promise(resolve => setImmediate(resolve));
const networkError = () => Promise.reject(new TypeError('NetworkError when attempting to fetch resource.'));
const html = body => () => Promise.resolve({
    redirected: false,
    headers: { get: () => 'text/html; charset=UTF-8' },
    text: () => Promise.resolve(body),
});

function load(name, globals) {
    const code = lines('mispOvermind.js', 'function showNoAnswerToast(', '}')
        + '\n' + lines('mispOvermind.js', 'function responseHtml(', '}')
        + '\n' + lines('mispOvermind.js', `function ${name}(`, '}')
        + `\nthis.${name} = ${name};`;
    return run(code, globals)[name];
}

function page({ open = false, answer }) {
    const state = { open, shown: 0, rendered: [], toasts: [], location: null };
    const listeners = {};
    const modal = {
        classList: { contains: name => name === 'show' && state.open },
        querySelector: () => ({}),
        addEventListener: (type, handler) => { listeners[type] = handler; },
        removeEventListener: type => { delete listeners[type]; },
    };
    const instance = {
        hide() {
            state.open = false;
            if (listeners['hidden.bs.modal']) listeners['hidden.bs.modal']();
        },
        show() {
            state.open = true;
            state.shown++;
        },
    };
    const globals = {
        document: {
            getElementById: id => {
                if (id === 'mainModal') return modal;
                if (id === 'hiddenForm') return { action: '/events/delete/56' };
                return null;
            },
        },
        bootstrap: {
            Modal: {
                getInstance: () => (open ? instance : null),
                getOrCreateInstance: () => instance,
            },
        },
        window: { location: { set href(url) { state.location = url; } } },
        FormData: class {},
        fetch: answer,
        setModalSize: () => {},
        renderMainModalContent: body => state.rendered.push(body),
        showToastsOnly: () => false,
        afterModalClosed: (el, then) => then(),
        renderModal: body => state.rendered.push(body),
        showToast: (message, variant) => state.toasts.push({ message, variant }),
    };
    return { globals, state };
}

function assertNoAnswerReported(state) {
    assert.deepEqual(state.rendered, []);
    assert.equal(state.toasts.length, 1);
    assert.equal(state.toasts[0].variant, 'danger');
    assert.match(state.toasts[0].message, /^No answer came back from the server \(NetworkError when attempting to fetch resource\.\)\./);
}

test('a chained post without an answer shows the form again with an error', async () => {
    const { globals, state } = page({ open: true, answer: networkError });
    load('openModalPostChained', globals)('/events/importModule/pcap_import/56', {});
    await settled();
    assertNoAnswerReported(state);
    assert.equal(state.shown, 1);
    assert.match(state.toasts[0].message, /select it again/);
});

test('a chained post without an answer and no modal open only reports the error', async () => {
    const { globals, state } = page({ answer: networkError });
    load('openModalPostChained', globals)('/events/importModule/pcap_import/56', {});
    await settled();
    assertNoAnswerReported(state);
    assert.equal(state.shown, 0);
});

test('a chained post with an answer still replaces the modal content', async () => {
    const { globals, state } = page({ open: true, answer: html('<p>results</p>') });
    load('openModalPostChained', globals)('/events/importModule/pcap_import/56', {});
    await settled();
    assert.deepEqual(state.rendered, ['<p>results</p>']);
    assert.equal(state.shown, 1);
    assert.deepEqual(state.toasts, []);
});

test('a modal that gets no answer reports the error', async () => {
    const { globals, state } = page({ answer: networkError });
    load('openModal', globals)('/events/populateFrom/56');
    await settled();
    assertNoAnswerReported(state);
});

test('a modal with an answer still renders it', async () => {
    const { globals, state } = page({ answer: html('<p>form</p>') });
    load('openModal', globals)('/events/populateFrom/56');
    await settled();
    assert.deepEqual(state.rendered, ['<p>form</p>']);
    assert.deepEqual(state.toasts, []);
});

test('a posted hidden form that gets no answer reports the error', async () => {
    const { globals, state } = page({ answer: networkError });
    load('openModalPostForm', globals)('hiddenForm');
    await settled();
    assertNoAnswerReported(state);
    assert.equal(state.shown, 0);
});

test('a posted hidden form whose answer redirects still loads that page', async () => {
    const answer = () => Promise.resolve({ redirected: true, url: '/events/index' });
    const { globals, state } = page({ answer });
    load('openModalPostForm', globals)('hiddenForm');
    await settled();
    assert.equal(state.location, '/events/index');
    assert.deepEqual(state.rendered, []);
    assert.deepEqual(state.toasts, []);
});

test('a posted hidden form with an answer still shows it in the modal', async () => {
    const { globals, state } = page({ answer: html('<p>confirm</p>') });
    load('openModalPostForm', globals)('hiddenForm');
    await settled();
    assert.deepEqual(state.rendered, ['<p>confirm</p>']);
    assert.equal(state.shown, 1);
    assert.deepEqual(state.toasts, []);
});
