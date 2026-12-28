// The #mainModal loaders in mispOvermind.js fetch() their content. A request
// that gets no answer, such as an upload the browser abandons, must be
// reported: openModalPostChained() has already hidden the open modal by then,
// and openModal() would otherwise leave the page as if nothing was clicked.
//
// Run with:
//   node --test app/Test/js/ModalNoAnswer.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { lines, run } from './browserScript.mjs';

function page({ open, answer }) {
    const state = { open, shown: 0, rendered: [], toasts: [] };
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
    const code = lines('mispOvermind.js', 'function responseHtml(', '}')
        + '\n' + lines('mispOvermind.js', 'function openModalPostChained(', '}')
        + '\nthis.openModalPostChained = openModalPostChained;';
    const context = run(code, {
        document: { getElementById: id => (id === 'mainModal' ? modal : null) },
        bootstrap: {
            Modal: {
                getInstance: () => (open ? instance : null),
                getOrCreateInstance: () => instance,
            },
        },
        fetch: answer,
        setModalSize: () => {},
        renderMainModalContent: html => state.rendered.push(html),
        showToast: (message, variant) => state.toasts.push({ message, variant }),
    });
    return { post: context.openModalPostChained, state };
}

const settled = () => new Promise(resolve => setImmediate(resolve));
const networkError = () => Promise.reject(new TypeError('NetworkError when attempting to fetch resource.'));

test('a post without an answer shows the form again with an error', async () => {
    const { post, state } = page({ open: true, answer: networkError });
    post('/events/importModule/pcap_import/56', {});
    await settled();
    assert.equal(state.shown, 1);
    assert.deepEqual(state.rendered, []);
    assert.equal(state.toasts.length, 1);
    assert.equal(state.toasts[0].variant, 'danger');
    assert.match(state.toasts[0].message, /NetworkError when attempting to fetch resource\./);
    assert.match(state.toasts[0].message, /select it again/);
});

test('a post without an answer and no modal open only reports the error', async () => {
    const { post, state } = page({ open: false, answer: networkError });
    post('/events/importModule/pcap_import/56', {});
    await settled();
    assert.equal(state.shown, 0);
    assert.equal(state.toasts.length, 1);
});

test('an answer still replaces the modal content', async () => {
    const answer = () => Promise.resolve({
        headers: { get: () => 'text/html; charset=UTF-8' },
        text: () => Promise.resolve('<p>results</p>'),
    });
    const { post, state } = page({ open: true, answer });
    post('/events/importModule/pcap_import/56', {});
    await settled();
    assert.deepEqual(state.rendered, ['<p>results</p>']);
    assert.equal(state.shown, 1);
    assert.deepEqual(state.toasts, []);
});

test('a modal that gets no answer reports the error', async () => {
    const toasts = [];
    const code = lines('mispOvermind.js', 'function responseHtml(', '}')
        + '\n' + lines('mispOvermind.js', 'function openModal(', '}') + '\nthis.openModal = openModal;';
    const context = run(code, {
        setModalSize: () => {},
        fetch: networkError,
        showToast: (message, variant) => toasts.push({ message, variant }),
    });
    context.openModal('/events/populateFrom/56');
    await settled();
    assert.deepEqual(toasts.map(toast => toast.variant), ['danger']);
    assert.match(toasts[0].message, /^No answer came back from the server \(NetworkError when attempting to fetch resource\.\)\.$/);
});
