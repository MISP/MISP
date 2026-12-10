(function () {
    'use strict';

    const root = document.querySelector('[data-feed-cache-search]:not([data-started])');
    const form = root && root.querySelector('form');
    if (!form) {
        return;
    }
    root.dataset.started = '1';

    const input = form.querySelector('input[name="value"]');
    const button = form.querySelector('[type="submit"]');
    const results = root.querySelector('[data-cache-search-results]');
    const loading = root.querySelector('[data-cache-search-loading]');
    let pending = null;

    function showError(message) {
        const alert = document.createElement('div');
        alert.className = 'alert alert-danger mb-0';
        alert.textContent = message;
        results.replaceChildren(alert);
    }

    form.addEventListener('submit', event => {
        event.preventDefault();
        const value = input.value.trim();
        if (!value) {
            input.focus();
            return;
        }
        if (pending) {
            pending.abort();
        }
        const request = pending = new AbortController();
        results.replaceChildren(loading.content.cloneNode(true));
        results.setAttribute('aria-busy', 'true');
        button.disabled = true;
        fetch(form.action + '?' + new URLSearchParams({value: value, results: 1}), {
            headers: {'X-Requested-With': 'XMLHttpRequest'},
            credentials: 'same-origin',
            signal: request.signal,
        })
            .then(response => {
                if (!response.ok) {
                    throw new Error(root.dataset.failed);
                }
                return response.text();
            })
            .then(html => {
                results.innerHTML = html;
            })
            .catch(error => {
                if (error.name !== 'AbortError') {
                    showError(error.message || root.dataset.failed);
                }
            })
            .finally(() => {
                if (pending === request) {
                    pending = null;
                    results.removeAttribute('aria-busy');
                    button.disabled = false;
                }
            });
    });

    const modal = root.closest('.modal');
    if (modal) {
        modal.addEventListener('shown.bs.modal', () => input.focus(), {once: true});
    }
})();
