(function () {
    'use strict';

    const root = document.querySelector('[data-server-overlap]:not([data-started])');
    if (!root) {
        return;
    }
    root.dataset.started = '1';

    const config = JSON.parse(root.dataset.serverOverlap);
    const text = config.text;
    const numberFormat = new Intl.NumberFormat(document.documentElement.lang || undefined);
    const fetchSection = root.querySelector('[data-overlap-fetch]');
    const result = root.querySelector('[data-overlap-result]');
    if (!fetchSection) {
        return;
    }
    const title = fetchSection.querySelector('[data-overlap-fetch-title]');
    const progress = fetchSection.querySelector('[data-overlap-progress]');
    const note = fetchSection.querySelector('[data-overlap-fetch-note]');
    const rows = new Map();
    fetchSection.querySelectorAll('[data-overlap-server]').forEach(row => {
        rows.set(row.dataset.overlapServer, row);
    });
    const queue = [...rows.keys()];
    const fetched = [];
    let failures = 0;
    let done = 0;
    const states = {
        fetching: ['text-primary', '<span class="spinner-border spinner-border-sm"></span>'],
        done: ['text-success', '<i class="fas fa-circle-check fa-fw"></i>'],
        failed: ['text-danger', '<i class="fas fa-triangle-exclamation fa-fw"></i>'],
    };

    function setState(row, state, status, error) {
        const icon = row.querySelector('[data-overlap-state]');
        icon.className = states[state][0] + ' pt-1';
        icon.innerHTML = states[state][1];
        row.querySelector('[data-overlap-status]').textContent = status;
        const errorLine = row.querySelector('[data-overlap-error]');
        errorLine.textContent = error || '';
        errorLine.hidden = !error;
        row.dataset.state = state;
    }

    function showProgress() {
        progress.textContent = text.progress
            .replace('{done}', numberFormat.format(done))
            .replace('{total}', numberFormat.format(rows.size));
    }

    function fetchServer(id) {
        const row = rows.get(id);
        setState(row, 'fetching', text.fetching);
        return fetch(config.url + '/' + encodeURIComponent(id), {
            headers: {'X-Requested-With': 'XMLHttpRequest', 'Accept': 'application/json'},
            credentials: 'same-origin',
        })
            .then(response => response.json().catch(() => {
                throw new Error(text.unreadable);
            }).then(body => {
                if (!response.ok || body.error || typeof body.events !== 'number') {
                    throw new Error(body.error || body.message || text.unreadable);
                }
                return body;
            }))
            .then(body => {
                fetched.push(id);
                const label = body.events === 1 ? text.event : text.events;
                setState(row, 'done', label.replace('{count}', numberFormat.format(body.events)));
            })
            .catch(error => {
                failures++;
                setState(row, 'failed', text.failed, error.message);
            })
            .finally(() => {
                done++;
                showProgress();
            });
    }

    function worker() {
        const id = queue.shift();
        return id === undefined ? Promise.resolve() : fetchServer(id).then(worker);
    }

    // The failed servers stay listed, the others make way for the comparison.
    function settleList() {
        progress.hidden = true;
        if (!failures) {
            fetchSection.hidden = true;
            return;
        }
        title.textContent = text.failedTitle;
        rows.forEach(row => {
            if (row.dataset.state !== 'failed') {
                row.remove();
            }
        });
        fetchSection.classList.add('mb-4');
        if (!fetched.length) {
            note.textContent = text.noneFetched;
            note.hidden = false;
        }
    }

    function runScripts(container) {
        container.querySelectorAll('script:not([type="application/json"])').forEach(old => {
            const script = document.createElement('script');
            if (old.src) {
                script.src = old.src;
            } else {
                script.textContent = old.textContent;
            }
            old.replaceWith(script);
        });
    }

    function showComparison() {
        settleList();
        if (!fetched.length) {
            return;
        }
        result.hidden = false;
        fetched.sort((a, b) => a - b);
        fetch(config.url + '/matrix?servers=' + fetched.join(','), {
            headers: {'X-Requested-With': 'XMLHttpRequest'},
            credentials: 'same-origin',
        })
            .then(response => {
                if (!response.ok) {
                    throw new Error(text.comparisonFailed);
                }
                return response.text();
            })
            .then(html => {
                result.innerHTML = html;
                runScripts(result);
            })
            .catch(error => {
                const alert = document.createElement('div');
                alert.className = 'alert alert-danger mb-0';
                alert.textContent = error.message;
                result.replaceChildren(alert);
            });
    }

    Promise.all([worker(), worker(), worker()]).then(showComparison);
})();
