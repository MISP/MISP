// The event's Review tab: a queue of records and the one that is open. Each
// is loaded on its own, as a fragment the server renders.
(function () {
    const empty = { kind: '', status: 'pending', page: 1, q: '', type: '', object: '' };
    const state = Object.assign({}, empty);

    function buildQuery(part, filters, extra) {
        const query = new URLSearchParams({ part: part });
        const values = Object.assign({}, filters, extra);
        Object.keys(values).forEach(function (key) {
            if (values[key] !== '' && values[key] !== null && values[key] !== undefined) {
                query.set(key, values[key]);
            }
        });
        return query.toString();
    }

    // The event page's own address, opening the tab on this record
    function recordAddress(path, uuid) {
        return path.replace(/\/reviewTarget:[^/]*/, '').replace(/\/+$/, '') + '/reviewTarget:' + uuid;
    }

    function attach(panel) {
        const root = panel.querySelector('#evidence-review');
        if (!root) return;
        const url = root.dataset.reviewUrl;
        const form = root.querySelector('#queue-filters');
        const results = root.querySelector('#queue-results');
        const detail = root.querySelector('#review-detail');
        const latest = {};
        let typing;

        function load(box, part, extra) {
            const token = latest[part] = {};
            box.setAttribute('aria-busy', 'true');
            return fetch(url + '?' + buildQuery(part, state, extra), {
                credentials: 'same-origin',
                headers: { 'X-Requested-With': 'XMLHttpRequest' },
            }).then(function (r) {
                if (!r.ok) throw new Error(r.status);
                return r.text();
            }).then(function (html) {
                if (latest[part] !== token) return false;
                box.innerHTML = html;
                box.dispatchEvent(new CustomEvent('misp:container-loaded', { bubbles: true, detail: { url: url } }));
                highlight();
                return true;
            }).catch(function () {
                if (latest[part] === token) showToast('The review could not be loaded.', 'danger');
                return false;
            }).finally(function () {
                if (latest[part] === token) box.removeAttribute('aria-busy');
            });
        }

        function current() {
            const record = detail.querySelector('[data-review-current]');
            return { uuid: record.dataset.reviewCurrent, type: record.dataset.reviewType };
        }

        function highlight() {
            const uuid = current().uuid;
            results.querySelectorAll('[data-review-record]').forEach(function (row) {
                const active = row.dataset.reviewRecord === uuid;
                row.classList.toggle('bg-primary-subtle', active);
                if (active) row.setAttribute('aria-current', 'true');
                else row.removeAttribute('aria-current');
            });
        }

        function refreshQueue() {
            return load(results, 'queue');
        }

        function open(extra) {
            return load(detail, 'record', extra).then(function (loaded) {
                if (!loaded) return;
                history.replaceState(history.state, '',
                    recordAddress(location.pathname, current().uuid) + location.search + location.hash);
                detail.querySelector('#review-title').focus({ preventScroll: true });
                const stacked = detail.querySelector('[data-review-back]').offsetWidth > 0;
                detail.scrollIntoView({ block: stacked ? 'start' : 'nearest' });
            });
        }

        function mark(action, button) {
            const record = current();
            button.disabled = true;
            fetch(baseurl + '/reviews/' + action + '/' + record.type + '/' + record.uuid, {
                method: 'POST',
                credentials: 'same-origin',
                headers: {
                    'Accept': 'application/json',
                    'X-Requested-With': 'XMLHttpRequest',
                    'X-CSRF-Token': getCsrfToken(),
                },
            }).then(function (r) {
                if (!r.ok) throw new Error(r.status);
                refreshQueue();
                return open({ record: record.uuid, next: action === 'add' ? 1 : '' });
            }).catch(function () {
                button.disabled = false;
                showToast('The review could not be saved.', 'danger');
            });
        }

        // After an Analyst Data form was saved
        panel.reviewRefresh = function () {
            refreshQueue();
            open({ record: current().uuid });
        };

        root.addEventListener('click', function (event) {
            const button = event.target.closest('button');
            if (!button || !root.contains(button)) return;
            const data = button.dataset;
            if (data.reviewRecord) {
                open({ record: data.reviewRecord });
            } else if (data.reviewMark) {
                mark(data.reviewMark, button);
            } else if ('reviewNext' in data) {
                open({ record: current().uuid, next: 1 });
            } else if ('reviewBack' in data) {
                root.querySelector('#queue-title').focus({ preventScroll: true });
                root.querySelector('#review-queue').scrollIntoView();
            } else if (data.reviewStatus) {
                Object.assign(state, { kind: data.reviewKind, status: data.reviewStatus, page: 1 });
                refreshQueue();
            } else if (data.reviewPage) {
                state.page = Number(data.reviewPage);
                refreshQueue();
            }
        });
        form.addEventListener('input', function (event) {
            state[event.target.name] = event.target.value;
            state.page = 1;
            clearTimeout(typing);
            typing = setTimeout(refreshQueue, event.target.name === 'q' ? 300 : 0);
        });
        form.addEventListener('submit', function (event) {
            event.preventDefault();
        });
        form.addEventListener('reset', function () {
            clearTimeout(typing);
            Object.assign(state, empty);
            refreshQueue();
        });
        Object.assign(state, empty);
        highlight();
    }

    document.addEventListener('misp:container-loaded', function (event) {
        if (event.target.id === 'event-review-panel') attach(event.target);
    });

    // Only the active review tab changes how the shared Analyst Data form behaves.
    function activePanel() {
        return document.querySelector('#tab-review.active #event-review-panel');
    }

    document.addEventListener('show.bs.modal', function (event) {
        const draft = event.target.querySelector('#analystDataForm');
        if (!activePanel() || !draft) return;
        draft.setAttribute('data-modal-static', '');
        draft.addEventListener('submit', submitDraft);
    }, true);

    function submitDraft(event) {
        const panel = activePanel();
        if (!panel || !panel.reviewRefresh || event.defaultPrevented) return;
        event.preventDefault();
        submitFormInPlace(event.target, {
            renewFrom: event.target.action,
            done: panel.reviewRefresh,
        });
    }
})();
