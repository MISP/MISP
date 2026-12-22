// The event owns the tab hash. Keep the queue and its search terms in memory
// while MISP replaces the review panel, including after an Analyst Data save.
(function () {
    const pageSize = 8;
    const state = { kind: '', status: null, page: 0, q: '', attribute: '', object: '' };
    let focusDetail = false;

    // Counts reflect search and type filters before choosing a status cell.
    function filterQueue(rows, kinds, current, state) {
        const query = state.q.trim().toLowerCase();
        const counts = {};
        for (const kind of Object.keys(kinds)) counts[kind] = { pending: 0, reviewed: 0, '': 0 };
        const matches = [];
        let afterCurrent = false;
        let pending;
        for (const row of rows) {
            if (row === current) afterCurrent = true;
            if ((state.attribute && row.attribute !== state.attribute) ||
                (state.object && row.object !== state.object) ||
                (query && !row.label.toLowerCase().includes(query))) continue;
            for (const kind of ['', row.kind]) {
                counts[kind][row.status]++;
                counts[kind]['']++;
            }
            if ((!state.kind || row.kind === state.kind) && (!state.status || row.status === state.status)) {
                matches.push(row);
                // Keep moving forward even if a save just removed the open row from Pending.
                if (!pending && afterCurrent && row !== current && row.status === 'pending') pending = row;
            }
        }
        const index = matches.indexOf(current);
        if (!pending) pending = matches.find(row => row !== current && row.status === 'pending');
        return { counts, matches, index, pending };
    }

    function attach(panel) {
        const list = panel.querySelector('#queue-items');
        if (!list) return;
        const { rows, kinds } = JSON.parse(panel.querySelector('#queue-data').textContent);
        const current = rows.find(row => row.uuid === list.dataset.current);
        // Pin the initial, automatically chosen row for refreshes after a save.
        panel.dataset.url = list.dataset.url + encodeURIComponent(current.uuid);
        const form = panel.querySelector('#queue-filters');
        const cells = panel.querySelectorAll('button[data-status]');
        const template = panel.querySelector('#queue-row');
        const prev = panel.querySelector('#queue-prev');
        const more = panel.querySelector('#queue-more');
        const next = panel.querySelector('#queue-next');
        const queue = panel.querySelector('#review-queue');
        let matches = [];
        let pending;
        if (state.status === null) state.status = current.status;
        if (!kinds[state.kind]) state.kind = '';
        for (const field of form.elements) {
            field.value = state[field.name];
            if (field.value === '') state[field.name] = '';
        }

        function open(row) {
            focusDetail = true;
            reloadAjaxTabIndex(panel, list.dataset.url + encodeURIComponent(row.uuid));
        }

        function page(index) {
            const pages = Math.ceil(matches.length / pageSize);
            state.page = Math.max(0, Math.min(index, pages - 1));
            const offset = state.page * pageSize;
            prev.disabled = state.page === 0;
            more.disabled = state.page + 1 >= pages;
            panel.querySelector('#queue-page').textContent = (pages ? state.page + 1 : 0) + ' / ' + pages;
            panel.querySelector('#queue-count').textContent = matches.length;
            panel.querySelector('#queue-empty').hidden = matches.length > 0;
            panel.querySelector('#queue-outside').hidden = matches.slice(offset, offset + pageSize).includes(current);
            list.replaceChildren();
            for (const row of matches.slice(offset, offset + pageSize)) {
                const link = template.content.firstElementChild.cloneNode(true);
                link.href = list.dataset.url + encodeURIComponent(row.uuid);
                link.querySelector('strong').textContent = kinds[row.kind] + (row.attribute ? ' · ' + row.attribute : '');
                link.querySelector('[dir]').textContent = row.label;
                link.querySelectorAll('.badge')[row.status === 'reviewed' ? 0 : 1].remove();
                if (row === current) {
                    link.setAttribute('aria-current', 'page');
                    link.classList.add('bg-primary-subtle', 'border-start', 'border-3', 'border-primary');
                }
                list.appendChild(link);
            }
        }

        function filter(resetPage) {
            const result = filterQueue(rows, kinds, current, state);
            const { counts, index } = result;
            matches = result.matches;
            pending = result.pending;
            for (const cell of cells) {
                const { kind, status } = cell.dataset;
                const count = counts[kind][status];
                const active = kind === state.kind && status === state.status;
                cell.textContent = count;
                cell.setAttribute('aria-label', cell.dataset.label + ' ' + count);
                cell.disabled = !count && !active;
                cell.classList.toggle('active', active);
                cell.setAttribute('aria-pressed', String(active));
            }
            next.hidden = !pending;
            page(index >= 0 ? Math.floor(index / pageSize) : (resetPage ? 0 : state.page));
        }

        for (const cell of cells) {
            cell.addEventListener('click', () => {
                state.kind = cell.dataset.kind;
                state.status = cell.dataset.status;
                filter(true);
                if (matches.length && !matches.includes(current)) open(matches[0]);
            });
        }
        form.addEventListener('input', event => {
            state[event.target.name] = event.target.value;
            filter(true);
        });
        form.addEventListener('submit', event => {
            event.preventDefault();
            if (matches.length) open(matches[0]);
        });
        panel.querySelector('#queue-clear').addEventListener('click', () => {
            form.reset();
            Object.assign(state, { kind: '', status: '', q: '', attribute: '', object: '' });
            filter(true);
        });
        prev.addEventListener('click', () => page(state.page - 1));
        more.addEventListener('click', () => page(state.page + 1));
        next.addEventListener('click', () => open(pending));
        panel.querySelector('#queue-back').addEventListener('click', () => {
            panel.querySelector('#queue-title').focus({ preventScroll: true });
            queue.scrollIntoView();
        });
        panel.querySelector('#evidence-review').addEventListener('click', event => {
            const link = event.target.closest('a[data-review-link]');
            if (!link || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
            event.preventDefault();
            focusDetail = true;
            reloadAjaxTabIndex(panel, link.getAttribute('href'));
        });
        filter(false);
        if (focusDetail && panel.closest('.tab-pane.active')) {
            panel.querySelector('#review-title').focus({ preventScroll: true });
            const stacked = panel.querySelector('#queue-back').offsetWidth > 0;
            panel.querySelector('#review-detail').scrollIntoView({ block: stacked ? 'start' : 'nearest' });
        }
        focusDetail = false;
    }

    document.addEventListener('misp:container-loaded', event => {
        if (event.target.id === 'event-review-panel') attach(event.target);
    });

    // Only the active review tab changes how the shared Analyst Data form behaves.
    document.addEventListener('show.bs.modal', event => {
        const panel = document.querySelector('#tab-review.active #event-review-panel');
        const draft = event.target.querySelector('#analystDataForm');
        if (!panel || !draft) return;
        draft.setAttribute('data-modal-static', '');
        draft.addEventListener('submit', submitReview);
    }, true);

    function submitReview(event) {
        const panel = document.querySelector('#tab-review.active #event-review-panel');
        if (!panel || event.defaultPrevented) return;
        event.preventDefault();
        submitFormInPlace(event.target, {
            renewFrom: event.target.action,
            done: () => reloadAjaxTabIndex(panel, panel.dataset.url),
        });
    }
})();
