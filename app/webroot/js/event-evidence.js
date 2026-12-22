// Only the current reader's event is present. Filters stay in the fragment,
// so a search for a label is never sent as part of the HTTP request.
(function () {
    const form = document.getElementById('queue-filters');
    const list = document.getElementById('queue-items');
    const rows = Array.from(list.children);
    const labels = rows.map(row => row.lastElementChild.textContent.toLowerCase());
    const current = list.querySelector('[aria-current]');
    const next = document.getElementById('queue-next');
    const filters = ['kind', 'attribute', 'object', 'status'];
    let pending;

    const saved = new URLSearchParams(location.hash.slice(1));
    for (const field of form.elements) {
        if (!saved.has(field.name)) continue;
        const value = saved.get(field.name);
        if (field.type === 'radio') {
            if (field.value === value) field.checked = true;
        } else if (field.type === 'search' || Array.from(field.options).some(option => option.value === value)) {
            field.value = value;
        }
    }

    function update() {
        const params = new URLSearchParams(new FormData(form));
        const query = params.get('q').trim().toLowerCase();
        const active = filters.filter(key => params.get(key));
        let count = 0;
        let first = null;
        pending = null;
        const selected = rows.indexOf(current);
        rows.forEach((row, i) => {
            row.hidden = !labels[i].includes(query) || active.some(key => row.dataset[key] !== params.get(key));
            if (row.hidden) return;
            count++;
            if (row !== current && row.dataset.status === 'pending') {
                if (!first) first = row;
                if (i > selected && !pending) pending = row;
            }
        });
        pending = pending || first;
        next.hidden = !pending;
        document.getElementById('queue-outside').hidden = !current.hidden;
        document.getElementById('queue-count').textContent = count;
        document.getElementById('queue-empty').hidden = count !== 0;
        for (const key of [...filters, 'q']) {
            if (!params.get(key)) params.delete(key);
        }
        const hash = params.toString();
        history.replaceState(history.state, '', location.pathname + location.search + (hash ? '#' + hash : ''));
    }

    form.addEventListener('input', update);
    form.addEventListener('submit', event => event.preventDefault());
    document.getElementById('queue-clear').addEventListener('click', () => {
        form.reset();
        update();
    });
    next.addEventListener('click', () => pending.click());
    document.getElementById('queue-back').addEventListener('click', () => {
        document.getElementById('queue-title').focus({ preventScroll: true });
        document.getElementById('review-queue').scrollIntoView();
    });
    document.getElementById('evidence-review').addEventListener('click', event => {
        const link = event.target.closest('a[data-review-link]');
        if (link) link.hash = location.hash;
    });
    // Mark Analyst Data forms before the shared modal reads its dismissal
    // policy. Only Save or Discard should end a draft during review.
    document.addEventListener('show.bs.modal', event => {
        const draft = event.target.querySelector('#analystDataForm');
        if (draft) draft.setAttribute('data-modal-static', '');
    }, true);

    // The standard add form returns to its referrer, which omits the fragment.
    document.addEventListener('submit', event => {
        if (event.target.id === 'analystDataForm' && location.hash) {
            const action = new URL(event.target.action);
            action.hash = location.hash;
            event.target.action = action.href;
        }
    });
    update();
    if (!current.hidden) {
        list.scrollTop = current.getBoundingClientRect().top - list.getBoundingClientRect().top - list.clientHeight / 2;
    }
    if (location.pathname.includes('/target:') && window.matchMedia('(max-width: 991.98px)').matches) {
        document.getElementById('review-detail').scrollIntoView();
    }
})();
