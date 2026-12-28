/* Shared mutable handle for the event-view tabs. */
window.mispView = window.mispView || {};

/*******************************
 * Dark mode
 *******************************/
function toggleDarkMode() {
    const isDark = document.documentElement.getAttribute('data-bs-theme') === 'dark';
    const next = !isDark;
    document.documentElement.setAttribute('data-bs-theme', next ? 'dark' : 'light');
    document.documentElement.setAttribute('data-misp-mode', next ? 'dark' : 'light');
    localStorage.setItem('darkMode', next);
    updateDarkModeUI(next);
}

function updateDarkModeUI(isDark) {
    document.querySelectorAll('.dark-mode-icon').forEach(function(icon) {
        icon.className = 'fa-fw dark-mode-icon fas ' + (isDark ? 'fa-sun' : 'fa-moon');
    });
    document.querySelectorAll('.dark-mode-badge').forEach(function(badge) {
        badge.textContent = isDark ? 'ON' : 'OFF';
        badge.className = 'badge ms-2 dark-mode-badge ' + (isDark ? 'bg-success' : 'bg-secondary');
    });
    document.querySelectorAll('.toggle-dark-mode[role="switch"]').forEach(function(toggle) {
        toggle.setAttribute('aria-checked', isDark ? 'true' : 'false');
    });
}

document.addEventListener('DOMContentLoaded', function() {
    updateDarkModeUI(localStorage.getItem('darkMode') === 'true');
});

/*******************************
 * Toast notifications
 *******************************/
// Elements/genericElementsBS5/toast.ctp draws the server's flashes the same way.
const TOAST_KINDS = {
    success: { icon: 'fa-circle-check', ttl: 5000 },
    danger: { icon: 'fa-circle-xmark', ttl: 0 },
    warning: { icon: 'fa-triangle-exclamation', ttl: 8000 },
};
const TOAST_DEFAULT = { icon: 'fa-circle-info', ttl: 5000 };
const TOAST_MAX = 4;

function toastStack() {
    return document.querySelector('#flashOverlay > .ov-toast-stack')
        || document.getElementById('mainToastContainer');
}

function showToast(message, variant = 'success', delay = null) {
    const stack = toastStack();
    if (!stack) return;
    const kind = TOAST_KINDS[variant] || TOAST_DEFAULT;
    const ttl = delay ?? kind.ttl;

    const el = document.createElement('div');
    el.className = 'ov-toast';
    el.setAttribute('role', variant === 'danger' ? 'alert' : 'status');
    el.style.setProperty('--ov-tone', `var(--bs-${variant})`);
    el.dataset.ovToastTtl = String(ttl);
    el.innerHTML = `<span class="ov-toast-icon"><i class="fas ${kind.icon}" aria-hidden="true"></i></span>`
        + '<div class="ov-toast-body"></div>'
        + '<button type="button" class="ov-toast-x" aria-label="Dismiss"><i class="fas fa-xmark" aria-hidden="true"></i></button>'
        + (ttl ? '<span class="ov-toast-timer" aria-hidden="true"></span>' : '');
    el.querySelector('.ov-toast-body').textContent = message;
    stack.prepend(el);
    armToast(el);
    capToasts(stack);
}

// A fetch() that rejected got no answer at all: say so rather than do nothing
function showNoAnswerToast(error, hint = '') {
    showToast('No answer came back from the server (' + error.message + ').' + hint, 'danger');
}

/*
 * A toast for the next page: a modal flow that ends by reloading or navigating
 * would otherwise lose it along with the page.
 */
function showToastAfterReload(message, variant = 'success') {
    try {
        sessionStorage.setItem('ovPendingToast', JSON.stringify({ message: message, variant: variant }));
    } catch (e) { /* storage off: the toast is lost, not the save */ }
}

document.addEventListener('DOMContentLoaded', function () {
    let pending = null;
    try {
        pending = JSON.parse(sessionStorage.getItem('ovPendingToast') || 'null');
        sessionStorage.removeItem('ovPendingToast');
    } catch (e) { /* nothing to show */ }
    if (pending && pending.message) {
        showToast(pending.message, pending.variant || 'success');
    }
});

function armToast(el) {
    const ttl = parseInt(el.dataset.ovToastTtl, 10) || 0;
    const timer = el.querySelector('.ov-toast-timer');
    if (timer && ttl) {
        timer.style.setProperty('--ov-toast-ttl', ttl + 'ms');
        timer.addEventListener('animationend', () => dismissToast(el));
    }
    el.querySelector('.ov-toast-x').addEventListener('click', () => dismissToast(el));
}

function dismissToast(el) {
    if (el.classList.contains('is-leaving')) return;
    el.classList.add('is-leaving');
    el.addEventListener('animationend', () => el.remove(), { once: true });
    setTimeout(() => el.remove(), 400);
}

function capToasts(stack) {
    const live = stack.querySelectorAll(':scope > .ov-toast:not(.is-leaving)');
    for (let i = TOAST_MAX; i < live.length; i++) dismissToast(live[i]);
}

/*
 * A modal URL that refuses to open answers with its toasts only: they go to
 * the stack and the modal stays closed.
 */
function showToastsOnly(html) {
    const stack = toastStack();
    const tpl = document.createElement('template');
    tpl.innerHTML = html;
    const toasts = Array.from(tpl.content.children);
    if (!stack || !toasts.length || !toasts.every(el => el.matches('.ov-toast'))) {
        return false;
    }
    stack.prepend(...toasts);
    toasts.forEach(armToast);
    capToasts(stack);
    return true;
}

/*******************************
 * Size the shared #mainModal dialog.
 *
 * Bootstrap ships four widths but only three classes: 'md' IS the class-less
 * default (500px), so a medium modal is obtained by removing every size class,
 * never by adding one. `modal-md` is in the remove list because the theme used
 * to add it — it never had any CSS, so it silently meant 500px, but it stuck to
 * the dialog for every later open.
 *
 *   'sm' 300px | 'md' / null 500px | 'lg' 800px | 'xl' 1140px
 *   'fullscreen' the whole viewport (the galaxy matrix)
 *******************************/
function setModalSize(size, dialog) {
    dialog = dialog || document.querySelector('#mainModal .modal-dialog');
    if (!dialog) {
        return;
    }
    dialog.classList.remove('modal-sm', 'modal-md', 'modal-lg', 'modal-xl', 'modal-fullscreen');
    if (size && size !== 'md') {
        dialog.classList.add('modal-' + size);
    }
}

/*
 * Bootstrap ignores show() while a modal fades out, and a show() during the
 * backdrop's fade-out loses the backdrop both share; wait for `hidden` instead.
 */
function isModalClosing(modal) {
    return !!modal && !modal._isShown
        && (!!modal._isTransitioning || !!(modal._backdrop && modal._backdrop._isAppended));
}

function afterModalClosed(el, fn) {
    const modal = el && window.bootstrap ? bootstrap.Modal.getInstance(el) : null;
    if (isModalClosing(modal)) {
        el.addEventListener('hidden.bs.modal', function () { fn(); }, { once: true });
    } else {
        fn();
    }
}

if (window.bootstrap && !bootstrap.Modal.prototype._showAfterClose) {
    const bootstrapShow = bootstrap.Modal.prototype.show;
    bootstrap.Modal.prototype.show = function (relatedTarget) {
        afterModalClosed(this._element, () => bootstrapShow.call(this, relatedTarget));
    };
    bootstrap.Modal.prototype._showAfterClose = true;
}

/*******************************
 * Confirmation modal (inline — no AJAX)
 *
 * opts:
 *   title         (string)   — modal title
 *   body          (string)   — HTML for the body (already escaped by caller)
 *   confirmLabel  (string)   — confirm button text
 *   confirmClass  (string)   — Bootstrap btn class, default 'btn-primary'
 *   cancelLabel   (string)   — cancel button text, default 'Cancel'
 *   size          (string)   — see setModalSize: 'sm'|'md'|'lg'|'xl', default 'md'
 *   onConfirm     (function) — called after the user confirms
 *******************************/
function showConfirmModal(opts) {
    const modalEl   = document.getElementById('mainModal');
    const modalBody = document.getElementById('mainModalBody');
    if (!modalEl || !modalBody) return;

    const size         = opts.size         || 'md';
    const confirmClass = opts.confirmClass || 'btn-primary';
    const confirmLabel = opts.confirmLabel || 'Confirm';
    const cancelLabel  = opts.cancelLabel  || 'Cancel';

    modalBody.innerHTML =
        '<div class="p-4">' +
            (opts.title
                ? '<h5 class="fw-semibold mb-3">' + escapeHtml(opts.title) + '</h5>'
                : '') +
            (opts.body
                ? '<div class="mb-4">' + opts.body + '</div>'
                : '') +
            '<div class="d-flex gap-2 justify-content-end">' +
                '<button type="button" class="btn btn-sm btn-outline-secondary"' +
                        ' data-bs-dismiss="modal">' + escapeHtml(cancelLabel) + '</button>' +
                '<button type="button" class="btn btn-sm ' + escapeHtml(confirmClass) + '"' +
                        ' id="confirmModalOkBtn">' + escapeHtml(confirmLabel) + '</button>' +
            '</div>' +
        '</div>';

    setModalSize(size, modalEl.querySelector('.modal-dialog'));

    const bsModal = bootstrap.Modal.getOrCreateInstance(modalEl);
    bsModal.show();

    document.getElementById('confirmModalOkBtn').addEventListener('click', function () {
        bsModal.hide();
        if (typeof opts.onConfirm === 'function') opts.onConfirm();
    }, { once: true });
}

// Initializing Bootstrap 5 tooltips
document.addEventListener('DOMContentLoaded', function() {
    var tooltipTriggerList = [].slice.call(document.querySelectorAll('[data-bs-toggle="tooltip"]'))
    var tooltipList = tooltipTriggerList.map(function (tooltipTriggerEl) {
        return new bootstrap.Tooltip(tooltipTriggerEl)
    });
});

// Extension rows arrive in lazily loaded tables, after the pass above.
document.addEventListener('mouseover', function (event) {
    var band = event.target.closest && event.target.closest('[data-evt-origin]');
    if (!band || band.hasAttribute('data-evt-origin-ready') || !window.bootstrap) { return; }
    band.setAttribute('data-evt-origin-ready', '');
    bootstrap.Tooltip.getOrCreateInstance(band, {
        placement: 'top',
        fallbackPlacements: ['bottom'],
        boundary: document.body,
        customClass: 'evt-origin-tip',
    }).show();
});

/**
 * A fetched answer as markup for innerHTML. Only text/html is markup: anything
 * else (JSON that echoes remote data, say) is shown as the text it is.
 *
 * @param {Response} response
 * @returns {Promise<string>}
 */
function responseHtml(response) {
    const type = (response.headers.get('Content-Type') || '').trim().toLowerCase();
    return response.text().then(body => /^text\/html(;|$)/.test(type)
        ? body
        : '<pre class="p-3 mb-0 text-wrap">' + escapeHtml(body) + '</pre>');
}

/*******************************
 * Index Filtering Bar
 *******************************/
function openModal(url, size = 'xl') {
    fetch(url, { headers: { 'X-Requested-With': 'XMLHttpRequest' } })
        .then(responseHtml)
        .then(html => {
            if (showToastsOnly(html)) {
                return;
            }
            afterModalClosed(document.getElementById('mainModal'), () => renderModal(html, size));
        }, error => showNoAnswerToast(error));
}

function renderModal(html, size) {
    setModalSize(size);
    const container = document.getElementById('mainModalBody');
    container.innerHTML = html;
    container.querySelectorAll('script:not([type="application/json"])').forEach(oldScript => {
        const newScript = document.createElement('script');
        if (oldScript.src) {
            newScript.src = oldScript.src;
        } else {
            // Wrap in IIFE so const/let declarations don't leak into the
            // global scope and cause redeclaration errors on repeated opens.
            newScript.textContent = '(function(){\n' + oldScript.textContent + '\n})();';
        }
        document.body.appendChild(newScript);
        document.body.removeChild(newScript);
    });

            initTomSelect(container);
            initChoiceFields(container);
            initJsonFields(container);
            initDateFields(container);
            requestAnimationFrame(function () { initModalAbout(container); });
            keepTabOnFormReturn(container);
            initPgpKeyLookup(container);
            initCollectionForm(container);
            initServerForm(container);
            initSharingGroupForm(container);
            initObjectForm(container);
            initDeleteConfirmations(container);
            focusEmptyTitle(container);

    // Reuse the single instance for #mainModal — calling openModal again
    // while a modal is already open must not spawn a second Bootstrap.Modal instance
    let modal = bootstrap.Modal.getOrCreateInstance(document.getElementById('mainModal'));
    modal.show();
}

/**
 * Open an add form with the cursor in its title (Forms/title_field). An edit
 * form's is filled already, and keeps the focus where Bootstrap puts it.
 *
 * @param {ParentNode} container the modal body
 */
function focusEmptyTitle(container) {
    const title = container.querySelector('.ov-title-input');
    const modalEl = title && title.closest('.modal');
    if (!modalEl || title.value) { return; }
    if (modalEl.classList.contains('show')) {
        title.focus();
        return;
    }
    // Bootstrap moves the focus to the modal itself once it is shown.
    modalEl.addEventListener('shown.bs.modal', () => {
        if (title.isConnected) { title.focus(); }
    }, { once: true });
}

/**
 * Bring a modal form back to the tab it was opened from.
 *
 * A modal form posts as a plain navigation and the server answers with a
 * redirect to the referer, which never carries the fragment - so the event
 * view came back on its first tab. A redirect whose Location has no fragment
 * inherits the one of the URL that was requested, so putting the active tab
 * (view_layout keeps it in location.hash) on the form's action is enough.
 * The fragment is never sent, and fetch() ignores it.
 *
 * @param {ParentNode} container the modal body
 */
function keepTabOnFormReturn(container) {
    const hash = /^#tab-[\w-]+$/.test(window.location.hash) ? window.location.hash : '';
    if (!hash) return;
    container.querySelectorAll('form[action]').forEach(function (form) {
        const action = form.getAttribute('action');
        if (action === '' || action.indexOf('#') !== -1) return;
        form.setAttribute('action', action + hash);
    });
}

/**
 * Send a modal form without leaving the page.
 *
 * It goes through the controller's REST branch (Accept: application/json),
 * which answers with the outcome instead of a redirect; the form's own tokens
 * go with it. On success the modal closes and a toast says so. On a refusal
 * the modal stays up with the server's reason, and the form takes the tokens
 * of a freshly rendered copy from `renewFrom`, since the ones it sent are spent.
 *
 * @param {HTMLFormElement} form
 * @param {Object} [options]
 * @param {string|function(Object): string|false} [options.success] the toast, or
 *        how to word it from the answer; the answer's own message by default,
 *        none when false
 * @param {string} [options.failure] the toast when the answer gives no reason
 * @param {string} [options.renewFrom] the URL the form was loaded from
 * @param {function(Object)} [options.done] runs after a success
 * @param {function(string)} [options.error] shows the reason itself, in place
 *        of the toast
 * @returns {Promise<Object|null>} the answer, or null when it was refused
 */
function submitFormInPlace(form, options) {
    options = options || {};
    const submits = form.querySelectorAll('[type="submit"]');
    submits.forEach(function (button) { button.disabled = true; });
    return fetch(form.action, {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'X-Requested-With': 'XMLHttpRequest', 'Accept': 'application/json' },
        body: new URLSearchParams(new FormData(form)),
    }).then(function (r) {
        return r.json().catch(function () { return {}; }).then(function (data) {
            if (!r.ok || data.saved === false) { throw data; }
            return data;
        });
    }).then(function (data) {
        const modal = bootstrap.Modal.getInstance(document.getElementById('mainModal'));
        if (modal) { modal.hide(); }
        const message = options.success === false ? '' : (typeof options.success === 'function'
            ? options.success(data)
            : (options.success || data.message));
        if (message) { showToast(message, 'success'); }
        if (options.done) { options.done(data); }
        return data;
    }).catch(function (data) {
        submits.forEach(function (button) { button.disabled = false; });
        const reasons = [];
        (function walk(v) {
            if (Array.isArray(v)) { v.forEach(walk); }
            else if (v && typeof v === 'object') { Object.keys(v).forEach(function (k) { walk(v[k]); }); }
            else if (v) { reasons.push(String(v)); }
        })(data && data.errors);
        const reason = reasons.length ? reasons.join(' ') : ((data && data.message) || options.failure || 'It could not be saved.');
        if (options.error) {
            options.error(reason);
        } else {
            showToast(reason, 'danger');
        }
        if (options.renewFrom) {
            fetch(options.renewFrom, { credentials: 'same-origin', headers: { 'X-Requested-With': 'XMLHttpRequest' } })
                .then(function (r) { return r.text(); })
                .then(function (out) {
                    const fresh = new DOMParser().parseFromString(out, 'text/html');
                    fresh.querySelectorAll('input[name^="data[_Token]"]').forEach(function (input) {
                        const mine = form.querySelector('input[name="' + input.name + '"]');
                        if (mine) { mine.value = input.value; }
                    });
                })
                .catch(function () { /* the next try reports it */ });
        }
        return null;
    });
}

/**
 * Go back to an event's view after a modal flow that changed its content.
 *
 * view_layout keeps location.hash in step with the active tab
 * (`history.replaceState` on shown.bs.tab), so the tab the enrichment or import
 * was launched from is already in the URL - it only has to survive the trip.
 * Assigning a URL that differs from the current one by its hash alone does not
 * reload anything, so returning to the same event asks for the reload outright.
 *
 * @param {number|string} eventId
 */
function returnToEventView(eventId) {
    const hash = /^#tab-[\w-]+$/.test(window.location.hash) ? window.location.hash : '';
    /* baseurl is absolute on most instances but empty on some, so the two sides
     * of the comparison are resolved against the current document rather than
     * compared as written. */
    const target = new URL(baseurl + '/events/view/' + eventId + hash, window.location.href);
    if (target.origin === window.location.origin && target.pathname === window.location.pathname) {
        if (hash && window.location.hash !== hash) {
            window.location.hash = hash;
        }
        window.location.reload();
    } else {
        window.location.href = target.href;
    }
}

/**
 * Write a figure into a view_layout tab's title.
 *
 * The count is rendered server-side once and then goes stale the moment anything
 * is added or removed, so whatever knows the new figure calls this. The tab must
 * have been rendered with a `count` key, even a zero one, or there is no span to
 * write into.
 *
 * @param {string} tabId  the tab's id, e.g. 'objects'
 * @param {number} count
 */
function setTabCount(tabId, count) {
    const el = document.querySelector('.ov-tab-count[data-tab-count="' + tabId + '"]');
    if (el) { el.textContent = Number(count).toLocaleString('en-US'); }
}

/**
 * Read it back, so a caller that only knows it removed one row can say so.
 *
 * @param {string} tabId
 * @return {number|null} null when the tab carries no count
 */
function getTabCount(tabId) {
    const el = document.querySelector('.ov-tab-count[data-tab-count="' + tabId + '"]');
    if (!el) { return null; }
    const n = parseInt(el.textContent.replace(/[^0-9-]/g, ''), 10);
    return isNaN(n) ? null : n;
}

/**
 * Write a label into a view_layout tab's state pill, hiding the pill when the
 * label is empty. The tab must have been rendered with a badge, a `deferred`
 * one at least, or there is no pill to write into.
 *
 * @param {string} tabId
 * @param {string} label
 * @param {string} [title] tooltip
 */
function setTabBadge(tabId, label, title) {
    const el = document.querySelector('.nav-view-badge[data-tab-badge="' + tabId + '"]');
    if (!el) { return; }
    const dot = el.querySelector('.nav-view-badge-dot');
    el.textContent = label;
    if (dot) { el.prepend(dot); }
    el.title = label === '' ? '' : (title || '');
    el.classList.toggle('d-none', label === '');
}

/**
 * Reload whichever event-view index tab is currently shown.
 *
 * Where the tag, galaxy and relationship modals are opened from an attribute
 * row there is no card to refresh: the change shows in the attribute or object
 * index behind the modal. Each tab exposes { loadFn, buildFn } on
 * window.mispView once rendered (view_attributes.ctp / Objects/index.ctp), and
 * neither exists outside the event view - a global index gets nothing to do.
 *
 * @return {boolean} whether a tab was reloaded
 */
function reloadEventViewIndexTab() {
    const view = window.mispView || {};
    const tabs = [
        { sel: '.ajax-tab-content[data-url*="viewObjects"]',    api: view.objects },
        { sel: '.ajax-tab-content[data-url*="viewAttributes"]', api: view.attrs }
    ];
    const reload = function (api) {
        if (api && typeof api.loadFn === 'function'
                && typeof api.buildFn === 'function') {
            api.loadFn(api.buildFn());
            return true;
        }
        return false;
    };
    /* Prefer the tab whose container is currently visible. */
    for (let i = 0; i < tabs.length; i++) {
        const cont = document.querySelector(tabs[i].sel);
        if (cont && cont.offsetParent !== null && reload(tabs[i].api)) {
            return true;
        }
    }
    /* Fallback: any exposed tab API. */
    for (let j = 0; j < tabs.length; j++) {
        if (reload(tabs[j].api)) {
            return true;
        }
    }
    return false;
}

/**
 * Bind the delete confirmations (Modals/confirmation_form + Forms/delete_mode)
 * rendered in `container`: the form posts through fetch() instead of
 * navigating, since the delete endpoints answer JSON, and the index behind the
 * modal is refreshed rather than patched row by row — a row also lives in the
 * card view, and the counts and the Deleted toggle move with it.
 *
 * @param {Element} container
 */
function initDeleteConfirmations(container) {
    (container || document).querySelectorAll('script[data-delete-mode]').forEach(function (payloadEl) {
        const form = payloadEl.closest('form');
        const cfg = readJsonPayload(payloadEl);
        if (!form || !cfg || form._deleteModeBound) { return; }
        form._deleteModeBound = true;

        const box = form.querySelector('[data-delete-permanent]');
        const permanent = function () { return cfg.hard || (box !== null && box.checked); };
        const syncNotes = function () {
            const mode = permanent() ? 'hard' : 'soft';
            form.querySelectorAll('[data-delete-note]').forEach(function (note) {
                note.classList.toggle('d-none', note.dataset.deleteNote !== mode);
            });
        };
        if (box) { box.addEventListener('change', syncNotes); }
        syncNotes();

        form.addEventListener('submit', async function (e) {
            e.preventDefault();
            const submit = form.querySelector('[type="submit"]');
            if (submit) { submit.disabled = true; }

            const ids = (cfg.ids || []).map(String);
            const parts = [];
            if (!cfg.inUrl) {
                parts.push('data[' + cfg.model + '][ids]=' + encodeURIComponent(JSON.stringify(cfg.ids)));
            }
            if (permanent()) { parts.push('data[hard]=1'); }

            let ok = false;
            let data = {};
            try {
                const r = await fetch(form.action, {
                    method: 'POST',
                    headers: {
                        'X-Requested-With': 'XMLHttpRequest',
                        'Accept': 'application/json',
                        'X-CSRF-Token': getCsrfToken(),
                        'Content-Type': 'application/x-www-form-urlencoded',
                    },
                    body: parts.join('&'),
                });
                data = await r.json().catch(function () { return {}; });
                ok = r.ok;
            } catch (_e) {
                data = {};
            }

            // Only what the server says it deleted counts: a refused request
            // carries no ids and must not read as a success. The single-row
            // endpoints answer `saved` alone.
            let deleted = [];
            if (ok && Array.isArray(data.ids)) {
                deleted = data.ids.map(String);
            } else if (ok && data.saved === true && cfg.inUrl) {
                deleted = ids;
            }
            const msg = cfg.messages || {};
            if (deleted.length === 0) {
                showToast(data.errors || data.message || msg.fail, 'danger');
                if (submit) { submit.disabled = false; }
                return;
            }

            // Reloading an index does not recount its tab, so the server said
            // up front which of these rows that count is made of.
            if (cfg.countTab) {
                const counted = (cfg.counted || []).map(String);
                const left = deleted.filter(function (id) { return counted.indexOf(id) !== -1; }).length;
                const n = getTabCount(cfg.countTab);
                if (left > 0 && n !== null) { setTabCount(cfg.countTab, Math.max(0, n - left)); }
            }
            if (cfg.model === 'Object') {
                if (window.objIndexSelection) { window.objIndexSelection.clear(deleted); }
            } else if (typeof selectedItems !== 'undefined') {
                deleted.forEach(function (id) { selectedItems.delete(id); });
                updateMultiSelectToolbar();
            }

            const modal = bootstrap.Modal.getInstance(document.getElementById('mainModal'));
            if (modal) { modal.hide(); }
            showToast(data.success || msg.done, 'success');
            if (data.saved === false && data.errors) { showToast(data.errors, 'warning'); }

            refreshAfterRowChange(cfg, deleted, permanent());
        });
    });
}

/**
 * Bring the page behind a delete or restore confirmation up to date.
 *
 * The record's own page is reloaded, or left for its parent once the record is
 * gone for good. Otherwise the index the rows came from is reloaded in place:
 * an event-view tab through its own API, any other lazy tab through its filter
 * override (which rebuilds the URL from the filters on screen) — only a visible
 * one, since a hidden tab can hold an unrelated row under the same id.
 *
 * @param {Object} cfg        the Forms/delete_mode payload, or { ownPage }
 * @param {string[]} ids      ids of the rows that changed
 * @param {boolean} permanent the records are gone for good
 */
function refreshAfterRowChange(cfg, ids, permanent) {
    if (cfg.ownPage) {
        if (permanent && cfg.parentUrl) {
            window.location.href = cfg.parentUrl;
        } else {
            window.location.reload();
        }
        return;
    }
    if (reloadEventViewIndexTab()) {
        return;
    }
    const holder = Array.from(document.querySelectorAll('.ajax-tab-content')).find(function (c) {
        return c.offsetParent !== null && ids.some(function (id) {
            return c.querySelector('tr[data-primary-id="' + id + '"]') !== null;
        });
    });
    if (holder) {
        const over = holder.__indexFilterOverride;
        if (over && typeof over.buildUrl === 'function' && typeof over.reload === 'function') {
            over.reload(over.buildUrl());
            return;
        }
        if (holder.dataset.url) {
            window.reloadAjaxTabIndex(holder, holder.dataset.url);
            return;
        }
    }
    window.location.reload();
}

/**
 * Announce that page entity attributes may have changed so derived cards can update.
 *
 * Listeners use document.addEventListener('misp:attributes-changed').
 */
function notifyAttributesChanged() {
    document.dispatchEvent(new CustomEvent('misp:attributes-changed'));
}
window.notifyAttributesChanged = notifyAttributesChanged;

// Attribute mutations in the event view all go through #mainModal, so closing it
// is the point where derived cards can re-read the event.
(function () {
    const modalEl = document.getElementById('mainModal');
    if (!modalEl || modalEl._attrChangeBound) {
        return;
    }
    modalEl._attrChangeBound = true;
    modalEl.addEventListener('hidden.bs.modal', function () {
        // A chained open only swaps content and does not mutate data.
        if (modalEl._chaining) {
            modalEl._chaining = false;
            return;
        }
        notifyAttributesChanged();
    });
})();

/*
 * Content carrying [data-modal-static] closes through its own buttons only: a
 * click on the backdrop or Escape bounces the dialog instead. #mainModal keeps
 * one Bootstrap instance for every content, so its config is set from whatever
 * is inside each time that changes, by any of the helpers that fill it.
 */
(function () {
    const modalEl = document.getElementById('mainModal');
    const body = document.getElementById('mainModalBody');
    if (!modalEl || !body || !window.bootstrap || modalEl._dismissalBound) {
        return;
    }
    modalEl._dismissalBound = true;
    function syncDismissal() {
        const modal = bootstrap.Modal.getOrCreateInstance(modalEl);
        const sticky = !!body.querySelector('[data-modal-static]');
        modal._config.backdrop = sticky ? 'static' : true;
        modal._config.keyboard = !sticky;
    }
    new MutationObserver(syncDismissal).observe(body, { childList: true });
    modalEl.addEventListener('show.bs.modal', syncDismissal);
})();

// Once #mainModal is fully closed, remove any leftover backdrops and restore body scrolling.
(function () {
    const modalEl = document.getElementById('mainModal');
    if (!modalEl || modalEl._backdropReaperBound) {
        return;
    }
    modalEl._backdropReaperBound = true;
    modalEl.addEventListener('hidden.bs.modal', function () {
        window.setTimeout(function () {
            // A modal reopened since is still fading its backdrop in, without .show yet.
            const modal = bootstrap.Modal.getInstance(modalEl);
            if (document.querySelector('.modal.show') || (modal && modal._isShown)) {
                return;
            }
            document.querySelectorAll('.modal-backdrop').forEach(function (b) { b.remove(); });
            document.body.classList.remove('modal-open');
            document.body.style.removeProperty('overflow');
            document.body.style.removeProperty('padding-right');
        }, 300);
    });
})();

// Hover enrichment
(function () {
    if (window._omHoverEnrichmentBound) {
        return;
    }
    window._omHoverEnrichmentBound = true;

    const SHOW_DELAY = 400;
    const HIDE_DELAY = 250;
    let showTimer = null;
    let hideTimer = null;
    let currentId = null;
    const cache = {};
    let pop = null;

    function popover() {
        if (!pop) {
            pop = document.createElement('div');
            pop.id = 'omHoverEnrichment';
            pop.className = 'shadow border rounded bg-body';
            pop.style.cssText = 'position:fixed; z-index:1090; width:min(520px,92vw); max-height:70vh; overflow:auto; display:none;';
            pop.addEventListener('mouseenter', function () { window.clearTimeout(hideTimer); });
            pop.addEventListener('mouseleave', hideSoon);
            document.body.appendChild(pop);
        }
        return pop;
    }

    function place(anchor) {
        const p = popover();
        const r = anchor.getBoundingClientRect();
        p.style.visibility = 'hidden';
        p.style.display = 'block';
        const pw = p.offsetWidth;
        const ph = p.offsetHeight;
        const left = Math.max(8, Math.min(r.left, window.innerWidth - pw - 8));
        let top = r.bottom + 6;
        if (top + ph > window.innerHeight - 8) {
            const above = r.top - 6 - ph;
            top = above > 8 ? above : Math.max(8, window.innerHeight - ph - 8);
        }
        p.style.left = left + 'px';
        p.style.top = top + 'px';
        p.style.visibility = 'visible';
    }

    function show(anchor, id) {
        currentId = id;
        const p = popover();
        if (cache[id] !== undefined) {
            p.innerHTML = cache[id];
            p.style.display = 'block';
            place(anchor);
            return;
        }
        p.innerHTML = '<div class="p-3 text-muted small d-flex align-items-center gap-2">'
                    + '<span class="spinner-border spinner-border-sm"></span></div>';
        p.style.display = 'block';
        place(anchor);
        fetch(baseurl + '/attributes/hoverEnrichment/' + encodeURIComponent(id), {
            headers: { 'X-Requested-With': 'XMLHttpRequest' }
        })
            .then(function (r) { return r.text(); })
            .then(function (html) {
                cache[id] = html;
                if (currentId === id) { p.innerHTML = html; place(anchor); }
            })
            .catch(function () {
                if (currentId === id) {
                    p.innerHTML = '<div class="p-3 text-danger small">'
                        + '<i class="fas fa-triangle-exclamation me-1"></i>Enrichment lookup failed.</div>';
                }
            });
    }

    function hideSoon() {
        window.clearTimeout(hideTimer);
        hideTimer = window.setTimeout(function () {
            if (pop) { pop.style.display = 'none'; }
            currentId = null;
        }, HIDE_DELAY);
    }

    function hideNow() {
        window.clearTimeout(showTimer);
        window.clearTimeout(hideTimer);
        if (pop) { pop.style.display = 'none'; }
        currentId = null;
    }

    document.body.addEventListener('mouseover', function (e) {
        const el = e.target.closest && e.target.closest('.om-hover-enrichment[data-hover-trigger="hover"]');
        if (!el) { return; }
        window.clearTimeout(hideTimer);
        const id = el.getAttribute('data-hover-enrichment-id');
        if (id === currentId) { return; }
        window.clearTimeout(showTimer);
        showTimer = window.setTimeout(function () { show(el, id); }, SHOW_DELAY);
    });

    document.body.addEventListener('mouseout', function (e) {
        const el = e.target.closest && e.target.closest('.om-hover-enrichment[data-hover-trigger="hover"]');
        if (!el) { return; }
        window.clearTimeout(showTimer);
        hideSoon();
    });

    document.body.addEventListener('click', function (e) {
        const el = e.target.closest && e.target.closest('.om-hover-enrichment[data-hover-trigger="click"]');
        if (!el) { return; }
        e.preventDefault();
        const id = el.getAttribute('data-hover-enrichment-id');
        if (pop && pop.style.display === 'block' && currentId === id) { hideNow(); return; }
        show(el, id);
    });

    // Dismiss the popover on an outside click / Escape / page scroll.
    document.addEventListener('click', function (e) {
        if (!pop || pop.style.display !== 'block') { return; }
        if (pop.contains(e.target)) { return; }
        if (e.target.closest && e.target.closest('.om-hover-enrichment')) { return; }
        hideNow();
    });
    document.addEventListener('keydown', function (e) { if (e.key === 'Escape') { hideNow(); } });
    window.addEventListener('scroll', function (e) {
        if (pop && pop.style.display === 'block' && !(pop.contains(e.target))) { hideNow(); }
    }, true);
})();

// Close the currently-open #mainModal (if any) and then open `url` in it.
// Used to chain modals without stacking a second Bootstrap backdrop.
function openModalChained(url, size = 'xl') {
    const el = document.getElementById('mainModal');
    const inst = el ? bootstrap.Modal.getInstance(el) : null;
    if (inst && el.classList.contains('show')) {
        el.addEventListener('hidden.bs.modal', function handler() {
            el.removeEventListener('hidden.bs.modal', handler);
            openModal(url, size);
        });
        el._chaining = true;
        inst.hide();
    } else {
        openModal(url, size);
    }
}

// Inject HTML into #mainModalBody and (re-)run its inline scripts in IIFEs.
function renderMainModalContent(html) {
    const container = document.getElementById('mainModalBody');
    container.innerHTML = html;
    container.querySelectorAll('script:not([type="application/json"])').forEach(oldScript => {
        const newScript = document.createElement('script');
        if (oldScript.src) {
            newScript.src = oldScript.src;
        } else {
            newScript.textContent = '(function(){\n' + oldScript.textContent + '\n})();';
        }
        document.body.appendChild(newScript);
        document.body.removeChild(newScript);
    });
    if (typeof initTomSelect === 'function') {
        initTomSelect(container);
    }
    if (typeof initChoiceFields === 'function') {
        initChoiceFields(container);
    }
    if (typeof initJsonFields === 'function') {
        initJsonFields(container);
    }
    if (typeof initDateFields === 'function') {
        initDateFields(container);
    }
    keepTabOnFormReturn(container);
    if (typeof initObjectForm === 'function') {
        initObjectForm(container);
    }
    if (typeof initPgpKeyLookup === 'function') {
        initPgpKeyLookup(container);
    }
    initDeleteConfirmations(container);
}

// POST `body` to `url` and render the HTML response into #mainModal, chaining
// from the currently-open modal (hide → show) so backdrops don't stack.
function openModalPostChained(url, body, size = 'xl') {
    const el = document.getElementById('mainModal');
    const inst = el ? bootstrap.Modal.getInstance(el) : null;
    const chained = !!(inst && el.classList.contains('show'));
    const run = () => {
        setModalSize(size, el.querySelector('.modal-dialog'));
        fetch(url, { method: 'POST', body: body, headers: { 'X-Requested-With': 'XMLHttpRequest' } })
            .then(responseHtml)
            .then(html => {
                renderMainModalContent(html);
                bootstrap.Modal.getOrCreateInstance(el).show();
            }, error => {
                // Hiding kept the submitted form in the modal: show it again for a retry
                if (chained) {
                    bootstrap.Modal.getOrCreateInstance(el).show();
                }
                showNoAnswerToast(error, ' If the form included a file, select it again before retrying.');
            });
    };
    if (chained) {
        el.addEventListener('hidden.bs.modal', function handler() {
            el.removeEventListener('hidden.bs.modal', handler);
            run();
        });
        el._chaining = true;
        inst.hide();
    } else {
        run();
    }
}

// POST the hidden form `formId` (its CSRF tokens included) for a POST-only
// action and show the HTML answer in #mainModal. An answer that redirects means
// the action is done: the page it names is loaded instead, flash included (the
// ajax layout fetch() followed it with does not consume the flash).
function openModalPostForm(formId, size = 'lg') {
    const form = document.getElementById(formId);
    if (!form) {
        return;
    }
    fetch(form.action, {
        method: 'POST',
        credentials: 'same-origin',
        body: new FormData(form),
        headers: { 'X-Requested-With': 'XMLHttpRequest' },
    }).then(response => {
        if (response.redirected) {
            window.location.href = response.url;
            return null;
        }
        return responseHtml(response);
    }).then(html => {
        if (html === null) {
            return;
        }
        const el = document.getElementById('mainModal');
        setModalSize(size, el.querySelector('.modal-dialog'));
        renderMainModalContent(html);
        bootstrap.Modal.getOrCreateInstance(el).show();
    }, error => showNoAnswerToast(error));
}

function multiSelectItems(url, suffixe, size = 'md') {
    if (selectedItems.size === 0) {
        return;
    }
    const ids = Array.from(selectedItems.keys());
    const fullUrl = url + '/' + JSON.stringify(ids) + suffixe;
    openModal(fullUrl, size);
}

// The selected rows that can go to an analyst graph, as IntelGraph.add() takes them
function selectedGraphItems() {
    const items = [];
    selectedItems.forEach(item => {
        if (!item.graphItem) return;
        try {
            items.push(JSON.parse(item.graphItem));
        } catch (e) { /* a row without a usable item is left out */ }
    });
    return items;
}

// A bulk bar's add control (Elements/intel_graph_add): shown while the
// selection holds records it can take, and acting on them.
function syncGraphButton(group, items) {
    if (!group) return;
    group.classList.toggle('d-none', !window.IntelGraphActions || items.length === 0);
    const main = group.querySelector('[data-intel-graph-add]');
    if (main) main.setAttribute('data-intel-graph-add', JSON.stringify(items));
}

function redirectToExportResult() {
    const returnFormat = document.getElementById('EventReturnFormat')?.value;
    let idListStr = document.getElementById('PromptForm')?.dataset.idlist;

    if (!returnFormat) return;

    if (Array.isArray(idListStr)) {
        idListStr = JSON.stringify(idListStr);
    }

    window.location = baseurl + '/events/restSearchExport/' + idListStr + '/' + returnFormat;
}

function toggleAllAttributeCheckboxes(selectAllEl) {
    // Prefer the element passed directly from onclick="…(this)" so that
    // when multiple scaffolds are loaded in sibling tab-panes (e.g.
    // Attributes and Reports both have a select-all checkbox), we always
    // operate on the one the user actually clicked rather than the first
    // matching getElementById result.
    const selectAll = selectAllEl || document.getElementById('select_all');
    if (!selectAll) return;
    const checked = selectAll.checked;
    // Scope to the enclosing tab-pane so checkboxes in sibling tabs are
    // not accidentally included. Fall back to document on standalone pages.
    const scope = selectAll.closest('.tab-pane') || document;
    const checkboxes = scope.querySelectorAll('.item-checkbox');

    checkboxes.forEach(checkbox => {
        checkbox.checked = checked;
        checkbox.dispatchEvent(new Event('change', { bubbles: true }));
    });
}

function clearMultiSelect(button) {
    const scope = (button && button.closest('.tab-pane')) || document;
    scope.querySelectorAll('.item-checkbox:checked').forEach(checkbox => {
        checkbox.checked = false;
        checkbox.dispatchEvent(new Event('change', { bubbles: true }));
    });
    scope.querySelectorAll('.select_all, #select_all').forEach(selectAll => {
        selectAll.checked = false;
    });
}

function isMobile() {
    return window.innerWidth < 1000;
}

function animateIndexView(el) {
    if (!el) return;
    el.classList.remove('idx-view-anim');
    void el.offsetWidth;
    el.classList.add('idx-view-anim');
    el.addEventListener('animationend', function () {
        el.classList.remove('idx-view-anim');
    }, { once: true });
}

/**
 * Switch an index between its table and card views.
 *
 * `scope` exists because an index can be rendered inside an ajax tab, where
 * several #tableView/#cardView pairs share the document and getElementById
 * would always answer with the first one.
 */
function setView(view, save = true, scope = document) {
    const tableView = scope.querySelector('#tableView');
    const cardView  = scope.querySelector('#cardView');
    const viewList  = scope.querySelector('#viewList');
    const viewCard  = scope.querySelector('#viewCard');
    // An index built with `card_view => false` has no card view to switch to
    if (view === 'card' && !cardView) view = 'table';
    // Only a deliberate toggle launches the animation
    if (save) animateIndexView(view === 'card' ? cardView : tableView);
    if (view === 'card') {
        tableView?.classList.add('d-none');
        cardView?.classList.remove('d-none');
        viewList?.classList.remove('active');
        viewCard?.classList.add('active');
    } else {
        cardView?.classList.add('d-none');
        tableView?.classList.remove('d-none');
        viewCard?.classList.remove('active');
        viewList?.classList.add('active');
    }
    viewList?.setAttribute('aria-pressed', String(view !== 'card'));
    viewCard?.setAttribute('aria-pressed', String(view === 'card'));

    if (save) localStorage.setItem('indexViewMode', view);
}

// The bars float over the bottom of the page, stacked when more than one
// shows; while any does, the page gets room for them so the last rows and the
// pager stay reachable.
function syncMultiSelectFloat() {
    const shown = Array.from(document.querySelectorAll('.ms-float'))
        .filter(bar => !bar.classList.contains('d-none') && bar.getClientRects().length > 0);
    let bottom = 16;
    shown.forEach(bar => {
        bar.style.bottom = bottom + 'px';
        bottom += bar.offsetHeight + 8;
    });
    document.body.classList.toggle('ms-float-open', shown.length > 0);
    if (shown.length) {
        document.body.style.setProperty('--ms-float-h', (bottom - 24) + 'px');
    }
}

// "<b>3</b> selected", or the bar's own data-one / data-many wording
function setMultiSelectCount(countEl, n) {
    const template = countEl.dataset[n === 1 ? 'one' : 'many'];
    if (!template) {
        countEl.textContent = n;
        return;
    }
    const parts = template.split('%s');
    const b = document.createElement('b');
    b.textContent = n;
    countEl.replaceChildren(parts[0], b, parts.slice(1).join('%s'));
}

function updateMultiSelectToolbar() {
    // When multiple tabs each contain a mass-action toolbar (e.g. Attributes
    // and Reports), getElementById would return the first one in DOM order
    // regardless of which tab is visible.  Scope the lookup to the active
    // tab-pane so we always update the currently visible toolbar.
    // On standalone index pages (no tab-pane) fall back to document.
    const scope = document.querySelector('.tab-pane.active') || document;
    const toolbar        = scope.querySelector('#multiSelectToolbar');
    const selectedCount  = scope.querySelector('#selectedCount');
    const deleteButton     = scope.querySelector('#multi-delete-button');
    const softDeleteButton = scope.querySelector('#multi-soft-delete-button');
    const editButton     = scope.querySelector('#mass-edit-button');
    const tagButton      = scope.querySelector('#mass-tag-button');
    const localtagButton = scope.querySelector('#mass-local-tag-button');
    const clusterButton  = scope.querySelector('#mass-cluster-button');
    const localclusterButton = scope.querySelector('#mass-local-cluster-button');
    const objectButton   = scope.querySelector('#mass-object-button');
    const relationshipButton = scope.querySelector('#mass-relationship-button');
    const sightingButton = scope.querySelector('#mass-sighting-button');
    const fetchButton    = scope.querySelector('#mass-fetch-button');
    const enableButton   = scope.querySelector('#mass-enable-button');
    const disableButton  = scope.querySelector('#mass-disable-button');
    const cacheEnableButton  = scope.querySelector('#mass-cache-enable-button');
    const cacheDisableButton = scope.querySelector('#mass-cache-disable-button');
    const requireButton   = scope.querySelector('#mass-require-button');
    const optionalButton  = scope.querySelector('#mass-optional-button');
    const highlightButton   = scope.querySelector('#mass-highlight-button');
    const removehighlightButton  = scope.querySelector('#mass-removehighlight-button');
    const graphButton    = scope.querySelector('#mass-graph-button');

    const count          = selectedItems.size;

    if (count === 0) {
        toolbar?.classList.add('d-none');
        syncMultiSelectFloat();
        return;
    }

    toolbar?.classList.remove('d-none');
    if (selectedCount) setMultiSelectCount(selectedCount, count);
    syncMultiSelectFloat();

    let canDeleteAll = true;
    let allEnabled = true;
    let allDisabled = true;
    let anyCached = false;
    let anyUncached = false;
    let allRequired = true;
    let allOptional = true;
    let allHighlighted = true;
    let allRemovehighlighted = true;

    selectedItems.forEach(item => {
        if (!item.canDelete) canDeleteAll = false;
        if (item.enable === '1') allDisabled = false;
        if (item.enable === '0') allEnabled = false;
        if (item.cache === '1') anyCached = true;
        if (item.cache === '0') anyUncached = true;
        if (item.require === '1') allOptional = false;
        if (item.require === '0') allRequired = false;
        if (item.highlight === '1') allRemovehighlighted = false;
        if (item.highlight === '0') allHighlighted = false;
    });

    const isHidden = !canDeleteAll;

    deleteButton?.classList.toggle('d-none', isHidden);
    softDeleteButton?.classList.toggle('d-none', isHidden);
    editButton?.classList.toggle('d-none', isHidden);
    tagButton?.classList.toggle('d-none', isHidden);
    localtagButton?.classList.toggle('d-none', isHidden);
    clusterButton?.classList.toggle('d-none', isHidden);
    localclusterButton?.classList.toggle('d-none', isHidden);
    objectButton?.classList.toggle('d-none', isHidden);
    relationshipButton?.classList.toggle('d-none', isHidden);
    sightingButton?.classList.remove('d-none');
    syncGraphButton(graphButton, selectedGraphItems());

    fetchButton?.classList.toggle('d-none', !allEnabled);

    if (enableButton && disableButton) {
        if (allDisabled) {
            enableButton.classList.remove('d-none');
            disableButton.classList.add('d-none');
        } else if (allEnabled) {
            enableButton.classList.add('d-none');
            disableButton.classList.remove('d-none');
        } else {
            enableButton.classList.remove('d-none');
            disableButton.classList.remove('d-none');
        }
    }

    cacheEnableButton?.classList.toggle('d-none', !anyUncached);
    cacheDisableButton?.classList.toggle('d-none', !anyCached);

    if (requireButton && optionalButton) {
        if (allOptional) {
            requireButton.classList.remove('d-none');
            optionalButton.classList.add('d-none');
        } else if (allRequired) {
            requireButton.classList.add('d-none');
            optionalButton.classList.remove('d-none');
        } else {
            requireButton.classList.remove('d-none');
            optionalButton.classList.remove('d-none');
        }
    }

    if (highlightButton && removehighlightButton) {
        if (allRemovehighlighted) {
            highlightButton.classList.remove('d-none');
            removehighlightButton.classList.add('d-none');
        } else if (allHighlighted) {
            highlightButton.classList.add('d-none');
            removehighlightButton.classList.remove('d-none');
        } else {
            highlightButton.classList.remove('d-none');
            removehighlightButton.classList.remove('d-none');
        }
    }
}

function buildFilterUrl() {
    const base = baseIndexUrl.replace(/\/search.*/, '');
    let filters = {};

    const searchMatch = window.location.pathname.match(/\/search(.+)/);
    if (searchMatch) {
        const parts = searchMatch[1].split('/search');
        parts.forEach(part => {
            const [key, value] = part.split(':');
            if (key && value) filters[key] = decodeURIComponent(value);
        });
    }

    const filterField = document.getElementById('filterField');
    const quickValue = filterField ? filterField.value.trim() : '';

    if (filterBarConfig.mode === 'legacy' || filterBarConfig.mode === 'event') {
        delete filters[filterBarConfig.searchField];
        if (filterBarConfig.idField) delete filters[filterBarConfig.idField];

        if (quickValue !== '') {
            const uuidRegex = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
            const numberRegex = /^[0-9]+$/;

            if (filterBarConfig.idField && (uuidRegex.test(quickValue) || numberRegex.test(quickValue))) {
                filters[filterBarConfig.idField] = encodeURIComponent(quickValue);
            } else {
                filters[filterBarConfig.searchField] = encodeURIComponent(quickValue);
            }
        }
    } else {
        delete filters['quickFilter'];
        if (quickValue !== '') {
            filters['quickFilter'] = encodeURIComponent(quickValue);
        }
    }

    document.querySelectorAll('.topbar-filter').forEach(el => {
        const name  = el.getAttribute('name');
        const value = el.value;
        if (!name) return;
        if (value !== '') filters[name] = encodeURIComponent(value);
        else delete filters[name];
    });

    let newUrl = base;
    if (filterBarConfig.mode === 'event') {
        Object.keys(filters).forEach(key => {
            newUrl += '/search' + key + ':' + filters[key];
        });
    } else {
        Object.keys(filters).forEach(key => {
            newUrl += '/' + key + ':' + filters[key];
        });
    }

    return newUrl;
}

// Safe global fallback — filter_bar.ctp re-declares this per scaffold,
// but mispOvermind.js references it unconditionally in its change listener.
if (typeof selectedItems === 'undefined') {
    var selectedItems = new Map();
}

document.addEventListener('DOMContentLoaded', () => {
    document.getElementById('viewList')?.addEventListener('click', () => setView('table'));
    document.getElementById('viewCard')?.addEventListener('click', () => setView('card'));

    const savedView = localStorage.getItem('indexViewMode');
    setView(isMobile() ? 'card' : (savedView || 'table'), false);

    document.getElementById('quickFilterButton')?.addEventListener('click', () => {
        window.location.href = buildFilterUrl();
    });

    document.getElementById('quickFilterField')?.addEventListener('keypress', function(e) {
        if (e.key === 'Enter') window.location.href = buildFilterUrl();
    });

    // [data-manual] filters (free-text value_match inputs) are applied by their
    // own button/Enter handler in filter_bar.ctp, never on change.
    document.querySelectorAll('.topbar-filter:not([data-manual])').forEach(el => {
        el.addEventListener('change', () => {
            window.location.href = buildFilterUrl();
        });
    });

    document.addEventListener('change', function(e) {
        if (!e.target.classList.contains('item-checkbox')) return;

        const checkbox = e.target;
        const id       = checkbox.dataset.itemId;
        const canDelete = checkbox.dataset.canDelete == "1";
        const publish    = checkbox.dataset.publish;
        const enable    = checkbox.dataset.enable;
        const cache     = checkbox.dataset.cache;
        const require    = checkbox.dataset.require;
        const highlight    = checkbox.dataset.highlight;
        const graphItem    = checkbox.dataset.graphItem;

        if (checkbox.checked) {
            selectedItems.set(id, { id, canDelete, publish, enable, cache, require, highlight, graphItem });
        } else {
            selectedItems.delete(id);
        }

        // The scaffold draws every row twice (table and card view): keep the
        // twin box in step, or a selection looks lost after a view switch.
        if (id) {
            const scope = checkbox.closest('.index-results') || document;
            scope.querySelectorAll('.item-checkbox').forEach(twin => {
                if (twin !== checkbox && twin.dataset.itemId === id) {
                    twin.checked = checkbox.checked;
                }
            });
        }

        updateMultiSelectToolbar();
    });
});

/*******************************
 * Tags
 *******************************/
function toggleTags(badge) {
    const container = badge.closest('.tag-container');
    const hiddenTags = container.querySelectorAll('.extra-tag');

    if (!hiddenTags.length) return;

    const isHidden = hiddenTags[0].classList.contains('d-none');
    hiddenTags.forEach(g => g.classList.toggle('d-none'));

    badge.textContent = isHidden ? '−' : '+' + (badge.dataset.hidden || hiddenTags.length);
}

/**
 * Favourite toggle on a tag badge's star.
 *
 */
document.addEventListener('DOMContentLoaded', function () {
    document.body.addEventListener('click', async function (e) {
        const starIcon = e.target.closest('.tag-star');
        if (!starIcon) { return; }

        e.preventDefault();
        e.stopPropagation();

        // A second click while the first is in flight would post a stale form
        // and race the two responses onto the same icon.
        if (starIcon.dataset.busy === '1') { return; }
        starIcon.dataset.busy = '1';

        const root = (typeof baseurl !== 'undefined' ? baseurl : '');
        const tagId = starIcon.getAttribute('data-id');
        const label = tagLabel(starIcon);
        const wasFavourite = starIcon.classList.contains('fas');
        setStar(starIcon, !wasFavourite);

        try {
            const formResponse = await fetch(root + '/favourite_tags/getToggleField', {
                credentials: 'same-origin',
                headers: {'X-Requested-With': 'XMLHttpRequest'}
            });
            if (!formResponse.ok) { throw new Error('HTTP ' + formResponse.status); }

            const form = new DOMParser()
                .parseFromString(await formResponse.text(), 'text/html')
                .querySelector('form');
            if (!form) { throw new Error('no toggle form in the response'); }

            const formData = new FormData(form);
            formData.set('data[FavouriteTag][data]', tagId);

            const response = await fetch(form.getAttribute('action') || root + '/favourite_tags/toggle', {
                method: 'POST',
                credentials: 'same-origin',
                headers: {
                    'X-Requested-With': 'XMLHttpRequest',
                    'Accept': 'application/json'
                },
                body: new URLSearchParams(formData)
            });

            const result = await response.json().catch(function () { return {}; });
            if (!result.saved) {
                throw new Error(result.fails || result.message || 'HTTP ' + response.status);
            }
            showToast(wasFavourite
                ? label + ' removed from your favourites.'
                : label + ' added to your favourites.', 'success');
        } catch (error) {
            setStar(starIcon, wasFavourite);
            showToast(wasFavourite
                ? 'Could not remove ' + label + ' from your favourites.'
                : 'Could not add ' + label + ' to your favourites.', 'danger');
            console.error('Favourite tag toggle failed:', error);
        } finally {
            delete starIcon.dataset.busy;
        }
    });

    function tagLabel(starIcon) {
        const name = (starIcon.dataset.name || '').trim();
        return name === '' ? 'Tag' : escapeHtml(name);
    }

    function setStar(element, isFavourite) {
        element.classList.toggle('fas', isFavourite);
        element.classList.toggle('far', !isFavourite);
    }
});


/*******************************
 * Servers
 *******************************/


function testSyncRule(id, method) {
    function esc(input) {
        return String(input === null || input === undefined ? '' : input)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#039;');
    }

    var resultContainer = document.getElementById("sync_rule_" + method + "_test_" + id);
    if (!resultContainer) return;

    resultContainer.innerHTML = '<span class="text-muted">' +
        '<i class="fas fa-spinner fa-spin me-1"></i>Running test...' +
        '</span>';

    fetch(baseurl + '/servers/testSyncRules/' + id + '/' + method)
        .then(response => response.json().catch(() => null))
        .then(function(response) {
            resultContainer.innerHTML = '';

            if (typeof response !== 'object' || response === null) {
                resultContainer.innerHTML =
                    '<span class="text-danger fw-semibold">Internal error</span>';
            } else if ("error" in response) {
                resultContainer.innerHTML =
                    '<span class="text-danger fw-semibold">Error: #' +
                    esc(response.error) + '</span>';
            } else {
                var resultTextFiltered = response.without_rules - response.with_rules;
                if (resultTextFiltered !== 0) {
                    resultTextFiltered += ' (' + (((response.without_rules - response.with_rules) / response.without_rules) * 100).toFixed(1) + '%)';
                }

                var resultTextSync = response.with_rules;
                if (resultTextSync !== 0) {
                    resultTextSync += ' (' + ((response.with_rules / response.without_rules) * 100).toFixed(1) + '%)';
                }

                resultContainer.innerHTML =
                    '<div class="border rounded p-2 bg-light">' +
                    '<div class="d-flex justify-content-between gap-2">' +
                    '<span class="text-muted">Dropped Events :</span>' +
                    '<span class="fw-semibold text-danger text-end">' +
                    esc(resultTextFiltered) + '</span></div>' +
                    '<div class="d-flex justify-content-between gap-2">' +
                    '<span class="text-muted">Events to be Synced :</span>' +
                    '<span class="fw-semibold text-success text-end">' +
                    esc(resultTextSync) + '</span></div>' +
                    '</div>';
            }
        })
        .catch(function() {
            resultContainer.innerHTML =
                '<span class="text-danger fw-semibold">Internal error</span>';
        });
}


/*
 * The two remote probes below are shared by the servers table view and the
 * servers card view. The table renders `connection_test_<id>` /
 * `sync_user_test_<id>` containers, the card view draws its own panels, and
 * both views live in the DOM at once — so a caller can hand over its own
 * container rather than fight over duplicate ids.
 */
function resolveServerTestContainer(target, fallbackId) {
    if (target && target.nodeType === 1) return target;
    if (typeof target === 'string' && target) return document.getElementById(target);
    return document.getElementById(fallbackId);
}

// Both probes announce their outcome so a view can dress itself around the
// result (the card view flips its header badge and tint on this).
function announceServerTest(name, detail) {
    document.dispatchEvent(new CustomEvent(name, { detail: detail }));
}

function testConnection(id, target) {
    function esc(input) {
        return String(input === null || input === undefined ? '' : input)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#039;');
    }

    var container = resolveServerTestContainer(target, "connection_test_" + id);
    if (!container) return Promise.resolve();
    var resultContainer = container.querySelector('.server-action-result') || container;

    resultContainer.innerHTML = '<span class="text-muted">' +
        '<i class="fas fa-spinner fa-spin me-1"></i>Running test...' +
        '</span>';
    announceServerTest('misp:server-connection', { id: id, state: 'running' });

    return fetch(baseurl + '/servers/testConnection/' + id)
        .then(response => response.json())
        .then(function(result) {

            function line(name, value, valid) {
                var badgeClass = 'text-secondary';
                if (valid === true || valid === 'green') {
                    badgeClass = 'text-end text-success';
                } else if (valid === false || valid === 'red') {
                    badgeClass = 'text-end text-danger';
                } else if (valid === 'orange') {
                    badgeClass = 'text-end text-warning';
                }

                var valueText = esc(value || '-');
                return '<div class="d-flex justify-content-between gap-2">' +
                    '<span class="text-muted">' + name + '</span>' +
                    '<span class="fw-semibold ' + badgeClass + '">' +
                    valueText + '</span></div>';
            }

            var html = '';

            if (result.client_certificate) {
                var cert = result.client_certificate;
                html += '<div class="fw-semibold mb-1">Client certificate</div>';
                html += '<div class="border rounded p-2 mb-2 bg-light">';

                if (cert.error) {
                    html += '<div class="text-danger fw-semibold">Error: ' +
                        esc(cert.error) + '</div>';
                } else {
                    html += line("Subject", cert.subject);
                    html += line("Issuer", cert.issuer);
                    html += line("Serial number", cert.serial_number);
                    html += line("Valid from", cert.valid_from, cert.valid_from_ok);
                    html += line("Valid to", cert.valid_to, cert.valid_to_ok);
                    html += line(
                        "Public key",
                        cert.public_key_type + ' (' + cert.public_key_size + ' bits)',
                        cert.public_key_size_ok
                    );
                }
                html += '</div>';
            }

            switch (result.status) {
                case 1:
                    var status_message = "OK";
                    var compatibility = "Compatible";
                    var compatibility_colour = "green";
                    var colours = {local: 'green', remote: 'green', status: 'green'};
                    var issue_colour = "red";

                    if (result.mismatch == "hotfix" || result.mismatch == "major_compatible") issue_colour = "orange";

                    if (result.newer == "local") {
                        colours.remote = issue_colour;

                        if (result.mismatch == "minor") {
                            compatibility = "Pull only";
                            compatibility_colour = "orange";
                        } else if (result.mismatch == "major") {
                            compatibility = "Incompatible";
                            compatibility_colour = "red";
                        } else if (result.mismatch == "minor_compatible" || result.mismatch == "major_compatible") {
                            compatibility_colour = "green";
                        }
                    } else if (result.newer == "remote") {
                        colours.local = issue_colour;

                        if (result.mismatch != "hotfix" && result.mismatch != "major_compatible") {
                            compatibility = "Incompatible";
                            compatibility_colour = "red";
                        }
                    } else if (result.mismatch == "proposal") {
                        compatibility_colour = "orange";
                        compatibility = "Proposal pull disabled (remote version < v2.4.111)";
                    }

                    if (result.mismatch !== false && result.mismatch != "proposal") {
                        if (result.newer == "remote") {
                            if (result.mismatch == "major_compatible") {
                                status_message = "Local instance on 2.5, moving to 3.0 is recommended.";
                            } else {
                                status_message = "Local instance outdated, update!";
                            }
                        } else if (result.newer == "local") {
                            if (result.mismatch == "minor_compatible") {
                                status_message = "Remote on 2.4, moving to 2.5 is recommended.";
                            } else if (result.mismatch == "major_compatible") {
                                status_message = "Remote on 2.5, moving to 3.0 is recommended.";
                            } else {
                                status_message = "Remote outdated, notify admin!";
                            }
                        }
                        colours.status = issue_colour;
                    }

                    var post_result = '';
                    if (result.post !== false) {
                        var post_colour = "red";

                        if (result.post == 1) {
                            post_colour = "green";
                            post_result = "Received sent package";
                        } else if (result.post == 8) {
                            post_result = "Could not POST message";
                        } else if (result.post == 9) {
                            post_result = "Invalid body";
                        } else if (result.post == 10) {
                            post_result = "Invalid headers";
                        } else {
                            post_colour = "orange";
                            post_result = "Remote too old for this test";
                        }
                    }

                    html += '<div class="border rounded p-2 bg-light">';
                    html += line('Local version', result.local_version, colours.local);
                    html += line('Remote version', result.version, colours.remote);
                    html += line('Status', status_message, colours.status);
                    html += line('Compatibility', compatibility, compatibility_colour);
                    html += line('POST test', post_result, post_colour);
                    html += '</div>';
                    break;

                case 2:
                    html += '<div class="text-danger fw-semibold">Server unreachable</div>';
                    break;
                case 3:
                    html += '<div class="text-danger fw-semibold">Unexpected error</div>';
                    break;
                case 4:
                    html += '<div class="text-danger fw-semibold">Authentication failed</div>';
                    break;
                case 5:
                    html += '<div class="text-danger fw-semibold">Password change required</div>';
                    break;
                case 6:
                    html += '<div class="text-danger fw-semibold">Terms not accepted</div>';
                    break;
                case 7:
                    html += '<div class="text-warning fw-semibold">Remote user not a sync user</div>';
                    break;
                case 8:
                    html += '<div class="text-warning fw-semibold">Remote user not a sync user (sightings only)</div>';
                    break;
            }

            resultContainer.innerHTML = html;
            announceServerTest('misp:server-connection', {
                id: id,
                state: result.status === 1 ? 'ok' : 'down',
                status: result.status
            });
        })
        .catch(function() {
            resultContainer.innerHTML = '<span class="text-danger fw-semibold">Internal error</span>';
            announceServerTest('misp:server-connection', { id: id, state: 'down' });
        });
}


function getRemoteSyncUser(id, target) {
    function esc(input) {
        return String(input === null || input === undefined ? '' : input)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#039;');
    }

    var container = resolveServerTestContainer(target, "sync_user_test_" + id);
    if (!container) return Promise.resolve();
    var resultContainer = container.querySelector('.server-action-result') || container;
    announceServerTest('misp:server-sync-user', { id: id, state: 'running' });

    return fetch(baseurl + '/servers/getRemoteUser/' + id)
        .then(function(response) {
            resultContainer.innerHTML = '<span class="text-muted">' +
                '<i class="fas fa-spinner fa-spin me-1"></i>Running test...' +
                '</span>';
            return response.json().catch(() => null);
        })
        .then(function(response) {
            resultContainer.innerHTML = '';

            if (typeof response !== 'object' || response === null) {
                resultContainer.innerHTML =
                    '<span class="text-danger fw-semibold">Internal error</span>';
                announceServerTest('misp:server-sync-user', { id: id, state: 'down' });
            } else if ("error" in response) {
                resultContainer.innerHTML =
                    '<div class="text-danger fw-semibold">Error: #' +
                    esc(response.error) + '</div>';
                announceServerTest('misp:server-sync-user', { id: id, state: 'down' });
            } else {
                announceServerTest('misp:server-sync-user', { id: id, state: 'ok' });
                var wrapper = document.createElement('div');
                wrapper.className = 'border rounded p-2 bg-light';
                Object.keys(response).forEach(function(key) {
                    var value = response[key];
                    var row = document.createElement('div');
                    row.className = 'd-flex justify-content-between gap-2';
                    row.innerHTML = '<span class="text-muted">' + esc(key) + '</span>' +
                        '<span class="fw-semibold">' + esc(value) + '</span>';
                    wrapper.appendChild(row);
                });
                resultContainer.appendChild(wrapper);
            }
        })
        .catch(function() {
            resultContainer.innerHTML =
                '<span class="text-danger fw-semibold">Internal error</span>';
            announceServerTest('misp:server-sync-user', { id: id, state: 'down' });
        });
}

/*******************************
 * Other
 *******************************/
async function getPopup(id, context, target, admin, popupType) {
    const grayOut = document.querySelector("#gray_out");
    const loadingIcons = document.querySelectorAll(".loading");
    if (!popupType) popupType = '#popover_form';
    const popupElement = document.querySelector(popupType);

    if (grayOut) {
        grayOut.style.display = "block";
        grayOut.style.opacity = "1";
    }

    let url = baseurl;
    if (admin) url += "/admin";
    if (context) url += "/" + context;
    if (target) url += "/" + target;
    if (id) url += "/" + id;

    loadingIcons.forEach(el => el.style.display = "block");

    try {
        const response = await fetch(url, {
            method: 'GET',
            cache: 'no-cache'
        });

        if (!response.ok) throw response;

        const data = await response.text();
        loadingIcons.forEach(el => el.style.display = "none");
        if (popupElement) {
            popupElement.innerHTML = data;
            openPopup(popupType, false);
        }
    } catch (error) {
        loadingIcons.forEach(el => el.style.display = "none");
        if (grayOut) grayOut.style.display = "none";
        if (typeof xhrFailCallback === "function") {
            xhrFailCallback(error);
        }
    }
}

function publishPopup(id, type, scope) {
    scope = scope === undefined ? 'events' : scope;
    let action = "alert";

    if (type === "publish") action = "publish";
    else if (type === "unpublish") action = "unpublish";
    else if (type === "sighting") action = "publishSightings";

    fetch(`${baseurl}/${scope}/${action}/${id}`)
        .then(response => {
            if (!response.ok) throw response;
            return response.json();
        })
        .then(data => openConfirmation(data))
        .catch(error => {
            if (typeof xhrFailCallback === 'function') xhrFailCallback(error);
        });
}

function openConfirmation(data) {
    const box = document.getElementById("confirmation_box");
    if (box) {
        box.innerHTML = data;
        openPopup(box);
    }
}

function openPopup(id, adjust_layout = true, callback) {
    const el = (typeof id === 'string') ? document.querySelector(id) : id;
    const grayOut = document.getElementById("gray_out");

    if (!el) return;

    if (adjust_layout) {
        el.style.top = '';
        el.style.height = '';
        el.classList.remove('vertical-scroll');

        const windowHeight = window.innerHeight;
        const popupHeight = el.offsetHeight;

        if (windowHeight < popupHeight) {
            el.style.top = "50px";
            el.style.height = (windowHeight - 50) + "px";
            el.classList.add('vertical-scroll');
        } else {
            let topOffset;
            if (windowHeight > (300 + popupHeight)) {
                topOffset = ((windowHeight - popupHeight) / 2) - 125;
            } else {
                topOffset = (windowHeight - popupHeight) / 2;
            }
            el.style.top = topOffset + "px";
        }
    }

    if (grayOut) {
        grayOut.style.display = 'block';
        grayOut.animate([{ opacity: 0 }, { opacity: 1 }], { duration: 400 });
    }

    el.style.display = 'block';
    const animation = el.animate([{ opacity: 0 }, { opacity: 1 }], { duration: 400 });

    animation.onfinish = () => {
        if (typeof callback === 'function') {
            callback();
        }
    };
}

function cancelPrompt(isolated) {
    const grayOut = document.getElementById('gray_out');
    if (grayOut && isolated === undefined) {
        const fade = grayOut.animate([{ opacity: 1 }, { opacity: 0 }], { duration: 300, fill: 'forwards' });
        fade.onfinish = () => { grayOut.style.display = 'none'; };
    }
    ['popover_form', 'confirmation_box'].forEach(id => {
        const el = document.getElementById(id);
        if (!el) return;
        const fade = el.animate([{ opacity: 1 }, { opacity: 0 }], { duration: 300, fill: 'forwards' });
        fade.onfinish = () => {
            el.style.display = 'none';
            if (id === 'confirmation_box') el.innerHTML = '';
        };
    });
}

// No-arg wrapper so the index-page top-bar action and the side menu
// can both trigger the same popover without inlining getPopup args.
function openEventTemplateLibraryUpdatePopup() {
    getPopup('', 'event_templates', 'update');
}

async function submitEventTemplatesLibraryUpdate() {
    const loadingIcons = document.querySelectorAll('.ov-loading-overlay');
    loadingIcons.forEach(el => el.style.display = 'block');
    try {
        const response = await fetch(`${baseurl}/event_templates/update`, {
            method: 'POST',
            headers: {'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest', 'X-CSRF-Token': (window.csrfToken || '')},
            cache: 'no-cache',
        });
        if (!response.ok) throw response;
        const summary = await response.json();
        cancelPrompt();
        const counts = {
            installed: (summary.installed || []).length,
            updated: (summary.updated || []).length,
            skipped_current: (summary.skipped_current || []).length,
            skipped_forked: (summary.skipped_forked || []).length,
            failed: (summary.failed || []).length,
        };
        const msg = `Library update — installed ${counts.installed}, updated ${counts.updated}, `
            + `skipped ${counts.skipped_current + counts.skipped_forked}, failed ${counts.failed}.`;
        if (typeof showMessage === 'function') {
            showMessage(counts.failed > 0 ? 'fail' : 'success', msg);
        }
        setTimeout(() => window.location.reload(), 800);
    } catch (error) {
        loadingIcons.forEach(el => el.style.display = 'none');
        if (typeof xhrFailCallback === 'function') xhrFailCallback(error);
    } finally {
        loadingIcons.forEach(el => el.style.display = 'none');
    }
}

/**
 * Turn every `.tom-select` in `container` into a TomSelect. Safe to call more
 * than once on the same scope — which happens routinely (a modal body, an
 * ajax fragment, and initChoiceCards' sharing-group reveal all call it).
 *
 * The selector is qualified by tag on purpose: TomSelect copies the source
 * element's class list onto the `.ts-wrapper` div it builds, so a bare
 * `.tom-select` query matches twice per control after the first pass — and the
 * wrapper carries no `.tomselect` back-reference, so it slips past the guard
 * below and `new TomSelect(div)` throws on `e.value.trim()`.
 */
function initTomSelect(container) {
    container.querySelectorAll('select.tom-select').forEach(el => {
        if (el.tomselect) return;

        const config = {
            create: false,
            persist: false,
            placeholder: el.dataset.placeholder || 'Select options...'
        };

        if (el.hasAttribute('multiple')) {
            config.plugins = ['remove_button'];
        }

        new TomSelect(el, config);
    });
}

/**
 * A TomSelect whose dropdown is a picker list (`.om-pick`, mainOvermind.css
 * PICKER LISTS), as the inline category / type picker draws it: a head with
 * the field's name and how many options it offers, the filter box in the
 * panel, one line per option (a check on the picked one, its name, its
 * description) and a note under the list.
 *
 * config:
 *   label     string    the field's name, in the head
 *   noun      string    what the options are, plural ('types')
 *   mono      bool      names in the monospace font
 *   describe  function  value → its description, '' for none
 *   note      function  () → the note under the list, '' for none
 *   settings  object    more TomSelect settings; its `render` is merged
 */
function pickerTomSelect(el, config) {
    var describe = config.describe || function () { return ''; };
    var settings = Object.assign({}, config.settings || {});
    settings.render = Object.assign({
        option: function (data, escape) {
            var desc = data.desc !== undefined ? data.desc : describe(data.value);
            return '<div class="om-pick-opt"' + (desc ? ' title="' + escape(desc) + '"' : '') + '>'
                + '<i class="fas fa-check om-pick-check" aria-hidden="true"></i>'
                + '<span class="om-pick-name">' + escape(data.text) + '</span>'
                + (desc ? '<span class="om-pick-desc">' + escape(desc) + '</span>' : '')
                + '</div>';
        },
        no_results: function () {
            return '<div class="no-results om-pick-none">No ' + escapeHtml(config.noun) + ' match.</div>';
        }
    }, settings.render || {});
    settings.create = false;
    settings.maxOptions = null;
    settings.plugins = (settings.plugins || []).concat(['dropdown_input']);
    settings.searchField = ['text', 'desc'];
    settings.dropdownClass = 'ts-dropdown om-pick' + (config.mono ? ' is-mono' : '');
    var onOpen = settings.onDropdownOpen;
    settings.onDropdownOpen = function () {
        refresh(this);
        if (onOpen) { onOpen.apply(this, arguments); }
    };
    var ts = new TomSelect(el, settings);

    var head = document.createElement('div');
    head.className = 'om-pick-head';
    head.innerHTML = '<span class="om-pick-label"></span><span class="om-pick-count"></span>';
    head.firstChild.textContent = config.label;
    ts.dropdown.insertBefore(head, ts.dropdown.firstChild);
    // The plugin's input, in the look of the inline picker's filter box.
    var wrap = ts.dropdown.querySelector('.dropdown-input-wrap');
    if (wrap) {
        wrap.classList.add('om-pick-search');
        wrap.insertAdjacentHTML('afterbegin', '<i class="fas fa-search" aria-hidden="true"></i>');
        ts.control_input.classList.remove('dropdown-input');
        ts.control_input.classList.add('form-control', 'form-control-sm');
        ts.control_input.placeholder = 'Filter ' + config.noun + '…';
    }
    var foot = document.createElement('div');
    foot.className = 'om-pick-foot';
    foot.hidden = true;
    foot.innerHTML = '<i class="fas fa-circle-info" aria-hidden="true"></i><span></span>';
    ts.dropdown.appendChild(foot);

    // Descriptions are searched too: options added later get theirs here.
    function refresh(self) {
        var values = Object.keys(self.options).filter(function (value) {
            return value !== '';
        });
        values.forEach(function (value) {
            if (self.options[value].desc === undefined) {
                self.options[value].desc = describe(value);
            }
        });
        head.lastChild.textContent = values.length + ' ' + config.noun;
        var note = config.note ? config.note() : '';
        foot.hidden = !note;
        foot.lastChild.textContent = note || '';
    }
    return ts;
}

function initCollectionForm(container) {
    const distributionSelect = container.querySelector('#distribution-select');
    const sgContainer = container.querySelector('#sg-container');

    if (!distributionSelect || !sgContainer) return;

    function toggleSharingGroup() {
        if (parseInt(distributionSelect.value) === 4) {
            sgContainer.classList.remove('d-none');
        } else {
            sgContainer.classList.add('d-none');
        }
    }

    toggleSharingGroup();
    distributionSelect.addEventListener('change', toggleSharingGroup);
}

function toggleSecret(fieldId, btn) {
    const input = document.getElementById(fieldId);
    const icon = btn.querySelector('i');

    if (input.type === 'password') {
        input.type = 'text';
        icon.classList.replace('fa-eye', 'fa-eye-slash');
        btn.classList.add('text-accent');
    } else {
        input.type = 'password';
        icon.classList.replace('fa-eye-slash', 'fa-eye');
        btn.classList.remove('text-accent');
    }
}

/*******************************
 * PGP key lookup on the CIRCL key server, for the user forms.
 *
 * The form only describes where the pieces are:
 *   [data-pgp-lookup]   the button
 *   [data-pgp-email]    the email input the search runs on
 *   [data-pgp-target]   the textarea the chosen key lands in
 *   [data-pgp-results]  the panel the result list is dropped into
 *
 * `users/searchGpgKey` answers with Users/ajax/fetchpgpkey (the
 * fragment), so the rows arrive ready to display and are only read back for
 * their `data-pgp-fingerprint`; `users/fetchGpgKey` then answers with the
 * armoured key itself. Both are gated server-side on
 * GnuPG.key_fetching_disabled, and a 403 is reported as such rather than
 * swallowed.
 *******************************/
function initPgpKeyLookup(container) {
    const root = container || document;
    const button = root.querySelector('[data-pgp-lookup]');
    if (!button || button.dataset.pgpBound) return;
    button.dataset.pgpBound = '1';

    const email = root.querySelector('[data-pgp-email]');
    const target = root.querySelector('[data-pgp-target]');
    const panel = root.querySelector('[data-pgp-results]');
    if (!email || !target || !panel) return;

    const label = button.innerHTML;
    const base = (typeof baseurl === 'string') ? baseurl : '';

    function busy(on) {
        button.disabled = on || email.value.trim() === '';
        button.innerHTML = on
            ? '<span class="spinner-border spinner-border-sm me-1" aria-hidden="true"></span>' + button.dataset.pgpBusyLabel
            : label;
    }

    function notice(variant, icon, message) {
        panel.innerHTML = '<div class="alert alert-' + variant + ' d-flex align-items-start gap-2 mb-0 py-2"'
            + ' style="font-size:.8rem;"><i class="fas ' + icon + ' mt-1"></i><div>' + escapeHtml(message) + '</div></div>';
        panel.classList.remove('d-none');
    }

    function clear() {
        panel.innerHTML = '';
        panel.classList.add('d-none');
    }

    /* Show four keys and make the rest scroll to avoid pushing buttons off-screen. */
    function capList() {
        const list = panel.querySelector('[data-pgp-list]');
        if (!list) return;
        const rows = list.querySelectorAll('[data-pgp-fingerprint]');
        if (rows.length <= 4) return;
        const height = rows[4].getBoundingClientRect().top - list.getBoundingClientRect().top;
        if (height > 0) {
            list.style.maxHeight = Math.round(height) + 'px';
            list.style.overflowY = 'auto';
        }
    }

    // The button is only ever as usable as the email field it searches on.
    email.addEventListener('input', function () { busy(false); });
    busy(false);

    button.addEventListener('click', function () {
        const address = email.value.trim();
        if (address === '') return;
        clear();
        busy(true);
        fetch(base + '/users/searchGpgKey/' + encodeURIComponent(address), {
            headers: { 'X-Requested-With': 'XMLHttpRequest' }
        })
        .then(function (response) {
            return response.text().then(function (body) {
                return { status: response.status, body: body };
            });
        })
        .then(function (result) {
            if (result.status === 403) {
                notice('secondary', 'fa-ban', button.dataset.pgpDisabledMessage);
            } else if (result.status === 404) {
                notice('warning', 'fa-circle-question', button.dataset.pgpEmptyMessage);
            } else if (result.status >= 400) {
                notice('danger', 'fa-circle-exclamation', button.dataset.pgpErrorMessage);
            } else {
                panel.innerHTML = result.body;
                panel.classList.remove('d-none');
                capList(); // only measurable once the panel is shown
            }
        })
        .catch(function () {
            notice('danger', 'fa-circle-exclamation', button.dataset.pgpErrorMessage);
        })
        .finally(function () { busy(false); });
    });

    // One delegated handler for the injected list: dismiss, or take a key.
    panel.addEventListener('click', function (event) {
        if (event.target.closest('[data-pgp-dismiss]')) {
            clear();
            return;
        }
        const row = event.target.closest('[data-pgp-fingerprint]');
        if (!row) return;

        row.classList.add('disabled');
        fetch(base + '/users/fetchGpgKey/' + encodeURIComponent(row.dataset.pgpFingerprint), {
            headers: { 'X-Requested-With': 'XMLHttpRequest' }
        })
        .then(function (response) {
            if (!response.ok) { throw new Error(response.status); }
            return response.text();
        })
        .then(function (key) {
            target.value = key.trim();
            target.dispatchEvent(new Event('input', { bubbles: true }));
            clear();
            if (typeof showToast === 'function') {
                showToast(button.dataset.pgpFoundMessage);
            }
        })
        .catch(function () {
            row.classList.remove('disabled');
            notice('danger', 'fa-circle-exclamation', button.dataset.pgpErrorMessage);
        });
    });
}


/**
 * Displays a success or error message
 */
function showMessage(success, message, fullError) {
    let duration = 1000 + (message.length * 40);
    const contentId = `ajax_${success}`;
    const containerId = `ajax_${success}_container`;

    const contentElem = document.getElementById(contentId);
    const containerElem = document.getElementById(containerId);

    if (!contentElem || !containerElem) return;

    if (message.indexOf("$flashErrorMessage") >= 0) {
        const flashMessageLink = `<a href="#" class="bold" data-content="${escapeHtml(fullError)}" data-html="true" onclick="event.preventDefault(); bootstrap.Popover.getOrCreateInstance(this).show();">here</a>`;
        message = message.replace("$flashErrorMessage", flashMessageLink);
        duration = 5000;
    }

    contentElem.innerHTML = message;
    containerElem.style.display = 'block';

    const fadeIn = containerElem.animate([{ opacity: 0 }, { opacity: 1 }], {
        duration: 600,
        fill: 'forwards'
    });

    fadeIn.onfinish = () => {
        setTimeout(() => {
            const fadeOut = containerElem.animate([{ opacity: 1 }, { opacity: 0 }], {
                duration: 600,
                fill: 'forwards'
            });

            fadeOut.onfinish = () => {
                containerElem.style.display = 'none';
            };
        }, duration);
    };
}

function escapeHtml(unsafe) {
    if (typeof unsafe === "boolean" || typeof unsafe === "number") {
        return unsafe;
    }
    if (!unsafe) return "";

    const map = {
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#039;'
    };

    return unsafe.replace(/[&<>"']/g, (m) => map[m]);
}

function getCsrfToken() {
    const match = document.cookie.match(/(?:^|;\s*)csrfToken=([^;]*)/);
    if (match) {
        return decodeURIComponent(match[1]);
    }
    return window.csrfToken || '';
}

/*******************************
 * Proposals (shadow attributes)
 *
 * Shared by the attribute and object event-view indexes. Accept is a direct
 * XHR (no confirmation); discard goes through a confirmation modal. Both toast
 * and refresh whichever proposal-bearing tab(s) are loaded — no page reload.
 *
 *******************************/
function reloadProposalTabs() {
    if (window.mispView.attrs && typeof window.mispView.attrs.loadFn === 'function') {
        window.mispView.attrs.loadFn(window.mispView.attrs.buildFn());
    }
    if (window.mispView.objects && typeof window.mispView.objects.loadFn === 'function') {
        window.mispView.objects.loadFn(window.mispView.objects.buildFn());
    }
}

function acceptProposal(id) {
    fetch(baseurl + '/shadow_attributes/accept/' + id, {
        method: 'POST',
        headers: {
            'X-Requested-With': 'XMLHttpRequest',
            'Accept':           'application/json',
            'X-CSRF-Token':     getCsrfToken()
        }
    })
        .then(function (r) { return r.json().catch(function () { return {}; }); })
        .then(function (resp) {
            if (resp && resp.saved) {
                showToast(resp.success || 'Proposal accepted.', 'success');
                reloadProposalTabs();
            } else {
                showToast((resp && resp.errors) ? resp.errors : 'Could not accept the proposal.', 'danger');
            }
        })
        .catch(function () { showToast('Could not accept the proposal.', 'danger'); });
}

function copyToClipboard(btn, text) {
    const originalHtml = btn.innerHTML;

    const proceedCopy = () => {
        btn.innerHTML = '<i class="fas fa-check text-accent"></i>';

        const tooltip = bootstrap.Tooltip.getInstance(btn);
        if (tooltip) {
            btn.setAttribute('data-bs-original-title', 'Copied!');
            tooltip.show();
        }

        setTimeout(() => {
            btn.innerHTML = originalHtml;
            if (tooltip) {
                btn.setAttribute('data-bs-original-title', 'Copy to clipboard');
                tooltip.hide();
            }
        }, 2000);
    };

    if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(text).then(proceedCopy);
    } else {
        const textarea = document.createElement("textarea");
        textarea.value = text;
        textarea.style.position = "fixed";
        document.body.appendChild(textarea);
        textarea.focus();
        textarea.select();
        try {
            document.execCommand("copy");
            proceedCopy();
        } catch (err) {
            console.error('Fallback copy failed', err);
        }
        document.body.removeChild(textarea);
    }
}

/**
 * Copy an arbitrary string to the clipboard and show a discreet toast.
 * This helper is what index row "copy" actions use.
 */
function copyValueToClipboard(text, message) {
    if (text === undefined || text === null || text === '') {
        showToast('Nothing to copy', 'warning');
        return;
    }

    const done = () => showToast(message || 'Copied to clipboard');

    if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(text).then(done).catch((err) => {
            console.error('Clipboard copy failed', err);
        });
    } else {
        const textarea = document.createElement('textarea');
        textarea.value = text;
        textarea.style.position = 'fixed';
        textarea.style.opacity = '0';
        document.body.appendChild(textarea);
        textarea.focus();
        textarea.select();
        try {
            document.execCommand('copy');
            done();
        } catch (err) {
            console.error('Fallback copy failed', err);
        }
        document.body.removeChild(textarea);
    }
}

function toggleFormats(button, containerId) {
    const container = document.getElementById(containerId);
    const extraFormats = container.querySelectorAll('.extra-format');
    const isExpanding = extraFormats[0].classList.contains('d-none');

    extraFormats.forEach(el => {
        if (isExpanding) {
            el.classList.remove('d-none');
            el.classList.add('animate__animated', 'animate__fadeIn');
        } else {
            el.classList.add('d-none');
        }
    });

    if (isExpanding) {
        button.innerHTML = '<i class="fas fa-minus small me-1"></i>';
        button.classList.replace('bg-dark', 'bg-primary');
        button.classList.replace('text-accent', 'text-dark');
    } else {
        button.innerHTML = '<i class="fas fa-plus small me-1"></i>' + extraFormats.length;
        button.classList.replace('bg-primary', 'bg-dark');
        button.classList.replace('text-dark', 'text-accent');
    }
}


/*******************************
 * Server Add/Edit
 *******************************/

function initServerForm(container) {
    const form = container.querySelector('#ServerEditForm') || container.querySelector('#ServerAddForm');
    if (!form) return;

    /**********************************
     * Organisation type logic
     **********************************/
    const orgType = container.querySelector('[name="data[Server][organisation_type]"], #ServerOrganisationType');

    const externalContainer = container.querySelector('#ServerExternalContainer');
    const localContainer    = container.querySelector('#ServerLocalContainer');
    const nameContainer     = container.querySelector('#ServerExternalNameContainer');
    const uuidContainer     = container.querySelector('#ServerExternalUuidContainer');

    function hideAllOrgFields() {
        if (externalContainer) externalContainer.style.display = 'none';
        if (localContainer)    localContainer.style.display = 'none';
        if (nameContainer)     nameContainer.style.display = 'none';
        if (uuidContainer)     uuidContainer.style.display = 'none';
    }

    function updateOrganisationFields() {
        if (!orgType) return;

        const value = orgType.value;

        hideAllOrgFields();
        switch (value) {
            case 'local':
            case '0':
                if (localContainer) localContainer.style.display = 'block';
                break;

            case 'external':
            case '1':
                if (externalContainer) externalContainer.style.display = 'block';
                break;


            case 'new':
            case '2':
                if (nameContainer) nameContainer.style.display = 'block';
                if (uuidContainer) uuidContainer.style.display = 'block';
                break;
        }
    }

    if (orgType) {
        orgType.addEventListener('change', updateOrganisationFields);
        updateOrganisationFields();
    }

    /**********************************
     * PEM certificate dropzones
     **********************************/
    container.querySelectorAll('.pem-dropzone').forEach(zone => {
        const inputId = zone.dataset.target;
        const input   = inputId ? container.querySelector('#' + inputId) : null;
        if (!input) return;

        zone.addEventListener('click', () => input.click());

        zone.addEventListener('keydown', e => {
            if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); input.click(); }
        });

        zone.addEventListener('dragover', e => {
            e.preventDefault();
            zone.classList.add('pem-drag-over');
        });

        zone.addEventListener('dragleave', () => zone.classList.remove('pem-drag-over'));

        zone.addEventListener('drop', e => {
            e.preventDefault();
            zone.classList.remove('pem-drag-over');
            const file = e.dataTransfer.files[0];
            if (file) _setPemFile(zone, input, file);
        });

        input.addEventListener('change', () => {
            if (input.files[0]) _setPemFile(zone, input, input.files[0]);
        });
    });

    container.querySelectorAll('.pem-existing').forEach(marker => {
        const zone        = container.querySelector('#' + marker.dataset.zone);
        const input       = container.querySelector('#' + marker.dataset.input);
        const deleteField = container.querySelector('#' + marker.dataset.deleteField);
        const filename    = marker.dataset.filename;

        if (!zone || !input) return;

        // Displays the area as if a file were already loaded
        _setPemExisting(zone, input, deleteField, filename);

        marker.remove();
    });

    /**********************************
     * Sync Rules
     **********************************/

    const typeFilterStates = {}; // direction -> { attributes: Map, objects: Map }

    function _renderPills(pillsEl, jsonInputEl, items, badgeClass, onUpdate) {
        pillsEl.innerHTML = '';
        items.forEach((label, value) => {
            const pill = document.createElement('span');
            pill.className = `badge d-inline-flex align-items-center gap-1 ${badgeClass}`;
            pill.style.cssText = 'font-size:.75rem;font-weight:500;padding:4px 8px;';
            pill.innerHTML =
                escapeHtml(label) +
                '<button type="button" class="btn-close btn-close-white ms-1" ' +
                'style="font-size:.55rem;" aria-label="Remove"></button>';
            pill.querySelector('.btn-close').addEventListener('click', () => {
                items.delete(value);
                _renderPills(pillsEl, jsonInputEl, items, badgeClass, onUpdate);
                if (typeof onUpdate === 'function') {
                    onUpdate();
                }
            });
            pillsEl.appendChild(pill);
        });
        jsonInputEl.value = JSON.stringify([...items.keys()]);
    }

    // Tag and organisation rules are the rules builder's (pull-rules-builder.js).

    /**********************************
     * Type Filtering Rules
     **********************************/

    function _typeFilterRender(direction, scope) {
        const pillsEl = container.querySelector(`#TypeFilterPills_${direction}_${scope}`);
        const jsonEl  = container.querySelector(`#TypeFilterJson_${direction}_${scope}`);
        if (!pillsEl || !jsonEl) return;
        const items = typeFilterStates[direction]?.[scope] || new Map();
        _renderPills(pillsEl, jsonEl, items, 'text-bg-danger');
    }

    ['push', 'pull'].forEach(direction => {
        typeFilterStates[direction] = { attributes: new Map(), objects: new Map() };

        ['attributes', 'objects'].forEach(scope => {
            const jsonInput = container.querySelector(`#TypeFilterJson_${direction}_${scope}`);
            if (!jsonInput || !jsonInput.value || jsonInput.value === '[]') return;
            try {
                const existing = JSON.parse(jsonInput.value);
                existing.forEach(v => typeFilterStates[direction][scope].set(String(v), String(v)));
                _typeFilterRender(direction, scope);
            } catch(e) {}

            const selectEl = container.querySelector(`#TypeFilterSelect_${direction}_${scope}`);
            if (!selectEl) return;
            const waitForTs = setInterval(() => {
                if (!selectEl.tomselect) return;
                clearInterval(waitForTs);
                typeFilterStates[direction][scope].forEach((lbl, val) => {
                    const opt = selectEl.tomselect.options[val];
                    if (opt) typeFilterStates[direction][scope].set(val, opt.text);
                });
                _typeFilterRender(direction, scope);
            }, 50);
        });

        // Main toggle — shows/hides the warning block
        const toggleCb  = container.querySelector('#typeFilteringEnable_' + direction);
        const warningEl = container.querySelector('#typeFilteringWarning_' + direction);
        if (toggleCb && warningEl) {
            toggleCb.addEventListener('change', () => {
                warningEl.classList.toggle('d-none', !toggleCb.checked);
                // If we uncheck the checkbox, we also uncheck the selected items and clear the confirmations
                if (!toggleCb.checked) {
                    const confirmCb  = container.querySelector('#typeFilteringConfirm_' + direction);
                    const selectsEl  = container.querySelector('#typeFilteringSelects_' + direction);
                    if (confirmCb)  confirmCb.checked = false;
                    if (selectsEl)  selectsEl.classList.add('d-none');
                    // Vider les states
                    typeFilterStates[direction].attributes.clear();
                    typeFilterStates[direction].objects.clear();
                    _typeFilterRender(direction, 'attributes');
                    _typeFilterRender(direction, 'objects');
                }
            });
        }

        // Confirmation checkbox — shows/hides the dropdown menus
        const confirmCb = container.querySelector('#typeFilteringConfirm_' + direction);
        const selectsEl = container.querySelector('#typeFilteringSelects_' + direction);
        if (confirmCb && selectsEl) {
            confirmCb.addEventListener('change', () => {
                selectsEl.classList.toggle('d-none', !confirmCb.checked);
            });
        }

        // TomSelect — listens for item_add on both select elements
        ['attributes', 'objects'].forEach(scope => {
            const scopeKey = scope === 'attributes' ? 'attributes' : 'objects';
            const selectEl = container.querySelector(
                '#TypeFilterSelect_' + direction + '_' + scope
            );
            if (!selectEl) return;

            const waitTs = setInterval(() => {
                if (!selectEl.tomselect) return;
                clearInterval(waitTs);

                selectEl.tomselect.on('item_add', value => {
                    const opt   = selectEl.tomselect.options[value];
                    const label = opt ? opt.text : value;
                    typeFilterStates[direction][scopeKey].set(value, label);
                    _typeFilterRender(direction, scope);
                    selectEl.tomselect.removeItem(value, true);
                });
            }, 50);
        });
    });


    /**********************************
     * Debug helper
     **********************************/
    //console.log('[initServerForm] initialized');
}

/*
 * Always false: the Save button is a submit button and this posts the form
 * itself once the fields are packed, or not at all when the pull rules
 * builder refuses (it shows why).
 */
function serverSubmitForm(action) {
    const form = document.getElementById('Server' + action + 'Form');
    if (!form) return false;
    if (window.PullRulesBuilder && !window.PullRulesBuilder.beforeSave(form)) return false;

    // ── 1. JSON Setup ──────────────────────────────────────────────────
    let ajax = {};
    const orgType = document.getElementById('ServerOrganisationType').value;
    switch (orgType) {
        case '0': ajax = { id: document.getElementById('ServerLocal').value };    break;
        case '1': ajax = { id: document.getElementById('ServerExternal').value }; break;
        case '2':
            ajax = {
                name: document.getElementById('ServerExternalName').value,
                uuid: document.getElementById('ServerExternalUuid').value
            };
            break;
    }
    document.getElementById('ServerJson').value = JSON.stringify(ajax);

    // ── 2. Read a SyncRuleJson field (returns [] if missing or invalid) ────────
    function readJsonField(id) {
        const el = form.querySelector('#' + id);
        if (!el) return [];
        try { return JSON.parse(el.value) || []; } catch { return []; }
    }

    // ── 3. Build push_rules ──────────────────────────────────────────────
    const pushRules = {
        tags: {
            OR:  readJsonField('SyncRuleJson_push_tags_allowedlist'),
            NOT: readJsonField('SyncRuleJson_push_tags_blockedlist'),
        },
        orgs: {
            OR:  readJsonField('SyncRuleJson_push_orgs_allowedlist'),
            NOT: readJsonField('SyncRuleJson_push_orgs_blockedlist'),
        },
        type_attributes: {
            NOT: readJsonField('TypeFilterJson_push_attributes'),
        },
        type_objects: {
            NOT: readJsonField('TypeFilterJson_push_objects'),
        },
    };

    const pushRulesField = form.querySelector('[name="data[Server][push_rules]"]');
    if (pushRulesField) pushRulesField.value = JSON.stringify(pushRules);

    // ── 4. Build pull_rules ──────────────────────────────────────────────
    const pullRules = {
        tags: {
            OR:  readJsonField('SyncRuleJson_pull_tags_allowedlist'),
            NOT: readJsonField('SyncRuleJson_pull_tags_blockedlist'),
        },
        orgs: {
            OR:  readJsonField('SyncRuleJson_pull_orgs_allowedlist'),
            NOT: readJsonField('SyncRuleJson_pull_orgs_blockedlist'),
        },
        type_attributes: {
            NOT: readJsonField('TypeFilterJson_pull_attributes'),
        },
        type_objects: {
            NOT: readJsonField('TypeFilterJson_pull_objects'),
        },
        url_params: '',
    };

    // The builder keeps url_params here; the server refuses one that is not a JSON object.
    const urlParamsEl = form.querySelector('#SyncRulePullUrlParams');
    if (urlParamsEl) {
        pullRules.url_params = urlParamsEl.value.trim();
    }

    const pullRulesField = form.querySelector('[name="data[Server][pull_rules]"]');
    if (pullRulesField) pullRulesField.value = JSON.stringify(pullRules);

    form.submit();
    return false;
}


function _setPemFile(zone, input, file) {
    _renderPemZone(zone, input, file.name, null, null);
}

function _setPemExisting(zone, input, deleteField, filename) {
    _renderPemZone(zone, input, filename, deleteField, () => {
        if (deleteField) deleteField.checked = true;
    });
}

function _renderPemZone(zone, input, filename, deleteField, onRemoveExtra) {
    zone.classList.add('pem-has-file');
    const hint = zone.querySelector('.pem-hint');
    const icon = zone.querySelector('.pem-icon');
    const name = zone.querySelector('.pem-filename');
    if (!name) return;

    if (hint) hint.classList.add('d-none');
    if (icon) icon.classList.add('d-none');

    name.classList.remove('d-none');
    name.innerHTML =
        '<i class="fas fa-file-certificate me-1"></i>' + escapeHtml(filename) +
        ' <button type="button" class="pem-remove-btn" aria-label="Remove file">' +
        '<i class="fas fa-trash-alt"></i></button>';

    name.querySelector('.pem-remove-btn').addEventListener('click', e => {
        e.stopPropagation();
        input.value = '';
        zone.classList.remove('pem-has-file');
        name.classList.add('d-none');
        name.innerHTML = '';
        if (hint) hint.classList.remove('d-none');
        if (icon) icon.classList.remove('d-none');
        if (onRemoveExtra) onRemoveExtra();
    });
}



function _onTomSelectReady(el, callback) {
    if (!el) return;
    const interval = setInterval(() => {
        if (!el.tomselect) return;
        clearInterval(interval);
        callback(el.tomselect);
    }, 50);
}




/*******************************
 * Sharing Group Add/Edit
 *******************************/

function initSharingGroupForm(container) {
    const form = container.querySelector('#sharingGroupForm');
    if (!form) return;

    let sgConfig = {};
    const sgConfigNode = container.querySelector('#sharingGroupFormConfig');
    if (sgConfigNode) {
        try {
            sgConfig = JSON.parse(sgConfigNode.textContent) || {};
        } catch (e) {
            console.error('Sharing group form: could not parse its configuration', e);
        }
    }
    const sgInitData      = sgConfig.initData      || null;
    const sgDefaultOrg    = sgConfig.defaultOrg    || null;
    const sgDefaultServer = sgConfig.defaultServer || null;
    const sgOrgMeta       = sgConfig.orgMeta       || {};
    const sgServerMeta    = sgConfig.serverMeta    || {};

    const orgState    = new Map();  // organisations : Map<id|uuid, { id, name, type, uuid, extend, removable }>
    const serverState = new Map();  // servers       : Map<id,      { id, name, url,  all_orgs, removable }>

    // ── Helpers DOM ───────────────────────────────────────────────────────────
    const orgsBody    = container.querySelector('#organisations_table_body');
    const serversBody = container.querySelector('#servers_table_body');
    const jsonInput   = container.querySelector('#SharingGroupJson');
    const roamingCb   = container.querySelector('#SharingGroupRoaming');
    const serverList  = container.querySelector('#serverList');

    // ── Organisations table display ────────────────────────────────────────
    function renderOrgs() {
        if (!orgsBody) return;
        orgsBody.innerHTML = '';

        orgState.forEach((org, key) => {
            const tr = document.createElement('tr');
            // Badge type
            const typeBadge = org.type === 'local'
                ? '<span class="badge text-bg-success">Local</span>'
                : '<span class="badge text-bg-secondary">External</span>';

            // Toggle extend
            const extendChecked = org.extend ? 'checked' : '';
            const removableAttr = org.removable === false ? 'disabled' : '';

            tr.innerHTML = `
                <td>${typeBadge}</td>
                <td>${escapeHtml(org.name)}</td>
                <td><small class="text-muted">${escapeHtml(org.uuid || '—')}</small></td>
                <td>
                    <div class="form-check form-switch mb-0">
                        <input class="form-check-input sg-org-extend"
                               type="checkbox"
                               data-key="${escapeHtml(key)}"
                               ${extendChecked}
                               ${removableAttr}
                               title="${escapeHtml('Allow this organisation to extend the sharing group')}">
                    </div>
                </td>
                <td>
                    ${org.removable !== false
                        ? `<button type="button" class="btn btn-sm btn-outline-danger sg-org-remove" data-key="${escapeHtml(key)}">
                               <i class="fas fa-trash-alt"></i>
                           </button>`
                        : '<span class="text-muted small">—</span>'
                    }
                </td>`;

            // Extend toggle
            tr.querySelector('.sg-org-extend')?.addEventListener('change', e => {
                orgState.get(key).extend = e.target.checked;
                _updateSummary();
            });

            // Remove
            tr.querySelector('.sg-org-remove')?.addEventListener('click', () => {
                orgState.delete(key);
                renderOrgs();
                _updateSummary();
            });

            orgsBody.appendChild(tr);
        });

        _updateSummary();
    }

    // ── Servers table display ──────────────────────────────────────────────
    function renderServers() {
        if (!serversBody) return;
        serversBody.innerHTML = '';

        serverState.forEach((srv, key) => {
            const tr = document.createElement('tr');
            const allOrgsChecked = srv.all_orgs ? 'checked' : '';
            const removableAttr  = srv.removable === false ? 'disabled' : '';

            tr.innerHTML = `
                <td>${escapeHtml(srv.name)}</td>
                <td><small class="text-muted">${escapeHtml(srv.url || '—')}</small></td>
                <td>
                    <div class="form-check form-switch mb-0">
                        <input class="form-check-input sg-srv-allorgs"
                               type="checkbox"
                               data-key="${escapeHtml(key)}"
                               ${allOrgsChecked}
                               ${removableAttr}
                               title="${escapeHtml('Sync with all organisations on this instance')}">
                    </div>
                </td>
                <td>
                    ${srv.removable !== false
                        ? `<button type="button" class="btn btn-sm btn-outline-danger sg-srv-remove" data-key="${escapeHtml(key)}">
                               <i class="fas fa-trash-alt"></i>
                           </button>`
                        : '<span class="text-muted small">—</span>'
                    }
                </td>`;

            tr.querySelector('.sg-srv-allorgs')?.addEventListener('change', e => {
                serverState.get(key).all_orgs = e.target.checked;
                _updateSummary();
            });

            tr.querySelector('.sg-srv-remove')?.addEventListener('click', () => {
                serverState.delete(key);
                renderServers();
                _updateSummary();
            });

            serversBody.appendChild(tr);
        });

        _updateSummary();
    }

    // ── Local orgs ────────────────────────────────────────────────────────────────
    _onTomSelectReady(container.querySelector('#sg-local-org-select'), ts => {
        ts.on('item_add', value => {
            ts.removeItem(value, true);
            if (orgState.has(value)) return;
            const opt  = ts.options[value];
            const meta = sgOrgMeta[value] || {};
            orgState.set(value, {
                id:        value,
                name:      opt?.text || value,
                type:      'local',
                uuid:      meta.uuid || '',
                extend:    false,
                removable: true,
            });
            renderOrgs();
        });
    });

    // ── External orgs ─────────────────────────────────────────────────────────────
    _onTomSelectReady(container.querySelector('#sg-ext-org-select'), ts => {
        ts.on('item_add', value => {
            ts.removeItem(value, true);
            if (orgState.has(value)) return;
            const opt  = ts.options[value];
            const meta = sgOrgMeta[value] || {};
            orgState.set(value, {
                id:        value,
                name:      opt?.text || value,
                type:      'external',
                uuid:      meta.uuid || '',
                extend:    false,
                removable: true,
            });
            renderOrgs();
        });
    });

    // ── Servers ───────────────────────────────────────────────────────────────────
    _onTomSelectReady(container.querySelector('#sg-server-select'), ts => {
        ts.on('item_add', value => {
            ts.removeItem(value, true);
            if (serverState.has(value)) return;
            const opt  = ts.options[value];
            const meta = sgServerMeta[value] || {};
            serverState.set(value, {
                id:        value,
                name:      opt?.text || value,
                url:       meta.url  || '',
                all_orgs:  false,
                removable: true,
            });
            renderServers();
        });
    });



    // ── Roaming toggle ────────────────────────────────────────────────────────
    roamingCb?.addEventListener('change', () => {
        if (serverList) serverList.style.display = roamingCb.checked ? 'none' : 'block';
        _updateSummary();
    });

    // ── Navigation accordion (Next / Prev) ────────────────────────────────────
    container.querySelectorAll('.sg-next').forEach(btn => {
        btn.addEventListener('click', () => {
            const targetId = btn.dataset.next;
            const target   = container.querySelector('#' + targetId);
            if (target) new bootstrap.Collapse(target, { toggle: false }).show();
        });
    });

    container.querySelectorAll('.sg-prev').forEach(btn => {
        btn.addEventListener('click', () => {
            const targetId = btn.dataset.prev;
            const target   = container.querySelector('#' + targetId);
            if (target) new bootstrap.Collapse(target, { toggle: false }).show();
        });
    });

    // ── Résumé (Step 4) ───────────────────────────────────────────────────────
    function _updateSummary() {
        const name         = container.querySelector('#SharingGroupName')?.value        || '—';
        const releasable   = container.querySelector('#SharingGroupReleasability')?.value || '—';

        _setText('summarytitle',      name);
        _setText('summaryreleasable', releasable);

        // Local orgs
        const localOrgs    = [...orgState.values()].filter(o => o.type === 'local');
        const localExtend  = localOrgs.filter(o => o.extend);
        _setText('summarylocal',       localOrgs.length   ? localOrgs.map(o => o.name).join(', ')   : '—');
        _setText('summarylocalextend', localExtend.length ? localExtend.map(o => o.name).join(', ') : ('none'));

        // External orgs
        const extOrgs      = [...orgState.values()].filter(o => o.type === 'external');
        const extExtend    = extOrgs.filter(o => o.extend);
        _setText('summaryexternal',       extOrgs.length   ? extOrgs.map(o => o.name).join(', ')   : '—');
        _setText('summaryexternalextend', extExtend.length ? extExtend.map(o => o.name).join(', ') : ('none'));

        // Servers
        const roaming = roamingCb?.checked;
        const srvText = roaming
            ? ('Roaming mode — any connected instance')
            : ([...serverState.values()].map(s => s.name).join(', ') || '—');
        _setText('summaryservers', srvText);
    }

    function _setText(id, text) {
        const el = container.querySelector('#' + id);
        if (el) el.textContent = text;
    }

    // Resume update from Step 1
    ['SharingGroupName', 'SharingGroupReleasability'].forEach(id => {
        container.querySelector('#' + id)?.addEventListener('input', _updateSummary);
    });

    // ── Submit ────────────────────────────────────────────────────────────────
    container.querySelector('#sg-submit-btn')?.addEventListener('click', () => {
        const name = container.querySelector('#SharingGroupName')?.value.trim();
        if (!name) {
            const step1 = container.querySelector('#sgCollapse1');
            if (step1) new bootstrap.Collapse(step1, { toggle: false }).show();
            form.classList.add('was-validated');
            return;
        }

        const payload = {
            sharingGroup: {
                name:          name,
                releasability: container.querySelector('#SharingGroupReleasability')?.value.trim() || '',
                description:   container.querySelector('#SharingGroupDescription')?.value.trim()   || '',
                active:        container.querySelector('#SharingGroupActive')?.checked  ? 1 : 0,
                roaming:       container.querySelector('#SharingGroupRoaming')?.checked ? 1 : 0,
                uuid:          container.querySelector('#SharingGroupUuid')?.value.trim() || undefined,
            },
            organisations: [...orgState.values()].map(o => ({
                id:     o.id,
                name:   o.name,
                type:   o.type,
                uuid:   o.uuid || '',
                extend: o.extend ? 1 : 0,
            })),
            servers: [...serverState.values()].map(s => ({
                id:       s.id,
                name:     s.name,
                url:      s.url,
                all_orgs: s.all_orgs ? 1 : 0,
            })),
        };

        if (jsonInput) jsonInput.value = JSON.stringify(payload);
        form.submit();
    });

    // ── Initialization in edit mode ───────────────────────────────────────────
    // The controller passes $sharingGroup along with SharingGroupOrg and SharingGroupServer
    // We initialize the two Maps using the inline PHP data
    if (sgInitData) {
        (sgInitData.organisations || []).forEach(o => {
            const key = String(o.id);
            orgState.set(key, {
                id:        o.id,
                name:      o.name,
                type:      o.type,
                uuid:      o.uuid || '',
                extend:    !!o.extend,
                removable: o.removable !== false,
            });
        });
        (sgInitData.servers || []).forEach(s => {
            const key = String(s.id || s.Server?.id);
            serverState.set(key, {
                id:        s.Server?.id || s.id,
                name:      s.Server?.name || s.name || key,
                url:       s.Server?.url  || s.url  || '',
                all_orgs:  !!s.all_orgs,
                removable: s.removable !== false,
            });
        });
        renderOrgs();
        renderServers();

        // Step 1
        if (sgInitData.sharingGroup) {
            const sg = sgInitData.sharingGroup;
            ['Name', 'Releasability', 'Description'].forEach(f => {
                const el = container.querySelector('#SharingGroup' + f);
                if (el && sg[f.toLowerCase()] !== undefined) el.value = sg[f.toLowerCase()];
            });
            if (sg.active  !== undefined && container.querySelector('#SharingGroupActive'))
                container.querySelector('#SharingGroupActive').checked = !!sg.active;
            if (sg.roaming !== undefined && roamingCb)  {
                roamingCb.checked = !!sg.roaming;
                if (serverList) serverList.style.display = roamingCb.checked ? 'none' : 'block';
            }
        }
        _updateSummary();
    } else {
        if (sgDefaultOrg) {
            const key = String(sgDefaultOrg.id);
            orgState.set(key, { ...sgDefaultOrg, removable: false });
        }
        if (sgDefaultServer) {
            const key = String(sgDefaultServer.id);
            serverState.set(key, { ...sgDefaultServer, removable: false });
        }
        renderOrgs();
        renderServers();
    }
}

/*******************************
 * Lazy index-table popovers
 * Index rows are re-rendered by AJAX pagination and filtering, so these
 * popovers are built on the first hover/focus rather than initialised up
 * front on every render. `container: 'body'` keeps them out of the table's
 * overflow container (.table-responsive.table-scroll), which would clip them.
 *******************************/
(function () {
    var LAZY_POPOVERS = '.role-perm-counter, .om-lazy-popover';

    function lazyPopover(e) {
        /*
         * `mouseenter` fires on the document itself when the pointer
         * enters the window, and `document` is not an Element — it has
         * no `closest`. Registered in the capture phase on `document`,
         * this handler therefore ran against a non-Element target and
         * threw `e.target.closest is not a function` on every page
         * load, twice, before a reader had touched anything.
         */
        var el = e.target && e.target.closest ? e.target.closest(LAZY_POPOVERS) : null;
        if (!el || el._popoverReady) return;
        el._popoverReady = true;
        new bootstrap.Popover(el, {
            trigger:   'hover focus',
            html:      true,
            placement: 'top',
            container: 'body',
        }).show();
    }

    // The triggering event predates the instance, hence the .show() above.
    document.addEventListener('mouseenter', lazyPopover, true);
    document.addEventListener('focusin', lazyPopover);
})();

/*******************************
 * Event and object peeks (Events/peek_link.ctp, Fields/attribute_object.ctp)
 * A peek, fetched from its data-ev-peek-url on the first hover and kept for
 * the page. It stays open while the pointer is on it, so its links and the
 * UUID's copy button can be reached; moving to another ref swaps it at once.
 * A ref's data-ev-peek-mark highlights the peek's row of the same
 * data-peek-mark.
 *******************************/
(function () {
    var REF = '[data-ev-peek-url]';
    var POP = '.ev-peek-popover';
    var OPEN_DELAY = 120;
    var CLOSE_DELAY = 200;
    var current = null;     // the ref whose peek is shown
    var wanted = null;      // the ref whose peek is shown or on its way
    var pending = null;     // the ref waiting out OPEN_DELAY
    var openTimer = null;
    var closeTimer = null;
    var peeks = {};         // peek url => promise of its <template>, or of null

    function load(ref) {
        var url = ref.dataset.evPeekUrl;
        if (!peeks[url]) {
            peeks[url] = fetch(url, {
                credentials: 'same-origin',
                headers: { 'X-Requested-With': 'XMLHttpRequest' },
            }).then(function (response) {
                return response.ok ? response.text() : '';
            }).then(function (html) {
                var tpl = document.createElement('template');
                tpl.innerHTML = html.trim();
                // Anything else (a login page after a timeout, say) is not a peek.
                var root = tpl.content.firstElementChild;
                return root && root.classList.contains('ev-pop') ? tpl : null;
            }, function () {
                delete peeks[url];
                return null;
            });
        }
        return peeks[url];
    }

    function open(ref) {
        clearTimeout(openTimer);
        clearTimeout(closeTimer);
        pending = null;
        if (wanted === ref) return;
        wanted = ref;
        ref.classList.add('is-loading');
        load(ref).then(function (tpl) {
            ref.classList.remove('is-loading');
            if (tpl && wanted === ref && ref.isConnected) show(ref, tpl);
        });
    }

    function show(ref, tpl) {
        hide();
        var popover = bootstrap.Popover.getOrCreateInstance(ref, {
            trigger: 'manual',
            html: true,
            // Shown and hidden at once: a fading peek racing the next one is what this avoids.
            animation: false,
            placement: 'right',
            fallbackPlacements: ['top', 'bottom', 'left'],
            container: 'body',
            customClass: 'ev-peek-popover',
            // An element is placed as is, past the sanitizer: it is the server's markup.
            content: function () {
                var pop = tpl.content.firstElementChild.cloneNode(true);
                var mark = ref.dataset.evPeekMark;
                if (mark) {
                    pop.querySelectorAll('[data-peek-mark]').forEach(function (row) {
                        row.classList.toggle('is-mark', row.dataset.peekMark === mark);
                    });
                }
                return pop;
            },
        });
        current = ref;
        ref.classList.add('is-open');
        popover.show();
    }

    function hide() {
        if (!current) return;
        var ref = current;
        current = null;
        ref.classList.remove('is-open');
        var popover = bootstrap.Popover.getInstance(ref);
        if (popover) popover.hide();
    }

    function close() {
        clearTimeout(closeTimer);
        wanted = null;
        hide();
    }

    function closeSoon() {
        clearTimeout(openTimer);
        clearTimeout(closeTimer);
        pending = null;
        if (wanted) closeTimer = setTimeout(close, CLOSE_DELAY);
    }

    document.addEventListener('mouseover', function (e) {
        var target = e.target && e.target.closest ? e.target : null;
        if (!target) return;
        var ref = target.closest(REF);
        if (ref) {
            clearTimeout(closeTimer);
            if (ref === wanted || ref === pending) return;
            clearTimeout(openTimer);
            if (current) {
                open(ref);
            } else {
                pending = ref;
                openTimer = setTimeout(function () { open(ref); }, OPEN_DELAY);
            }
            return;
        }
        if (current && target.closest(POP)) clearTimeout(closeTimer);
    });

    document.addEventListener('mouseout', function (e) {
        var from = e.target && e.target.closest ? e.target.closest(REF + ', ' + POP) : null;
        if (!from) return;
        var to = e.relatedTarget;
        if (to && from.contains(to)) return;
        closeSoon();
    });

    document.addEventListener('focusin', function (e) {
        var target = e.target && e.target.closest ? e.target : null;
        if (!target) return;
        var ref = target.closest(REF);
        if (ref) {
            open(ref);
        } else if (current && target.closest(POP)) {
            clearTimeout(closeTimer);
        }
    });

    document.addEventListener('focusout', function (e) {
        if (!wanted) return;
        var to = e.relatedTarget;
        if (to && to.closest && (to === wanted || to.closest(POP))) return;
        if (e.target.closest && e.target.closest(REF + ', ' + POP)) closeSoon();
    });

    document.addEventListener('keydown', function (e) {
        if (e.key !== 'Escape' || !wanted) return;
        var ref = wanted;
        var inside = document.activeElement && document.activeElement.closest
            && document.activeElement.closest(POP);
        close();
        if (inside) ref.focus();
    });

    document.addEventListener('click', function (e) {
        var button = e.target.closest ? e.target.closest('.ev-pop-copy') : null;
        if (!button) return;
        copyValueToClipboard(button.dataset.copyValue, button.dataset.copyMsg);
        var icon = button.querySelector('i');
        button.classList.add('is-done');
        if (icon) icon.className = 'fas fa-check';
        setTimeout(function () {
            button.classList.remove('is-done');
            if (icon) icon.className = 'fas fa-copy';
        }, 1500);
    });
})();

/*******************************
 * Attribute values (Attributes/value_display.ctp)
 *******************************/
(function () {
    function hexToBinary(hex) {
        return hex.replace(/[^0-9a-f]/gi, '').split('').map(function (digit) {
            return parseInt(digit, 16).toString(2).padStart(4, '0');
        }).join(' ');
    }

    document.addEventListener('click', function (e) {
        var more = e.target.closest('.om-value-more');
        if (more) {
            e.preventDefault();
            var wrap = more.closest('.om-value-long');
            var expanded = wrap.classList.toggle('om-value-expanded');
            wrap.querySelector('.om-value-short').hidden = expanded;
            wrap.querySelector('.om-value-full').hidden = !expanded;
            more.textContent = expanded ? more.dataset.labelLess : more.dataset.labelMore;
            return;
        }

        var toggle = e.target.closest('.om-value-hex-toggle');
        if (toggle) {
            e.preventDefault();
            var span = toggle.parentElement.querySelector('.om-value-hex');
            var toBinary = !span.classList.contains('om-value-binary');
            span.textContent = toBinary ? hexToBinary(span.dataset.hex) : span.dataset.hex;
            span.classList.toggle('om-value-binary', toBinary);
            var label = toBinary ? toggle.dataset.labelHex : toggle.dataset.labelBin;
            toggle.title = label;
            toggle.setAttribute('aria-label', label);
            return;
        }

        var download = e.target.closest('a.om-value-download[data-om-confirm]');
        if (download) {
            e.preventDefault();
            showConfirmModal({
                title: download.textContent.trim(),
                body: '<p class="mb-0">' + escapeHtml(download.dataset.omConfirm) + '</p>',
                confirmLabel: download.title,
                confirmClass: 'btn-danger',
                onConfirm: function () { window.location.href = download.href; },
            });
        }
    });
})();

/*******************************
 * Object relationships (Objects/object_relationships.ctp)
 *******************************/

/**
 * TomSelect remote-search options over /objectReferences/targets/<eventId>.
 * Every query reads the event server-side, so it waits for three characters
 * and a pause, and a query typed over cancels the one still running.
 *
 * @param {string} targetsUrl
 * @param {function} [filter]      narrows the returned targets
 * @param {function} [onResponse]  receives the whole answer (windowed, window)
 * @return {object} options to merge into the TomSelect config
 */
function referenceTargetSearch(targetsUrl, filter, onResponse) {
    var pending = null;
    return {
        loadThrottle: 500,
        shouldLoad: function (query) { return query.trim().length >= 3; },
        load: function (query, callback) {
            if (pending) { pending.abort(); }
            pending = new AbortController();
            fetch(targetsUrl + '?searchTerm=' + encodeURIComponent(query.trim()), {
                headers: { 'X-Requested-With': 'XMLHttpRequest' },
                signal: pending.signal
            })
                .then(function (r) { return r.json(); })
                .then(function (res) {
                    if (onResponse) { onResponse(res); }
                    var targets = res.targets || [];
                    callback(filter ? filter(targets) : targets);
                })
                .catch(function () { callback(); });
        }
    };
}

/*
 * A cross at the right of a field empties it. A text field shows it through
 * :placeholder-shown, so a value set from code needs no sync; a select or a
 * file input through .has-value.
 */
function makeClearable(field, label) {
    if (!field || field.closest('.ov-clearable')) { return; }
    var isText = field.tagName === 'TEXTAREA'
        || (field.tagName === 'INPUT' && field.type !== 'file');
    if (isText && !field.hasAttribute('placeholder')) { field.setAttribute('placeholder', ' '); }
    var wrap = document.createElement('span');
    wrap.className = 'ov-clearable' + (field.tagName === 'TEXTAREA' ? ' is-multiline' : '')
        + (field.tagName === 'SELECT' ? ' is-select' : '');
    field.parentNode.insertBefore(wrap, field);
    wrap.appendChild(field);
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'ov-clear';
    btn.tabIndex = -1;
    btn.title = label || 'Clear';
    btn.setAttribute('aria-label', btn.title);
    btn.innerHTML = '<i class="fas fa-xmark" aria-hidden="true"></i>';
    wrap.appendChild(btn);
    var sync = function () { wrap.classList.toggle('has-value', field.value !== ''); };
    if (!isText) {
        field.addEventListener('change', sync);
        sync();
    }
    /* Keeps the focus, and the caret, in the field. */
    btn.addEventListener('mousedown', function (event) { event.preventDefault(); });
    btn.addEventListener('click', function () {
        field.value = '';
        field.dispatchEvent(new Event('input', { bubbles: true }));
        field.dispatchEvent(new Event('change', { bubbles: true }));
        if (field.type !== 'file') { field.focus(); }
    });
}

/* TomSelect's own clear button, drawn as the fields' cross. Pressing it
 * empties the field without opening its list. */
function clearButtonPlugin(label) {
    return {
        clear_button: {
            title: label || 'Clear',
            html: function (o) {
                return '<div class="clear-button ov-clear" title="' + escapeHtml(o.title) + '"'
                    + ' role="button" aria-label="' + escapeHtml(o.title) + '">'
                    + '<i class="fas fa-xmark" aria-hidden="true"></i></div>';
            }
        }
    };
}

function quietClearButton(ts) {
    var btn = ts && ts.control ? ts.control.querySelector('.clear-button') : null;
    if (btn) {
        btn.addEventListener('mousedown', function (event) {
            event.preventDefault();
            event.stopPropagation();
        });
    }
}

/*
 * What a relationship points at: the kind, the label, then its context. An
 * object leads with its main attribute, as its header line does, its template
 * going to the context: an event's file objects differ only by their values.
 *
 * @param {object} item       kind, label, context, headline, comment
 * @param {object} kinds      kind => its name, for screen readers
 * @param {function} [escape]
 * @param {boolean} [inline]  on one line, without the comment
 */
function relationshipTargetHtml(item, kinds, escape, inline) {
    var esc = escape || escapeHtml;
    var icon = item.kind === 'uuid'
        ? '<i class="fas fa-fingerprint ov-rel-kind" aria-hidden="true"></i>'
        : '<i class="misp-icon misp-icon-' + (item.kind === 'object' ? 'object' : 'attribute')
            + ' misp-simple ov-rel-kind" aria-hidden="true"></i>';
    var head = item.kind === 'object' ? item.headline : null;
    var label = esc(head ? head.value : item.label);
    if (head && head.relation) {
        label = '<span class="ov-obj-first-rel">' + esc(head.relation)
            + '</span>' + label;
    }
    var where = head
        ? [item.context, item.label].filter(Boolean).join('/')
        : item.context;
    var context = [where, inline ? '' : item.comment]
        .filter(Boolean).join(' · ');
    return '<span class="visually-hidden">' + esc((kinds || {})[item.kind] || '') + '</span>' + icon
        + '<span class="ov-rel-target' + (inline ? ' is-inline' : '') + '">'
        + '<span class="ov-rel-label' + (item.kind === 'uuid' ? ' font-monospace' : '') + '">'
        + label + '</span>'
        + (context ? '<span class="ov-rel-context">' + esc(context) + '</span>' : '')
        + '</span>';
}

/**
 * The relationship composer of Elements/Objects/relationship_composer: the
 * relationship, picked from the vocabulary or typed, and the target, searched
 * in the event. Its choices are fetched by load(), until that succeeds once.
 *
 * @param {Element} root
 * @param {object} cfg  targetsUrl; selfUuid, never offered as a target;
 *                      onChange(); onError(message); onCommentEnter(), else
 *                      Enter in the comment is left to the form
 * @return {object} load(), value() {type, uuid, option, comment},
 *                  setTargetHelp(text, warn), clearTarget(), reset(), texts
 */
function initRelationshipComposer(root, cfg) {
    function part(name) {
        return root.querySelector('[data-rel-part="' + name + '"]');
    }
    var typeEl = part('type');
    var typeHelpEl = part('type-help');
    var targetEl = part('target');
    var targetHelpEl = part('target-help');
    var commentEl = part('comment');
    var suggestedEl = part('suggested');
    var textsEl = root.querySelector('script[data-rel-texts]');
    var txt = textsEl ? JSON.parse(textsEl.textContent) : {};
    var kinds = txt.kind || {};
    var self = String(cfg.selfUuid || '').toLowerCase();
    /* name => {name, description, highlighted}, from the object-relationship table */
    var vocabulary = {};
    var targetHint = txt.targetHint || '';
    var loading = null;
    var UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

    function selectValue(el) {
        if (!el) { return ''; }
        return String((el.tomselect ? el.tomselect.getValue() : el.value) || '').trim();
    }

    function withoutSelf(targets) {
        return (targets || []).filter(function (t) {
            return !self || String(t.uuid).toLowerCase() !== self;
        });
    }

    function setTargetHelp(text, warn) {
        if (!targetHelpEl) { return; }
        targetHelpEl.textContent = text;
        targetHelpEl.classList.toggle('is-warn', !!warn);
    }

    function sync() {
        var type = selectValue(typeEl);
        if (typeHelpEl) {
            var known = vocabulary[type];
            typeHelpEl.textContent = !type ? '' : (known ? known.description : txt.typeOwn);
        }
        if (suggestedEl) {
            suggestedEl.querySelectorAll('[data-rel-type]').forEach(function (chip) {
                var on = chip.dataset.relType === type;
                chip.classList.toggle('is-on', on);
                chip.setAttribute('aria-pressed', on ? 'true' : 'false');
            });
        }
        setTargetHelp(targetHint, false);
        if (cfg.onChange) { cfg.onChange(); }
    }

    /* Free text with suggestions, as the tag relationship picker: a type
     * missing from the table is saved as typed. */
    function initTypeSelect(list, suggested) {
        var options = [];
        list.forEach(function (rel) {
            var entry = {
                name: String(rel.name),
                description: rel.description || '',
                highlighted: !!rel.highlighted
            };
            vocabulary[entry.name] = entry;
            options.push(entry);
        });
        suggested = suggested.map(String);
        suggested.forEach(function (name) {
            if (!vocabulary[name]) {
                options.push({ name: name, description: '', highlighted: false });
            }
        });
        var ts = new TomSelect(typeEl, {
            plugins: clearButtonPlugin(txt.clear),
            valueField: 'name',
            labelField: 'name',
            searchField: ['name', 'description'],
            options: options,
            maxOptions: null,
            persist: false,
            /* The list is local: filtered at once, Enter right after typing
             * takes what was typed rather than the relationship before. */
            refreshThrottle: 0,
            placeholder: txt.typePlaceholder,
            create: function (input) {
                input = input.trim();
                return input ? { name: input, description: '', highlighted: false } : false;
            },
            createFilter: function (input) { return input.trim() !== ''; },
            render: {
                option: function (item, escape) {
                    return '<div class="ov-rel-type-option"><div>'
                        + (item.highlighted
                            ? '<i class="fas fa-highlighter ov-rel-hl" title="' + escape(txt.highlighted) + '"></i>'
                            : '')
                        + escape(item.name) + '</div>'
                        + (item.description ? '<div class="small text-muted">' + escape(item.description) + '</div>' : '')
                        + '</div>';
                },
                item: function (item, escape) {
                    return '<div><span class="badge bg-object">' + escape(item.name) + '</span></div>';
                },
                option_create: function (item, escape) {
                    return '<div class="create">'
                        + escape(String(txt.typeCustom || '').replace('%s', item.input)) + '</div>';
                }
            },
            onChange: sync
        });
        quietClearButton(ts);
        if (vocabulary['related-to']) {
            ts.setValue('related-to', true);
        } else {
            ts.clear(true);
        }

        if (suggestedEl && suggested.length) {
            suggestedEl.insertAdjacentHTML('beforeend', suggested.map(function (name) {
                var rel = vocabulary[name];
                return '<button type="button" class="ov-tpl-chip" data-rel-type="' + escapeHtml(name) + '"'
                    + ' aria-pressed="false" title="' + escapeHtml(rel && rel.description ? rel.description : name) + '">'
                    + (rel && rel.highlighted ? '<i class="fas fa-highlighter ov-rel-hl" aria-hidden="true"></i>' : '')
                    + escapeHtml(name) + '</button>';
            }).join(''));
            suggestedEl.hidden = false;
        }
    }

    /* Typing searches the event server-side - the list is capped, so a big
     * event is found by searching rather than by scrolling. */
    function initTargetSelect(initial) {
        var ts = new TomSelect(targetEl, Object.assign({
            plugins: clearButtonPlugin(txt.clear),
            valueField: 'uuid',
            labelField: 'label',
            searchField: ['label', 'context', 'uuid', 'headline.value'],
            nesting: true,
            options: initial,
            persist: false,
            /* Focused again after each add: open it only once asked to. */
            openOnFocus: false,
            placeholder: txt.targetPlaceholder,
            /* An older target than the search window reaches, by its uuid. */
            create: function (input) {
                input = input.trim();
                return { uuid: input.toLowerCase(), label: input, kind: 'uuid', context: '' };
            },
            createFilter: function (input) {
                input = input.trim();
                return UUID.test(input) && input.toLowerCase() !== self;
            }
        }, referenceTargetSearch(cfg.targetsUrl, withoutSelf, function (res) {
            targetHint = res.windowed ? txt.targetWindowed : txt.targetHint;
            setTargetHelp(targetHint, false);
        }), {
            render: {
                option: function (item, escape) {
                    return '<div class="ov-rel-target-option">'
                        + relationshipTargetHtml(item, kinds, escape) + '</div>';
                },
                item: function (item, escape) {
                    return '<div class="ov-rel-target-item">'
                        + relationshipTargetHtml(item, kinds, escape, true) + '</div>';
                },
                option_create: function (item, escape) {
                    return '<div class="create"><i class="fas fa-fingerprint me-1" aria-hidden="true"></i>'
                        + escape(txt.useUuid) + ': <code>' + escape(item.input) + '</code></div>';
                }
            },
            onChange: sync
        }));
        quietClearButton(ts);
    }

    function load() {
        if (loading) { return loading; }
        if (!cfg.targetsUrl || !typeEl || !targetEl) { return Promise.resolve(); }
        loading = fetch(cfg.targetsUrl, {
            credentials: 'same-origin',
            headers: { 'X-Requested-With': 'XMLHttpRequest' }
        })
            .then(function (r) {
                if (!r.ok) { throw new Error('HTTP ' + r.status); }
                return r.json();
            })
            .then(function (res) {
                var list = res.vocabulary || (res.relationships || [])
                    .filter(function (name) { return name !== 'custom'; })
                    .map(function (name) { return { name: name }; });
                if (typeof TomSelect === 'undefined') {
                    list.forEach(function (rel) { typeEl.add(new Option(rel.name, rel.name)); });
                    withoutSelf(res.targets).forEach(function (target) {
                        targetEl.add(new Option(target.label, target.uuid));
                    });
                } else {
                    initTypeSelect(list, res.suggested || []);
                    initTargetSelect(withoutSelf(res.targets));
                }
                targetHint = res.windowed ? txt.targetWindowed : txt.targetHint;
                sync();
            })
            .catch(function () {
                loading = null;
                if (cfg.onError) { cfg.onError(txt.choicesFailed); }
            });
        return loading;
    }

    function clearTarget() {
        if (targetEl && targetEl.tomselect) {
            targetEl.tomselect.clear();
        } else if (targetEl) {
            targetEl.value = '';
        }
        sync();
    }

    if (typeEl) { typeEl.addEventListener('change', sync); }
    if (targetEl) { targetEl.addEventListener('change', sync); }
    if (commentEl) {
        makeClearable(commentEl, txt.clear);
        if (cfg.onCommentEnter) {
            commentEl.addEventListener('keydown', function (event) {
                if (event.key !== 'Enter') { return; }
                event.preventDefault();
                cfg.onCommentEnter();
            });
        }
    }
    if (suggestedEl) {
        suggestedEl.addEventListener('click', function (event) {
            var chip = event.target.closest('[data-rel-type]');
            if (!chip || !typeEl.tomselect) { return; }
            if (chip.dataset.relType === selectValue(typeEl)) {
                typeEl.tomselect.clear();
                return;
            }
            typeEl.tomselect.setValue(chip.dataset.relType);
            if (targetEl.tomselect && !selectValue(targetEl)) { targetEl.tomselect.focus(); }
        });
    }

    return {
        texts: txt,
        load: load,
        value: function () {
            var uuid = selectValue(targetEl);
            var ts = targetEl ? targetEl.tomselect : null;
            return {
                type: selectValue(typeEl),
                uuid: uuid,
                option: uuid && ts ? ts.options[uuid] || null : null,
                comment: commentEl ? commentEl.value.trim() : ''
            };
        },
        setTargetHelp: setTargetHelp,
        clearTarget: clearTarget,
        /* Ready for the next one: the relationship picked stays. */
        reset: function () {
            if (commentEl) { commentEl.value = ''; }
            clearTarget();
            if (targetEl && targetEl.tomselect) { targetEl.tomselect.focus(); }
        }
    };
}

document.addEventListener('click', function (e) {
    var btn = e.target.closest('.ov-obj-rel-delete');
    if (!btn) { return; }
    e.preventDefault();
    showConfirmModal({
        title: 'Delete this relationship?',
        body: '<p class="mb-0">' + escapeHtml(btn.dataset.referenceLabel) + '</p>',
        confirmLabel: 'Delete',
        confirmClass: 'btn-danger',
        onConfirm: function () {
            fetch(btn.dataset.deleteUrl, {
                method: 'POST',
                credentials: 'same-origin',
                headers: {
                    'X-Requested-With': 'XMLHttpRequest',
                    'X-CSRF-Token': getCsrfToken()
                }
            })
                .then(function (r) { return r.ok ? r.json() : { saved: false }; })
                .then(function (res) {
                    if (!res || !res.saved) {
                        showToast('The relationship could not be deleted.', 'danger');
                        return;
                    }
                    showToast('Relationship deleted.', 'success');
                    reloadEventViewIndexTab();
                })
                .catch(function () { showToast('The relationship could not be deleted.', 'danger'); });
        }
    });
});

/*******************************
 * Sightings
 * The cell actions of Fields/sightings.ctp (add on the attribute, add on every
 * attribute holding the value, details) and the mass "Sightings" button. A
 * change is announced as `misp:sighting-change` on the document, which the
 * event view's Sightings card listens for.
 *******************************/
function postSighting(url, body) {
    return fetch(url, {
        method: 'POST',
        headers: {
            'X-Requested-With': 'XMLHttpRequest',
            'Content-Type': 'application/x-www-form-urlencoded',
            'X-CSRF-Token': getCsrfToken(),
        },
        body: body,
    }).then(function (r) {
        return r.json().catch(function () {
            return { saved: false, errors: r.status + ' ' + r.statusText };
        });
    });
}

function notifySightingChange(detail) {
    document.dispatchEvent(new CustomEvent('misp:sighting-change', { detail: detail || {} }));
}

function openSightingDetails(ids, context) {
    openModal(baseurl + '/sightings/advanced/' + ids + '/' + (context || 'attribute'), 'xl');
}

function openSelectedSightings() {
    if (typeof selectedItems === 'undefined' || selectedItems.size === 0) return;
    openSightingDetails(Array.from(selectedItems.keys()).join('|'));
}

(function installSightingActions() {
    document.addEventListener('click', function (e) {
        if (!e.target.closest) return;
        var details = e.target.closest('[data-sighting-details]');
        if (details) {
            e.preventDefault();
            openSightingDetails(details.dataset.sightingDetails);
            return;
        }

        var btn = e.target.closest('.sighting-add');
        if (!btn || btn.disabled) return;
        e.preventDefault();
        var attrId = btn.dataset.attributeId;
        var type = btn.dataset.type;
        btn.disabled = true;
        postSighting(baseurl + '/sightings/add/' + attrId,
            'data[Sighting][type]=' + encodeURIComponent(type))
            .then(function (data) {
                if (!data.saved) {
                    showToast(data.errors || data.message || 'Could not add the sighting.', 'danger');
                    return;
                }
                // The attribute may be on the page twice, as a table row and as a card.
                document.querySelectorAll('.sighting-add[data-attribute-id="' + attrId + '"][data-type="' + type + '"]')
                    .forEach(function (add) {
                        var countEl = add.querySelector('.sighting-' + (type === '0' ? 's' : 'f'));
                        if (countEl) countEl.textContent = (parseInt(countEl.textContent, 10) || 0) + 1;
                        add.classList.remove('is-zero');
                    });
                showToast(data.success || 'Sighting added.', 'success');
                notifySightingChange({ attributeId: attrId, type: type });
            })
            .catch(function () {
                showToast('Request failed, please try again.', 'danger');
            })
            .finally(function () {
                btn.disabled = false;
            });
    });
})();


/*******************************
 * Overmind form shared utilities
 * Used by Events/add, Attributes/add, and any form with a
 * distribution TomSelect or non-correlating type logic.
 *******************************/
/* ── Distribution colours / icons ──────────────────────────────────────── */
var DIST_MAP = {
    0: { icon: 'misp-icon misp-icon-organisation misp-simple', bg: '#f8d7da', color: '#842029' },
    1: { icon: 'fas fa-users',                                  bg: '#ffe5b4', color: '#b45309' },
    2: { icon: 'fas fa-network-wired',                          bg: '#e7d3c3', color: '#5a3e2b' },
    3: { icon: 'fas fa-globe',                                  bg: '#d1f7e0', color: '#0f5132' },
    4: { icon: 'misp-icon misp-icon-sharing-group misp-simple', bg: '#6a96ee', color: '#0e146d' },
    5: { icon: 'fas fa-code-fork',                              bg: '#e6b7df', color: '#380f33' },
};
var DIST_UNKNOWN = { icon: 'fas fa-question', bg: '#f1f1f1', color: '#333' };

/* A distribution colour as the theme's --misp-dist-* token over this value. */
function distTone(level, role, value) {
    var token = DIST_MAP[level] ? 'dist-' + level : 'dist-unknown';
    return 'var(--misp-' + token + '-' + role + ', ' + value + ')';
}

function distBadgeStyle(level, cfg, alpha) {
    return 'background:' + distTone(level, 'bg', cfg.bg) + ';'
        + 'color:' + distTone(level, 'fg', cfg.color) + ';'
        + 'border:1px solid ' + distTone(level, 'border', cfg.color + alpha) + ';';
}

function renderDistOption(data, escape) {
    var level = parseInt(data.value, 10);
    var cfg = DIST_MAP[level] || DIST_UNKNOWN;
    return '<div class="d-flex align-items-center gap-2 py-1">'
        + '<span class="badge d-inline-flex align-items-center px-2 py-1" style="'
            + distBadgeStyle(level, cfg, '33') + '">'
        + '<i class="' + cfg.icon + '"></i>'
        + '</span>'
        + '<span>' + escape(data.text) + '</span>'
        + '</div>';
}

function renderDistSelected(data, escape) {
    var level = parseInt(data.value, 10);
    var cfg = DIST_MAP[level] || DIST_UNKNOWN;
    return '<div class="d-flex align-items-center gap-1">'
        + '<span class="badge d-inline-flex align-items-center px-1" style="'
            + distBadgeStyle(level, cfg, '33') + ' font-size:.65rem;">'
        + '<i class="' + cfg.icon + '"></i>'
        + '</span>'
        + '<span>' + escape(data.text) + '</span>'
        + '</div>';
}

/*
 * distBadgeHtml(level, withLabel?, labels?)
 * Renders a small inline distribution badge (icon + optional label).
 * @param {number}  level      Distribution level 0–5
 * @param {boolean} withLabel  Show the text label beside the icon
 * @param {object}  labels     Map of level → label string (e.g. distLevels from PHP)
 */
function distBadgeHtml(level, withLabel, labels) {
    var key = DIST_MAP[level] ? level : 0;
    var d   = DIST_MAP[key];
    var lbl = (withLabel && labels && labels[level]) ? labels[level] : '';
    return '<span class="badge d-inline-flex align-items-center gap-1 px-2 py-1"'
        + ' style="' + distBadgeStyle(key, d, '30') + 'font-weight:500;">'
        + '<i class="' + d.icon + '"></i>'
        + (lbl ? '<span class="ms-1" style="font-size:.7rem;">' + escapeHtml(lbl) + '</span>' : '')
        + '</span>';
}

/*******************************
 * initTagPickerSection
 * The in-form tag picker (Forms/tag_picker_field.ctp): category buttons, a
 * TomSelect search over the current category, and the picked tags drawn
 * below as tag chips with a remove cross.
 *
 * `root` must contain .tag-cat-btn buttons (each with data-cat), a
 * select.tag-picker, .tag-selected and .tag-selected-empty.
 *
 * @param {Element}  root      Section container
 * @param {object}   catData   {<cat>: [{id,name,colour}], collections: [{id,name,tags:[…]}]}
 * @param {Array}    initTags  Pre-selected [{id,name,colour}]
 * @param {object}   [options] localMarker: flag the chips as local tags;
 *                             onChange: called with the selected id array
 * @return {{ids: function}} the current selection
 *******************************/
function initTagPickerSection(root, catData, initTags, options) {
    options = options || {};
    var selEl = root.querySelector('.tag-selected');
    var emptyEl = root.querySelector('.tag-selected-empty');
    var pickerEl = root.querySelector('.tag-picker');

    var selected = {};               /* id(string) -> {id,name,colour} */
    var currentCat = 'all';

    function ids() {
        return Object.keys(selected).map(Number);
    }

    function addTag(tag) {
        if (!tag || tag.id == null) { return; }
        selected[String(tag.id)] = {
            id: tag.id, name: tag.name, colour: tag.colour || '#0088cc'
        };
    }

    function render() {
        var keys = Object.keys(selected);
        emptyEl.classList.toggle('d-none', keys.length > 0);
        selEl.innerHTML = '';
        keys.sort(function (a, b) {
            return selected[a].name.localeCompare(selected[b].name);
        });
        selEl.innerHTML = TagChips.collection(keys.map(function (id) {
            var t = selected[id];
            return { id: t.id, name: t.name, colour: t.colour, local: !!options.localMarker };
        }), { searchUrl: '' });
        selEl.querySelectorAll('.hg-unit').forEach(function (unit) {
            var chip = unit.querySelector('[data-tag-id]');
            if (!chip) { return; }
            var id = chip.getAttribute('data-tag-id');
            var x = document.createElement('button');
            x.type = 'button';
            x.className = 'hg-act';
            x.setAttribute('aria-label', 'Remove');
            x.title = 'Remove';
            x.innerHTML = '&times;';
            x.addEventListener('click', function () {
                delete selected[id];
                render();
            });
            unit.appendChild(x);
        });
        if (typeof options.onChange === 'function') { options.onChange(ids()); }
    }

    function buildOptions(cat) {
        if (cat === 'collections') {
            return (catData.collections || []).map(function (c) {
                return {
                    value: String(c.id), name: c.name,
                    count: (c.tags || []).length, isCollection: true
                };
            });
        }
        return (catData[cat] || []).map(function (t) {
            return { value: String(t.id), name: t.name, colour: t.colour };
        });
    }

    function renderOpt(item, escape) {
        if (item.isCollection) {
            return '<div class="d-flex align-items-center gap-2 py-1">'
                + '<i class="fas fa-layer-group text-tag"></i>'
                + '<span class="text-truncate">'
                + escape(item.name) + '</span>'
                + '<span class="badge bg-light text-muted ms-auto">'
                + (item.count || 0) + '</span></div>';
        }
        return '<div class="py-1">'
            + TagChips.chip({ name: item.name, colour: item.colour }, { searchUrl: '' })
            + '</div>';
    }

    var ts = new TomSelect(pickerEl, {
        valueField: 'value',
        labelField: 'name',
        searchField: ['name'],
        maxItems: 1,
        options: [],
        render: { option: renderOpt, item: renderOpt, option_create: false },
        onItemAdd: function (value) {
            if (currentCat === 'collections') {
                var coll = (catData.collections || []).find(function (c) {
                    return String(c.id) === String(value);
                });
                if (coll) { (coll.tags || []).forEach(addTag); }
            } else {
                var tag = (catData[currentCat] || []).find(function (t) {
                    return String(t.id) === String(value);
                });
                if (tag) { addTag(tag); }
            }
            render();
            var self = this;
            setTimeout(function () { self.clear(true); self.blur(); }, 0);
        }
    });

    function setCategory(cat) {
        currentCat = cat;
        root.querySelectorAll('.tag-cat-btn').forEach(function (b) {
            b.classList.toggle('active', b.getAttribute('data-cat') === cat);
        });
        ts.clear(true);
        ts.clearOptions();
        ts.addOptions(buildOptions(cat));
        ts.refreshOptions(false);
    }

    root.querySelectorAll('.tag-cat-btn').forEach(function (btn) {
        btn.addEventListener('click', function () {
            setCategory(btn.getAttribute('data-cat'));
        });
    });

    (initTags || []).forEach(addTag);
    render();
    var firstBtn = root.querySelector('.tag-cat-btn');
    setCategory(firstBtn ? firstBtn.getAttribute('data-cat') : 'all');

    return { ids: ids };
}

/*******************************
 * loadIndexFilterBrowser
 * Brings the column browser of the index filters (index-filter-browser.js)
 * into a page for a modal that embeds it - modals bring no assets.
 *
 * @param {object} assets {css: {path, url}, js: {path, url}, extraCss: [{path, url}]},
 *                        from Modals/index_filter_browser_assets.ctp
 * @return {Promise} resolves once IndexFilterBrowser.mount() can be called
 *******************************/
function loadIndexFilterBrowser(assets) {
    // A page that drew the browser before still lacks the stylesheets another host asks for.
    [assets.css].concat(assets.extraCss || []).forEach(function (css) {
        if (!document.querySelector('link[href^="' + css.path + '"]')) {
            var link = document.createElement('link');
            link.rel = 'stylesheet';
            link.href = css.url;
            document.head.appendChild(link);
        }
    });
    // A copy from before mount() existed, kept by a page opened before an upgrade, cannot host it.
    if (window.IndexFilterBrowser) {
        return window.IndexFilterBrowser.mount ? Promise.resolve() : Promise.reject();
    }
    return new Promise(function (resolve, reject) {
        var script = document.createElement('script');
        script.src = assets.js.url;
        script.onload = resolve;
        script.onerror = reject;
        document.head.appendChild(script);
    });
}

/**
 * The `d-none` toggle a choice field can drive on another block — the
 * distribution field revealing its sharing group. Returns a function to call
 * with the current value; a group that declares no reveal gets a no-op, so
 * callers never branch.
 */
function choiceRevealBinder(group) {
    var expected = group.dataset.choiceRevealValue;
    var target = group.dataset.choiceRevealTarget
        ? document.querySelector(group.dataset.choiceRevealTarget)
        : null;
    if (!target || expected === undefined) {
        return function () {};
    }
    return function (current) {
        target.classList.toggle('d-none', String(current) !== expected);
    };
}

/*******************************
 * initChoiceCards
 * Wires every card-based radio group inside `container` — the markup of
 * Elements/genericElementsBS5/Forms/choice_cards.ctp, which the distribution
 * field, the analysis level and the threat level are all built from.
 *
 * The hidden <select> stays the value: the cards only mirror it, and a click
 * fires a real `change` on it so host forms (an object's review pane, a
 * warning banner) keep listening to the select and to nothing else.
 *
 * Idempotent — a group is bound once, so calling this on a container that is
 * already live costs nothing.
 * @param {Element|Document} [container]  defaults to the whole document
 *******************************/
function initChoiceCards(container) {
    var scope = container || document;

    scope.querySelectorAll('[data-choice-cards]').forEach(function (group) {
        if (group.dataset.choiceBound) { return; }
        group.dataset.choiceBound = '1';

        var select = group.querySelector('[data-choice-input]');
        var cards = Array.prototype.slice.call(
            group.querySelectorAll('[data-choice-value]')
        );
        if (!select || !cards.length) { return; }

        var reveal = choiceRevealBinder(group);
        var revealTarget = group.dataset.choiceRevealTarget
            ? document.querySelector(group.dataset.choiceRevealTarget)
            : null;

        function sync() {
            var current = String(select.value);
            var hit = false;
            cards.forEach(function (card) {
                var on = card.dataset.choiceValue === current;
                if (on) { hit = true; }
                card.classList.toggle('is-selected', on);
                card.setAttribute('aria-checked', on ? 'true' : 'false');
                /* Only the selected card is in the tab order, so the group is
                   one tab stop and the arrow keys move within it. */
                card.tabIndex = on ? 0 : -1;
            });
            /* A value with no card of its own (a level the form dropped) would
               otherwise leave the group unreachable by keyboard. */
            if (!hit) { cards[0].tabIndex = 0; }
            reveal(current);
        }

        function pick(card) {
            if (card.dataset.choiceValue === String(select.value)) { return; }
            select.value = card.dataset.choiceValue;
            select.dispatchEvent(new Event('change', { bubbles: true }));
        }

        var steps = {
            ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1
        };

        cards.forEach(function (card, index) {
            card.addEventListener('click', function () { pick(card); });
            card.addEventListener('keydown', function (e) {
                if (e.key === ' ' || e.key === 'Enter') {
                    e.preventDefault();
                    pick(card);
                    return;
                }
                if (!(e.key in steps)) { return; }
                e.preventDefault();
                var next = cards[
                    (index + steps[e.key] + cards.length) % cards.length
                ];
                pick(next);
                next.focus();
            });
        });

        select.addEventListener('change', sync);
        sync();

        /* The sharing-group select the distribution field reveals is a
           .tom-select, and a full page has nothing else that would init it. */
        if (revealTarget && typeof initTomSelect === 'function') {
            initTomSelect(revealTarget);
        }
    });
}
window.initChoiceCards = initChoiceCards;

/*******************************
 * initChoiceSliders
 * Wires every slider-based choice inside `container` — the markup of
 * Elements/genericElementsBS5/Forms/choice_slider.ctp.
 *
 * The slider's own number is a position in the scale, never the value: option
 * `i` of the hidden <select> is what stop `i` posts, and the select stays the
 * one thing host forms read and listen on.
 *
 * Idempotent, like initChoiceCards.
 * @param {Element|Document} [container]  defaults to the whole document
 *******************************/
function initChoiceSliders(container) {
    var scope = container || document;

    scope.querySelectorAll('[data-choice-slider]').forEach(function (group) {
        if (group.dataset.choiceBound) { return; }
        group.dataset.choiceBound = '1';

        var select = group.querySelector('[data-choice-input]');
        var range = group.querySelector('[data-choice-slider-input]');
        var readout = group.querySelector('[data-slider-value]');
        var subLine = group.querySelector('[data-slider-sub]');
        var ticks = Array.prototype.slice.call(
            group.querySelectorAll('[data-slider-index]')
        );
        if (!select || !range || !select.options.length) { return; }

        var reveal = choiceRevealBinder(group);
        var last = select.options.length - 1;

        /* The stop's colour and gloss live on its tick, so repainting is a
           read off the DOM rather than a table shipped in a data attribute. */
        function paint(index) {
            var option = select.options[index];
            var tick = ticks[index];
            if (!option) { return; }

            group.style.setProperty(
                '--ov-slider-fill', (last > 0 ? (index / last) * 100 : 0) + '%'
            );
            group.style.setProperty(
                '--ov-slider-tone',
                (tick && tick.style.getPropertyValue('--ov-slider-tone'))
                    || 'var(--ov-slider-accent)'
            );

            if (readout) { readout.textContent = option.text; }
            if (subLine) { subLine.textContent = tick ? tick.dataset.sub : ''; }
            range.setAttribute('aria-valuetext', option.text);

            ticks.forEach(function (t, i) {
                t.classList.toggle('is-current', i === index);
            });
            reveal(option.value);
        }

        function pick(index) {
            var bounded = Math.max(0, Math.min(last, index));
            range.value = bounded;
            paint(bounded);
            if (select.selectedIndex === bounded) { return; }
            select.selectedIndex = bounded;
            /* Host forms listen on the select and on nothing else. */
            select.dispatchEvent(new Event('change', { bubbles: true }));
        }

        /* `input` for the drag, so the readout follows the thumb. */
        range.addEventListener('input', function () { pick(+range.value); });

        /* The tick labels are a mouse shortcut, not a control: the range is
           the focusable one, and it already reaches every stop by keyboard. */
        ticks.forEach(function (tick) {
            tick.addEventListener('click', function () {
                pick(+tick.dataset.sliderIndex);
                range.focus();
            });
        });

        /* Something setting the select directly (a template prefill) must not
           leave the slider behind. */
        select.addEventListener('change', function () {
            if (+range.value !== select.selectedIndex) {
                range.value = select.selectedIndex;
                paint(select.selectedIndex);
            }
        });

        paint(+range.value);
    });
}
window.initChoiceSliders = initChoiceSliders;

/**
 * The badge a choice_select draws beside an option — the same tile
 * renderDistOption/renderDistSelected build for the distribution selects, but
 * fed from the element's own glyph table instead of DIST_MAP, so a field that
 * is not distribution gets one too.
 *
 * @param {Object} entry  {icon, tone, toneBg} for the option, or null
 * @param {boolean} small the closed control's badge, tighter than a row's
 * @returns {HTMLElement|null}
 */
function choiceBadge(entry, small) {
    if (!entry || !entry.icon) { return null; }
    var badge = document.createElement('span');
    badge.className = 'badge d-inline-flex align-items-center '
        + (small ? 'px-1' : 'px-2 py-1');
    badge.style.background = entry.toneBg || 'transparent';
    badge.style.color = entry.tone || 'inherit';
    /* `33` is 20% alpha on the tone — the border every distribution badge in
       the theme wears. */
    badge.style.border = '1px solid '
        + (entry.toneBorder || (entry.tone || 'transparent') + '33');
    if (small) { badge.style.fontSize = '.65rem'; }

    var icon = document.createElement('i');
    icon.className = entry.icon;
    badge.appendChild(icon);
    return badge;
}

/**
 * TomSelect render callback for a choice_select: the option's badge, then its
 * wording. `small` picks the closed control's tighter shape.
 */
function choiceSelectRenderer(glyphs, small) {
    return function (data) {
        var row = document.createElement('div');
        row.className = 'd-flex align-items-center '
            + (small ? 'gap-1' : 'gap-2 py-1');

        var badge = choiceBadge(glyphs[String(data.value)], small);
        if (badge) { row.appendChild(badge); }

        var label = document.createElement('span');
        /* textContent, not the escape() helper: the wording never reaches the
           DOM as markup, so nothing can be smuggled through an option title. */
        label.textContent = data.text;
        row.appendChild(label);
        return row;
    };
}

/*******************************
 * initChoiceSelects
 * Wires every compact choice inside `container` — the markup of
 * Elements/genericElementsBS5/Forms/choice_select.ctp, the one-line shape of
 * the same field the cards draw as tiles.
 *
 * It builds the TomSelect itself rather than leaving it to initTomSelect():
 * the badges are the whole point of this shape, and they live in the render
 * callbacks. Here the <select> is the control, not a mirror of one, so there is
 * no value to keep in sync — only the reveal the cards also drive.
 *
 * Idempotent, like initChoiceCards.
 * @param {Element|Document} [container]  defaults to the whole document
 *******************************/
function initChoiceSelects(container) {
    var scope = container || document;

    scope.querySelectorAll('[data-choice-select]').forEach(function (group) {
        if (group.dataset.choiceBound) { return; }
        group.dataset.choiceBound = '1';

        var select = group.querySelector('[data-choice-input]');
        if (!select) { return; }

        var glyphs = {};
        group.querySelectorAll('[data-choice-icon]').forEach(function (node) {
            glyphs[node.dataset.choiceIcon] = {
                icon: node.dataset.icon,
                tone: node.dataset.tone,
                toneBg: node.dataset.toneBg,
                toneBorder: node.dataset.toneBorder
            };
        });

        var reveal = choiceRevealBinder(group);
        var revealTarget = group.dataset.choiceRevealTarget
            ? document.querySelector(group.dataset.choiceRevealTarget)
            : null;

        function sync() {
            reveal(String(select.value));
        }

        if (typeof TomSelect === 'function' && !select.tomselect) {
            new TomSelect(select, {
                create: false,
                persist: false,
                render: {
                    option: choiceSelectRenderer(glyphs, false),
                    item: choiceSelectRenderer(glyphs, true)
                },
                onChange: sync
            });
        } else {
            select.addEventListener('change', sync);
        }
        sync();

        /* The sharing-group select this reveals is a .tom-select, and a full
           page has nothing else that would init it — same as the cards. */
        if (revealTarget && typeof initTomSelect === 'function') {
            initTomSelect(revealTarget);
        }
    });
}
window.initChoiceSelects = initChoiceSelects;

function initChoiceFields(container) {
    initChoiceCards(container);
    initChoiceSliders(container);
    initChoiceSelects(container);
}
window.initChoiceFields = initChoiceFields;

document.addEventListener('DOMContentLoaded', function () {
    initChoiceFields(document);
});

/**
 * The submit a JSON box can refuse, installed once for the whole page rather
 * than once per form.
 *
 * It listens on the document in the capture phase, so it decides before any
 * submit handler the form itself carries and those can read its decision off
 * `event.defaultPrevented` — a form that swaps itself for a progress spinner
 * on submit (the event import) would otherwise hide itself behind a spinner
 * for an import the field then refused. For the same reason it does not
 * stopPropagation: a host handler still has to see the event to know it was
 * turned down.
 */
var jsonSubmitGuardInstalled = false;
function installJsonSubmitGuard() {
    if (jsonSubmitGuardInstalled) { return; }
    jsonSubmitGuardInstalled = true;

    document.addEventListener('submit', function (e) {
        var form = e.target;
        if (!form || !form.querySelectorAll) { return; }

        var offender = null;
        form.querySelectorAll('[data-json-field] [data-json-input]')
            .forEach(function (node) {
                if (offender) { return; }
                var field = node.jsonField;
                if (!field) { return; }
                /* A hidden box is one the form swapped out (the user setting
                   whose value became a select, a collapsed accordion section):
                   refusing the submit over a box nobody can see would be a
                   dead end. */
                if (node.offsetParent === null) { return; }
                if (!field.check()) { offender = node; }
            });

        if (offender) {
            e.preventDefault();
            offender.focus();
        }
    }, true);
}

/**
 * A refused field: `.is-invalid` on it, the red of the box around it, and one
 * `.ov-field-error` line under that box, worded by `message` or by the field's
 * `data-required-msg`. It clears as the user types.
 */
function fieldBox(field) {
    return field.closest('.input-group, .ov-form-field')
        || (field.tomselect && field.tomselect.wrapper)
        || field;
}

function fieldErrorLine(field) {
    var next = fieldBox(field).nextElementSibling;
    return next && next.classList.contains('ov-field-error') ? next : null;
}

function markFieldValid(field) {
    field.classList.remove('is-invalid');
    fieldBox(field).classList.remove('is-invalid', 'is-invalid-field');
    var msg = fieldErrorLine(field);
    if (msg) { msg.remove(); }
}

function markFieldInvalid(field, message) {
    var box = fieldBox(field);
    var text = message || field.dataset.requiredMsg || 'This field is required.';
    field.classList.add('is-invalid');
    if (field.tomselect) { field.tomselect.wrapper.classList.add('is-invalid'); }
    if (box.classList.contains('ov-form-field')) { box.classList.add('is-invalid-field'); }

    var msg = fieldErrorLine(field);
    if (msg) {
        (msg.querySelector('span') || msg).textContent = text;
        return;
    }
    msg = document.createElement('div');
    msg.className = 'ov-field-error';
    var icon = document.createElement('i');
    icon.className = 'fas fa-circle-exclamation';
    var line = document.createElement('span');
    line.textContent = text;
    msg.appendChild(icon);
    msg.appendChild(line);
    box.parentNode.insertBefore(msg, box.nextSibling);

    function onEdit() {
        if (!String(field.value).trim()) { return; }
        markFieldValid(field);
        field.removeEventListener('input', onEdit);
        field.removeEventListener('change', onEdit);
    }
    field.addEventListener('input', onEdit);
    field.addEventListener('change', onEdit);
}

/**
 * The refusal of an empty `required` field, for a form marked
 * `data-required-guard`. Forms are `novalidate`, so the browser says nothing.
 * Installed once on the document in the capture phase, like
 * installJsonSubmitGuard, whose boxes it leaves alone.
 */
var requiredFieldGuardInstalled = false;
function installRequiredFieldGuard() {
    if (requiredFieldGuardInstalled) { return; }
    requiredFieldGuardInstalled = true;

    document.addEventListener('submit', function (e) {
        var form = e.target;
        if (!form || !form.matches || !form.matches('[data-required-guard]')) {
            return;
        }
        var first = null;
        form.querySelectorAll('[required]').forEach(function (field) {
            if (field.disabled || field.closest('[data-json-field], [data-date-field]')) { return; }
            if (field.type === 'checkbox' || field.type === 'radio') { return; }
            if (String(field.value).trim()) {
                markFieldValid(field);
                return;
            }
            markFieldInvalid(field);
            if (!first) { first = field; }
        });
        if (first) {
            e.preventDefault();
            (first.tomselect || first).focus();
        }
    }, true);
}
installRequiredFieldGuard();

/*******************************
 * installLengthGuards
 * A form field carries its column's length as `maxlength` (MispFormHelper), and
 * the browser cuts a paste at that length without a word — so say it did. A
 * free-text box outside a POST form is a search or a filter: its text ends up
 * in the URL, where nginx answers 414 long before any column is reached, so it
 * gets a cap of its own the first time it is focused.
 *******************************/
var SEARCH_MAX_LENGTH = 512;
var lengthGuardsInstalled = false;
function installLengthGuards() {
    if (lengthGuardsInstalled) { return; }
    lengthGuardsInstalled = true;

    function isTextField(el) {
        if (el instanceof HTMLTextAreaElement) { return true; }
        return el instanceof HTMLInputElement
            && ['text', 'search', 'email', 'url', 'tel', ''].indexOf(el.type) !== -1;
    }

    document.addEventListener('focusin', function (e) {
        var el = e.target;
        if (!(el instanceof HTMLInputElement) || !isTextField(el)) { return; }
        if (el.hasAttribute('maxlength')) { return; }
        var form = el.form || el.closest('form');
        if (form && String(form.getAttribute('method') || '').toLowerCase() === 'post') { return; }
        el.maxLength = SEARCH_MAX_LENGTH;
    }, true);

    document.addEventListener('paste', function (e) {
        var el = e.target;
        if (!isTextField(el) || !(el.maxLength > 0) || !e.clipboardData) { return; }
        var pasted = e.clipboardData.getData('text').length;
        var kept = el.value.length - ((el.selectionEnd || 0) - (el.selectionStart || 0));
        if (kept + pasted <= el.maxLength) { return; }

        var anchor = fieldBox(el);
        var next = anchor.nextElementSibling;
        if (next && next.classList.contains('ov-length-notice')) { next.remove(); }
        var msg = document.createElement('div');
        msg.className = 'ov-field-error ov-length-notice';
        var icon = document.createElement('i');
        icon.className = 'fas fa-scissors';
        var text = document.createElement('span');
        text.textContent = 'The pasted text was cut to ' + el.maxLength + ' characters, the most this field can hold.';
        msg.appendChild(icon);
        msg.appendChild(text);
        anchor.parentNode.insertBefore(msg, anchor.nextSibling);

        // The paste fires an input event of its own; only a later edit clears.
        setTimeout(function () {
            el.addEventListener('input', function () { msg.remove(); }, { once: true });
        }, 0);
    }, true);
}
installLengthGuards();

/*******************************
 * installOnDemandActions
 * One delegated listener for every IndexTable/Fields/on_demand cell: GET the
 * cell's url, or POST its text box as `value`, and list the JSON answer's
 * keys under the button — or the `errors` of a refused one.
 ******************************/
var onDemandActionsInstalled = false;
function installOnDemandActions() {
    if (onDemandActionsInstalled) { return; }
    onDemandActionsInstalled = true;

    function line(key, value, className) {
        var row = document.createElement('div');
        if (className) { row.className = className; }
        if (key !== null) {
            var label = document.createElement('span');
            label.className = 'fw-semibold';
            label.textContent = key + ': ';
            row.appendChild(label);
        }
        row.appendChild(document.createTextNode(
            value !== null && typeof value === 'object' ? JSON.stringify(value) : String(value)
        ));
        return row;
    }

    function run(cell) {
        var result = cell.querySelector('[data-on-demand-result]');
        var input = cell.querySelector('[data-on-demand-value]');
        var options = {
            credentials: 'same-origin',
            headers: {'X-Requested-With': 'XMLHttpRequest', 'Accept': 'application/json'}
        };
        if (input) {
            options.method = 'POST';
            options.headers['Content-Type'] = 'application/x-www-form-urlencoded';
            options.body = new URLSearchParams({value: input.value.trim()}).toString();
        }
        result.replaceChildren(line(null, cell.dataset.running || '…', 'text-muted'));
        fetch(cell.dataset.url, options)
            .then(function (r) {
                return r.json().catch(function () { return null; }).then(function (data) {
                    return {ok: r.ok, status: r.status, data: data};
                });
            })
            .then(function (answer) {
                var data = answer.data;
                if (!answer.ok || !data || typeof data !== 'object') {
                    var reason = data && (data.errors || data.message || data.name);
                    result.replaceChildren(
                        line(null, 'Error ' + answer.status, 'text-danger fw-semibold'),
                        line(null, reason || '', 'text-danger')
                    );
                    return;
                }
                result.replaceChildren.apply(result, Object.keys(data).map(function (key) {
                    return line(key, data[key]);
                }));
            })
            .catch(function (err) {
                result.replaceChildren(line(null, String(err), 'text-danger'));
            });
    }

    document.addEventListener('click', function (e) {
        var button = e.target.closest('[data-on-demand-run]');
        if (button) { run(button.closest('[data-on-demand]')); }
    });
    document.addEventListener('keydown', function (e) {
        if (e.key !== 'Enter' || !e.target.matches('[data-on-demand-value]')) { return; }
        e.preventDefault();
        run(e.target.closest('[data-on-demand]'));
    });
}
installOnDemandActions();

/*******************************
 * initJsonFields
 * Wires every JSON box inside `container` — the markup of
 * Elements/genericElementsBS5/Forms/json_field.ctp.
 *
 * What a bound field does on its own:
 *   - parses as it is typed, and says so in the badge beside its label
 *   - reports the parser's complaint, with the line it points at, under the
 *     box, and reddens that number in the gutter
 *   - re-indents on Format, and restores a default on Reset
 *   - indents with Tab instead of leaving the field
 *   - refuses a submit that would send a broken document, or an empty one for
 *     a required field (see installJsonSubmitGuard)
 *
 * What a host adds, from a `misp:json-change` listener on the textarea:
 *   a reading of the value it just parsed (`setPreview`), a complaint of its
 *   own about a document that parses but says something the endpoint will not
 *   understand (`setProblem`), or its own wording in the badge (`setStatus`).
 *   `event.detail` carries {field, valid, empty, parsed, raw}, and `field` is
 *   the same API, also reachable as `textarea.jsonField`.
 *
 * Idempotent: binding the same container twice binds nothing twice.
 * @param {Element|Document} [container]  defaults to the whole document
 *******************************/
function initJsonFields(container) {
    var scope = container || document;

    scope.querySelectorAll('[data-json-field]').forEach(function (wrap) {
        if (wrap.dataset.jsonBound) { return; }
        wrap.dataset.jsonBound = '1';

        var input = wrap.querySelector('[data-json-input]');
        if (!input) { return; }

        var box = wrap.querySelector('[data-json-box]');
        var statusEl = wrap.querySelector('[data-json-status]');
        var errorEl = wrap.querySelector('[data-json-error]');
        var gutter = wrap.querySelector('[data-json-gutter] .ov-json-gutter-inner');
        var previewEl = wrap.querySelector('[data-json-preview]');
        var previewWrap = wrap.querySelector('[data-json-preview-wrap]');

        var shape = wrap.dataset.jsonShape || 'any';
        var required = wrap.dataset.jsonRequired === '1';
        var allowXml = wrap.dataset.jsonXml === '1';

        /* CakePHP 2 counts spellcheck among its minimized attributes, so a
           template cannot write spellcheck="false" through FormHelper at all —
           and a spellchecked JSON document is underlined on every key. */
        input.spellcheck = false;

        /* The element hands its wordings over as data attributes so they stay
           translatable; a field rendered without them still works. */
        var d = wrap.dataset;
        var L = {
            empty: d.lEmpty || 'Waiting for input',
            valid: d.lValid || 'Valid',
            invalid: d.lInvalid || 'Invalid JSON',
            object: d.lObject || 'The value has to be a JSON object.',
            array: d.lArray || 'The value has to be a JSON array.',
            required: d.lRequired || 'Please fill this field in.',
            keys: d.lKeys || '%s key(s)',
            items: d.lItems || '%s item(s)',
            line: d.lLine || 'line %s',
            problem: d.lProblem || 'Check the content',
            xml: d.lXml || 'XML document'
        };

        var lineCount = -1;
        var errorLine = 0;
        var state = {
            valid: false, empty: true, xml: false, parsed: undefined, raw: ''
        };

        /* ── Badge, error line, gutter ── */

        function setStatus(kind, text) {
            if (!statusEl) { return; }
            statusEl.className = 'badge ov-json-status bg-' + kind;
            statusEl.textContent = text;
        }

        /* `soft` writes the message without reddening the box: the value is
           not what the parser refused, so the field is not in an error state. */
        function setError(message, soft) {
            if (box) { box.classList.toggle('is-invalid-field', !!message && !soft); }
            if (!errorEl) { return; }
            errorEl.classList.toggle('d-none', !message);
            errorEl.querySelector('span').textContent = message || '';
        }

        /* A host's complaint about a document that parses but says something
           the endpoint will not understand. It reads as a warning rather than
           a rejection, and it does not stop the submit — a host that wants to
           refuse one says so from its own submit handler. */
        function setProblem(message) {
            if (!message) { return; }
            /* Not L.invalid: the document parsed, so calling it invalid JSON
               would send the reader looking for a syntax error there is
               none of. */
            setStatus('warning', L.problem);
            setError(message, true);
        }

        function paintGutter() {
            if (!gutter) { return; }
            var count = state.raw.length ? state.raw.split('\n').length : 1;
            if (count !== lineCount) {
                lineCount = count;
                // The gutter is as wide as its longest number: line 100 must not wrap.
                wrap.style.setProperty('--ov-json-digits', String(count).length);
                var rows = '';
                for (var i = 1; i <= count; i++) {
                    rows += '<div>' + i + '</div>';
                }
                gutter.innerHTML = rows;
            }
            gutter.querySelectorAll('.is-error').forEach(function (node) {
                node.classList.remove('is-error');
            });
            if (errorLine > 0 && errorLine <= count) {
                gutter.children[errorLine - 1].classList.add('is-error');
            }
            gutter.style.transform = 'translateY(' + (-input.scrollTop) + 'px)';
        }

        /* Where the parser stopped, as a line number, or 0 when it cannot be
           had. Firefox and Safari name the line; V8 names a character offset
           and, in recent versions, the line beside it — except for its
           "Unexpected token" messages, which carry neither and quote a window
           of the document instead. There the token's place inside that window
           is the position, but only when the window holds one candidate for
           it: a number pointing at the wrong line is worse than none, so
           anything ambiguous highlights nothing and leaves the message, which
           quotes the text itself, to say where to look. */
        function locate(message, raw) {
            var m = /line (\d+)/.exec(message);
            if (m) { return +m[1]; }
            m = /position (\d+)/.exec(message);
            if (m) {
                return raw.slice(0, Math.min(+m[1], raw.length)).split('\n').length;
            }
            m = /^Unexpected token '(.)', (?:\.\.\.)?"([\s\S]*)"(?:\.\.\.)? is not valid JSON$/
                .exec(message);
            if (!m) { return 0; }

            var token = m[1];
            var window_ = m[2];
            var at = raw.indexOf(window_);
            if (at === -1) { return 0; }
            /* A bare word V8 choked on opens a value or a key, so it follows a
               separator; that is what tells it from the same letter inside a
               string next to it. */
            var pattern = '(?:^|[:,\\[{\\s])'
                + token.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
            var hits = window_.match(new RegExp(pattern, 'g'));
            if (!hits || hits.length !== 1) { return 0; }

            var idx = window_.search(new RegExp(pattern));
            /* The match may start on the separator before the token. */
            while (window_.charAt(idx) !== token) { idx++; }
            return raw.slice(0, at + idx).split('\n').length;
        }

        /* ── Reading the value ── */

        function summary(parsed) {
            if (Array.isArray(parsed)) {
                return L.items.replace('%s', parsed.length);
            }
            if (parsed && typeof parsed === 'object') {
                return L.keys.replace('%s', Object.keys(parsed).length);
            }
            return L.valid;
        }

        function shapeProblem(parsed) {
            if (shape === 'object') {
                var isObject = parsed && typeof parsed === 'object'
                    && !Array.isArray(parsed);
                return isObject ? null : L.object;
            }
            if (shape === 'array') {
                return Array.isArray(parsed) ? null : L.array;
            }
            return null;
        }

        function refresh() {
            var raw = input.value.trim();
            state = {
                valid: false,
                empty: raw === '',
                xml: allowXml && raw.charAt(0) === '<',
                parsed: undefined,
                raw: input.value
            };
            errorLine = 0;

            if (state.empty) {
                setStatus('secondary', L.empty);
                setError(null);
                setPreview(null);
            } else if (state.xml) {
                setStatus('success', L.xml);
                setError(null);
                setPreview(null);
            } else {
                var parsed;
                var failure = null;
                try {
                    parsed = JSON.parse(raw);
                } catch (e) {
                    failure = e.message;
                }

                if (failure !== null) {
                    errorLine = locate(failure, raw);
                    setStatus('danger', L.invalid);
                    setError(errorLine && !/line \d+/.test(failure)
                        ? failure + ' — ' + L.line.replace('%s', errorLine)
                        : failure);
                    setPreview(null);
                } else {
                    var problem = shapeProblem(parsed);
                    if (problem) {
                        setStatus('danger', L.invalid);
                        setError(problem);
                        setPreview(null);
                    } else {
                        state.valid = true;
                        state.parsed = parsed;
                        setStatus('success', summary(parsed));
                        setError(null);
                    }
                }
            }

            paintGutter();

            /* Last word to the host: it knows what the endpoint accepts. */
            input.dispatchEvent(new CustomEvent('misp:json-change', {
                bubbles: true,
                detail: {
                    field: api,
                    valid: state.valid,
                    empty: state.empty,
                    xml: state.xml,
                    parsed: state.parsed,
                    raw: state.raw
                }
            }));
        }

        /* ── The box a host fills from the parsed value ── */

        function setPreview(node) {
            if (!previewEl) { return; }
            previewEl.innerHTML = '';
            if (node) { previewEl.appendChild(node); }
            if (previewWrap) { previewWrap.classList.toggle('d-none', !node); }
        }

        /* ── Editing ── */

        input.addEventListener('input', refresh);
        input.addEventListener('scroll', function () {
            if (gutter) {
                gutter.style.transform = 'translateY(' + (-input.scrollTop) + 'px)';
            }
        });

        /* Tab indents rather than leaving the field — in a box where the
           indentation is the readability, losing it to focus traversal is the
           surprising behaviour. Shift+Tab still leaves, so nothing is trapped:
           it takes back one level only when there is one to take back. */
        input.addEventListener('keydown', function (e) {
            if (e.key !== 'Tab' || e.ctrlKey || e.altKey || e.metaKey) { return; }
            var start = input.selectionStart;
            var value = input.value;
            var lineStart = value.lastIndexOf('\n', start - 1) + 1;

            if (e.shiftKey) {
                var indent = /^ {1,4}/.exec(value.slice(lineStart, start));
                if (!indent) { return; }
                e.preventDefault();
                input.value = value.slice(0, lineStart)
                    + value.slice(lineStart + indent[0].length);
                input.setSelectionRange(start - indent[0].length, start - indent[0].length);
            } else {
                e.preventDefault();
                var end = input.selectionEnd;
                input.value = value.slice(0, start) + '    ' + value.slice(end);
                input.setSelectionRange(start + 4, start + 4);
            }
            refresh();
        });

        var formatBtn = wrap.querySelector('[data-json-format]');
        if (formatBtn) {
            /* Only when it parses: re-indenting a broken document would mean
               guessing at it, and it is what has to be read to be fixed. */
            formatBtn.addEventListener('click', function () {
                try {
                    input.value = JSON.stringify(JSON.parse(input.value), null, 4);
                } catch (e) { /* refresh() reports it */ }
                refresh();
                input.focus();
            });
        }

        var resetBtn = wrap.querySelector('[data-json-reset]');
        if (resetBtn) {
            resetBtn.addEventListener('click', function () {
                input.value = resetBtn.dataset.jsonReset || '';
                refresh();
            });
        }

        installJsonSubmitGuard();

        var api = {
            input: input,
            refresh: refresh,
            isValid: function () { return state.valid; },
            isEmpty: function () { return state.empty; },
            isXml: function () { return state.xml; },
            get: function () { return state.parsed; },
            setStatus: setStatus,
            setError: setError,
            setProblem: setProblem,
            setPreview: setPreview,
            /* True when the value may go out: a filled field has to parse, and
               a required one has to be filled. */
            check: function () {
                if (state.empty) {
                    if (!required) { return true; }
                    setStatus('danger', L.invalid);
                    setError(L.required);
                    return false;
                }
                return state.valid || state.xml;
            }
        };
        input.jsonField = api;
        wrap.jsonField = api;

        refresh();
    });
}
window.initJsonFields = initJsonFields;

document.addEventListener('DOMContentLoaded', function () {
    initJsonFields(document);
});

/*******************************
 * initDateFields
 * Binds every date picker inside `container` — the markup of
 * Elements/genericElementsBS5/Forms/date_field.ctp. The user types or picks
 * DD/MM/YYYY [HH:MM:SS]; the hidden text input posts ISO. All in UTC.
 *
 * Each field exposes `wrap.ovDateField` (also on the posted input):
 * get(), set(iso), clear(), open(), close(), validate(show), focus().
 * The posted input fires `input` + `change` whenever its value moves, which is
 * what a host script listens to.
 *
 * Idempotent, like initJsonFields.
 * @param {Element|Document} [container]  defaults to the whole document
 *******************************/
var dateSubmitGuardInstalled = false;

/* A modal header's block description (modal_header's descriptionHtml): clamped
 * by CSS, with a Show more once the text runs past the clamp. Measured when the
 * modal is shown, since a hidden one has no height. */
function initModalAbout(container) {
    (container || document).querySelectorAll('[data-modal-about]').forEach(function (about) {
        var text = about.querySelector('[data-modal-about-text]');
        var more = about.querySelector('[data-modal-about-more]');
        if (!text || !more || about.classList.contains('is-open') || !text.clientHeight) { return; }
        more.classList.toggle('d-none', text.scrollHeight <= text.clientHeight + 1);
    });
}
window.initModalAbout = initModalAbout;

document.addEventListener('shown.bs.modal', function (e) { initModalAbout(e.target); });
document.addEventListener('click', function (e) {
    var more = e.target.closest('[data-modal-about-more]');
    if (!more) { return; }
    var about = more.closest('[data-modal-about]');
    if (!more.dataset.more) { more.dataset.more = more.textContent; }
    var open = about.classList.toggle('is-open');
    more.textContent = open ? more.dataset.less : more.dataset.more;
});

function initDateFields(container) {
    var scope = container || document;
    installDateSubmitGuard();

    scope.querySelectorAll('[data-date-field]').forEach(function (wrap) {
        if (wrap.dataset.dateBound) { return; }
        wrap.dataset.dateBound = '1';
        bindDateField(wrap);
    });
}
window.initDateFields = initDateFields;

document.addEventListener('DOMContentLoaded', function () {
    initDateFields(document);
});

/* One capture-phase listener for every form, like the JSON guard: it decides
 * before a form's own handler, which can read event.defaultPrevented. */
function installDateSubmitGuard() {
    if (dateSubmitGuardInstalled) { return; }
    dateSubmitGuardInstalled = true;

    document.addEventListener('submit', function (e) {
        var form = e.target;
        if (!form || !form.querySelectorAll) { return; }
        var first = null;
        form.querySelectorAll('[data-date-field]').forEach(function (wrap) {
            var api = wrap.ovDateField;
            if (api && api.validate(true) && !first) { first = api; }
        });
        if (first) {
            e.preventDefault();
            first.focus();
        }
    }, true);
}

var ovDate = (function () {
    function pad(n) { return (n < 10 ? '0' : '') + n; }
    function num(s) { return s === undefined || s === '' ? 0 : parseInt(s, 10); }

    function fromTime(t) {
        var d = new Date(t);
        return {
            y: d.getUTCFullYear(), m: d.getUTCMonth() + 1, d: d.getUTCDate(),
            h: d.getUTCHours(), i: d.getUTCMinutes(), s: d.getUTCSeconds()
        };
    }

    function toTime(p) {
        return Date.UTC(p.y, p.m - 1, p.d, p.h, p.i, p.s);
    }

    function dayOf(p) {
        return Date.UTC(p.y, p.m - 1, p.d);
    }

    /* Date() rolls 31/02 over into March, so compare the parts back: that is
     * what rejects a day the month does not have. */
    function make(y, m, d, h, i, s) {
        if (y < 1000 || h > 23 || i > 59 || s > 59) { return null; }
        var p = fromTime(Date.UTC(y, m - 1, d, h, i, s));
        return (p.y === y && p.m === m && p.d === d) ? p : null;
    }

    /* DD/MM/YYYY [HH:MM[:SS]], or ISO as MISP stores it — offset and
     * fractional seconds included, so pasting a value out of MISP works. */
    function parse(text) {
        var v = String(text || '').trim();
        if (!v) { return null; }
        var r = v.match(/^(\d{1,2})[\/.\-](\d{1,2})[\/.\-](\d{4})(?:[\sT,]+(\d{1,2}):(\d{2})(?::(\d{2}))?)?$/);
        if (r) {
            return make(num(r[3]), num(r[2]), num(r[1]), num(r[4]), num(r[5]), num(r[6]));
        }
        r = v.match(/^(\d{4})-(\d{1,2})-(\d{1,2})(?:[\sT](\d{1,2}):(\d{2})(?::(\d{2}))?(?:[.,]\d+)?\s*(Z|[+-]\d{2}:?\d{2})?)?$/i);
        if (!r) { return null; }
        var p = make(num(r[1]), num(r[2]), num(r[3]), num(r[4]), num(r[5]), num(r[6]));
        if (p && r[7] && r[7].toUpperCase() !== 'Z') {
            var digits = r[7].slice(1).replace(':', '');
            var minutes = num(digits.slice(0, 2)) * 60 + num(digits.slice(2));
            p = fromTime(toTime(p) - (r[7][0] === '-' ? -1 : 1) * minutes * 60000);
        }
        return p;
    }

    function display(p, withTime) {
        var out = pad(p.d) + '/' + pad(p.m) + '/' + p.y;
        return withTime ? out + ' ' + pad(p.h) + ':' + pad(p.i) + ':' + pad(p.s) : out;
    }

    function iso(p, withTime) {
        var out = p.y + '-' + pad(p.m) + '-' + pad(p.d);
        return withTime ? out + ' ' + pad(p.h) + ':' + pad(p.i) + ':' + pad(p.s) : out;
    }

    return {
        pad: pad, parse: parse, display: display, iso: iso,
        fromTime: fromTime, toTime: toTime, dayOf: dayOf
    };
})();

function bindDateField(wrap) {
    var input = wrap.querySelector('[data-date-display]');
    var posted = wrap.querySelector('[data-date-value]');
    var box = wrap.querySelector('[data-date-box]');
    if (!input || !posted || !box) { return; }

    var toggleBtn = wrap.querySelector('[data-date-toggle]');
    var clearBtn = wrap.querySelector('[data-date-clear]');
    var withTime = wrap.dataset.dateMode === 'datetime';
    var required = wrap.dataset.dateRequired === '1';
    var labels = {};
    try { labels = JSON.parse(wrap.dataset.dateLabels || '{}'); } catch (e) { /* keep defaults */ }

    var locale = document.documentElement.lang || navigator.language || 'en';
    function fmt(options) {
        try {
            return new Intl.DateTimeFormat(locale, Object.assign({ timeZone: 'UTC' }, options));
        } catch (e) {
            return new Intl.DateTimeFormat('en', Object.assign({ timeZone: 'UTC' }, options));
        }
    }
    var monthLong = fmt({ month: 'long', year: 'numeric' });
    var monthShort = fmt({ month: 'short' });
    var dayLong = fmt({ weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' });
    var weekdayShort = fmt({ weekday: 'short' });

    /* What came from the server: left exactly as it is unless the user picks
     * something else, so an untouched edit never rewrites a stored value. */
    var initialRaw = posted.value;
    var initial = ovDate.parse(initialRaw);
    var selected = initial;
    var today = ovDate.fromTime(Date.now());
    var view = { y: (selected || today).y, m: (selected || today).m };
    var focusDay = ovDate.dayOf(selected || today);
    var level = 'days';
    var pop = null;
    var parts = {};

    function precise(p) {
        return withTime ? ovDate.toTime(p) : ovDate.dayOf(p);
    }

    function referenced(selector) {
        if (!selector) { return null; }
        var node = (wrap.closest('form') || document).querySelector(selector)
            || document.querySelector(selector);
        return node ? ovDate.parse(node.value) : null;
    }

    function bounds() {
        var min = ovDate.parse(wrap.dataset.dateMin);
        var max = ovDate.parse(wrap.dataset.dateMax);
        var after = referenced(wrap.dataset.dateAfter);
        var before = referenced(wrap.dataset.dateBefore);
        return {
            minDay: Math.max(min ? ovDate.dayOf(min) : -Infinity, after ? ovDate.dayOf(after) : -Infinity),
            maxDay: Math.min(max ? ovDate.dayOf(max) : Infinity, before ? ovDate.dayOf(before) : Infinity),
            after: after,
            before: before
        };
    }

    function inRange(p) {
        var b = bounds();
        var day = ovDate.dayOf(p);
        if (day < b.minDay || day > b.maxDay) { return false; }
        if (b.after && precise(p) < precise(b.after)) { return false; }
        if (b.before && precise(p) > precise(b.before)) { return false; }
        return true;
    }

    /* ── Value ───────────────────────────────────────────────── */
    function write(p) {
        var value = '';
        if (p) {
            value = (initial && precise(initial) === precise(p))
                ? initialRaw
                : ovDate.iso(p, withTime);
        }
        if (posted.value === value) { return; }
        posted.value = value;
        posted.dispatchEvent(new Event('input', { bubbles: true }));
        posted.dispatchEvent(new Event('change', { bubbles: true }));
    }

    function refreshClear() {
        if (clearBtn) { clearBtn.classList.toggle('d-none', !input.value.trim()); }
    }

    function select(p, keepOpen) {
        selected = p;
        input.value = p ? ovDate.display(p, withTime) : '';
        if (p) {
            view = { y: p.y, m: p.m };
            focusDay = ovDate.dayOf(p);
        }
        write(p);
        refreshClear();
        validate(!!p || required === false);
        if (pop && !pop.classList.contains('d-none')) {
            if (keepOpen) { render(); } else { close(true); }
        }
    }

    /* ── Invalid state ───────────────────────────────────────── */
    function markInvalid(message) {
        box.classList.add('is-invalid');
        var msg = wrap.querySelector(':scope > .ov-field-error');
        if (!msg) {
            msg = document.createElement('div');
            msg.className = 'ov-field-error';
            var icon = document.createElement('i');
            icon.className = 'fas fa-circle-exclamation';
            msg.appendChild(icon);
            msg.appendChild(document.createElement('span'));
            wrap.appendChild(msg);
        }
        msg.querySelector('span').textContent = message;
    }

    function markValid() {
        box.classList.remove('is-invalid');
        var msg = wrap.querySelector(':scope > .ov-field-error');
        if (msg) { msg.remove(); }
    }

    /* Reads the text, writes what it means, and answers with the complaint (or
     * null). `show` decides whether the complaint is also drawn. */
    function validate(show) {
        var text = input.value.trim();
        var message = null;
        if (!text) {
            selected = null;
            write(null);
            if (required) { message = labels.required || 'This field is required.'; }
        } else {
            var p = ovDate.parse(text);
            if (!p) {
                message = labels.invalid || 'Enter a date as DD/MM/YYYY.';
            } else {
                selected = p;
                write(p);
                if (!inRange(p)) { message = labels.range || 'This date is outside the allowed range.'; }
            }
        }
        if (!message) {
            markValid();
        } else if (show) {
            markInvalid(message);
        }
        return message;
    }

    /* ── Popover ─────────────────────────────────────────────── */
    function el(tag, className, text) {
        var node = document.createElement(tag);
        if (className) { node.className = className; }
        if (text !== undefined) { node.textContent = text; }
        return node;
    }

    function iconButton(className, icon, label) {
        var b = el('button', className);
        b.type = 'button';
        b.title = label;
        b.setAttribute('aria-label', label);
        b.appendChild(el('i', icon));
        return b;
    }

    function build() {
        pop = el('div', 'ov-date-pop d-none');
        pop.setAttribute('role', 'dialog');

        var head = el('div', 'ov-date-head');
        var prev = iconButton('ov-date-nav', 'fas fa-chevron-left', labels.prev || 'Previous');
        var title = el('button', 'ov-date-title');
        title.type = 'button';
        title.dataset.dateTitle = '1';
        var next = iconButton('ov-date-nav', 'fas fa-chevron-right', labels.next || 'Next');
        prev.addEventListener('click', function () { step(-1); });
        next.addEventListener('click', function () { step(1); });
        title.addEventListener('click', function () {
            level = level === 'days' ? 'months' : 'years';
            render();
        });
        head.appendChild(prev);
        head.appendChild(title);
        head.appendChild(next);
        pop.appendChild(head);

        var body = el('div', 'ov-date-body');
        body.dataset.dateBody = '1';
        body.addEventListener('keydown', onGridKey);
        pop.appendChild(body);

        if (withTime) {
            var time = el('div', 'ov-date-time');
            time.appendChild(el('span', 'ov-date-time-label', labels.time || 'Time (UTC)'));
            var fields = el('div', 'ov-date-time-fields');
            [['h', 23], ['i', 59], ['s', 59]].forEach(function (spec, index) {
                if (index) { fields.appendChild(el('span', 'ov-date-time-sep', ':')); }
                var part = el('input', 'ov-date-time-part');
                part.type = 'text';
                part.inputMode = 'numeric';
                part.maxLength = 2;
                part.autocomplete = 'off';
                part.dataset.part = spec[0];
                part.dataset.max = spec[1];
                part.addEventListener('input', onTimeInput);
                part.addEventListener('keydown', onTimeKey);
                part.addEventListener('blur', function () { part.value = ovDate.pad(num(part.value)); });
                parts[spec[0]] = part;
                fields.appendChild(part);
            });
            time.appendChild(fields);
            pop.appendChild(time);
        }

        var foot = el('div', 'ov-date-foot');
        var todayBtn = el('button', 'ov-date-link', labels.today || 'Today');
        todayBtn.type = 'button';
        todayBtn.addEventListener('click', function () {
            select(ovDate.fromTime(withTime ? Math.floor(Date.now() / 1000) * 1000 : Date.now()), withTime);
        });
        foot.appendChild(todayBtn);
        foot.appendChild(el('span', 'flex-grow-1'));
        if (clearBtn) {
            var clear = el('button', 'ov-date-link', labels.clear || 'Clear');
            clear.type = 'button';
            clear.addEventListener('click', function () { select(null); input.focus(); });
            foot.appendChild(clear);
        }
        if (withTime) {
            var done = el('button', 'ov-date-done', labels.done || 'Done');
            done.type = 'button';
            done.addEventListener('click', function () { close(true); });
            foot.appendChild(done);
        }
        pop.appendChild(foot);

        /* Keep focus where it is when a button is pressed, so a click inside
           the popover never reads as leaving the field. */
        pop.addEventListener('mousedown', function (e) {
            if (!e.target.closest('input')) { e.preventDefault(); }
        });
        wrap.appendChild(pop);
    }

    function num(v) { var n = parseInt(v, 10); return isNaN(n) ? 0 : n; }

    function currentTime() {
        return selected || { h: 0, i: 0, s: 0 };
    }

    function onTimeInput() {
        var base = selected || ovDate.fromTime(ovDate.dayOf(today));
        var p = Object.assign({}, base, {
            h: Math.min(num(parts.h.value), 23),
            i: Math.min(num(parts.i.value), 59),
            s: Math.min(num(parts.s.value), 59)
        });
        selected = p;
        input.value = ovDate.display(p, true);
        write(p);
        refreshClear();
        validate(true);
        if (level === 'days') { renderGrid(); }
    }

    function onTimeKey(e) {
        if (e.key !== 'ArrowUp' && e.key !== 'ArrowDown') { return; }
        e.preventDefault();
        var part = e.currentTarget;
        var max = num(part.dataset.max);
        var v = num(part.value) + (e.key === 'ArrowUp' ? 1 : -1);
        part.value = ovDate.pad(v > max ? 0 : (v < 0 ? max : v));
        onTimeInput();
    }

    function step(dir) {
        if (level === 'days') {
            var m = view.m + dir;
            view = { y: view.y + Math.floor((m - 1) / 12), m: ((m - 1) % 12 + 12) % 12 + 1 };
        } else {
            view = { y: view.y + dir * (level === 'years' ? 12 : 1), m: view.m };
        }
        render();
    }

    function cell(className, text, onPick) {
        var b = el('button', className, text);
        b.type = 'button';
        b.tabIndex = -1;
        b.addEventListener('click', onPick);
        return b;
    }

    function renderGrid() {
        var body = pop.querySelector('[data-date-body]');
        var title = pop.querySelector('[data-date-title]');
        body.textContent = '';
        body.className = 'ov-date-body is-' + level;
        var b = bounds();
        var todayDay = ovDate.dayOf(today);
        var selectedDay = selected ? ovDate.dayOf(selected) : null;

        if (level === 'days') {
            title.textContent = monthLong.format(new Date(Date.UTC(view.y, view.m - 1, 1)));
            /* 1 Jan 2024 was a Monday. */
            for (var w = 0; w < 7; w++) {
                body.appendChild(el('span', 'ov-date-weekday',
                    weekdayShort.format(new Date(Date.UTC(2024, 0, 1 + w)))));
            }
            var first = new Date(Date.UTC(view.y, view.m - 1, 1));
            var start = ovDate.dayOf({ y: view.y, m: view.m, d: 1 })
                - ((first.getUTCDay() + 6) % 7) * 86400000;
            for (var k = 0; k < 42; k++) {
                var day = start + k * 86400000;
                var p = ovDate.fromTime(day);
                var c = cell('ov-date-day', String(p.d), pickDay.bind(null, day));
                c.dataset.day = day;
                c.setAttribute('aria-label', dayLong.format(new Date(day)));
                if (p.m !== view.m) { c.classList.add('is-other'); }
                if (day === todayDay) { c.classList.add('is-today'); c.setAttribute('aria-current', 'date'); }
                if (day === selectedDay) { c.classList.add('is-selected'); c.setAttribute('aria-pressed', 'true'); }
                if (day < b.minDay || day > b.maxDay) { c.disabled = true; }
                if (day === focusDay) { c.tabIndex = 0; }
                body.appendChild(c);
            }
            if (!body.querySelector('[tabindex="0"]')) {
                var fallback = body.querySelector('.ov-date-day:not(.is-other)');
                if (fallback) { fallback.tabIndex = 0; }
            }
        } else if (level === 'months') {
            title.textContent = String(view.y);
            for (var m = 1; m <= 12; m++) {
                var mc = cell('ov-date-cell', monthShort.format(new Date(Date.UTC(2024, m - 1, 1))),
                    pickMonth.bind(null, m));
                if (selected && selected.y === view.y && selected.m === m) { mc.classList.add('is-selected'); }
                if (today.y === view.y && today.m === m) { mc.classList.add('is-today'); }
                if (m === view.m) { mc.tabIndex = 0; }
                body.appendChild(mc);
            }
        } else {
            var from = Math.floor(view.y / 12) * 12;
            title.textContent = from + ' – ' + (from + 11);
            for (var y = from; y < from + 12; y++) {
                var yc = cell('ov-date-cell', String(y), pickYear.bind(null, y));
                if (selected && selected.y === y) { yc.classList.add('is-selected'); }
                if (today.y === y) { yc.classList.add('is-today'); }
                if (y === view.y) { yc.tabIndex = 0; }
                body.appendChild(yc);
            }
        }
    }

    function render() {
        if (!pop) { return; }
        renderGrid();
        if (withTime) {
            var t = currentTime();
            ['h', 'i', 's'].forEach(function (k) {
                if (document.activeElement !== parts[k]) { parts[k].value = ovDate.pad(t[k]); }
            });
        }
        place();
    }

    function pickDay(day) {
        var p = ovDate.fromTime(day);
        var t = currentTime();
        select(Object.assign(p, { h: t.h, i: t.i, s: t.s }), withTime);
        if (!withTime) { input.focus(); }
    }

    function pickMonth(m) {
        view = { y: view.y, m: m };
        level = 'days';
        render();
        focusCell();
    }

    function pickYear(y) {
        view = { y: y, m: view.m };
        level = 'months';
        render();
        focusCell();
    }

    function focusCell() {
        var target = pop.querySelector('[data-date-body] [tabindex="0"]');
        if (target) { target.focus(); }
    }

    /* Arrows walk the grid (a day grid crosses into the next month), PageUp/
     * PageDown turn the page, Home/End go to the ends of the week. */
    function onGridKey(e) {
        var key = e.key;
        if (level !== 'days') {
            var cells = Array.prototype.slice.call(pop.querySelectorAll('[data-date-body] button'));
            var at = cells.indexOf(document.activeElement);
            var move = { ArrowLeft: -1, ArrowRight: 1, ArrowUp: -3, ArrowDown: 3 }[key];
            if (move === undefined || at < 0) { return; }
            e.preventDefault();
            var to = cells[Math.max(0, Math.min(cells.length - 1, at + move))];
            cells.forEach(function (c) { c.tabIndex = -1; });
            to.tabIndex = 0;
            to.focus();
            return;
        }
        var d = ovDate.fromTime(focusDay);
        var next = null;
        var DAY = 86400000;
        if (key === 'ArrowLeft') { next = focusDay - DAY; }
        else if (key === 'ArrowRight') { next = focusDay + DAY; }
        else if (key === 'ArrowUp') { next = focusDay - 7 * DAY; }
        else if (key === 'ArrowDown') { next = focusDay + 7 * DAY; }
        else if (key === 'Home') { next = focusDay - ((new Date(focusDay).getUTCDay() + 6) % 7) * DAY; }
        else if (key === 'End') { next = focusDay + (6 - (new Date(focusDay).getUTCDay() + 6) % 7) * DAY; }
        else if (key === 'PageUp' || key === 'PageDown') {
            var shift = (key === 'PageUp' ? -1 : 1) * (e.shiftKey ? 12 : 1);
            var m = d.m - 1 + shift;
            var y = d.y + Math.floor(m / 12);
            m = (m % 12 + 12) % 12;
            var last = new Date(Date.UTC(y, m + 1, 0)).getUTCDate();
            next = Date.UTC(y, m, Math.min(d.d, last));
        }
        if (next === null) { return; }
        e.preventDefault();
        focusDay = next;
        var p = ovDate.fromTime(next);
        view = { y: p.y, m: p.m };
        render();
        focusCell();
    }

    function place() {
        if (!pop || pop.classList.contains('d-none')) { return; }
        var r = box.getBoundingClientRect();
        var w = pop.offsetWidth;
        var h = pop.offsetHeight;
        var gap = 6;
        var top = r.bottom + gap;
        if (top + h > window.innerHeight - 8 && r.top - gap - h > 8) {
            top = r.top - gap - h;
        }
        var left = Math.max(8, Math.min(r.left, window.innerWidth - w - 8));
        pop.style.top = top + 'px';
        pop.style.left = left + 'px';
        /* A transformed ancestor becomes the containing block of a fixed
           element: measure where it landed and correct by the difference. */
        var got = pop.getBoundingClientRect();
        if (Math.abs(got.top - top) > 0.5 || Math.abs(got.left - left) > 0.5) {
            pop.style.top = (2 * top - got.top) + 'px';
            pop.style.left = (2 * left - got.left) + 'px';
        }
    }

    function onOutside(e) {
        if (!wrap.contains(e.target)) { close(false); }
    }

    function open(focusGrid) {
        if (!pop) { build(); }
        if (!pop.classList.contains('d-none')) {
            if (focusGrid) { focusCell(); }
            return;
        }
        today = ovDate.fromTime(Date.now());
        var anchor = selected || today;
        view = { y: anchor.y, m: anchor.m };
        focusDay = ovDate.dayOf(anchor);
        level = 'days';
        pop.classList.remove('d-none');
        wrap.classList.add('is-open');
        input.setAttribute('aria-expanded', 'true');
        render();
        document.addEventListener('mousedown', onOutside, true);
        window.addEventListener('resize', place);
        document.addEventListener('scroll', place, true);
        if (focusGrid) { focusCell(); }
    }

    function close(refocus) {
        if (!pop || pop.classList.contains('d-none')) { return; }
        pop.classList.add('d-none');
        wrap.classList.remove('is-open');
        input.setAttribute('aria-expanded', 'false');
        document.removeEventListener('mousedown', onOutside, true);
        window.removeEventListener('resize', place);
        document.removeEventListener('scroll', place, true);
        if (refocus) { input.focus(); }
    }

    function isOpen() {
        return !!pop && !pop.classList.contains('d-none');
    }

    /* Normalise on the way out: 3/9/2026 leaves as 03/09/2026, and only here
     * does a half-typed date get called wrong. */
    function commit() {
        var message = validate(true);
        if (!message && selected) { input.value = ovDate.display(selected, withTime); }
        refreshClear();
    }

    /* ── Wiring ──────────────────────────────────────────────── */
    input.addEventListener('input', function () {
        var p = ovDate.parse(input.value);
        refreshClear();
        if (p) {
            validate(false);
            view = { y: p.y, m: p.m };
            focusDay = ovDate.dayOf(p);
            if (isOpen()) { render(); }
        } else if (!input.value.trim()) {
            validate(false);
        }
    });

    input.addEventListener('click', function () { open(false); });

    input.addEventListener('keydown', function (e) {
        if (e.key === 'ArrowDown' && (e.altKey || !isOpen())) {
            e.preventDefault();
            open(true);
        } else if (e.key === 'ArrowDown' && isOpen()) {
            e.preventDefault();
            focusCell();
        } else if (e.key === 'Enter' && isOpen()) {
            e.preventDefault();
            commit();
            close(false);
        }
    });

    /* Escape closes the popover, not the modal around it. */
    wrap.addEventListener('keydown', function (e) {
        if (e.key === 'Escape' && isOpen()) {
            e.preventDefault();
            e.stopPropagation();
            close(true);
        }
    });

    wrap.addEventListener('focusout', function (e) {
        if (e.relatedTarget && wrap.contains(e.relatedTarget)) { return; }
        if (e.target === input) { commit(); }
        if (e.relatedTarget) { close(false); }
    });

    [toggleBtn, clearBtn].forEach(function (b) {
        if (b) { b.addEventListener('mousedown', function (e) { e.preventDefault(); }); }
    });
    if (toggleBtn) {
        toggleBtn.addEventListener('click', function () {
            if (isOpen()) { close(true); } else { input.focus(); open(true); }
        });
    }
    if (clearBtn) {
        clearBtn.addEventListener('click', function () {
            select(null);
            input.focus();
        });
    }

    /* A range bound moved: say at once if this value no longer fits. */
    [wrap.dataset.dateAfter, wrap.dataset.dateBefore].forEach(function (selector) {
        if (!selector) { return; }
        var ref = (wrap.closest('form') || document).querySelector(selector);
        if (!ref) { return; }
        ref.addEventListener('change', function () {
            if (input.value.trim()) { validate(true); }
            if (isOpen()) { render(); }
        });
    });

    if (selected) { input.value = ovDate.display(selected, withTime); }
    else if (initialRaw) { input.value = initialRaw; }
    refreshClear();

    var api = {
        get: function () { return posted.value; },
        set: function (value) { select(ovDate.parse(value)); },
        clear: function () { select(null); },
        open: function () { open(false); },
        close: function () { close(false); },
        validate: function (show) { return validate(show !== false); },
        focus: function () { input.focus(); }
    };
    wrap.ovDateField = api;
    posted.ovDateField = api;
}

function initDistributionSelect(elOrId, onChange, settings) {
    var el = typeof elOrId === 'string' ? document.getElementById(elOrId) : elOrId;
    if (!el || el.tomselect || typeof TomSelect === 'undefined') { return null; }
    return new TomSelect(el, Object.assign({
        create:   false,
        onChange: onChange || null,
        render: {
            option: renderDistOption,
            item:   renderDistSelected
        }
    }, settings || {}));
}

function formTypeChanged(idPrefix) {
    var typeEl = document.getElementById(idPrefix + 'Type');
    if (!typeEl) { return; }
    var isNonCorr = (typeof non_correlating_types !== 'undefined')
        && non_correlating_types.indexOf(typeEl.value) !== -1;
    var corrEl = document.getElementById(idPrefix + 'Correlate');
    if (!corrEl || corrEl.disabled === isNonCorr) { return; }
    // Show such a type unticked, and give the user's choice back afterwards.
    if (isNonCorr) {
        corrEl.dataset.wasChecked = corrEl.checked ? '1' : '';
        corrEl.checked = false;
    } else {
        corrEl.checked = corrEl.dataset.wasChecked === '1';
    }
    corrEl.disabled = isNonCorr;
    // The unticked fallback would disable correlation: post 0 as before.
    var fallback = document.getElementById(idPrefix + 'Correlate_');
    if (fallback) { fallback.value = isNonCorr ? '0' : '1'; }
    var card = corrEl.closest('label');
    if (card) { card.title = isNonCorr ? corrEl.dataset.lockedTitle : ''; }
    corrEl.dispatchEvent(new Event('change'));
}

function checkNoticeList(type) {
    var fieldsToCheck = { attribute: ['category', 'type'] };
    var fields = fieldsToCheck[type];
    if (!fields) { return; }

    var triggers = (typeof notice_list_triggers !== 'undefined')
        ? notice_list_triggers : {};
    var base = (typeof baseurl !== 'undefined') ? baseurl : '';

    fields.forEach(function (fieldName) {
        var box = document.getElementById('notice_' + fieldName);
        if (!box) { return; }
        box.innerHTML = '';
        box.style.display = 'none';

        if (!(fieldName in triggers)) { return; }
        var elId = type.charAt(0).toUpperCase() + type.slice(1)
                 + fieldName.charAt(0).toUpperCase() + fieldName.slice(1);
        var el = document.getElementById(elId);
        if (!el || !(el.value in triggers[fieldName])) { return; }

        triggers[fieldName][el.value].forEach(function (notice) {
            var msg = (notice.message && notice.message.en)
                ? notice.message.en : '';

            var wrap = document.createElement('div');
            wrap.className = 'd-flex align-items-start gap-2 rounded-2 p-2 mt-1';
            var blue = 'var(--misp-tone-blue-solid, #0d6efd)';
            var blueFg = 'var(--misp-tone-blue-fg, var(--primary))';
            var muted = 'var(--misp-ink-muted, #666)';
            wrap.style.cssText =
                'background:color-mix(in srgb, ' + blue + ' 6%, transparent);'
                + 'border:1px solid color-mix(in srgb, ' + blue
                + ' 25%, transparent);font-size:.8rem;';

            /* innerHTML for static structure; textContent set below to avoid XSS */
            wrap.innerHTML =
                '<i class="fas fa-circle-info flex-shrink-0"'
                + ' style="color:' + blueFg + ';margin-top:.15rem;"></i>'
                + '<div class="flex-fill" style="min-width:0;overflow:hidden;">'
                    + '<div class="d-flex align-items-center gap-1"'
                    + ' style="min-width:0;overflow:hidden;">'
                        + '<a class="fw-semibold text-decoration-none flex-shrink-0"'
                        + ' style="color:' + blueFg + ';"></a>'
                        + '<span class="notice-preview" style="flex:1;min-width:0;'
                        + 'overflow:hidden;white-space:nowrap;'
                        + 'text-overflow:ellipsis;color:' + muted + ';"></span>'
                        + '<button type="button" style="background:none;border:none;'
                        + 'padding:0;color:' + blueFg + ';cursor:pointer;'
                        + 'flex-shrink:0;">'
                        + '<i class="fas fa-chevron-down"'
                        + ' style="font-size:.7rem;"></i></button>'
                    + '</div>'
                    + '<div class="notice-full" style="display:none;color:'
                    + muted + ';margin-top:.2rem;"></div>'
                + '</div>';

            var link    = wrap.querySelector('a');
            var preview = wrap.querySelector('.notice-preview');
            var full    = wrap.querySelector('.notice-full');
            var btn     = wrap.querySelector('button');
            var chevron = btn.querySelector('i');

            link.href         = base + '/noticelists/view/' + notice.list_id;
            link.textContent  = notice.list_name;
            preview.textContent = msg;
            full.textContent    = msg;

            btn.addEventListener('click', function () {
                var expanded = btn.getAttribute('aria-expanded') === 'true';
                preview.style.display = expanded ? '' : 'none';
                full.style.display    = expanded ? 'none' : '';
                chevron.className     = expanded
                    ? 'fas fa-chevron-down' : 'fas fa-chevron-up';
                btn.setAttribute('aria-expanded', String(!expanded));
            });

            box.appendChild(wrap);
            box.style.display = '';
        });
    });
}

function parseSeenDisplay(val) {
    if (!val) { return ''; }
    var m = val.trim().match(
        /^(\d{1,2})\/(\d{1,2})\/(\d{4})(?:\s+(\d{1,2}):(\d{1,2}))?$/
    );
    if (!m) { return ''; }
    return m[3]
        + '-'  + m[2].padStart(2, '0')
        + '-'  + m[1].padStart(2, '0')
        + 'T'  + (m[4] || '00').padStart(2, '0')
        + ':'  + (m[5] || '00').padStart(2, '0');
}
/*******************************
 * renderPaginator
 * Renders a pagination nav inside `el`.
 * Hides `el` (d-none) when pageCount <= 1.
 * @param {Element}  el         Container element
 * @param {number}   page       Current page (1-based)
 * @param {number}   pageCount  Total pages
 * @param {function} onPage     Callback(n) on page button click
 *******************************/
function renderPaginator(el, page, pageCount, onPage) {
    if (!el) { return; }
    if (pageCount <= 1) { el.classList.add('d-none'); return; }
    el.classList.remove('d-none');

    var maxShow = 5, half = Math.floor(maxShow / 2);
    var start = Math.max(1, page - half);
    var end   = Math.min(pageCount, start + maxShow - 1);
    if (end - start + 1 < maxShow) { start = Math.max(1, end - maxShow + 1); }

    function li(content, disabled, active, n) {
        var cls = 'page-item' + (disabled ? ' disabled' : '') + (active ? ' active' : '');
        if (disabled || active) {
            return '<li class="' + cls + '"><span class="page-link">' + content + '</span></li>';
        }
        return '<li class="' + cls + '">'
            + '<button type="button" class="page-link" data-pn="' + n + '">'
            + content + '</button></li>';
    }

    var items = li('<i class="fas fa-chevron-left"></i>', page <= 1, false, page - 1);
    if (start > 1) {
        items += li('1', false, false, 1);
        if (start > 2) { items += '<li class="page-item disabled"><span class="page-link">&hellip;</span></li>'; }
    }
    for (var i = start; i <= end; i++) { items += li(i, false, i === page, i); }
    if (end < pageCount) {
        if (end < pageCount - 1) { items += '<li class="page-item disabled"><span class="page-link">&hellip;</span></li>'; }
        items += li(pageCount, false, false, pageCount);
    }
    items += li('<i class="fas fa-chevron-right"></i>', page >= pageCount, false, page + 1);

    el.innerHTML = '<nav><ul class="pagination pagination-sm mb-0">' + items + '</ul></nav>';
    el.querySelectorAll('[data-pn]').forEach(function (btn) {
        btn.addEventListener('click', function () { onPage(parseInt(btn.dataset.pn, 10)); });
    });
}

/*******************************
 * toggleCollapsible
 * Toggles visibility of a target element via d-none.
 * Updates the button icon (chevron) and last text node.
 * @param {Element} btn        The trigger button
 * @param {string}  targetId   ID of element to show/hide
 * @param {string}  showLabel  Label shown when element is hidden
 * @param {string}  hideLabel  Label shown when element is visible
 *******************************/
function toggleCollapsible(btn, targetId, showLabel, hideLabel) {
    var el   = document.getElementById(targetId);
    var icon = btn.querySelector('i');
    if (!el) { return; }
    var isHidden = el.classList.contains('d-none');
    el.classList.toggle('d-none', !isHidden);
    if (icon) { icon.className = isHidden ? 'fas fa-chevron-up me-1' : 'fas fa-chevron-down me-1'; }
    var last = btn.lastChild;
    if (last && last.nodeType === 3) { last.textContent = ' ' + (isHidden ? hideLabel : showLabel); }
}

/*******************************
 * initAttributeForm
 * Bootstraps all interactive behaviour for Attributes/add and Attributes/edit.
 * Call once the DOM is ready: initAttributeForm(currentDist, isEdit)
 * @param {number}  currentDist  Initial distribution value (0–5)
 * @param {boolean} isEdit       True when editing an existing attribute
 *******************************/
function initAttributeForm(currentDist, isEdit, prefix) {
    /* The proposal modal (ShadowAttributes/edit) draws the same fields under
     * its own model name. */
    prefix = prefix || 'Attribute';
    function byId(field) { return document.getElementById(prefix + field); }

    /* Show/hide the sharing-group select */
    function toggleSg(val) {
        var sg = document.getElementById('attr-sg-container');
        if (sg) { sg.style.display = parseInt(val, 10) === 4 ? '' : 'none'; }
    }

    /* Checkbox-card colours for Batch / IDS / Correlation */
    var OFF_LINE = 'var(--misp-check-off-line, #dee2e6)';
    var OFF_ICON = 'var(--misp-check-off-icon, #adb5bd)';
    var ON_BLUE = 'var(--misp-tone-blue-solid, #0d6efd)';
    var ON_YELLOW = 'var(--misp-tone-yellow-solid, #ffc107)';
    var ON_GREEN = 'var(--misp-tone-green-solid, #198754)';
    var CARD_CFG = {};
    CARD_CFG[prefix + 'BatchImport'] = {
        card: 'card-batch', icon: 'icon-batch',
        on:  { border: ON_BLUE, color: ON_BLUE, iconClass: null },
        off: { border: OFF_LINE, color: OFF_ICON, iconClass: null }
    };
    CARD_CFG[prefix + 'ToIds'] = {
        card: 'card-ids', icon: 'icon-ids',
        on:  { border: ON_YELLOW, color: ON_YELLOW, iconClass: null },
        off: { border: OFF_LINE, color: OFF_ICON, iconClass: null }
    };
    CARD_CFG[prefix + 'Correlate'] = {
        card: 'card-correl', icon: 'icon-correl',
        on:  { border: ON_GREEN, color: ON_GREEN, iconClass: 'fas fa-link' },
        off: { border: OFF_LINE, color: OFF_ICON,
               iconClass: 'fas fa-link-slash' }
    };

    function applyCardStyle(checkboxId) {
        var cfg  = CARD_CFG[checkboxId];
        if (!cfg) { return; }
        var cb   = document.getElementById(checkboxId);
        var card = document.getElementById(cfg.card);
        var icon = document.getElementById(cfg.icon);
        if (!cb || !card) { return; }
        var theme = cb.checked ? cfg.on : cfg.off;
        card.style.borderColor = theme.border;
        if (icon) {
            icon.style.color   = theme.color;
            icon.style.opacity = '1';
            if (theme.iconClass) { icon.className = theme.iconClass; }
        }
    }

    function setupCardListeners() {
        Object.keys(CARD_CFG).forEach(function (id) {
            var cb = document.getElementById(id);
            if (!cb) { return; }
            applyCardStyle(id);
            cb.addEventListener('change', function () { applyCardStyle(id); });
        });
    }

    /* Filter the Type TomSelect to the types allowed for the selected category */
    function applyTypeFilter(selectedCategory, preserveValue) {
        var typeEl  = byId('Type');
        if (!typeEl) { return; }

        /* Capture current value before clearing options */
        var previousType = typeEl.value;

        var mapping = (typeof category_type_mapping !== 'undefined')
            ? category_type_mapping : {};
        var allowed = [];

        if (!selectedCategory || !mapping[selectedCategory]) {
            var seen = {};
            Object.keys(mapping).forEach(function (cat) {
                mapping[cat].forEach(function (t) {
                    if (!seen[t]) { seen[t] = true; allowed.push(t); }
                });
            });
        } else {
            allowed = mapping[selectedCategory].slice();
        }

        /* Value to select: keep previous on init, reset to empty on user change */
        var nextVal = (preserveValue && allowed.indexOf(previousType) !== -1)
            ? previousType : '';

        /* The empty choice reads as a prompt, which depends on the category */
        var prompt = (selectedCategory
            ? typeEl.dataset.placeholderPick
            : typeEl.dataset.placeholderFirst) || '';

        while (typeEl.options.length) { typeEl.remove(0); }
        typeEl.add(new Option(prompt, ''));
        allowed.forEach(function (t) { typeEl.add(new Option(t, t)); });
        typeEl.value = nextVal;
        /* A type the server locked (object template, attachment) must stay
         * disabled: the Security token leaves disabled fields out. */
        var locked = typeEl.dataset.locked === '1';
        typeEl.disabled = locked;

        if (typeEl.tomselect) {
            var ts = typeEl.tomselect;
            ts.clear(true);
            ts.clearOptions();
            ts.addOptions(allowed.map(function (t) { return { value: t, text: t }; }));
            ts.setValue(nextVal, true);
            ts.settings.placeholder = prompt;
            /* In a picker list the input filters, in the dropdown: the
             * prompt is the control's placeholder (dropdown_input plugin). */
            var hold = ts.control.querySelector('.items-placeholder');
            if (hold) { hold.placeholder = prompt; } else { ts.control_input.placeholder = prompt; }
            ts.refreshItems();
            if (locked) { ts.disable(); }
        }

        formTypeChanged(prefix);
        /* The type changed silently: no change event reaches the value strip */
        if (refreshValueFoot) { refreshValueFoot(); }
    }

    /* Descriptions of the categories and types, for their picker lists */
    function describeIn(map) {
        return function (value) {
            return (map && map[value]) || '';
        };
    }

    /* TomSelect: Category */
    function initCategorySelect() {
        var el = byId('Category');
        if (!el || el.tomselect) { return; }
        pickerTomSelect(el, {
            label: 'Category',
            noun: 'categories',
            describe: describeIn(window.category_descriptions),
            note: function () {
                var typeEl = byId('Type');
                return typeEl && typeEl.value && !typeEl.disabled
                    ? 'Another category clears the type.'
                    : '';
            },
            settings: {
                render: {
                    item: function (data, escape) {
                        return '<div><span class="om-category">' + escape(data.text) + '</span></div>';
                    }
                },
                onChange: function (val) {
                    applyTypeFilter(val);
                    if (val === 'Internal reference') {
                        var distEl = byId('Distribution');
                        if (distEl && distEl.tomselect) {
                            distEl.tomselect.setValue('0');
                        } else {
                            toggleSg(0);
                        }
                    }
                    checkNoticeList('attribute');
                }
            }
        });
    }

    /* TomSelect: Type */
    function initTypeSelect() {
        var el = byId('Type');
        if (!el || el.tomselect) { return; }
        pickerTomSelect(el, {
            label: 'Type',
            noun: 'types',
            mono: true,
            describe: describeIn(window.type_descriptions),
            note: function () {
                var catEl = byId('Category');
                return catEl && catEl.value
                    ? 'The types of ' + catEl.value + '.'
                    : 'Every type: a category narrows the list.';
            },
            settings: {
                render: {
                    item: function (data, escape) {
                        return '<div><span class="om-type">' + escape(data.text) + '</span></div>';
                    }
                },
                onChange: function () {
                    formTypeChanged(prefix);
                    checkNoticeList('attribute');
                }
            }
        });
    }

    /* Live format validation of the Value field against the selected Type.
     * Reuses the server-side AttributeValidationTool via an AJAX endpoint so
     * the rules stay in sync with what MISP will actually accept. */
    function setupValueValidation() {
        var valueEl = byId('Value');
        var typeEl  = byId('Type');
        if (!valueEl || !typeEl) { return; }

        var batchEl = byId('BatchImport');
        var form    = valueEl.form || (valueEl.closest && valueEl.closest('form'));
        var base    = (typeof baseurl !== 'undefined') ? baseurl : '';
        var errorId = prefix + 'ValueError';
        var lastValid = true;   // best-effort submit guard
        var seq = 0;            // ignore out-of-order responses

        /* The box around the value, as Forms/input_field draws it */
        var box = valueEl.closest('.ov-form-field') || valueEl;

        function showError(message) {
            lastValid = false;
            box.classList.add('is-invalid-field');
            var msg = document.getElementById(errorId);
            if (!msg) {
                msg = document.createElement('div');
                msg.id = errorId;
                msg.className = 'ov-field-error';
                var icon = document.createElement('i');
                icon.className = 'fas fa-circle-exclamation';
                msg.appendChild(icon);
                msg.appendChild(document.createElement('span'));
                box.insertAdjacentElement('afterend', msg);
            }
            msg.querySelector('span').textContent = message;
        }

        function clearError() {
            lastValid = true;
            box.classList.remove('is-invalid-field');
            var msg = document.getElementById(errorId);
            if (msg) { msg.remove(); }
        }

        function validate() {
            var value = valueEl.value;
            var type  = typeEl.value;
            if (!type || !value.trim()) { clearError(); return; }

            var mySeq = ++seq;
            var params = new URLSearchParams();
            params.append('type', type);
            params.append('value', value);
            if (batchEl && batchEl.checked) { params.append('batch', '1'); }

            fetch(base + '/attributes/validateValue', {
                method: 'POST',
                credentials: 'same-origin',
                headers: {
                    'Content-Type': 'application/x-www-form-urlencoded',
                    'X-Requested-With': 'XMLHttpRequest',
                    'Accept': 'application/json'
                },
                body: params.toString()
            })
                .then(function (r) { return r.json(); })
                .then(function (res) {
                    if (mySeq !== seq) { return; } // a newer check superseded this
                    if (res && res.valid === false) {
                        showError(res.message
                            || 'The value does not match the expected format.');
                    } else {
                        clearError();
                    }
                })
                .catch(function () { /* network issue: don't block the user */ });
        }

        valueEl.addEventListener('blur', validate);
        valueEl.addEventListener('input', function () {
            /* remove stale error while the user is fixing the value */
            if (!lastValid) { clearError(); }
        });
        typeEl.addEventListener('change', validate);
        if (batchEl) { batchEl.addEventListener('change', validate); }

        /* Block submission only when we already know the value is invalid. */
        if (form) {
            form.addEventListener('submit', function (e) {
                if (!lastValid && valueEl.value.trim() && typeEl.value) {
                    e.preventDefault();
                    e.stopPropagation();
                    valueEl.focus();
                }
            });
        }
    }

    /* The strip under the value: the type it is checked against, and how
     * much it holds — characters, or values when Batch import splits it. */
    var refreshValueFoot = null;
    function setupValueFoot() {
        var valueEl = byId('Value');
        var box = valueEl && valueEl.closest('.ov-form-field');
        var labelsEl = box && box.querySelector('[data-value-labels]');
        if (!labelsEl) { return; }
        var labels = readJsonPayload(labelsEl) || {};
        var checkEl = box.querySelector('[data-value-check]');
        var countEl = box.querySelector('[data-value-count]');
        var typeEl = byId('Type');
        var batchEl = byId('BatchImport');

        function update() {
            var type = typeEl ? typeEl.value : '';
            checkEl.textContent = '';
            if (type) {
                var chip = document.createElement('span');
                chip.className = 'om-type ms-1';
                chip.textContent = type;
                checkEl.append(labels.checked || '', chip);
            } else {
                checkEl.textContent = labels.pick || '';
            }
            var raw = valueEl.value;
            if (batchEl && batchEl.checked) {
                var n = raw.split(/\r?\n/).filter(function (l) { return l.trim() !== ''; }).length;
                countEl.textContent = n === 0 ? (labels.batch || '')
                    : n === 1 ? labels.value : (labels.values || '').replace('%s', n);
            } else {
                var c = raw.trim().length;
                countEl.textContent = c === 0 ? (batchEl ? (labels.batch || '') : '')
                    : c === 1 ? labels.char : (labels.chars || '').replace('%s', c);
            }
        }
        valueEl.addEventListener('input', update);
        if (typeEl) { typeEl.addEventListener('change', update); }
        if (batchEl) { batchEl.addEventListener('change', update); }
        refreshValueFoot = update;
        update();
    }

    initCategorySelect();
    initTypeSelect();
    initDistributionSelect(prefix + 'Distribution', function (val) { toggleSg(val); });
    setupCardListeners();
    setupValueValidation();
    setupValueFoot();
    if (typeof initCollectionForm === 'function') { initCollectionForm(document); }

    toggleSg(currentDist);
    var initCat = byId('Category');
    applyTypeFilter(initCat ? initCat.value : '', true);
    if (isEdit) { checkNoticeList('attribute'); }
}

/*******************************
 * Events/add and Events/edit
 *
 * initEventForm(container) wires the event form inside `container` (default:
 * the document) and binds nothing outside it, so it is safe on a modal body,
 * on a full page, and twice on either.
 *
 * What it owns:
 *   - the three choice_cards groups (distribution, analysis, threat level)
 *   - the extends-event preview
 *   - required-field validation, and a submit that cannot fire twice
 *
 * The field look — the box, the invalid state — lives in
 * mainOvermind.css under `.ov-form-*`; nothing here writes a style.
 *******************************/
function initEventForm(container) {
    /* Takes the form itself, any container holding it, or nothing at all. */
    var scope = (container && container.querySelector) ? container : document;
    var form = (scope.matches && scope.matches('#EventForm'))
        ? scope
        : scope.querySelector('#EventForm');
    if (!form || form.dataset.eventFormBound) { return; }
    form.dataset.eventFormBound = '1';

    var base = (typeof baseurl === 'string') ? baseurl : '';

    /* ── Invalid state ───────────────────────────────────────────
     * One place decides what a rejected field looks like: the class on the
     * field (or on the box around it) and one message under its group. */
    function fieldGroup(el) {
        return el.closest('.ov-form-group') || el.parentNode;
    }

    function markInvalid(el, message) {
        (el.closest('.ov-form-box, .ov-title-field') || el).classList.add('is-invalid-field');
        var group = fieldGroup(el);
        var msg = group.querySelector('.ov-field-error');
        if (!msg) {
            msg = document.createElement('div');
            msg.className = 'ov-field-error';
            var icon = document.createElement('i');
            icon.className = 'fas fa-circle-exclamation';
            var text = document.createElement('span');
            msg.appendChild(icon);
            msg.appendChild(text);
            group.appendChild(msg);
        }
        msg.querySelector('span').textContent = message;
    }

    function markValid(el) {
        (el.closest('.ov-form-box, .ov-title-field') || el).classList.remove('is-invalid-field');
        var msg = fieldGroup(el).querySelector('.ov-field-error');
        if (msg) { msg.remove(); }
    }

    /* A validator returns the element to focus when the field is wrong, and
     * null when it is fine; the submit handler collects them all. */
    var validators = [];

    /* ── Event info ──────────────────────────────────────────── */
    function bindInfo() {
        var info = form.querySelector('#EventInfo');
        if (!info) { return; }
        var message = info.dataset.requiredMsg
            || 'Please provide a name for the event.';
        var maxBytes = parseInt(info.dataset.maxBytes, 10) || 0;
        var tooLongMessage = info.dataset.maxBytesMsg || 'Event info is too long.';

        /* The column limit is in bytes, so count what UTF-8 will store. */
        function tooLong() {
            return maxBytes > 0
                && new TextEncoder().encode(info.value).length > maxBytes;
        }

        function validate(quiet) {
            if (!info.value.trim()) {
                if (!quiet) { markInvalid(info, message); }
                return info;
            }
            if (tooLong()) {
                if (!quiet) { markInvalid(info, tooLongMessage); }
                return info;
            }
            markValid(info);
            return null;
        }

        /* An empty field only clears while typing (the submit check nags about
         * it); an oversized one is said at once, since it usually comes from a
         * paste the user cannot see the end of. */
        info.addEventListener('input', function () {
            if (tooLong()) {
                markInvalid(info, tooLongMessage);
            } else if (info.value.trim()) {
                markValid(info);
            }
        });
        validators.push(validate);
    }

    /* ── Extends-event preview ───────────────────────────────────
     * The field takes an id or a UUID; the endpoint answers with a card for
     * the matched event, or a note saying nothing matched. */
    function bindExtendsPreview() {
        var input = form.querySelector('#EventExtendsUuid');
        var preview = form.querySelector('#event_preview');
        if (!input || !preview) { return; }

        var IS_ID = /^[0-9]+$/;
        var IS_UUID =
            /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
        var timer = null;
        var pending = null;

        function hide() {
            preview.classList.add('d-none');
            preview.innerHTML = '';
        }

        function request(value) {
            /* One lookup at a time: the answers are rendered HTML, so a slow
             * early request must not land on top of a later one. */
            if (pending) { pending.abort(); }
            pending = new AbortController();
            preview.setAttribute('aria-busy', 'true');
            fetch(base + '/events/getEventInfoById/' + encodeURIComponent(value), {
                credentials: 'same-origin',
                headers: { 'X-Requested-With': 'XMLHttpRequest' },
                signal: pending.signal
            })
                .then(function (r) { return r.ok ? r.text() : ''; })
                .then(function (html) {
                    preview.removeAttribute('aria-busy');
                    if (!html.trim()) { hide(); return; }
                    preview.innerHTML = html;
                    preview.classList.remove('d-none');
                })
                .catch(function (err) {
                    if (err.name === 'AbortError') { return; }
                    preview.removeAttribute('aria-busy');
                    hide();
                });
        }

        function schedule() {
            clearTimeout(timer);
            var value = input.value.trim();
            /* Nothing but a whole id or a whole UUID can match, and a UUID
             * typed by hand would otherwise cost 36 lookups on its way in. */
            if (!IS_ID.test(value) && !IS_UUID.test(value)) {
                if (pending) { pending.abort(); pending = null; }
                hide();
                return;
            }
            timer = setTimeout(function () { request(value); }, 250);
        }

        input.addEventListener('input', schedule);

        /* Delegated, so the card stays clickable through every re-render:
         * clicking it swaps the id the user typed for the event's UUID. */
        preview.addEventListener('click', function (e) {
            var card = e.target.closest('.js-extends-event-card');
            if (!card || !card.dataset.extendsUuid) { return; }
            input.value = card.dataset.extendsUuid;
        });

        schedule();
    }

    /* ── Submit ──────────────────────────────────────────────── */
    function bindSubmit() {
        var button = form.querySelector('#EventSubmitButton');

        form.addEventListener('submit', function (e) {
            if (e.defaultPrevented) { return; }
            var wrong = validators
                .map(function (validate) { return validate(false); })
                .filter(Boolean);

            if (wrong.length) {
                /* preventDefault alone: a listener elsewhere may still want to
                 * know the form was submitted and turned down. */
                e.preventDefault();
                wrong[0].focus();
                return;
            }

            /* The form navigates away on success, so the only thing a second
             * click can do is create the event twice. */
            if (button) {
                button.disabled = true;
                var icon = button.querySelector('i');
                if (icon) { icon.className = 'fas fa-circle-notch fa-spin me-1'; }
            }
        });
    }

    initChoiceFields(form);
    bindInfo();
    bindExtendsPreview();
    bindSubmit();
}
window.initEventForm = initEventForm;

/*******************************
 * updateActiveFilterBadge
 * Injects a dismissible "Active filters" row below the filter bar for AJAX
 * tab indexes. Removes any existing badge when searchTerm is empty.
 * @param {Element}  container     Tab container element
 * @param {string}   searchTerm    Current search value; '' removes the badge
 * @param {function} clearCb       Called when the user clicks the Clear button
 * @param {string}   [labelActive] "Active filters" label (default: English)
 * @param {string}   [labelClear]  Clear button label (default: English)
 *******************************/
function updateActiveFilterBadge(container, searchTerm, clearCb, labelActive, labelClear) {
    var existing = container.querySelector('#overmind-active-filter');
    if (existing) existing.remove();
    if (!searchTerm) return;

    var filterBar = container.querySelector('[id^="filter-bar-"]');
    if (!filterBar) return;

    var wrap = document.createElement('div');
    wrap.id = 'overmind-active-filter';
    wrap.className = 'mt-2 d-flex align-items-center flex-wrap gap-2';

    var lbl = document.createElement('strong');
    lbl.className = 'me-1';
    lbl.textContent = (labelActive || 'Active filters') + ':';

    var chip = document.createElement('span');
    chip.className = 'badge bg-primary';
    chip.textContent = 'search: ' + searchTerm;

    var clearBtn = document.createElement('button');
    clearBtn.type = 'button';
    clearBtn.className = 'btn btn-sm btn-outline-danger ms-auto';
    clearBtn.innerHTML = '<i class="fas fa-times me-1"></i>';
    clearBtn.appendChild(document.createTextNode(labelClear || 'Clear'));
    clearBtn.addEventListener('click', clearCb);

    wrap.appendChild(lbl);
    wrap.appendChild(chip);
    wrap.appendChild(clearBtn);
    filterBar.insertAdjacentElement('afterend', wrap);
}


/**
 * Arm the server's flash toasts: each leaves after its own lifetime, an
 * error only when closed.
 */
function initFlashToasts() {
    const stack = toastStack();
    if (!stack) return;
    stack.querySelectorAll(':scope > .ov-toast').forEach(armToast);
    capToasts(stack);
}

/* ==========================================================================
 * Debug strip
 * ==========================================================================
 *
 * With debug > 0 the layout draws a strip under the navbar, and everything
 * Cake prints (`.cake-error` notices, `debug()` dumps, the SQL log) is moved
 * into it, wherever it lands and whenever it arrives:
 *
 *  - in the page, at load;
 *  - in anything inserted later (modal bodies, lazy tabs, index swaps), via a
 *    MutationObserver;
 *  - in a fetch() response the page never inserts (JSON, a 500, a DOMParser'd
 *    form), via a fetch wrapper that reads a clone before the caller does;
 *  - inside a <script>, <textarea>, <select> or an attribute, where the parser
 *    builds no element at all, via an XPath sweep that reports where it leaked.
 *
 * A block seen in a response is remembered by signature, so when the caller
 * then inserts it, the DOM copy is dropped rather than listed twice.
 */
const DEBUG_BLOCK_SELECTOR = '.cake-error, .cake-debug-output';
const DEBUG_BLOCK_TAGS = new Set(['A', 'B', 'BR', 'CODE', 'DIV', 'EM', 'I', 'LI', 'OL', 'P', 'PRE', 'SMALL', 'SPAN', 'STRONG', 'UL']);
const DEBUG_BLOCK_TOGGLE = /(?:getElementById\(|traceToggle\(event,\s*)'([^']+)'/;

const debugStrip = {
    root: null,
    entries: null,
    errors: 0,
    dumps: 0,
    swept: false,
    pending: new Map(),

    init() {
        if (this.root !== null) return Boolean(this.root);
        this.root = document.getElementById('debugAccordionWrapper') || false;
        if (!this.root) return false;
        this.entries = document.getElementById('debugEntries');
        const clear = document.getElementById('debugClear');
        if (clear) clear.addEventListener('click', () => this.clear());
        this.entries.addEventListener('click', e => this.toggle(e));
        return true;
    },

    /**
     * A copy of a block that came from a response or a string, rebuilt from its
     * tags and text: a stored value shaped like debug output must not become
     * live markup. Cake's Trace/Code/Context links work through toggle().
     */
    inert(node) {
        if (node.nodeType === Node.TEXT_NODE) return document.createTextNode(node.data);
        if (node.nodeType !== Node.ELEMENT_NODE) return document.createTextNode('');
        if (!DEBUG_BLOCK_TAGS.has(node.tagName)) return document.createTextNode(node.textContent);
        const el = document.createElement(node.tagName.toLowerCase());
        node.classList.forEach(name => {
            if (/^(cake-[\w-]+|code-highlight)$/.test(name)) el.classList.add(name);
        });
        ['display', 'color'].forEach(prop => {
            if (node.style[prop]) el.style[prop] = node.style[prop];
        });
        if (node.id) el.dataset.ovDebugId = node.id;
        const target = DEBUG_BLOCK_TOGGLE.exec(node.getAttribute('onclick') || '');
        if (node.tagName === 'A' && target) {
            el.href = '#';
            el.dataset.ovDebugToggle = target[1];
        }
        node.childNodes.forEach(child => el.appendChild(this.inert(child)));
        return el;
    },

    toggle(e) {
        const link = e.target.closest('[data-ov-debug-toggle]');
        if (!link) return;
        e.preventDefault();
        const entry = link.closest('.ov-debug-entry');
        const target = entry && Array.from(entry.querySelectorAll('[data-ov-debug-id]'))
            .find(el => el.dataset.ovDebugId === link.dataset.ovDebugToggle);
        if (target) target.style.display = target.style.display === 'none' ? '' : 'none';
    },

    clear() {
        this.entries.querySelectorAll('.ov-debug-entry').forEach(el => el.remove());
        this.errors = 0;
        this.dumps = 0;
        this.refresh(false);
    },

    /** Top-level debug blocks under root, root included. */
    blocksIn(root) {
        const found = [];
        if (root.matches && root.matches(DEBUG_BLOCK_SELECTOR)) found.push(root);
        if (root.querySelectorAll) {
            root.querySelectorAll(DEBUG_BLOCK_SELECTOR).forEach(el => {
                const parent = el.parentElement;
                if (!parent || !parent.closest(DEBUG_BLOCK_SELECTOR)) found.push(el);
            });
        }
        return found;
    },

    signature(block) {
        const trace = block.querySelector('[id$="-trace"]');
        if (trace) return trace.id;
        return block.textContent.replace(/\s+/g, ' ').trim().slice(0, 500);
    },

    severity(block) {
        if (!block.classList.contains('cake-error')) return 'info';
        const label = (block.querySelector('b') || block).textContent;
        return /notice|deprecated|strict/i.test(label) ? 'warning' : 'danger';
    },

    /** A block found in the live DOM: move it in, unless a response already listed it. */
    adoptNode(block) {
        const sig = this.signature(block);
        const seen = this.pending.get(sig);
        if (seen) {
            if (seen > 1) this.pending.set(sig, seen - 1); else this.pending.delete(sig);
            block.remove();
            return;
        }
        this.add(block, this.originOf(block));
    },

    /** A block parsed out of a response body, not (yet) in the page. */
    adoptParsed(block, origin) {
        const sig = this.signature(block);
        this.pending.set(sig, (this.pending.get(sig) || 0) + 1);
        this.add(this.inert(block), origin);
    },

    originOf(node) {
        const tab = node.closest('.ajax-tab-content[data-url]');
        if (tab) return 'Tab · ' + this.path(tab.dataset.url);
        if (node.closest('.modal')) return 'Modal';
        return 'Page';
    },

    path(url) {
        try {
            const u = new URL(url, window.location.href);
            return u.pathname + u.search;
        } catch (e) {
            return String(url);
        }
    },

    /**
     * @param {Node} content  what to show
     * @param {string} origin where it came from
     * @param {string} [severity] danger|warning|info, read off content otherwise
     * @param {string} [note] one line shown above the content
     */
    add(content, origin, severity, note) {
        severity = severity || (content.classList ? this.severity(content) : 'danger');
        if (severity === 'info') this.dumps++; else this.errors++;

        const entry = document.createElement('div');
        entry.className = 'ov-debug-entry border-start border-3 ps-2 py-1 mb-2 border-' + severity;
        const head = document.createElement('div');
        head.className = 'ov-debug-origin opacity-75';
        head.textContent = origin + (note ? ' — ' + note : '');
        entry.append(head, content);
        this.entries.appendChild(entry);
        this.refresh(this.swept);
    },

    refresh(notify) {
        const empty = document.getElementById('debugEmpty');
        if (empty) empty.classList.toggle('d-none', this.errors + this.dumps > 0);

        const badge = document.getElementById('debugErrorBadge');
        if (badge) {
            badge.textContent = this.errors + ' error' + (this.errors === 1 ? '' : 's');
            badge.classList.toggle('bg-danger', this.errors > 0);
            badge.classList.toggle('bg-success', this.errors === 0);
        }
        const info = document.getElementById('debugInfoBadge');
        if (info) {
            info.textContent = this.dumps + ' debug()';
            info.classList.toggle('d-none', this.dumps === 0);
        }
        if (notify) {
            const button = this.root.querySelector('.accordion-button');
            button.classList.remove('ov-debug-pulse');
            void button.offsetWidth;
            button.classList.add('ov-debug-pulse');
        }
    },

    /**
     * Debug output the parser could not turn into elements: inside a raw-text
     * element, an <option>, or an attribute (whose quotes it also broke).
     */
    reportLeaks(doc, origin) {
        // Markup, not the bare word: a script may well mention the selector.
        const markup = '(contains(., \'class="cake-error\') or contains(., \'class="cake-debug-output\')'
            + ' or contains(., \'class=\\"cake-error\') or contains(., \'class=\\"cake-debug-output\'))';
        const hits = doc.evaluate(
            '//script[' + markup + '] | //textarea[' + markup + '] | //title[' + markup + ']'
            + ' | //select//text()[contains(., ", line ")]'
            + ' | //@*[contains(name(), "cake-") or (' + markup + ' and name() != "class")]',
            doc, null, XPathResult.ORDERED_NODE_SNAPSHOT_TYPE, null
        );
        // One broken tag yields many hits (each word of the error becomes an attribute).
        const reported = new Set();
        for (let i = 0; i < hits.snapshotLength; i++) {
            const node = hits.snapshotItem(i);
            const owner = node.nodeType === Node.ATTRIBUTE_NODE ? node.ownerElement
                : node.nodeType === Node.TEXT_NODE ? node.parentElement : node;
            if (!owner || reported.has(owner)) continue;
            if (owner.closest('#debugAccordionWrapper, ' + DEBUG_BLOCK_SELECTOR)) continue;

            let where = '<' + owner.tagName.toLowerCase() + (owner.id ? '#' + owner.id : '')
                + (owner.getAttribute('name') ? ' name="' + owner.getAttribute('name') + '"' : '') + '>';
            if (node.nodeType === Node.ATTRIBUTE_NODE) where = 'an attribute of ' + where;
            if (node.nodeType === Node.TEXT_NODE && !/\b\w+ \(\d+\)\s*:/.test(node.data)) continue;
            reported.add(owner);

            const raw = (node.nodeType === Node.ATTRIBUTE_NODE ? node.value : node.textContent)
                .replace(/\\(["'\/])/g, '$1');
            const tpl = document.createElement('template');
            tpl.innerHTML = raw;
            const blocks = this.blocksIn(tpl.content);
            const salvaged = node.nodeType === Node.ATTRIBUTE_NODE ? this.salvageAfter(owner) : null;
            if (salvaged) {
                this.add(this.inert(salvaged), origin, null, 'leaked inside ' + where);
            } else if (blocks.length) {
                blocks.forEach(b => this.add(this.inert(b), origin, null, 'leaked inside ' + where));
            } else {
                const pre = document.createElement('pre');
                pre.className = 'mb-0';
                pre.textContent = raw.trim().slice(0, 2000)
                    || '(the output broke the markup here, see the page source)';
                this.add(pre, origin, 'danger', 'leaked inside ' + where);
            }
        }
    },

    /**
     * The quote that ends a broken attribute also ends its tag, so the rest of
     * the error is parsed as loose siblings: the toggle link through the trace.
     */
    salvageAfter(owner) {
        let node = owner.nextSibling;
        if (!node || node.nodeType !== Node.ELEMENT_NODE || !node.matches('a[onclick*="cakeErr"]')) {
            return null;
        }
        const pre = document.createElement('pre');
        pre.className = 'cake-error';
        for (let i = 0; node && i < 50; i++) {
            const next = node.nextSibling;
            pre.appendChild(node);
            if (node.nodeType === Node.ELEMENT_NODE && node.matches('.cake-stack-trace')) break;
            node = next;
        }
        return pre;
    },

    /** Everything in a response body that is not the page's to see. */
    scanResponse(text, response, origin) {
        const type = response.headers.get('Content-Type') || '';
        const html = /html/.test(type) || /^\s*</.test(text);

        if (!response.ok && response.status >= 500) {
            this.reportHttpError(text, response, origin, html);
        }
        if (text.indexOf('cake-') === -1) return;

        if (/json/.test(type)) {
            try {
                this.scanJsonStrings(JSON.parse(text), origin);
                return;
            } catch (e) {
                // A notice printed before the JSON: parse it as HTML below.
            }
        }
        const doc = new DOMParser().parseFromString(text, 'text/html');
        this.blocksIn(doc.body).forEach(b => this.adoptParsed(b, origin));
        this.reportLeaks(doc, origin);
    },

    scanJsonStrings(value, origin) {
        if (typeof value === 'string') {
            if (value.indexOf('cake-') === -1) return;
            const tpl = document.createElement('template');
            tpl.innerHTML = value;
            this.blocksIn(tpl.content).forEach(b => this.adoptParsed(b, origin));
        } else if (value && typeof value === 'object') {
            Object.values(value).forEach(v => this.scanJsonStrings(v, origin));
        }
    },

    reportHttpError(text, response, origin, html) {
        const box = document.createElement('div');
        let message = '';
        if (html) {
            const doc = new DOMParser().parseFromString(text, 'text/html');
            const heading = Array.from(doc.querySelectorAll('h2'))
                .find(h => !h.closest('#debugAccordionWrapper'));
            message = [heading, doc.querySelector('p.error')]
                .filter(Boolean).map(el => el.textContent.trim()).join(' — ');
            const trace = doc.querySelector('ul.cake-stack-trace');
            if (trace) {
                const details = document.createElement('details');
                const summary = document.createElement('summary');
                summary.textContent = 'Stack trace';
                details.append(summary, this.inert(trace));
                box.appendChild(details);
            }
        } else {
            try {
                const json = JSON.parse(text);
                message = json.message || json.name || JSON.stringify(json.errors || json);
            } catch (e) {
                message = text;
            }
        }
        const line = document.createElement('div');
        line.className = 'fw-semibold';
        line.textContent = (message || response.statusText || '').trim().slice(0, 500);
        box.prepend(line);
        this.add(box, origin, 'danger', 'HTTP ' + response.status);
    },

    observe() {
        new MutationObserver(records => {
            records.forEach(record => {
                record.addedNodes.forEach(node => {
                    if (node.nodeType !== Node.ELEMENT_NODE || this.root.contains(node)) return;
                    this.guard(() => this.blocksIn(node).forEach(b => this.adoptNode(b)));
                });
            });
        }).observe(document.body, { childList: true, subtree: true });
    },

    /** The strip must never be what breaks the page it is debugging. */
    guard(fn) {
        try {
            fn();
        } catch (e) {
            console.warn('[debug strip]', e);
        }
    },

    collectSqlLog() {
        const tables = document.querySelectorAll('table.cake-sql-log');
        const box = document.getElementById('debugSqlLog');
        if (!tables.length || !box) return;

        let queries = 0, took = 0;
        tables.forEach(table => {
            const m = /(\d+) quer(?:y|ies) took (\d+) ms/.exec(table.caption ? table.caption.textContent : '');
            if (m) { queries += +m[1]; took += +m[2]; }
            table.classList.add('table', 'table-sm', 'mb-0');
            const details = document.createElement('details');
            const summary = document.createElement('summary');
            summary.className = 'fw-semibold py-1';
            summary.textContent = table.caption ? table.caption.textContent : 'SQL log';
            details.append(summary, table);
            box.appendChild(details);
        });
        box.classList.remove('d-none');

        const badge = document.getElementById('debugSqlBadge');
        if (badge) {
            badge.textContent = queries + ' SQL · ' + took + ' ms';
            badge.classList.remove('d-none');
        }
    },
};

/*
 * Installed as soon as this file runs rather than on DOMContentLoaded: a view's
 * inline script may already be fetching by then. Responses are read in full
 * before the caller gets them, so the strip has seen a block before the caller
 * can insert it. Binary bodies (downloads) are passed through untouched.
 */
(function watchFetchForDebugOutput() {
    if (!debugStrip.init() || typeof window.fetch !== 'function') return;
    const nativeFetch = window.fetch;
    window.fetch = function (input, init) {
        const method = ((init && init.method) || (input && input.method) || 'GET').toUpperCase();
        const url = typeof input === 'string' || input instanceof URL ? String(input) : input.url;
        return nativeFetch.apply(this, arguments).then(response => {
            const type = response.headers.get('Content-Type') || '';
            const textual = type === '' || /text|json|xml|javascript/.test(type);
            if (!textual || response.type === 'opaque' || response.status === 204) return response;
            return response.clone().text().then(text => {
                debugStrip.guard(() => debugStrip.scanResponse(text, response, method + ' ' + debugStrip.path(url)));
                return response;
            }, () => response);
        });
    };
})();

function initDebugStrip() {
    if (!debugStrip.init()) return;
    debugStrip.observe();
    debugStrip.guard(() => debugStrip.blocksIn(document.body).forEach(b => {
        if (!debugStrip.root.contains(b)) debugStrip.adoptNode(b);
    }));
    debugStrip.guard(() => debugStrip.reportLeaks(document, 'Page'));
    debugStrip.guard(() => debugStrip.collectSqlLog());
    debugStrip.swept = true;
}

/**
 * Turn the filter-bar selects into TomSelect widgets.
 *
 * Scoped so that fragments injected after page load (an .ajax-tab-content
 * index, a modal body) can initialise their own selects, and idempotent so a
 * second pass over the same scope is a no-op.
 *
 * Both guards are needed. TomSelect copies the original element's classes
 * onto the .ts-wrapper <div> it builds, so a bare `.topbar-filter` query
 * matches that wrapper too on a second pass — and the wrapper carries no
 * `.tomselect` back-reference, so it would be handed to TomSelect as if it
 * were a fresh control (which throws). Hence: select elements only, and skip
 * the ones TomSelect already owns.
 *
 * @param {ParentNode} scope defaults to the whole document
 */
function initTopbarFilterSelects(scope) {
    if (typeof TomSelect === 'undefined') return;

    const selects = (scope || document).querySelectorAll('select.topbar-filter');
    selects.forEach(function (el) {
        if (el.tomselect) return;
        new TomSelect(el, {
            create: false,
            sortField: { field: 'text', direction: 'asc' }
        });
    });
}

/**
 * The two containers view_layout emits for a lazily-loaded panel: the
 * full-width `.ajax-tab-content` in the left column, and the `.ajax-card`
 * in the right rail. Both carry data-url and both are loaded the same way.
 */
const AJAX_CONTAINER_SELECTOR = '.ajax-tab-content, .ajax-card';

/**
 * Which fetch a container is currently waiting for.
 *
 * A container that is reloaded while a request is still out — three ticks
 * on a facet bar, a pager clicked twice — would otherwise render whichever
 * response happened to come back last rather than the one for the URL it
 * now holds. Each request takes a token; only the newest one is allowed to
 * write into the container.
 */
let ajaxLoadToken = 0;

/**
 * Responses of the containers marked data-share, by URL: a panel placed on
 * several tabs is fetched once and drawn from the same answer everywhere.
 */
const sharedAjaxResponses = new Map();

function fetchAjaxContainerHtml(url, shared) {
    if (shared && sharedAjaxResponses.has(url)) {
        return sharedAjaxResponses.get(url);
    }
    const response = fetch(url, { headers: { 'X-Requested-With': 'XMLHttpRequest' } })
        .then(res => {
            if (!res.ok) throw new Error('HTTP ' + res.status);
            return responseHtml(res);
        });
    if (shared) {
        sharedAjaxResponses.set(url, response);
        response.catch(() => sharedAjaxResponses.delete(url));
    }
    return response;
}

/**
 * Fetch an ajax container's URL into it, once, and run the scripts it brings.
 *
 * @param {Element} container carries data-url, gains data-loaded
 */
function loadAjaxContainer(container) {
    if (!container) return;

    bindAjaxTabIndexNav(container);

    if (container.dataset.loaded) return;

    const url = container.dataset.url;
    if (!url) return;

    /*
     * No `is-loading` here. On a container's first load what it holds is
     * a placeholder that already says it is waiting — dimming that would
     * only make the panel names harder to read, which is the one thing
     * the placeholder is there for. The class is for a *re*-load, where
     * what is on screen is the previous answer, and `reloadAjaxTabIndex`
     * sets it; this function only clears it.
     */
    const token = String(++ajaxLoadToken);
    container.dataset.loadToken = token;

    fetchAjaxContainerHtml(url, !!container.dataset.share)
        .then(html => {
            if (container.dataset.loadToken !== token) return;
            container.classList.remove('is-loading');
            container.innerHTML = html;
            container.dataset.loaded = '1';
            // A link to the tab the panel already sits on goes nowhere
            const pane = container.closest('.tab-pane');
            if (pane && pane.id) {
                container.querySelectorAll('[data-hide-on-own-tab]').forEach(function (link) {
                    if (link.getAttribute('href') === '#' + pane.id) link.remove();
                });
            }

            // innerHTML does not execute <script>, so re-create each one.
            container.querySelectorAll('script').forEach(function (oldScript) {
                const newScript = document.createElement('script');
                /*
                 * **Every attribute, not just `src`.** `type` above all:
                 * a panel's `<script type="application/json">` data
                 * island — the Sightings chart, the Timeline and the
                 * History diff all ship one — was re-created without it,
                 * so the browser took a block of JSON for JavaScript and
                 * threw `Unexpected token ':'` out of the appendChild
                 * below. Carrying the attributes across also keeps
                 * `defer`, `async` and any CSP `nonce` intact, and lets
                 * the browser skip a non-JavaScript type by itself
                 * rather than this loop having to know the list.
                 */
                for (const attr of oldScript.attributes) {
                    newScript.setAttribute(attr.name, attr.value);
                }
                if (!oldScript.src) {
                    newScript.textContent = oldScript.textContent;
                }
                document.head.appendChild(newScript);
                document.head.removeChild(newScript);
            });

            initTopbarFilterSelects(container);
            if (typeof initJsonFields === 'function') {
                initJsonFields(container);
            }
            if (typeof initDateFields === 'function') {
                initDateFields(container);
            }

            /*
             * Page-level scripts need to know when a lazily-loaded panel
             * has arrived, so state the page holds — an active filter,
             * attributes stamped on controls — can be re-applied to
             * markup that was not there at load. The Value Intelligence's
             * panels are what listen; other callers are unaffected.
             */
            container.dispatchEvent(new CustomEvent('misp:container-loaded', {
                bubbles: true,
                detail: { url: url }
            }));
        })
        .catch(() => {
            if (container.dataset.loadToken !== token) return;
            container.classList.remove('is-loading');
            container.innerHTML =
                '<div class="text-danger">Error loading content</div>';
        });
}

/**
 * Drop the paging/sorting segments from an index URL.
 *
 * @param {string} url
 * @param {string[]} keys named segments to remove ('page', 'sort', ...)
 * @returns {string} the URL without its query string or a trailing slash
 */
function stripIndexSegments(url, keys) {
    let path = String(url || '').split('?')[0];
    keys.forEach(function (key) {
        path = path.replace(new RegExp('/' + key + ':[^/]+'), '');
    });
    return path.replace(/\/+$/, '');
}

/**
 * An index URL's query string, kept as-is: a bar using `transport => 'query'`
 * carries its filters there, and a named segment appended after them would
 * take the whole lot with it into the query.
 *
 * @param {string} url
 * @returns {string} '?...' or an empty string
 */
function indexUrlQuery(url) {
    const query = String(url || '').split('?')[1];
    return query ? '?' + query : '';
}

/**
 * Keep an ajax tab's paging and sorting inside the tab.
 *
 * The Paginator draws ordinary links, so a page number or a column header
 * rendered inside a lazily-loaded fragment is a full navigation to the
 * fragment's own action — and that action answers with `layout = false`,
 * i.e. a bare style-less table with no chrome and no way back to the tab it
 * came from. This intercepts both and reloads the fragment instead.
 *
 * The new URL is rebuilt from the container's own URL rather than from the
 * link, because the container carries the scope the fragment was opened with
 * (an object template id, an event id, a `searchorg:`) while CakePHP renders
 * the page-1 link without even a `/page:` segment. A sort link is only taken
 * when it points back at that same action: a fragment is free to list links
 * to other indexes, and those must navigate.
 *
 * Delegated on the container, which outlives every reload, and registered
 * once — this used to live in IndexTable/filter_bar.ctp, where it reached
 * only the fragments that happen to draw a filter bar and only recognised a
 * tab whose URL was `<item_url>/index`.
 *
 * @param {Element} container an .ajax-tab-content carrying data-url
 */
function bindAjaxTabIndexNav(container) {
    if (container.dataset.indexNavWired) return;
    container.dataset.indexNavWired = '1';

    container.addEventListener('click', function (event) {
        // initIndexFilterDraft() binds the very same links directly, so it
        // has already had its say by the time the click reaches us.
        if (event.defaultPrevented) return;

        const link = event.target.closest ? event.target.closest('a[href]') : null;
        if (!link || !container.contains(link)) return;

        const href = link.getAttribute('href') || '';
        const current = container.dataset.url || '';
        if (!current) return;

        if (link.classList.contains('page-link')) {
            const page = href.match(/[/?&]page[:=](\d+)/);
            event.preventDefault();
            reloadAjaxTabIndex(
                container,
                stripIndexSegments(current, ['page'])
                    + '/page:' + (page ? page[1] : '1')
                    + indexUrlQuery(current)
            );
            return;
        }

        const sort = href.match(/\/sort:([^/]+)/);
        if (!sort) return;

        const keys = ['page', 'sort', 'direction'];
        const base = stripIndexSegments(current, keys);
        // One of the two may carry the webroot prefix and the other not,
        // hence the tail comparison rather than an equality.
        const target = stripIndexSegments(href, keys);
        if (!base || !target || (!target.endsWith(base) && !base.endsWith(target))) return;

        event.preventDefault();
        const direction = href.match(/\/direction:([^/]+)/);
        reloadAjaxTabIndex(
            container,
            base + '/sort:' + sort[1]
                + (direction ? '/direction:' + direction[1] : '')
                + indexUrlQuery(current)
        );
    });
}

/**
 * Reload an already-loaded ajax index container against a new (filtered,
 * sorted or paginated) URL, keeping the user inside the current tab instead
 * of navigating the whole page. Called by bindAjaxTabIndexNav() above and by
 * IndexTable/filter_bar.
 *
 * **The old markup stays until the new markup arrives.** This used to
 * replace the container's contents with a centred spinner and then wait,
 * which collapsed a panel of any height to about 60px for the length of
 * the request and pushed everything below it up the page — then back down
 * when the rows landed. Ticking a facet made the page jump twice, and on
 * a debounced narrowing the reader was looking at a spinner where the
 * table they were filtering had been.
 *
 * So nothing is thrown away here. `is-loading` dims what is there and
 * makes it inert — it is the previous answer, and a pager clicked inside
 * it would race the fetch already out — and `loadAjaxContainer` swaps in
 * the response when it comes. The container never changes height except
 * once, at the moment it has something new to be.
 *
 * @param {Element} container
 * @param {string} url
 */
window.reloadAjaxTabIndex = function (container, url) {
    if (!container || !url) return;
    container.dataset.url = url;
    delete container.dataset.loaded;
    container.classList.add('is-loading');
    loadAjaxContainer(container);
};

// Lazy-load a tab's ajax content the first time it is shown, and drop the
// selection state of the tab being left so its checkboxes don't bleed into
// the newly active tab's mass-select toolbar.
document.addEventListener('shown.bs.tab', function (event) {
    const target = event.target.getAttribute('data-bs-target')
        || event.target.getAttribute('href');
    const tabPane = target ? document.querySelector(target) : null;
    if (!tabPane) return;

    const prevTarget = event.relatedTarget
        ? (event.relatedTarget.getAttribute('data-bs-target')
            || event.relatedTarget.getAttribute('href'))
        : null;
    const prevPane = prevTarget ? document.querySelector(prevTarget) : null;
    if (prevPane) {
        prevPane.querySelectorAll('.item-checkbox:checked').forEach(function (cb) {
            cb.checked = false;
        });
    }
    if (typeof selectedItems !== 'undefined') {
        selectedItems.clear();
    }
    if (typeof updateMultiSelectToolbar === 'function') {
        updateMultiSelectToolbar();
    }

    tabPane.querySelectorAll(AJAX_CONTAINER_SELECTOR)
        .forEach(loadAjaxContainer);
});

/**
 * Session watchdog — send the user to the login page once their session is
 * gone, instead of leaving them on a page whose every action will bounce.
 *
 * Enabled by the layout (window.mispAutoLogout) when MISP.disable_auto_logout
 * is off and someone is logged in.
 *
 */
function initSessionWatchdog() {
    if (!window.mispAutoLogout || typeof baseurl === 'undefined') return;

    const MIN_INTERVAL = 10000; // don't re-check on every focus flicker
    let lastCheck = 0;
    let inFlight = false;

    function check() {
        if (document.hidden || inFlight) return;

        const now = Date.now();
        if (now - lastCheck < MIN_INTERVAL) return;
        lastCheck = now;
        inFlight = true;

        // Measured against the endpoint (session cookie, X-Requested-With):
        //   authenticated -> 200
        //   session gone  -> 401 (the ajax pre-auth branch)
        // The `.json` form answers 200/403 instead, but routes through
        // AppController's REST branch, which authenticates by Authorization
        // header rather than by session — so the plain URL is the narrower
        // question to ask. 403 and a follow-through to /users/login are
        // accepted too, since both mean the same thing.
        fetch(baseurl + '/users/checkIfLoggedIn', {
            headers: { 'X-Requested-With': 'XMLHttpRequest' },
            cache: 'no-store'
        })
            .then(res => {
                const loggedOut = res.status === 401
                    || res.status === 403
                    || (res.redirected && /\/users\/login/.test(res.url));
                if (loggedOut) {
                    window.location.replace(baseurl + '/users/login');
                }
            })
            // A network blip must not throw the user out.
            .catch(() => {})
            .finally(() => { inFlight = false; });
    }

    document.addEventListener('visibilitychange', function () {
        if (!document.hidden) check();
    });
    window.addEventListener('focus', check);
}

document.addEventListener('DOMContentLoaded', function () {
    initFlashToasts();
    initDebugStrip();
    initTopbarFilterSelects();
    initSessionWatchdog();
    // The tab that is already active gets no shown.bs.tab event.
    document.querySelectorAll('.tab-pane.active').forEach(function (pane) {
        pane.querySelectorAll(AJAX_CONTAINER_SELECTOR)
            .forEach(loadAjaxContainer);
    });
});



/* ==========================================================================
 * Index URLs
 * ==========================================================================
 *
 * MISP indexes carry their state in CakePHP named URL segments
 * (`/events/index/sort:date/searchpublished:1`), sometimes next to positional
 * scope arguments (`/authKeys/index/<userId>`) and sometimes in the query
 * string instead (a value holding a '/' cannot survive a named segment).
 * Five places used to split that apart by hand with the same
 * `split('/')` / `indexOf(':')` dance; this is that dance, once.
 */

/**
 * @param {string} url       absolute or root-relative, query string included
 * @param {string} itemPath  the index path the segments follow, e.g. '/events/index'
 * @returns {{positional: string[], named: Object, query: URLSearchParams, path: string}}
 */
function parseIndexUrl(url, itemPath) {
    // One side is often absolute (a config's baseurl) and the other not (what
    // popstate hands over), so compare paths, never whole URLs.
    const stripOrigin = function (u) { return (u || '').replace(/^[a-z]+:\/\/[^/]+/i, ''); };
    url = stripOrigin(url);
    itemPath = stripOrigin(itemPath);

    const cut = url.indexOf('?');
    const path = cut === -1 ? url : url.slice(0, cut);
    const query = new URLSearchParams(cut === -1 ? '' : url.slice(cut + 1));
    const positional = [];
    const named = {};

    const at = itemPath ? path.indexOf(itemPath) : -1;
    const after = at !== -1 ? path.slice(at + itemPath.length) : '';
    after.split('/').filter(Boolean).forEach(function (segment) {
        const colon = segment.indexOf(':');
        if (colon < 0) {
            positional.push(segment);
        } else {
            named[segment.slice(0, colon)] = decodeURIComponent(segment.slice(colon + 1));
        }
    });
    return { positional: positional, named: named, query: query, path: path };
}

/**
 * The inverse. Named values are encoded here, so callers hand over raw ones.
 *
 * @param {string} base                 index URL with no state on it
 * @param {Object} parts                { positional, named, query }
 * @returns {string}
 */
function formatIndexUrl(base, parts) {
    let url = base;
    (parts.positional || []).forEach(function (segment) { url += '/' + segment; });
    const named = parts.named || {};
    Object.keys(named).forEach(function (key) {
        url += '/' + key + ':' + encodeURIComponent(named[key]);
    });
    const query = parts.query ? parts.query.toString() : '';
    return url + (query ? '?' + query : '');
}

/* ==========================================================================
 * Index filter bars — deferred apply
 * ==========================================================================
 *
 * The code snippets provided here create a *draft* using pills: \
 * his will be executed via a single button using Ajax, refreshing the container 
 *
 * Its one caller is genericElementsBS5/IndexTable/filter_bar.ctp, for a bar
 * that opts out of pickers and declares a `more_filters` control; a picker
 * bar defers its filters through index-filters.js instead (`apply` set to
 * `deferred`, the log indexes). Every URL decision stays the caller's, handed
 * in as `buildUrl` / `clearAll` / `reload`.
 */

/**
 * @param {Element} root  element owning the controls; marked as wired
 * @param {Object}  opts
 *   Required:
 *     inputs()       -> Element[]     the controls the draft is read from
 *     nameOf(el)     -> string        that control's filter name
 *     buildUrl()     -> string        URL for the current draft
 *     summaryEl      Element          where the chips and buttons are drawn
 *   Optional:
 *     labelOf(name)          -> string   chip label      (default: the name)
 *     displayOf(name, value) -> string   chip value      (default: the value)
 *     quickEl                Element     free-text box outside the draft grid
 *     quickLabel             string      its chip label
 *     applied / appliedQuick             what the page currently shows
 *     countEl                Element     badge showing how many filters are set
 *     results                string      selector of the container to swap
 *     swap                   string[]    other nodes to refresh from the response
 *     rootLinks / resultLinks string[]   links to keep inside the ajax loop
 *     syncFromUrl(url)                   read a URL back into the controls
 *     clearAll()                         reset the controls ("Clear all")
 *     reload(url)            -> bool     take over the reload (ajax tabs)
 *     onApplied()                        after a successful swap
 *     strings                object      see S below
 * @returns {Object|null} { refresh } so a caller can redraw the chips
 */
function initIndexFilterDraft(root, opts) {
    if (!root || root.dataset.filterDraftReady || !opts || !opts.summaryEl) { return null; }
    root.dataset.filterDraftReady = '1';

    const S = opts.strings || {};
    const summaryEl = opts.summaryEl;
    const results = opts.results ? document.querySelector(opts.results) : null;

    // What the page currently shows. Replaced on every successful apply, so
    // the chips can tell an applied filter from one still being typed.
    let applied = Object.assign({}, opts.applied || {});
    let appliedQuick = opts.appliedQuick || '';
    let inFlight = null;
    // The page URL the results belong to, so a popstate that leaves it
    // unchanged is not taken for a filter change.
    let shownUrl = window.location.pathname + window.location.search;

    /* ── draft state ─────────────────────────────────────────────────── */

    function inputs() { return opts.inputs(); }

    function draft() {
        const out = {};
        inputs().forEach(function (el) {
            const name = opts.nameOf(el);
            const value = (el.value || '').trim();
            if (name && value !== '') { out[name] = value; }
        });
        return out;
    }

    function draftQuick() {
        return opts.quickEl ? (opts.quickEl.value || '').trim() : '';
    }

    function labelFor(name) {
        return opts.labelOf ? opts.labelOf(name) : name;
    }

    // A select stores `remove_tag` but the user picked "Remove tag".
    function displayFor(name, value) {
        return opts.displayOf ? opts.displayOf(name, value) : value;
    }

    // TomSelect keeps its own DOM, so the underlying <select> alone is not enough.
    function setValue(el, value) {
        if (el.tomselect) {
            el.tomselect.setValue(value, true);
        } else {
            el.value = value;
        }
    }

    /* ── chips ───────────────────────────────────────────────────────── */

    function chip(label, value, state) {
        const el = document.createElement('span');
        el.className = 'badge d-inline-flex align-items-center gap-1 '
            + (state === 'removed'
                ? 'text-bg-light border border-danger text-danger text-decoration-line-through'
                : state === 'pending'
                    ? 'text-bg-warning border border-warning-subtle'
                    : 'bg-primary');
        if (state === 'pending') {
            el.title = S.notApplied || '';
            el.insertAdjacentHTML('beforeend', '<i class="fas fa-clock"></i>');
        } else if (state === 'removed') {
            el.title = S.willBeRemoved || '';
        }
        el.insertAdjacentText('beforeend', label + ': ' + value);
        return el;
    }

    function removeButton(chipEl, onClick) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn-close btn-close-sm ms-1';
        btn.style.fontSize = '.5rem';
        btn.title = S.remove || '';
        btn.addEventListener('click', onClick);
        chipEl.appendChild(btn);
    }

    function renderSummary() {
        const current = draft();
        const quick = draftQuick();
        let pending = 0;

        summaryEl.textContent = '';

        const chips = document.createElement('div');
        chips.className = 'd-flex align-items-center flex-wrap gap-2 flex-grow-1';

        if (opts.quickEl) {
            if (quick !== '') {
                const state = quick === appliedQuick ? 'applied' : 'pending';
                if (state === 'pending') { pending++; }
                const c = chip(opts.quickLabel || '', quick, state);
                removeButton(c, function () { opts.quickEl.value = ''; renderSummary(); });
                chips.appendChild(c);
            } else if (appliedQuick !== '') {
                pending++;
                chips.appendChild(chip(opts.quickLabel || '', appliedQuick, 'removed'));
            }
        }

        Object.keys(current).forEach(function (name) {
            const state = current[name] === applied[name] ? 'applied' : 'pending';
            if (state === 'pending') { pending++; }
            const c = chip(labelFor(name), displayFor(name, current[name]), state);
            removeButton(c, function () {
                inputs().forEach(function (el) {
                    if (opts.nameOf(el) === name) { setValue(el, ''); }
                });
                renderSummary();
            });
            chips.appendChild(c);
        });

        Object.keys(applied).forEach(function (name) {
            if (current[name] === undefined) {
                pending++;
                chips.appendChild(chip(labelFor(name), displayFor(name, applied[name]), 'removed'));
            }
        });

        // Filters that are applied but have no control here — the scope a
        // button like "My events" puts in the URL. Read-only, but visible:
        // without a chip the only sign they are on is the row count.
        const extras = opts.extraChips ? opts.extraChips() : [];
        extras.forEach(function (extra) {
            chips.appendChild(chip(extra.label, extra.value, 'applied'));
        });

        if (!chips.children.length) {
            const empty = document.createElement('span');
            empty.className = 'text-muted small filter-draft-empty';
            empty.textContent = S.noFilter || '';
            chips.appendChild(empty);
        }

        summaryEl.appendChild(buildBar(chips, pending, extras.length));

        if (opts.countEl) {
            // Everything that filters counts, not just the controls in the
            // panel: with the panel folded away the badge is the only thing
            // saying a search or a scope is still on.
            const n = Object.keys(current).length + (quick !== '' ? 1 : 0) + extras.length;
            opts.countEl.textContent = String(n);
            opts.countEl.classList.toggle('d-none', n === 0);
        }
    }

    function buildBar(chips, pending, extraCount) {
        const bar = document.createElement('div');
        bar.className = 'd-flex align-items-start flex-wrap gap-2';
        bar.appendChild(chips);

        const status = document.createElement('span');
        status.className = 'small align-self-center filter-draft-status '
            + (pending ? 'text-warning-emphasis fw-semibold' : 'text-muted');
        status.textContent = pending
            ? (pending === 1 ? S.pendingOne : (S.pendingMany || '').replace('%s', pending))
            : S.applied;
        bar.appendChild(status);

        const applyBtn = document.createElement('button');
        applyBtn.type = 'button';
        applyBtn.className = 'btn btn-sm ' + (pending ? 'btn-primary' : 'btn-outline-primary');
        applyBtn.innerHTML = '<i class="fas fa-filter me-1"></i>' + S.apply;
        applyBtn.addEventListener('click', apply);
        bar.appendChild(applyBtn);

        // Extras count too: a scope set from a button outside this panel is
        // still a filter the user has to be able to drop.
        if (Object.keys(applied).length || appliedQuick !== '' || extraCount) {
            const clearBtn = document.createElement('button');
            clearBtn.type = 'button';
            clearBtn.className = 'btn btn-sm btn-outline-danger';
            clearBtn.innerHTML = '<i class="fas fa-times me-1"></i>' + S.clearAll;
            clearBtn.addEventListener('click', function () {
                if (opts.clearAll) {
                    opts.clearAll();
                } else {
                    if (opts.quickEl) { opts.quickEl.value = ''; }
                    inputs().forEach(function (el) { setValue(el, ''); });
                }
                apply();
            });
            bar.appendChild(clearBtn);
        }
        return bar;
    }

    /* ── applying ────────────────────────────────────────────────────── */

    function apply() {
        load(opts.buildUrl(), true);
    }

    function setBusy(busy) {
        root.classList.toggle('filter-draft-busy', busy);
        if (!results) { return; }
        results.classList.toggle('is-busy', busy);
        let overlay = results.querySelector(':scope > .index-results-overlay');
        if (busy && !overlay) {
            overlay = document.createElement('div');
            overlay.className = 'index-results-overlay';
            overlay.innerHTML = '<div class="misp-loader" role="status"></div>';
            results.appendChild(overlay);
        } else if (!busy && overlay) {
            overlay.remove();
        }
    }

    /**
     * Fetch a filtered/sorted/paged version of this index and swap in its
     * results. The whole page is requested rather than a fragment — the
     * layout is cheap next to the queries these filters cost, and it keeps
     * the views free of an ajax branch — but only the results and the nodes
     * named in `swap` are taken out of the response, so the live filter bar
     * (and its TomSelect instances) is never rebuilt.
     */
    function load(url, push) {
        // An ajax tab reloads its own fragment, bar included, and comes back
        // with the server's state — nothing to keep in sync here.
        if (opts.reload && opts.reload(url)) { return; }
        if (!results) { window.location.href = url; return; }
        if (inFlight) { inFlight.abort(); }
        const controller = new AbortController();
        inFlight = controller;
        setBusy(true);

        fetch(url, { credentials: 'same-origin', signal: controller.signal })
            .then(function (response) {
                if (!response.ok) { throw new Error('HTTP ' + response.status); }
                return response.text();
            })
            .then(function (html) {
                const doc = new DOMParser().parseFromString(html, 'text/html');
                const fresh = doc.querySelector(opts.results);
                if (!fresh) { throw new Error('no results container in response'); }

                results.innerHTML = fresh.innerHTML;
                (opts.swap || []).forEach(function (selector) { swap(doc, selector); });

                if (push) {
                    history.pushState({ indexFilter: true }, '', url);
                    shownUrl = window.location.pathname + window.location.search;
                }
                if (opts.syncFromUrl) { opts.syncFromUrl(url); }
                applied = draft();
                appliedQuick = draftQuick();
                renderSummary();
                bindNavLinks();
                // Rows the selection pointed at are gone.
                if (window.selectedItems && typeof selectedItems.clear === 'function') {
                    selectedItems.clear();
                    if (typeof updateMultiSelectToolbar === 'function') { updateMultiSelectToolbar(); }
                }
                if (typeof initTomSelect === 'function') { initTomSelect(results); }
                if (opts.onApplied) { opts.onApplied(); }
                revealResultsTop();
            })
            .catch(function (error) {
                if (error.name === 'AbortError') { return; }
                showLoadError();
            })
            .finally(function () {
                if (inFlight === controller) { inFlight = null; setBusy(false); }
            });
    }

    // Only scroll when the results' top is out of sight, e.g. after a pager
    // link at the foot of a long table; otherwise the filter bar stays put.
    function revealResultsTop() {
        const NAV_HEIGHT = 56;
        const top = results.getBoundingClientRect().top;
        if (top >= NAV_HEIGHT) { return; }
        window.scrollTo({
            top: Math.max(0, top + window.pageYOffset - NAV_HEIGHT - 8),
            behavior: 'smooth'
        });
    }

    function swap(doc, selector) {
        const target = document.querySelector(selector);
        const fresh = doc.querySelector(selector);
        if (target && fresh) { target.innerHTML = fresh.innerHTML; }
    }

    function showLoadError() {
        // The summary can live inside a collapse or a dropdown, so an error
        // raised from a button outside it would land out of sight.
        const panel = summaryEl.closest('.collapse');
        if (panel && !panel.classList.contains('show')
            && window.bootstrap && bootstrap.Collapse) {
            bootstrap.Collapse.getOrCreateInstance(panel).show();
        }
        const alert = document.createElement('div');
        alert.className = 'alert alert-danger alert-dismissible fade show mb-0 mt-3';
        alert.innerHTML = '<i class="fas fa-exclamation-triangle me-1"></i>'
            + S.loadError
            + '<button type="button" class="btn-close" data-bs-dismiss="alert"></button>';
        summaryEl.appendChild(alert);
    }

    /* ── paging and sorting stay inside the ajax loop ─────────────────── */

    function bindNavLinks() {
        (opts.rootLinks || []).forEach(function (selector) {
            root.querySelectorAll(selector).forEach(bindLink);
        });
        if (!results) { return; }
        (opts.resultLinks || []).forEach(function (selector) {
            results.querySelectorAll(selector).forEach(bindLink);
        });
    }

    function bindLink(link) {
        if (link.dataset.filterDraftBound) { return; }
        link.dataset.filterDraftBound = '1';
        link.addEventListener('click', function (event) {
            if (event.metaKey || event.ctrlKey || event.shiftKey || event.button !== 0) { return; }
            event.preventDefault();
            load(link.getAttribute('href'), true);
        });
    }

    /* ── wiring ──────────────────────────────────────────────────────── */

    function watch(el) {
        el.addEventListener('change', renderSummary);
        el.addEventListener('input', renderSummary);
        el.addEventListener('keydown', function (event) {
            if (event.key === 'Enter') { event.preventDefault(); apply(); }
        });
        // TomSelect swallows the original <select>'s change event in some
        // versions, so listen on the instance as well.
        if (el.tomselect) { el.tomselect.on('change', renderSummary); }
    }

    inputs().forEach(watch);
    if (opts.quickEl) { watch(opts.quickEl); }

    // `base` is an absolute URL, `location.pathname` is not — compare paths.
    const basePath = opts.base ? opts.base.replace(/^[a-z]+:\/\/[^/]+/i, '') : null;
    window.addEventListener('popstate', function () {
        // Another page's history entry is none of this bar's business, and
        // neither is one that only moves the hash (a view_layout tab switch).
        if (basePath && window.location.pathname.indexOf(basePath) !== 0) { return; }
        const url = window.location.pathname + window.location.search;
        if (url === shownUrl) { return; }
        shownUrl = url;
        load(url, false);
    });

    renderSummary();
    bindNavLinks();

    return { refresh: renderSummary, apply: apply };
}
window.initIndexFilterDraft = initIndexFilterDraft;

/* --------------------------------------------------------------------------
 * Adapter: the scaffold's index filter bar
 * --------------------------------------------------------------------------
 * genericElementsBS5/IndexTable/filter_bar.ctp calls this whenever it renders
 * a `more_filters` control. Everything here is URL work.
 *
 * @param {Element} bar   the filter bar element
 * @param {Object}  cfg   scope, ajaxContainer, base, itemPath, mode,
 *                        transport, searchField, idField, ownedKeys,
 *                        results, swap, strings
 * @returns {Object|null} the draft handle, so the bar's own buttons can apply
 */
function initScaffoldFilterDraft(bar, cfg) {
    const scope = cfg.scope || document;
    /*
     * By id, never by a scoped query: a tab pane can hold two scaffolded
     * indexes (the event view renders the attribute list twice), and only one
     * of them may declare `more_filters`. Searching the pane hands the
     * panel-less bar its neighbour's panel, and its config then builds the
     * neighbour's URLs.
     */
    const panel = document.getElementById(cfg.advId);
    if (!panel) { return null; }

    // TomSelect copies the select's classes onto its wrapper, so
    // `.filter-draft-input` alone matches two nodes per control.
    const inputs = function () {
        return Array.prototype.slice.call(panel.querySelectorAll('select.filter-draft-input'));
    };
    const controlFor = function (name) { return panel.querySelector('[name="' + name + '"]'); };
    // `#filterField` is a repeated id across bars; scope it to this one.
    const searchEl = bar.querySelector('#filterField');

    // In `event` mode every filter key is prefixed in the URL.
    const rawKey = function (name) {
        return (cfg.mode === 'event' ? 'search' : '') + name;
    };
    // The URL this bar is currently showing: an ajax tab tracks its own.
    const source = function () {
        return (cfg.ajaxContainer && cfg.ajaxContainer.dataset.url)
            ? cfg.ajaxContainer.dataset.url
            : (window.location.pathname + window.location.search);
    };

    // "Clear all" on a full page used to be a plain link to the bare index,
    // scope included; inside an ajax tab it kept the scope. One flag, read
    // and reset by the next build, preserves both.
    let clearScope = false;

    function controlValues() {
        const out = {};
        const term = searchEl ? searchEl.value.trim() : '';
        if (term !== '') {
            // A number or a UUID means the user is after one record, not a phrase.
            const uuidRe = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
            const key = (cfg.idField && (uuidRe.test(term) || /^[0-9]+$/.test(term)))
                ? cfg.idField : cfg.searchField;
            out[key] = term;
        }
        scope.querySelectorAll('.topbar-filter').forEach(function (el) {
            const name = el.getAttribute('name');
            if (!name) { return; }
            const value = (el.value || '').trim();
            if (value !== '') { out[name] = value; }
        });
        return out;
    }

    /*
     * Filters as a query string, for an index that declares
     * `transport => 'query'` (the global attribute index) because a named
     * segment cannot hold a '/'. The path is left exactly as it is — it
     * carries whatever scope the bar does not own.
     */
    function buildQueryDraftUrl() {
        const parts = parseIndexUrl(source(), cfg.itemPath);
        const query = parts.query;
        query.delete('page');
        if (clearScope) {
            clearScope = false;
            Array.prototype.slice.call(query.keys()).forEach(function (key) {
                if (['sort', 'direction', 'limit'].indexOf(key) === -1) { query.delete(key); }
            });
        }
        [cfg.searchField, cfg.idField].forEach(function (k) { if (k) { query.delete(k); } });
        cfg.ownedKeys.forEach(function (key) {
            if (['sort', 'direction', 'page', 'limit'].indexOf(key) === -1) { query.delete(key); }
        });
        const values = controlValues();
        Object.keys(values).forEach(function (name) { query.set(name, values[name]); });
        const qs = query.toString();
        return parts.path + (qs ? '?' + qs : '');
    }

    /*
     * Filters as named segments. Everything the bar does not own is kept —
     * the positional scope arguments, the unowned named keys, and the
     * paginator's sort/direction, because dropping those would silently reset
     * the column the table is sorted on. Only `page` resets: a new filter
     * starts over.
     */
    function buildUrl() {
        if (cfg.transport === 'query') { return buildQueryDraftUrl(); }
        const parts = parseIndexUrl(source(), cfg.itemPath);
        const named = parts.named;
        delete named['page'];
        if (clearScope) {
            clearScope = false;
            parts.positional.length = 0;
            Object.keys(named).forEach(function (key) {
                if (['sort', 'direction', 'limit'].indexOf(key) === -1) { delete named[key]; }
            });
        }
        [cfg.searchField, cfg.idField].forEach(function (k) { if (k) { delete named[rawKey(k)]; } });
        cfg.ownedKeys.forEach(function (key) {
            if (['sort', 'direction', 'page', 'limit'].indexOf(key) === -1) { delete named[rawKey(key)]; }
        });
        const values = controlValues();
        Object.keys(values).forEach(function (name) { named[rawKey(name)] = values[name]; });
        return formatIndexUrl(cfg.base, { positional: parts.positional, named: named });
    }

    /*
     * Applied filters with no control in this bar — the `searchemail:` that
     * the "My events" button puts in the URL. They used to show in the
     * server-rendered "Active filters" row; now that the summary owns the
     * chips, they have to be read back out of the URL or clicking "My events"
     * leaves no trace at all.
     */
    function extraChips() {
        const parts = parseIndexUrl(source(), cfg.itemPath);
        const out = [];
        const seen = {};
        const add = function (key, value) {
            if (cfg.mode === 'event' && key.indexOf('search') === 0) { key = key.slice(6); }
            if (!key || value === '' || cfg.ownedKeys.indexOf(key) !== -1 || seen[key]) { return; }
            seen[key] = true;
            out.push({
                label: key.charAt(0).toUpperCase() + key.slice(1).replace(/_/g, ' '),
                value: value,
            });
        };
        Object.keys(parts.named).forEach(function (key) { add(key, parts.named[key]); });
        parts.query.forEach(function (value, key) { add(key, value); });
        return out;
    }

    return initIndexFilterDraft(bar, {
        base: cfg.base,
        inputs: inputs,
        nameOf: function (el) { return el.getAttribute('name'); },
        labelOf: function (name) {
            const field = controlFor(name) && controlFor(name).closest('.filter-draft-field');
            const label = field && field.querySelector('label');
            return label ? label.textContent.trim() : name;
        },
        displayOf: function (name, value) {
            const el = controlFor(name);
            if (el && el.tagName === 'SELECT') {
                const option = Array.prototype.find.call(el.options, function (o) {
                    return o.value === value;
                });
                if (option && option.text.trim() !== '') { return option.text.trim(); }
            }
            return value;
        },
        // The search term is part of the draft too, exactly as on the log
        // indexes: one summary says everything the next run will apply.
        quickEl: searchEl,
        quickLabel: cfg.strings.searchLabel,
        appliedQuick: searchEl ? searchEl.value.trim() : '',
        // The server rendered the controls already selected, so what they
        // hold at init is exactly what the page is showing.
        applied: (function () {
            const out = {};
            inputs().forEach(function (el) {
                const value = (el.value || '').trim();
                if (value !== '') { out[el.getAttribute('name')] = value; }
            });
            return out;
        }()),
        // The badge rides the toggle button, which lives in the bar's flex
        // row — outside the panel the controls are in.
        countEl: bar.querySelector('.filter-draft-count'),
        summaryEl: panel.querySelector('.filter-draft-summary'),
        extraChips: extraChips,
        results: cfg.results,
        swap: cfg.swap,
        onApplied: cfg.onApplied,
        rootLinks: ['.index-filter-pager a[href]'],
        resultLinks: ['.pagination a[href]', 'thead a[href]'],
        // A tab that drives its own URLs — the attribute list inside an event
        // view builds `events/viewAttributes/<id>/category:x` — registers the
        // two functions it owns on its container. Looked up per call, because
        // it registers them after this bar has already wired itself.
        buildUrl: function () {
            const over = cfg.ajaxContainer && cfg.ajaxContainer.__indexFilterOverride;
            return (over && over.buildUrl) ? over.buildUrl() : buildUrl();
        },
        // Drops the bar's own filters and the search term. Outside an ajax
        // tab it drops the scope too, the way the old "Clear all" link to the
        // bare index did; inside one the scope is what the tab is about.
        clearAll: function () {
            clearScope = !cfg.ajaxContainer;
            if (searchEl) { searchEl.value = ''; }
            inputs().forEach(function (el) {
                if (el.tomselect) { el.tomselect.setValue('', true); } else { el.value = ''; }
            });
        },
        // An ajax tab reloads its own fragment, this bar included, and comes
        // back with the server's state — nothing to keep in sync here.
        reload: function (url) {
            const over = cfg.ajaxContainer && cfg.ajaxContainer.__indexFilterOverride;
            if (over && over.reload) { return over.reload(url); }
            if (cfg.ajaxContainer && typeof reloadAjaxTabIndex === 'function') {
                reloadAjaxTabIndex(cfg.ajaxContainer, url);
                return true;
            }
            return false;
        },
        strings: cfg.strings,
    });
}
window.initScaffoldFilterDraft = initScaffoldFilterDraft;

/*******************************
 *  Collapsed report preview   *
 *******************************/

/**
 * Expand / collapse a clipped event report preview.
 *
 * Collapsed, the wrapper is clamped and hidden: no scrollbar — the fade is
 * what says there is more. Expanded, it grows to at most a screenful and
 * scrolls inside, which is the one state where a scrollbar belongs, and it is
 * given a track it always draws (`.er-preview-scroll`) so a reader can see
 * there is more below rather than having to guess.
 *
 * The whole box is the control, so there is no link to aim at — but it only
 * ever opens. Closing is a click anywhere else on the page, which is what
 * leaves an open report entirely alone: every click inside it belongs to
 * reading it, not to putting it away. The guards are what keep the opening
 * click from firing on something that was never a click: a link inside the
 * report keeps its own, and a drag is a text selection.
 *
 * The box names its parts in data attributes:
 *   data-er-preview           id of the clipped wrapper            (required)
 *   data-er-preview-overlay   id of the fade's wrapper
 *   data-er-preview-collapsed clamped height          (default 300px)
 *   data-er-preview-expanded  ceiling once open  (default a screenful)
 *
 * Idempotent, so a lazily-loaded fragment can call it on its own container.
 */
function initErPreviews(container) {
    var scope = container || document;

    scope.querySelectorAll('[data-er-preview]').forEach(function (box) {
        if (box.dataset.erPreviewReady === '1') { return; }
        box.dataset.erPreviewReady = '1';

        var card = document.getElementById(box.dataset.erPreview);
        if (!card) { return; }
        var overlay = box.dataset.erPreviewOverlay
            ? document.getElementById(box.dataset.erPreviewOverlay)
            : null;

        var collapsedMaxH = box.dataset.erPreviewCollapsed || '300px';
        var expandedMaxH = box.dataset.erPreviewExpanded || 'calc(100vh - 5rem)';

        var downX = 0;
        var downY = 0;
        box.addEventListener('mousedown', function (event) {
            downX = event.clientX;
            downY = event.clientY;
        });

        box.addEventListener('click', function (event) {
            /* Open already: the click is the reader's, not ours. */
            if (card.dataset.erExpanded === '1') { return; }

            /* Anything that already does something on click keeps its click —
               a link in the report body above all. */
            if (event.target.closest(
                'a, button, input, textarea, select, label, summary, [data-md-pop]'
            )) { return; }

            /* A pointer that travelled was dragging out a text selection. */
            if (Math.abs(event.clientX - downX) > 4 ||
                Math.abs(event.clientY - downY) > 4) { return; }

            var selection = window.getSelection();
            if (selection && selection.toString() !== '') { return; }

            setExpanded(true);
        });

        /* Closing lives on the document rather than being armed when the box
           opens: a listener added mid-dispatch still runs for the very click
           that added it, so arming it on open would shut the report again
           before the pointer came back up. Reading the state here instead
           costs nothing and cannot race. */
        document.addEventListener('click', function (event) {
            if (card.dataset.erExpanded !== '1') { return; }
            if (box.contains(event.target)) { return; }
            setExpanded(false);
        });

        function setExpanded(expand) {
            if (expand) {
                card.style.maxHeight = expandedMaxH;
                card.style.overflowY = 'auto';
                card.classList.add('er-preview-scroll');
            } else {
                card.style.maxHeight = collapsedMaxH;
                card.style.overflowY = 'hidden';
                card.classList.remove('er-preview-scroll');
                /* Collapsing has to come back to the top of the report: the box
                   keeps whatever it was scrolled to, and clipping a scrolled
                   box shows its middle. */
                card.scrollTop = 0;
            }
            card.dataset.erExpanded = expand ? '1' : '0';
            box.classList.toggle('is-expanded', expand);
            if (overlay) { overlay.classList.toggle('is-expanded', expand); }
        }
    });
}
window.initErPreviews = initErPreviews;

document.addEventListener('DOMContentLoaded', function () {
    initErPreviews();
});

/*******************************
 *  "Show all" for a tall card *
 *******************************/

/**
 * Keeps a card body from running long: past a height it is clipped, a fade
 * says there is more, and a click on the body itself expands it — a clipped
 * body opens on its own click and closes on a click anywhere else, the same
 * bargain the event report preview makes (see initErPreviews). Declarative —
 * a card opts in with one attribute and writes no script of its own:
 *
 *   <div id="…-body" data-collapse-tall="400">
 *
 * `data-collapse-peek="<selector>"` also names, under the fade, what the clip
 * hides: matches carry `data-collapse-peek-label` (optionally -class and
 * -icon), and the hidden ones are counted per label.
 *
 * The fade is inserted AFTER the box, never inside it: inside a clipped box it
 * is laid out against the scrollport, so it drifts into the middle of the
 * content (which is exactly what the event report preview had to be fixed for).
 *
 * These bodies arrive from their card's own fetch and are re-filtered by its
 * search box, so the height is watched rather than measured once: a card that
 * loads late, filters down to three rows or grows a picture gets the bar, or
 * loses it, on its own.
 */
function initCollapsibleSections(container) {
    (container || document)
        .querySelectorAll('[data-collapse-tall]')
        .forEach(initCollapsibleSection);
}
window.initCollapsibleSections = initCollapsibleSections;

function initCollapsibleSection(box) {
    if (box.dataset.collapseReady === '1') { return; }
    box.dataset.collapseReady = '1';

    const threshold = parseInt(box.dataset.collapseTall, 10) || 400;

    const overlay = document.createElement('div');
    overlay.className = 'er-preview-overlay d-none';
    overlay.innerHTML = '<div class="er-preview-gradient"></div>';
    const gradient = overlay.querySelector('.er-preview-gradient');
    box.insertAdjacentElement('afterend', overlay);

    const peekSelector = box.dataset.collapsePeek || '';
    let peek = null;
    if (peekSelector) {
        peek = document.createElement('div');
        peek.className = 'collapse-peek d-none';
        overlay.appendChild(peek);
    }

    let expanded = false;
    let applying = false;
    let scheduled = null;

    function apply() {
        applying = true;
        const tall = box.scrollHeight > threshold + 8;

        if (expanded || !tall) {
            box.style.maxHeight = '';
            box.style.overflow = '';
        } else {
            box.style.maxHeight = threshold + 'px';
            box.style.overflow = 'hidden';
            box.scrollTop = 0;
        }
        overlay.classList.toggle('d-none', !(expanded || tall));
        gradient.classList.toggle('d-none', expanded);
        /* Only a clipped body has something to give on a click, and it is the
           only state that should offer a cursor saying so. */
        box.classList.toggle('is-clipped', !expanded && tall);
        if (peek) { updatePeek(!expanded && tall); }
        applying = false;
    }

    /* A match counts as hidden once its top sits under the fade. Emptied
       only when rebuilt: the click that expands the box must still find its
       target inside the overlay, or the close-on-outside-click shuts it. */
    function updatePeek(clipped) {
        if (clipped) {
            peek.replaceChildren();
            const boxTop = box.getBoundingClientRect().top;
            const cut = threshold - gradient.offsetHeight;
            const groups = new Map();
            box.querySelectorAll(peekSelector).forEach(function (match) {
                const label = match.dataset.collapsePeekLabel;
                if (!label || !match.getClientRects().length) { return; }
                if (match.getBoundingClientRect().top - boxTop < cut) { return; }
                if (!groups.has(label)) { groups.set(label, { first: match, count: 0 }); }
                groups.get(label).count++;
            });
            groups.forEach(function (group, label) {
                const item = document.createElement('button');
                item.type = 'button';
                item.className = 'collapse-peek-item ' + (group.first.dataset.collapsePeekClass || '');
                if (group.first.dataset.collapsePeekIcon) {
                    const icon = document.createElement('i');
                    icon.className = group.first.dataset.collapsePeekIcon + ' me-1';
                    item.appendChild(icon);
                }
                item.appendChild(document.createTextNode(label + ' (' + group.count + ')'));
                item.addEventListener('click', function () {
                    setExpanded(true);
                    group.first.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
                });
                peek.appendChild(item);
            });
        }
        peek.classList.toggle('d-none', !clipped || peek.childElementCount === 0);
    }

    function setExpanded(next) {
        if (expanded === next) { return; }
        expanded = next;
        apply();
    }

    /* A timer rather than requestAnimationFrame: rAF is throttled to nothing
       in a background tab, and a card that was filled while hidden would stay
       unclamped. Reading scrollHeight forces the layout we need anyway. */
    function schedule() {
        if (applying || scheduled) { return; }
        scheduled = window.setTimeout(function () {
            scheduled = null;
            apply();
        }, 0);
    }

    let downX = 0;
    let downY = 0;
    box.addEventListener('mousedown', function (event) {
        downX = event.clientX;
        downY = event.clientY;
    });

    /* Opening: only while the body is actually clipped, so a card that fits
       never swallows a click. These bodies are lists of tags, clusters and
       files whose every row does something, hence the wider net than the
       report preview casts — `[onclick]` above all, which is how the rows
       arriving from the card's own fetch are wired. */
    box.addEventListener('click', function (event) {
        if (expanded || !box.classList.contains('is-clipped')) { return; }
        if (event.target.closest(
            'a, button, input, textarea, select, label, summary,'
            /* A tooltip is not an action — excluding it would make whole rows
               of these cards dead to the opening click. */
            + ' [onclick], [data-bs-toggle]:not([data-bs-toggle="tooltip"]),'
            + ' [data-md-pop]'
        )) { return; }
        if (Math.abs(event.clientX - downX) > 4 ||
            Math.abs(event.clientY - downY) > 4) { return; }
        const selection = window.getSelection();
        if (selection && selection.toString() !== '') { return; }
        setExpanded(true);
    });

    /* Closing: a click anywhere but the body and its fade. Registered once
       rather than armed on opening — a listener added mid-dispatch still runs
       for the very click that added it, which would shut the card again before
       the pointer came back up. */
    document.addEventListener('click', function (event) {
        if (!expanded) { return; }
        if (box.contains(event.target) || overlay.contains(event.target)) {
            return;
        }
        setExpanded(false);
    });

    /* Content arriving, a search hiding rows, a class flipping — anything but
       our own clamp, which is a style attribute on the box itself. */
    const observer = new MutationObserver(function (records) {
        for (const record of records) {
            if (record.type === 'attributes' && record.target === box) { continue; }
            schedule();
            return;
        }
    });
    observer.observe(box, {
        childList: true,
        subtree: true,
        attributes: true,
        attributeFilter: ['class', 'style', 'hidden']
    });

    /* A picture that finishes loading changes the height without touching the
       DOM; its load event does not bubble, so it is caught on the way down. */
    box.addEventListener('load', schedule, true);
    window.addEventListener('resize', schedule);
    window.addEventListener('load', schedule);

    apply();
}

document.addEventListener('DOMContentLoaded', function () {
    initCollapsibleSections();
});

/*******************************
 *  Click a card to centre it  *
 *******************************/

/**
 * Brings an element into view, centred in the band the fixed navbar leaves
 * usable. Centring in the whole viewport instead would slide the first
 * ~16 pixels of a full-height card under the navbar; an element taller than
 * the band lands right under it rather than half above the fold.
 */
function centerElementInView(el) {
    const NAV_HEIGHT = 56;
    const rect = el.getBoundingClientRect();
    const usable = window.innerHeight - NAV_HEIGHT;
    const offset = Math.max(0, (usable - rect.height) / 2);
    const top = rect.top + window.pageYOffset - NAV_HEIGHT - offset;
    window.scrollTo({ top: Math.max(0, top), behavior: 'smooth' });
}
window.centerElementInView = centerElementInView;


function initCenterOnClick(container) {
    (container || document)
        .querySelectorAll('[data-center-on-click]')
        .forEach(function (el) {
            if (el.dataset.centerReady === '1') { return; }
            el.dataset.centerReady = '1';
            el.addEventListener('click', function (event) {
                if (event.target.closest(
                    'a, button, input, textarea, select, label, summary, [data-md-pop]'
                )) { return; }
                const selection = window.getSelection();
                if (selection && selection.toString() !== '') { return; }
                centerElementInView(el);
            });
        });
}
window.initCenterOnClick = initCenterOnClick;

document.addEventListener('DOMContentLoaded', function () {
    initCenterOnClick();
});

/*******************************
 * Object add / edit form
 *
 * Four steps over one form (Objects/add.ctp): the template with the object's
 * own fields, its attributes, its relationships, a review. The Attributes step
 * belongs to the template, so picking another one on the first step fetches
 * that step alone (Objects/add_attributes_step.ctp) and swaps it in.
 *******************************/

function initObjectForm(container) {
    if (!container) { return; }
    var payload = container.querySelector('#objectFormData');
    if (payload && !payload.dataset.bound) {
        payload.dataset.bound = '1';
        initObjectWizard(container, payload);
    }
}

function readJsonPayload(el) {
    try {
        return JSON.parse(el.textContent);
    } catch (e) {
        return null;
    }
}

function initObjectWizard(container, payloadEl) {
    var data = readJsonPayload(payloadEl);
    if (!data) { return; }

    var form = container.querySelector('#objectAddForm');
    var wizard = container.querySelector('#objWizard');
    var pane = container.querySelector('#objAttributesPane');
    if (!form || !wizard || !pane) { return; }

    var STEPS = ['template', 'attributes', 'relationships', 'review'];
    var txt = data.texts || {};
    var body = container.querySelector('#objWizardBody');
    var errorBox = container.querySelector('#objFormError');
    var submitBtn = container.querySelector('#submitButton');
    var prevBtn = container.querySelector('#objPrevBtn');
    var nextBtn = container.querySelector('#objNextBtn');

    var step = 'template';
    var visited = { template: true };
    /* The template the Attributes step was drawn for: null until one is loaded. */
    var template = null;
    var loadingTemplate = false;
    var pendingSwap = null;
    var sending = false;
    /* The server's verdict on the values: unchecked, checking, ok or bad. */
    var valueState = 'unchecked';
    var valueProblems = [];
    /* The frames around what is missing wait until the step has been left. */
    var attributesLeft = false;
    /* Kept until the object exists: a reference needs something to hang off. */
    var pendingRelationships = [];
    /* Already on the object (edit mode). */
    var savedRelationships = (data.existingRelationships || []).slice();
    /* Ids of saved ones to delete, once the object itself is saved. */
    var removedRelationships = [];

    function fmt(text, value) {
        return String(text || '').replace('%s', value);
    }

    function showError(message) {
        if (!errorBox) {
            showToast(message, 'danger');
            return;
        }
        errorBox.textContent = message;
        errorBox.classList.remove('d-none');
    }

    function clearError() {
        if (errorBox) { errorBox.classList.add('d-none'); }
    }

    /* ---- steps ---------------------------------------------------------- */

    function stepIndex(name) {
        return STEPS.indexOf(name);
    }

    /* Leaving the first step needs a template, and not one still in question. */
    function canLeaveTemplate() {
        return !!template && !loadingTemplate && pendingSwap === null;
    }

    function attributeProblems() {
        return requirementsUnmet() || valueState === 'bad';
    }

    function stepState(name) {
        var i = stepIndex(name);
        var now = stepIndex(step);
        if (i === now) { return 'now'; }
        if (name === 'template' && !template) { return 'warn'; }
        if (name === 'attributes' && template && (visited.attributes || i < now) && attributeProblems()) {
            return 'warn';
        }
        return i < now ? 'done' : 'next';
    }

    function setButtonLabel(btn, text) {
        var label = btn.querySelector('[data-wiz-label]');
        if (label) { label.textContent = text; }
    }

    function renderSteps() {
        var free = canLeaveTemplate();
        wizard.querySelectorAll('[data-wiz-step]').forEach(function (btn) {
            var name = btn.dataset.wizStep;
            var state = stepState(name);
            btn.className = 'ov-wiz-step is-' + state;
            if (state === 'now') {
                btn.setAttribute('aria-current', 'step');
            } else {
                btn.removeAttribute('aria-current');
            }
            btn.disabled = name !== 'template' && !free;
            var dot = btn.querySelector('.ov-wiz-step-dot');
            if (dot) {
                dot.textContent = state === 'done' ? '✓'
                    : (state === 'warn' ? '!' : String(stepIndex(name) + 1));
            }
        });

        var attrSub = wizard.querySelector('[data-wiz-sub="attributes"]');
        if (attrSub && template) {
            attrSub.textContent = fmt(txt.attributesSub, savedRows().length);
        }
        var relSub = wizard.querySelector('[data-wiz-sub="relationships"]');
        if (relSub) {
            var relChanges = [];
            if (pendingRelationships.length) {
                relChanges.push(fmt(txt.relationshipsSub, pendingRelationships.length));
            }
            if (removedRelationships.length) {
                relChanges.push(fmt(txt.relationshipsSubRemove, removedRelationships.length));
            }
            relSub.textContent = relChanges.length ? relChanges.join(' · ') : txt.noRelationship;
        }

        if (templateCard) { templateCard.classList.toggle('d-none', step === 'review'); }

        var i = stepIndex(step);
        if (prevBtn) {
            prevBtn.classList.toggle('d-none', i === 0);
            setButtonLabel(prevBtn, '← ' + (txt.steps[i - 1] || ''));
        }
        if (nextBtn) {
            nextBtn.classList.toggle('d-none', i === STEPS.length - 1);
            nextBtn.disabled = i === 0 && !free;
            setButtonLabel(nextBtn, (txt.steps[i + 1] || '') + ' →');
        }
        if (submitBtn) {
            /* Short of the Review it leads there; the step just before has
             * Next for that. */
            var saving = step === 'review';
            submitBtn.classList.toggle('btn-object', saving);
            submitBtn.classList.toggle('text-white', saving);
            submitBtn.classList.toggle('btn-outline-object', !saving);
            submitBtn.classList.toggle('d-none', STEPS[i + 1] === 'review');
            setButtonLabel(submitBtn, saving ? txt.save : txt.review);
            var saveIcon = submitBtn.querySelector('[data-wiz-icon]');
            if (saveIcon) { saveIcon.classList.toggle('d-none', !saving); }
            if (!sending) { submitBtn.disabled = !free; }
        }

        var note = container.querySelector('#objStepNote');
        if (note) {
            var problem = step === 'review' ? reviewProblem() : '';
            note.classList.remove('text-danger', 'text-success');
            if (step !== 'review') {
                note.textContent = fmt(txt.stepOf, i + 1);
            } else if (problem) {
                note.textContent = problem;
                note.classList.add('text-danger');
            } else if (valueState === 'checking') {
                note.textContent = txt.checking;
            } else if (valueState === 'ok') {
                note.textContent = txt.readyToSave;
                note.classList.add('text-success');
            } else {
                note.textContent = '';
            }
        }
        renderReviewProblem();
        renderMissing();
    }

    function go(name) {
        if (stepIndex(name) === -1) { return; }
        if (name !== 'template' && !canLeaveTemplate()) {
            name = 'template';
            if (!template && !loadingTemplate) { showError(txt.chooseTemplate); }
        } else {
            clearError();
        }
        if ((step === 'attributes' && name !== 'attributes') || stepIndex(name) > stepIndex('attributes')) {
            attributesLeft = true;
        }
        if (name !== step) { restorePick(); }
        step = name;
        visited[name] = true;
        wizard.querySelectorAll('[data-wiz-pane]').forEach(function (section) {
            section.hidden = section.dataset.wizPane !== name;
        });
        if (body) {
            body.classList.toggle('is-sheet', name === 'template');
            body.scrollTop = 0;
        }
        if (name === 'relationships') {
            renderRelationshipSource();
            if (relComposer) { relComposer.load(); }
        }
        if (name === 'review') { enterReview(); }
        renderSteps();
    }

    wizard.addEventListener('click', function (event) {
        var target = event.target.closest('[data-wiz-step], [data-wiz-go]');
        if (!target || !wizard.contains(target)) { return; }
        go(target.dataset.wizStep || target.dataset.wizGo);
    });
    if (prevBtn) {
        prevBtn.addEventListener('click', function () { go(STEPS[stepIndex(step) - 1]); });
    }
    if (nextBtn) {
        nextBtn.addEventListener('click', function () { go(STEPS[stepIndex(step) + 1]); });
    }
    if (submitBtn) {
        submitBtn.addEventListener('click', function (event) {
            if (step === 'review') { return; }
            event.preventDefault();
            go('review');
        });
    }

    /* Enter in a one-line field would submit the whole form from any step. */
    form.addEventListener('keydown', function (event) {
        if (event.key !== 'Enter' || event.defaultPrevented) { return; }
        var field = event.target;
        if (field.matches && field.matches('input')
            && !field.matches('[type="submit"], [type="button"], [type="checkbox"], [type="radio"]')) {
            event.preventDefault();
        }
    });

    /* ---- what stands in the way of a save -------------------------------- */

    /* One line for the Review step: the precise checks run again on save. */
    function reviewProblem() {
        if (!template) { return txt.chooseTemplate; }
        if (requirementsUnmet()) { return txt.requirementsMissing; }
        if (valueState === 'bad') { return fmt(txt.valuesBad, valueProblems.length); }
        return '';
    }

    function renderReviewProblem() {
        var box = container.querySelector('#objReviewProblem');
        if (!box) { return; }
        var problem = step === 'review' ? reviewProblem() : '';
        box.classList.toggle('d-none', !problem);
        var text = box.querySelector('[data-problem-text]');
        if (text) { text.textContent = problem; }
        var fix = box.querySelector('[data-wiz-go]');
        if (fix) { fix.dataset.wizGo = template ? 'attributes' : 'template'; }
    }

    /* ---- the template --------------------------------------------------- */

    var searchInput = container.querySelector('#objTemplateSearch');
    var resultsBox = container.querySelector('#objTemplateResults');
    var popularBox = container.querySelector('#objTemplatePopular');
    var templateCard = container.querySelector('#objTemplateCard');
    var swapBox = container.querySelector('#objTemplateSwap');
    var templateIdField = form.querySelector('#ObjectTemplateId');
    var templates = data.templates || [];
    var templatesById = {};
    templates.forEach(function (t) { templatesById[t.id] = t; });
    /* The template shown as chosen: ahead of `template` while the Attributes
     * step of a new pick loads or a swap waits for an answer. */
    var pickedId = '';
    /* Whether the search holds what was typed rather than the picked name. */
    var searching = false;
    var resultIds = [];
    var activeIndex = -1;
    var MAX_RESULTS = 50;

    function pickerPiece(name, value) {
        var pieces = container.querySelector('#objPickerPieces');
        var el = pieces && pieces.content.querySelector('[data-piece="' + CSS.escape(name) + '"]');
        if (!el) { return ''; }
        return el.innerHTML.split('__V__').join(escapeHtml(value == null ? '' : String(value)));
    }

    function highlight(text, tokens) {
        var lower = text.toLowerCase();
        var marked = [];
        tokens.forEach(function (token) {
            var from = 0;
            var at;
            while ((at = lower.indexOf(token, from)) !== -1) {
                for (var i = at; i < at + token.length; i++) { marked[i] = true; }
                from = at + token.length;
            }
        });
        var html = '';
        var open = false;
        for (var i = 0; i < text.length; i++) {
            if (!!marked[i] !== open) {
                html += open ? '</mark>' : '<mark>';
                open = !open;
            }
            html += escapeHtml(text[i]);
        }
        return html + (open ? '</mark>' : '');
    }

    /* The template's framed glyph from the misp-iconify font, as
     * Objects/object_header puts it. */
    function objectIcon(glyph) {
        return /^[0-9a-f]+$/.test(glyph || '')
            ? '<span class="ov-obj-icon" style="--ov-obj-glyph:&quot;\\' + glyph + '&quot;;" aria-hidden="true"></span>'
            : '<span class="ov-obj-icon is-generic" aria-hidden="true">'
                + '<span class="misp-icon misp-icon-object misp-simple"></span></span>';
    }

    /* As Objects/object_header draws an object: the glyph, then its
     * meta-category and name over the description, the version in place of
     * the attribute count. */
    function templateHead(t, tokens) {
        return '<span class="ov-obj-head">' + objectIcon(t.glyph)
            + '<span class="ov-obj-title"><span class="ov-obj-name">'
            + '<span class="ov-obj-family" title="' + escapeHtml(fmt(txt.metaTitle, t.meta)) + '">'
            + '<i class="' + escapeHtml(t.icon) + '" aria-hidden="true"></i>'
            + '<span class="ov-obj-family-label">' + highlight(t.metaLabel, tokens) + '</span></span>'
            + '<span class="text-truncate">' + highlight(t.name, tokens) + '</span>'
            + pickerPiece('version', t.version)
            + '</span>'
            + (t.desc ? '<span class="ov-obj-desc">' + escapeHtml(t.desc) + '</span>' : '')
            + '</span></span>';
    }

    /* Every word has to be found somewhere; a hit in the name outranks one
     * in the meta-category, which outranks one in the description. */
    function scoreTemplate(t, tokens) {
        var name = t.name.toLowerCase();
        var words = name.split(/[-_.\s]+/);
        var meta = (t.meta + ' ' + t.metaLabel).toLowerCase();
        var desc = (t.desc || '').toLowerCase();
        var score = 0;
        for (var i = 0; i < tokens.length; i++) {
            var token = tokens[i];
            var startsWord = words.some(function (w) { return w.indexOf(token) === 0; });
            if (name === token) {
                score += 100;
            } else if (name.indexOf(token) === 0) {
                score += 40;
            } else if (startsWord) {
                score += 30;
            } else if (name.indexOf(token) !== -1) {
                score += 20;
            } else if (meta.indexOf(token) !== -1) {
                score += 8;
            } else if (desc.indexOf(token) !== -1) {
                score += 2;
            } else {
                return 0;
            }
        }
        return score;
    }

    function searchTemplates(query) {
        var tokens = query.toLowerCase().split(/\s+/).filter(Boolean);
        var hits = [];
        templates.forEach(function (t) {
            var score = scoreTemplate(t, tokens);
            if (score > 0) { hits.push({ t: t, score: score }); }
        });
        /* Between equals, the ones this instance uses most come first. */
        hits.sort(function (a, b) {
            if (b.score !== a.score) { return b.score - a.score; }
            var ra = a.t.rank == null ? Infinity : a.t.rank;
            var rb = b.t.rank == null ? Infinity : b.t.rank;
            if (ra !== rb) { return ra - rb; }
            return a.t.name.localeCompare(b.t.name);
        });
        return { tokens: tokens, hits: hits };
    }

    function setActive(index, reveal) {
        activeIndex = index;
        var activeEl = null;
        resultsBox.querySelectorAll('.ov-tpl-option').forEach(function (el, n) {
            var on = n === index;
            el.classList.toggle('is-active', on);
            el.setAttribute('aria-selected', on ? 'true' : 'false');
            if (on) { activeEl = el; }
        });
        if (activeEl) {
            searchInput.setAttribute('aria-activedescendant', activeEl.id);
            if (reveal) { activeEl.scrollIntoView({ block: 'nearest' }); }
        } else {
            searchInput.removeAttribute('aria-activedescendant');
        }
    }

    function renderResults() {
        if (!searchInput || !resultsBox) { return; }
        var query = searching ? searchInput.value.trim() : '';
        var open = query !== '';
        resultsBox.hidden = !open;
        searchInput.setAttribute('aria-expanded', open ? 'true' : 'false');
        if (popularBox) { popularBox.hidden = open; }
        if (!open) {
            resultsBox.innerHTML = '';
            resultIds = [];
            setActive(-1);
            return;
        }
        var found = searchTemplates(query);
        var shown = found.hits.slice(0, MAX_RESULTS);
        resultIds = shown.map(function (hit) { return hit.t.id; });
        var html = shown.length
            ? '<div class="ov-tpl-results-head">' + escapeHtml(fmt(
                found.hits.length > MAX_RESULTS ? txt.searchFirst : txt.searchCount,
                found.hits.length
            )) + '</div>'
            : '<div class="ov-tpl-empty">' + escapeHtml(txt.searchNone) + '</div>';
        shown.forEach(function (hit) {
            var t = hit.t;
            html += '<div class="ov-tpl-option" role="option" id="objTplOpt' + escapeHtml(t.id) + '"'
                + ' data-template-id="' + escapeHtml(t.id) + '" aria-selected="false">'
                + '<span class="ov-tpl-option-main">' + templateHead(t, found.tokens) + '</span>'
                + (t.id === pickedId
                    ? '<i class="fas fa-check ov-tpl-option-picked" title="' + escapeHtml(txt.picked) + '"></i>'
                    : '')
                + '</div>';
        });
        resultsBox.innerHTML = html;
        resultsBox.scrollTop = 0;
        setActive(shown.length ? 0 : -1, false);
    }

    function setPicked(id) {
        pickedId = id ? String(id) : '';
        var t = pickedId ? templatesById[pickedId] : null;
        /* An object being edited has its template drawn by the server. */
        if (templateCard && !data.isEdit) {
            templateCard.hidden = !t;
            templateCard.innerHTML = t ? templateHead(t, []) : '';
        }
        if (popularBox) {
            popularBox.querySelectorAll('[data-template-id]').forEach(function (chip) {
                var on = chip.dataset.templateId === pickedId;
                chip.classList.toggle('is-on', on);
                chip.setAttribute('aria-pressed', on ? 'true' : 'false');
            });
        }
        if (searchInput) {
            searching = false;
            searchInput.value = t ? t.name : '';
            renderResults();
        }
    }

    function chooseTemplate(id) {
        if (!templatesById[id]) { return; }
        onTemplatePicked(id);
        if (document.activeElement === searchInput) { searchInput.select(); }
    }

    /* A search left without a pick puts the picked name back. */
    function restorePick() {
        if (searchInput && searching && pickedId) { setPicked(pickedId); }
    }

    function hideSwap() {
        pendingSwap = null;
        if (swapBox) { swapBox.classList.add('d-none'); }
    }

    function onTemplatePicked(id) {
        setPicked(id || (template ? template.id : ''));
        hideSwap();
        clearError();
        if (!id || (template && String(template.id) === String(id))) {
            renderSteps();
            return;
        }
        var filled = savedRows().length;
        if (template && filled && swapBox) {
            askSwap(id, fmt(txt.swapLoses, filled), txt.swapConfirm);
            return;
        }
        loadTemplate(id);
    }

    /* `id` is the template to load once confirmed, '' for none. */
    function askSwap(id, text, confirmLabel) {
        pendingSwap = id;
        swapBox.querySelector('[data-swap-text]').textContent = text;
        swapBox.querySelector('[data-swap="confirm"]').textContent = confirmLabel;
        swapBox.querySelector('[data-swap="cancel"]').textContent = fmt(txt.swapKeep, template.name);
        swapBox.classList.remove('d-none');
        renderSteps();
    }

    /* The search's cross, or a Most used chip pressed again: back to no
     * template, once confirmed when values would go with it. */
    function unpickTemplate() {
        hideSwap();
        clearError();
        var filled = template ? savedRows().length : 0;
        if (filled && swapBox) {
            setPicked('');
            askSwap('', fmt(txt.dropLoses, filled), txt.dropConfirm);
            return;
        }
        dropTemplate();
    }

    function dropTemplate() {
        ++loadSeq;
        loadingTemplate = false;
        attributesLeft = false;
        pane.querySelectorAll('.attribute_row').forEach(destroyRow);
        template = null;
        valueState = 'unchecked';
        valueProblems = [];
        if (templateIdField) { templateIdField.value = ''; }
        var none = container.querySelector('#objAttributesNone');
        pane.innerHTML = none ? none.innerHTML : '';
        setPicked('');
        var title = container.querySelector('#objTitleName');
        if (title) { title.textContent = ''; }
        renderSteps();
    }

    if (swapBox) {
        swapBox.addEventListener('click', function (event) {
            var btn = event.target.closest('[data-swap]');
            if (!btn) { return; }
            var id = pendingSwap;
            hideSwap();
            if (btn.dataset.swap === 'confirm' && id !== null) {
                if (id) { loadTemplate(id); } else { dropTemplate(); }
            } else {
                setPicked(template ? template.id : '');
                renderSteps();
            }
        });
    }

    /* TomSelect keeps a reference of its own, so a card being thrown away has
     * to hand its instances back before it leaves the document. */
    function destroyRow(row) {
        row.querySelectorAll('select').forEach(function (sel) {
            if (sel.tomselect) { sel.tomselect.destroy(); }
        });
    }

    var loadSeq = 0;

    function loadTemplate(id) {
        var seq = ++loadSeq;
        loadingTemplate = true;
        attributesLeft = false;
        pane.querySelectorAll('.attribute_row').forEach(destroyRow);
        template = null;
        if (templateIdField) { templateIdField.value = ''; }
        pane.innerHTML = '<div class="ov-wiz-empty"><span class="misp-loader misp-loader-sm" role="status"></span>'
            + '<div>' + escapeHtml(txt.loadingTemplate) + '</div></div>';
        renderSteps();

        var url = data.attributesUrl + '/' + encodeURIComponent(id) + '?attributes=1';
        if ((data.groupIds || []).length) {
            url += '&group=' + data.groupIds.map(Number).join(',');
        }
        fetch(url, { credentials: 'same-origin', headers: { 'X-Requested-With': 'XMLHttpRequest' } })
            .then(function (r) {
                if (!r.ok) { throw new Error('HTTP ' + r.status); }
                return r.text();
            })
            .then(function (html) {
                if (seq !== loadSeq) { return; }
                if (html.indexOf('ov-obj-step-attrs') === -1) {
                    showToastsOnly(html);
                    throw new Error('not the attributes step');
                }
                pane.innerHTML = html;
                bindAttributesPane();
            })
            .catch(function () {
                if (seq !== loadSeq) { return; }
                pane.innerHTML = '<div class="ov-wiz-empty"><i class="fas fa-triangle-exclamation" aria-hidden="true"></i>'
                    + '<div>' + escapeHtml(txt.templateFailed) + '</div></div>';
                showError(txt.templateFailed);
            })
            .then(function () {
                if (seq !== loadSeq) { return; }
                loadingTemplate = false;
                renderSteps();
            });
    }

    /* `/` puts the cursor in the search, from anywhere on the first step but
     * a field. The listener goes once the form has left the page. */
    function onSlashKey(event) {
        if (!wizard.isConnected) {
            document.removeEventListener('keydown', onSlashKey);
            return;
        }
        if (event.key !== '/' || event.defaultPrevented || event.ctrlKey || event.metaKey || event.altKey) {
            return;
        }
        var target = event.target;
        if (target.isContentEditable || (target.closest && target.closest('input, textarea, select'))) {
            return;
        }
        if (step !== 'template' || !searchInput.offsetParent) { return; }
        event.preventDefault();
        searchInput.focus();
        searchInput.select();
    }

    function initTemplatePicker() {
        if (!searchInput || !resultsBox) { return; }
        setPicked(template ? template.id : '');

        searchInput.addEventListener('input', function () {
            searching = true;
            renderResults();
        });
        /* The first click selects the picked name, so typing replaces it. */
        var hadFocus = false;
        searchInput.addEventListener('mousedown', function () {
            hadFocus = document.activeElement === searchInput;
        });
        searchInput.addEventListener('click', function () {
            if (!hadFocus && !searching && pickedId) { searchInput.select(); }
        });
        /* Off to another field or button; a click in the list is not. */
        searchInput.addEventListener('blur', function (event) {
            var to = event.relatedTarget;
            if (to && to.tabIndex >= 0 && !resultsBox.contains(to)) { restorePick(); }
        });
        searchInput.addEventListener('keydown', function (event) {
            if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
                if (!resultIds.length) { return; }
                event.preventDefault();
                var n = resultIds.length;
                setActive((activeIndex + (event.key === 'ArrowDown' ? 1 : -1) + n) % n, true);
            } else if (event.key === 'Enter') {
                event.preventDefault();
                if (activeIndex >= 0) { chooseTemplate(resultIds[activeIndex]); }
            } else if (event.key === 'Escape' && searchInput.value !== '') {
                /* Kept from the modal, which would take it for a dismissal,
                 * and from the browser, which would empty the field. */
                event.preventDefault();
                event.stopPropagation();
                if (!searching) { return; }
                if (pickedId) {
                    restorePick();
                    searchInput.select();
                } else {
                    searching = false;
                    searchInput.value = '';
                    renderResults();
                }
            }
        });
        resultsBox.addEventListener('click', function (event) {
            var option = event.target.closest('[data-template-id]');
            if (option) { chooseTemplate(option.dataset.templateId); }
        });
        resultsBox.addEventListener('mousemove', function (event) {
            var option = event.target.closest('[data-template-id]');
            var index = option ? resultIds.indexOf(option.dataset.templateId) : -1;
            if (index !== -1 && index !== activeIndex) { setActive(index, false); }
        });
        if (popularBox) {
            popularBox.addEventListener('click', function (event) {
                var chip = event.target.closest('[data-template-id]');
                if (!chip) { return; }
                if (chip.classList.contains('is-on') && !data.isEdit) {
                    unpickTemplate();
                } else {
                    chooseTemplate(chip.dataset.templateId);
                }
            });
        }
        var searchClear = container.querySelector('#objTemplateSearchClear');
        if (searchClear) {
            searchClear.addEventListener('mousedown', function (event) { event.preventDefault(); });
            /* With a template picked, the cross takes it away. */
            searchClear.addEventListener('click', function () {
                if (pickedId) {
                    unpickTemplate();
                } else {
                    searching = false;
                    searchInput.value = '';
                    renderResults();
                }
                searchInput.focus();
            });
        }
        document.addEventListener('keydown', onSlashKey);

        /* A new object starts with the search; the modal moves the focus to
         * itself once it is shown, hence the second try. */
        if (!template) {
            var focusSearch = function () {
                if (searchInput.isConnected && step === 'template') {
                    searchInput.focus({ preventScroll: true });
                }
            };
            var modalEl = wizard.closest('.modal');
            if (modalEl) {
                modalEl.addEventListener('shown.bs.modal', focusSearch, { once: true });
            }
            requestAnimationFrame(focusSearch);
        }
    }

    var fitBtn = container.querySelector('#objFitTemplatesBtn');
    if (fitBtn && typeof openModal === 'function') {
        fitBtn.addEventListener('click', function () { openModal(fitBtn.dataset.url); });
    }

    /* ---- the attributes step -------------------------------------------- */

    function rowParts(row) {
        return {
            save: row.querySelector('input[type="hidden"][id$="Save"]'),
            value: row.querySelector('.Attribute_value'),
            select: row.querySelector('.Attribute_value_select'),
            file: row.querySelector('.Attribute_attachment')
        };
    }

    function rowValue(row) {
        var p = rowParts(row);
        if (p.select && p.select.value && p.select.value !== 'Enter value manually') {
            return p.select.value;
        }
        if (p.file) { return p.file.value; }
        return p.value ? p.value.value.trim() : '';
    }

    /* The cards whose value will be posted: one left empty is dropped
     * server-side rather than failing validation. */
    function savedRows() {
        var rows = [];
        pane.querySelectorAll('.attribute_row').forEach(function (row) {
            var save = row.querySelector('input[type="hidden"][id$="Save"]');
            if (save && save.value === '1') { rows.push(row); }
        });
        return rows;
    }

    function rowsChanged() {
        syncOneOfFrame();
        renderSteps();
    }

    /* A value edited since the server last judged it is no longer known bad. */
    function forgetValueProblem(row) {
        clearRowError(row);
        if (valueState === 'unchecked') { return; }
        valueProblems = valueProblems.filter(function (item) { return item.row !== row; });
        valueState = valueProblems.length ? 'bad' : 'unchecked';
    }

    function bindRow(row) {
        var p = rowParts(row);

        function syncSave() {
            if (!p.save) { return; }
            p.save.value = rowValue(row) !== '' ? '1' : '0';
            rowsChanged();
        }

        /* One value per line: a pasted list becomes one card per entry, the
         * first staying in the card being typed into. Only a repeatable relation
         * can do this, and only from a free-text field. */
        var SPLIT_LIMIT = 100;

        function splitPastedLines() {
            if (!p.value || row.dataset.multiple !== '1' || p.select) { return; }
            var raw = p.value.value;
            if (raw.indexOf('\n') === -1 && raw.indexOf('\r') === -1) { return; }

            var lines = raw.split(/\r?\n/)
                .map(function (line) { return line.trim(); })
                .filter(function (line) { return line !== ''; });

            p.value.value = lines.length ? lines[0] : '';
            if (lines.length < 2) { return; }

            var rest = lines.slice(1);
            var dropped = 0;
            if (rest.length > SPLIT_LIMIT) {
                dropped = rest.length - SPLIT_LIMIT;
                rest = rest.slice(0, SPLIT_LIMIT);
            }

            var relation = row.dataset.objectRelation;
            var group = groupOfCard(row);
            var anchor = row;
            var last = null;
            rest.forEach(function (line) {
                var card = addCard(relation, group, anchor);
                if (!card) { return; }
                var field = card.querySelector('.Attribute_value');
                if (field) {
                    field.value = line;
                    field.dispatchEvent(new Event('input'));
                }
                anchor = card;
                last = card;
            });

            if (dropped) {
                showError(dropped + ' further line'
                    + (dropped === 1 ? ' was' : 's were')
                    + ' not added: ' + SPLIT_LIMIT + ' is the most one paste creates at once.');
            }
            if (last) {
                var lastField = last.querySelector('.Attribute_value');
                if (lastField) {
                    lastField.focus();
                    lastField.setSelectionRange(lastField.value.length, lastField.value.length);
                }
            }
        }

        if (p.value) {
            p.value.addEventListener('input', function () {
                forgetValueProblem(row);
                splitPastedLines();
                syncSave();
            });
        }
        if (p.file) {
            p.file.addEventListener('change', function () {
                forgetValueProblem(row);
                syncSave();
            });
        }
        if (p.select) {
            p.select.addEventListener('change', function () {
                if (p.value) {
                    p.value.classList.toggle('d-none', p.select.value !== 'Enter value manually');
                }
                forgetValueProblem(row);
                syncSave();
            });
            if (p.value) {
                p.value.classList.toggle('d-none', p.select.value !== 'Enter value manually');
            }
        }
        if (p.save) { p.save.value = rowValue(row) !== '' ? '1' : '0'; }

        /* IDS / Correlate tiles: the colours are CSS, this only names the state. */
        row.querySelectorAll('.ov-obj-toggle').forEach(function (tile) {
            var box = tile.querySelector('.ov-obj-toggle-input');
            if (!box) { return; }
            var lit = tile.classList.contains('ov-obj-toggle-corr')
                ? function () { return !box.checked; }
                : function () { return box.checked; };
            box.addEventListener('change', function () {
                tile.classList.toggle('is-on', lit());
            });
        });

        /* Once opened the comment stays: folding it on blur would move the
         * cards below under a click already on its way. */
        var note = row.querySelector('.ov-obj-row-note');
        var noteBtn = row.querySelector('.ov-obj-comment-toggle');
        var noteField = note ? note.querySelector('.ov-obj-row-comment') : null;
        if (note && noteBtn && noteField) {
            var openNote = function (open) {
                note.hidden = !open;
                noteBtn.hidden = open;
                noteBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
            };
            openNote(noteField.value.trim() !== '');
            noteBtn.addEventListener('click', function () {
                openNote(true);
                noteField.focus();
            });
        }

        /* After the row's own listeners, which may rewrite a pasted value. */
        row.querySelectorAll('.Attribute_value, .Attribute_value_select, .Attribute_attachment, .ov-obj-row-comment')
            .forEach(makeClearable);

        var dist = row.querySelector('.Attribute_distribution_select');
        var sgWrap = row.querySelector('.ov-obj-sg-wrap');

        function revealSg() {
            if (sgWrap) {
                sgWrap.classList.toggle('d-none', parseInt(dist.value, 10) !== 4);
            }
        }

        if (dist) {
            initDistributionSelect(dist, revealSg, { controlInput: null });
            if (!dist.tomselect) { dist.addEventListener('change', revealSg); }
            revealSg();
        }

        /* The category is picked through its chip (attribute-inline-edit.js),
         * which writes to the hidden select. */
        var category = row.querySelector('.Attribute_category_select');
        var categoryText = row.querySelector('.ai-edit[data-ai-select] .om-category');
        if (category && categoryText) { categoryText.textContent = category.value; }

        if (typeof TomSelect !== 'undefined') {
            row.querySelectorAll('.Attribute_sharing_group_id_select').forEach(function (sel) {
                if (sel.tomselect) { return; }
                new TomSelect(sel, {
                    create: false,
                    allowEmptyOption: true,
                    maxOptions: null,
                    placeholder: sel.dataset.placeholder || ''
                });
            });
        }
    }

    /* A new card is a clone of the relation's <template> with a bumped index,
     * so adding one costs no round trip. */
    function reindexValue(value, from, to) {
        return value
            .replace('[Attribute][' + from + ']', '[Attribute][' + to + ']')
            .replace(new RegExp('^Attribute' + from + '(?=[A-Z]|$)'), 'Attribute' + to)
            .replace(new RegExp('^row_' + from + '$'), 'row_' + to)
            .replace(new RegExp('^card-(ids|corr)-' + from + '$'), 'card-$1-' + to);
    }

    function reindexRow(node, from, to) {
        var attrs = ['id', 'name', 'for', 'aria-controls', 'aria-labelledby', 'data-ai-select'];
        var visit = function (el) {
            attrs.forEach(function (a) {
                if (el.hasAttribute(a)) {
                    el.setAttribute(a, reindexValue(el.getAttribute(a), from, to));
                }
            });
            Array.prototype.forEach.call(el.children, visit);
        };
        visit(node);
        node.dataset.rowIndex = to;
    }

    function blankRow(node) {
        node.querySelectorAll('input[type="hidden"]').forEach(function (h) {
            h.value = h.defaultValue;
        });
        node.querySelectorAll('textarea').forEach(function (t) { t.value = ''; });
        node.querySelectorAll('input[type="file"]').forEach(function (f) { f.value = ''; });
        node.querySelectorAll('select').forEach(function (s) {
            Array.prototype.forEach.call(s.options, function (o) { o.selected = o.defaultSelected; });
        });
        node.querySelectorAll('input[type="checkbox"]').forEach(function (c) {
            c.checked = c.defaultChecked;
        });
        node.querySelectorAll('.Attribute_value').forEach(function (v) {
            var sel = node.querySelector('.Attribute_value_select');
            v.classList.toggle('d-none', !!sel);
        });
    }

    /* The requiredOneOf frame is dashed while the requirement is open and solid
     * once a card in it holds a value. */
    function syncOneOfFrame() {
        var frame = pane.querySelector('.ov-obj-palette[data-palette="oneof"]');
        var cards = pane.querySelector('.ov-obj-cards[data-group="oneof"]');
        if (!frame || !cards) { return; }
        var met = Array.prototype.some.call(
            cards.querySelectorAll('.attribute_row'),
            function (row) { return rowValue(row) !== ''; }
        );
        frame.classList.toggle('is-satisfied', met);
    }

    function nextRowIndex() {
        var lastRow = pane.querySelector('#last-row');
        if (!lastRow) { return null; }
        var next = parseInt(lastRow.dataset.lastRow, 10) + 1;
        lastRow.dataset.lastRow = next;
        return next;
    }

    /* A single-occurrence relation is spent once a card for it exists. */
    function syncPickButton(relation) {
        var btn = pane.querySelector('.ov-obj-pick[data-add-relation="' + CSS.escape(relation) + '"]');
        if (!btn || btn.dataset.multiple === '1') { return; }
        btn.disabled = !!pane.querySelector(
            '.ov-obj-cards .attribute_row[data-object-relation="' + CSS.escape(relation) + '"]'
        );
    }

    /* `after` places the new card straight below an existing one instead of at
     * the end of the group, which is what keeps a pasted list in order. */
    function addCard(relation, group, after) {
        var source = pane.querySelector('.ov-obj-row-source[data-relation="' + CSS.escape(relation) + '"]');
        var target = pane.querySelector('.ov-obj-cards[data-group="' + CSS.escape(group) + '"]');
        var next = nextRowIndex();
        if (!source || (!target && !after) || next === null) { return null; }

        var card = source.content.firstElementChild.cloneNode(true);
        reindexRow(card, card.dataset.rowIndex, next);
        blankRow(card);
        if (after) {
            after.insertAdjacentElement('afterend', card);
        } else {
            target.appendChild(card);
        }
        bindRow(card);
        syncPickButton(relation);
        return card;
    }

    function groupOfCard(row) {
        var host = row.closest('.ov-obj-cards');
        return host ? host.dataset.group : 'other';
    }

    pane.addEventListener('click', function (event) {
        var pick = event.target.closest('.ov-obj-pick');
        if (pick && pane.contains(pick)) {
            var card = addCard(pick.dataset.addRelation, pick.dataset.target);
            if (!card) { return; }
            card.scrollIntoView({ block: 'nearest' });
            var first = card.querySelector('.Attribute_value_select, .Attribute_value, .Attribute_attachment');
            if (first) { first.focus(); }
            rowsChanged();
            return;
        }
        /* Removing a card hands its slot back to the palette. */
        var remove = event.target.closest('.ov-obj-row-remove');
        var row = remove ? remove.closest('.attribute_row') : null;
        if (!row || !pane.contains(row)) { return; }
        var relation = row.dataset.objectRelation;
        forgetValueProblem(row);
        destroyRow(row);
        row.remove();
        syncPickButton(relation);
        clearError();
        rowsChanged();
    });

    function bindAttributesPane() {
        var payload = pane.querySelector('.ov-obj-template-data');
        template = payload ? readJsonPayload(payload) : null;
        if (templateIdField) { templateIdField.value = template ? template.id : ''; }
        valueState = 'unchecked';
        valueProblems = [];
        lastSimilarKey = null;
        pane.querySelectorAll('.ov-obj-cards .attribute_row').forEach(bindRow);
        pane.querySelectorAll('.ov-obj-pick').forEach(function (btn) {
            syncPickButton(btn.dataset.addRelation);
        });
        syncOneOfFrame();
        var title = container.querySelector('#objTitleName');
        if (title) { title.textContent = template ? '· ' + template.name : ''; }
        renderSteps();
    }

    function describeRow(row) {
        var category = row.querySelector('select[id$="Category"]');
        var dist = row.querySelector('.Attribute_distribution_select');
        var ids = row.querySelector('input[id$="ToIds"]');
        var corr = row.querySelector('input[id$="DisableCorrelation"]');
        var comment = row.querySelector('.ov-obj-row-comment');
        var type = row.querySelector('input[id$="Type"]');
        return {
            relation: row.dataset.objectRelation || '',
            value: rowValue(row),
            type: type ? type.value : '',
            category: category ? category.value : '',
            distribution: dist ? parseInt(dist.value, 10) : 0,
            to_ids: ids ? ids.checked : false,
            correlate: corr ? !corr.checked : true,
            comment: comment ? comment.value.trim() : ''
        };
    }

    /* ---- what is wrong with the attributes ------------------------------ */

    function clearRowError(row) {
        row.classList.remove('ov-obj-row-invalid');
        var line = row.querySelector('.ov-obj-row-error');
        if (line) { line.remove(); }
    }

    function markRowError(row, message) {
        clearRowError(row);
        row.classList.add('ov-obj-row-invalid');
        var cardBody = row.querySelector('.card-body');
        if (!cardBody) { return; }
        var line = document.createElement('div');
        line.className = 'ov-obj-row-error';
        line.textContent = message;
        cardBody.appendChild(line);
    }

    /* The format of a value is the server's to judge — the same endpoint the
     * attribute form checks against, one call per filled card. */
    function validateValues() {
        var rows = savedRows();
        if (!rows.length || typeof baseurl === 'undefined') {
            return Promise.resolve([]);
        }
        return Promise.all(rows.map(function (row) {
            var params = new URLSearchParams();
            params.set('type', describeRow(row).type);
            params.set('value', rowValue(row));
            return fetch(baseurl + '/attributes/validateValue', {
                method: 'POST',
                credentials: 'same-origin',
                headers: {
                    'Content-Type': 'application/x-www-form-urlencoded',
                    'X-Requested-With': 'XMLHttpRequest',
                    'Accept': 'application/json'
                },
                body: params.toString()
            })
                .then(function (r) { return r.json(); })
                .then(function (res) {
                    return (res && res.valid === false)
                        ? { row: row, message: res.message || 'Invalid value.' }
                        : null;
                })
                /* A check that cannot run must not block a save the server
                 * would have accepted; it will have the last word anyway. */
                .catch(function () { return null; });
        })).then(function (list) {
            return list.filter(Boolean);
        });
    }

    var valueSeq = 0;

    /* Resolves to whether every value passed. */
    function checkValues() {
        if (!template) { return Promise.resolve(false); }
        var seq = ++valueSeq;
        valueState = 'checking';
        renderSteps();
        return validateValues().then(function (bad) {
            if (seq !== valueSeq) { return bad.length === 0; }
            pane.querySelectorAll('.attribute_row').forEach(clearRowError);
            bad.forEach(function (item) { markRowError(item.row, item.message); });
            valueProblems = bad;
            valueState = bad.length ? 'bad' : 'ok';
            renderSteps();
            return bad.length === 0;
        });
    }

    function missingRequirements() {
        var present = {};
        savedRows().forEach(function (row) { present[row.dataset.objectRelation] = true; });
        var missing = (template.required || []).filter(function (relation) {
            return !present[relation];
        });
        var oneOf = template.requiredOneOf || [];
        var satisfied = oneOf.length === 0 || oneOf.some(function (r) { return present[r]; });
        return { missing: missing, oneOfUnmet: satisfied ? [] : oneOf };
    }

    /* Nothing filled in at all counts only for a template that requires
     * nothing in particular. */
    function requirementsUnmet() {
        if (!template) { return true; }
        var check = missingRequirements();
        return check.missing.length > 0 || check.oneOfUnmet.length > 0 || savedRows().length === 0;
    }

    function frameMissing(el, text) {
        el.classList.add('is-missing');
        if (!text) { return; }
        var note = document.createElement('div');
        note.className = 'ov-obj-missing-note';
        note.innerHTML = '<i class="fas fa-circle-exclamation" aria-hidden="true"></i>';
        note.appendChild(document.createTextNode(text));
        el.insertAdjacentElement('beforebegin', note);
    }

    /* Once the step has been left, what a save still needs is framed in red
     * with the reason above it, and goes as soon as a value fills it. */
    function renderMissing() {
        pane.querySelectorAll('.ov-obj-missing-note').forEach(function (note) { note.remove(); });
        pane.querySelectorAll('.is-missing').forEach(function (el) { el.classList.remove('is-missing'); });
        if (!template || !attributesLeft) { return; }
        var check = missingRequirements();
        check.missing.forEach(function (relation) {
            pane.querySelectorAll('.ov-obj-cards .attribute_row[data-object-relation="' + CSS.escape(relation) + '"]')
                .forEach(function (row, n) { frameMissing(row, n === 0 ? txt.missingRequired : ''); });
        });
        if (check.oneOfUnmet.length) {
            var palette = pane.querySelector('.ov-obj-palette[data-palette="oneof"]');
            if (palette) { frameMissing(palette, txt.missingOneOf); }
            pane.querySelectorAll('.ov-obj-cards[data-group="oneof"] .attribute_row').forEach(function (row, n) {
                frameMissing(row, !palette && n === 0 ? txt.missingOneOf : '');
            });
        }
        if (!check.missing.length && !check.oneOfUnmet.length && savedRows().length === 0) {
            var other = pane.querySelector('.ov-obj-palette[data-palette="other"]');
            if (other) { frameMissing(other, txt.missingAny); }
        }
    }

    /* The checks a save runs: the requirements, instant, then the formats. On a
     * problem the form goes back to the attributes, next to what to fix. */
    function runChecks() {
        clearError();
        if (requirementsUnmet()) {
            attributesLeft = true;
            go(template ? 'attributes' : 'template');
            var first = pane.querySelector('.ov-obj-missing-note, .is-missing');
            if (first) { first.scrollIntoView({ block: 'nearest' }); }
            return Promise.resolve(false);
        }
        /* Each refused value is marked on its card, with the reason. */
        return checkValues().then(function (sound) {
            if (sound) { return true; }
            go('attributes');
            valueProblems[0].row.scrollIntoView({ block: 'nearest' });
            return false;
        });
    }

    /* ---- review --------------------------------------------------------- */

    function fieldValue(selector) {
        var el = container.querySelector(selector);
        return el ? String(el.value || '').trim() : '';
    }

    function enterReview() {
        loadPreview();
        fetchSimilar();
        checkValues();
    }

    /* What the card needs, not the whole form: no attachment is uploaded. */
    function previewPayload() {
        var payload = new FormData();
        payload.append('data[Object][distribution]', fieldValue('#ObjectDistribution'));
        payload.append('data[Object][comment]', fieldValue('#ObjectComment'));
        payload.append('data[Object][first_seen]', fieldValue('#ObjectFirstSeen'));
        payload.append('data[Object][last_seen]', fieldValue('#ObjectLastSeen'));
        savedRows().map(describeRow).forEach(function (a, i) {
            var key = 'data[Attribute][' + i + ']';
            payload.append(key + '[object_relation]', a.relation);
            payload.append(key + '[type]', a.type);
            payload.append(key + '[category]', a.category);
            /* A file input reads C:\fakepath\name; the attribute keeps the name. */
            payload.append(key + '[value]', a.value.replace(/^.*fakepath[\\\/]/i, ''));
            payload.append(key + '[to_ids]', a.to_ids ? '1' : '0');
            payload.append(key + '[disable_correlation]', a.correlate ? '0' : '1');
            payload.append(key + '[distribution]', String(a.distribution));
            payload.append(key + '[comment]', a.comment);
        });
        pendingRelationships.forEach(function (rel, i) {
            var key = 'data[Reference][' + i + ']';
            payload.append(key + '[relationship_type]', rel.type);
            payload.append(key + '[referenced_uuid]', rel.uuid);
            payload.append(key + '[referenced_type]', rel.kind);
            payload.append(key + '[comment]', rel.comment);
        });
        removedRelationships.forEach(function (id) {
            payload.append('data[RemovedReference][]', id);
        });
        return payload;
    }

    var previewSeq = 0;
    var reviewBody = container.querySelector('#objReviewBody');

    function loadPreview() {
        if (!reviewBody || !template || !data.previewUrl) { return; }
        var seq = ++previewSeq;
        if (reviewBody.children.length) {
            reviewBody.classList.add('is-busy');
        } else {
            reviewBody.innerHTML = '<div class="ov-wiz-empty"><span class="misp-loader misp-loader-sm" role="status"></span>'
                + '<div>' + escapeHtml(txt.previewLoading) + '</div></div>';
        }
        var url = data.previewUrl + '/' + encodeURIComponent(template.id)
            + (data.objectId ? '/' + encodeURIComponent(data.objectId) : '');
        fetch(url, {
            method: 'POST',
            credentials: 'same-origin',
            body: previewPayload(),
            headers: { 'X-Requested-With': 'XMLHttpRequest' }
        })
            .then(function (r) {
                if (!r.ok) { throw new Error('HTTP ' + r.status); }
                return r.text();
            })
            .then(function (html) {
                if (seq !== previewSeq) { return; }
                if (html.indexOf('ov-obj-preview') === -1) { throw new Error('not a preview'); }
                reviewBody.innerHTML = html;
            })
            .catch(function () {
                if (seq !== previewSeq) { return; }
                reviewBody.innerHTML = '<div class="ov-wiz-empty"><i class="fas fa-triangle-exclamation" aria-hidden="true"></i>'
                    + '<div>' + escapeHtml(txt.previewFailed) + '</div></div>';
            })
            .then(function () {
                if (seq === previewSeq) { reviewBody.classList.remove('is-busy'); }
            });
    }

    /* The row's attribute toggle: the objects index's handler only serves
     * its own lists, which fetch the attributes on the way. */
    if (reviewBody) {
        reviewBody.addEventListener('click', function (event) {
            var toggle = event.target.closest('[data-oi-expand]');
            var row = toggle && toggle.closest('tr');
            var detail = row && row.nextElementSibling;
            if (!detail || !detail.classList.contains('oi-detail')) { return; }
            var open = toggle.getAttribute('aria-expanded') !== 'true';
            toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
            row.classList.toggle('oi-open', open);
            detail.hidden = !open;
        });
    }

    /* ---- similar objects ------------------------------------------------ */

    var lastSimilarKey = null;

    function renderSimilar(result) {
        var box = container.querySelector('#objSimilarObjects');
        if (!box) { return; }
        if (!result || !result.count) {
            box.innerHTML = '';
            return;
        }
        var html = '<div class="card ov-obj-similar mb-0"><div class="card-body p-3">'
            + '<div class="fw-semibold mb-2">'
            + '<i class="fas fa-triangle-exclamation text-warning me-1"></i>'
            + escapeHtml(String(result.count))
            + (result.count === 1
                ? ' object in this event already overlaps this one'
                : ' objects in this event already overlap this one')
            + '</div>'
            + '<div class="text-muted small mb-2">'
            + 'Saving will create another one. Edit the existing object instead if this is the same observation.'
            + '</div>';
        result.objects.forEach(function (o) {
            html += '<div class="d-flex align-items-start gap-2 mb-1">'
                + '<a class="text-nowrap" target="_blank" rel="noopener"'
                + ' href="' + escapeHtml(baseurl) + '/objects/view/' + escapeHtml(String(o.id)) + '">'
                + '#' + escapeHtml(String(o.id)) + '</a>'
                + '<span class="ov-obj-similar-match text-muted">'
                + o.attributes.map(function (a) {
                    return escapeHtml(a.object_relation) + ' = ' + escapeHtml(a.value);
                }).join(', ')
                + '</span></div>';
        });
        box.innerHTML = html + '</div></div>';
    }

    /* Asked again only when the values changed since the last answer. */
    function fetchSimilar() {
        var box = container.querySelector('#objSimilarObjects');
        if (!box || data.isEdit || !template) { return; }
        var rows = savedRows().map(describeRow);
        var key = template.id + JSON.stringify(rows.map(function (a) {
            return [a.relation, a.type, a.value];
        }));
        if (key === lastSimilarKey) { return; }
        lastSimilarKey = key;
        if (!rows.length) {
            box.innerHTML = '';
            return;
        }

        var payload = new FormData();
        rows.forEach(function (a, i) {
            payload.append('data[Attribute][' + i + '][object_relation]', a.relation);
            payload.append('data[Attribute][' + i + '][type]', a.type);
            payload.append('data[Attribute][' + i + '][value]', a.value);
        });
        box.innerHTML = '<div class="text-muted small">'
            + '<span class="spinner-border spinner-border-sm me-2"></span>'
            + 'Looking for objects that already carry these values…</div>';
        fetch(template.similarUrl, {
            method: 'POST',
            body: payload,
            headers: { 'X-Requested-With': 'XMLHttpRequest' }
        })
            .then(function (r) { return r.ok ? r.json() : null; })
            .then(function (result) {
                if (key === lastSimilarKey) { renderSimilar(result); }
            })
            .catch(function () { box.innerHTML = ''; });
    }

    /* ---- relationships (optional step) ---------------------------------- */

    var relListEl = container.querySelector('#objRelList');
    var relEmptyEl = container.querySelector('#objRelEmpty');
    var relCountEl = container.querySelector('#objRelCount');
    var relSourceEl = container.querySelector('#objRelSource');
    var relAddBtn = container.querySelector('#objRelAddBtn');
    var relComposerEl = container.querySelector('[data-rel-composer]');
    var relComposer = relComposerEl ? initRelationshipComposer(relComposerEl, {
        targetsUrl: data.relationshipTargetsUrl,
        selfUuid: data.objectUuid,
        onChange: syncRelAdd,
        onError: showError,
        onCommentEnter: addRelationship
    }) : null;
    var relKinds = relComposer ? relComposer.texts.kind : {};

    function relationshipKey(rel) {
        return rel.type + '|' + String(rel.uuid).toLowerCase();
    }

    /* The object reads as the first word of the sentence the step builds. */
    function renderRelationshipSource() {
        if (!relSourceEl) { return; }
        relSourceEl.innerHTML = template
            ? objectIcon(template.glyph)
                + '<span class="text-truncate">' + escapeHtml(template.name) + '</span>'
            : '';
    }

    function syncRelAdd() {
        if (!relAddBtn || !relComposer) { return; }
        var picked = relComposer.value();
        relAddBtn.disabled = !(picked.type && picked.uuid);
    }

    function isRemoved(rel) {
        return removedRelationships.indexOf(String(rel.id)) !== -1;
    }

    /* state: new (created on save), removed (deleted on save) or '' */
    function relationshipRow(rel, attr, state) {
        var flag = state === 'new'
            ? [txt.relNew, txt.relNewTitle]
            : (state === 'removed' ? [txt.relRemoved, txt.relRemovedTitle] : null);
        var action = state === 'removed'
            ? [txt.relRestore, 'fa-rotate-left']
            : [txt.relRemove, 'fa-trash'];
        return '<li class="ov-rel-row' + (state ? ' is-' + state : '') + '"'
            + ' data-rel-key="' + escapeHtml(relationshipKey(rel)) + '">'
            + '<span class="badge bg-object ov-rel-type">' + escapeHtml(rel.type) + '</span>'
            + '<i class="fas fa-arrow-right-long ov-rel-row-arrow" aria-hidden="true"></i>'
            + relationshipTargetHtml(rel, relKinds)
            + (flag
                ? '<span class="ov-rel-flag" title="' + escapeHtml(flag[1]) + '">' + escapeHtml(flag[0]) + '</span>'
                : '')
            + '<button type="button" class="btn btn-sm ov-obj-row-remove" ' + attr
            + ' title="' + escapeHtml(action[0]) + '" aria-label="' + escapeHtml(action[0]) + '">'
            + '<i class="fas ' + action[1] + '" aria-hidden="true"></i></button>'
            + '</li>';
    }

    function renderRelationships() {
        if (!relListEl) { return; }
        var total = savedRelationships.length + pendingRelationships.length;
        if (relEmptyEl) { relEmptyEl.classList.toggle('d-none', total > 0); }
        relListEl.hidden = !total;
        if (relCountEl) {
            relCountEl.hidden = !total;
            relCountEl.textContent = String(total);
        }
        var html = '';
        savedRelationships.forEach(function (rel) {
            html += isRemoved(rel)
                ? relationshipRow(rel, 'data-restore-rel="' + escapeHtml(rel.id) + '"', 'removed')
                : relationshipRow(rel, 'data-saved-rel="' + escapeHtml(rel.id) + '"', '');
        });
        pendingRelationships.forEach(function (rel, i) {
            html += relationshipRow(rel, 'data-drop-rel="' + i + '"', 'new');
        });
        relListEl.innerHTML = html;
        renderSteps();
    }

    function flashRelationship(key) {
        if (!relListEl) { return; }
        var row = Array.prototype.find.call(relListEl.children, function (li) {
            return li.dataset.relKey === key;
        });
        if (!row) { return; }
        row.classList.remove('is-flash');
        void row.offsetWidth;
        row.classList.add('is-flash');
        row.scrollIntoView({ block: 'nearest' });
    }

    if (relListEl) {
        relListEl.addEventListener('click', function (event) {
            var drop = event.target.closest('[data-drop-rel]');
            if (drop) {
                pendingRelationships.splice(parseInt(drop.dataset.dropRel, 10), 1);
                renderRelationships();
                return;
            }
            /* One already saved stays until the object is saved, and until
             * then can be taken back. */
            var saved = event.target.closest('[data-saved-rel]');
            if (saved) {
                removedRelationships.push(String(saved.dataset.savedRel));
                renderRelationships();
                return;
            }
            var restore = event.target.closest('[data-restore-rel]');
            if (restore) {
                removedRelationships = removedRelationships.filter(function (id) {
                    return id !== String(restore.dataset.restoreRel);
                });
                renderRelationships();
            }
        });
    }

    function addRelationship() {
        if (!relComposer) { return; }
        var picked = relComposer.value();
        if (!picked.type || !picked.uuid) { return; }
        var rel = { type: picked.type, uuid: picked.uuid };
        var key = relationshipKey(rel);
        var removedTwin = savedRelationships.find(function (other) {
            return isRemoved(other) && relationshipKey(other) === key;
        });
        if (removedTwin) {
            removedRelationships = removedRelationships.filter(function (id) {
                return id !== String(removedTwin.id);
            });
            renderRelationships();
            flashRelationship(key);
            relComposer.clearTarget();
            return;
        }
        var listed = savedRelationships.concat(pendingRelationships).some(function (other) {
            return relationshipKey(other) === key;
        });
        if (listed) {
            flashRelationship(key);
            relComposer.setTargetHelp(txt.relDuplicate, true);
            return;
        }
        var option = picked.option;
        rel.kind = option ? option.kind : 'uuid';
        rel.label = option ? option.label : picked.uuid;
        rel.context = option ? (option.context || '') : '';
        rel.headline = option ? (option.headline || null) : null;
        rel.comment = picked.comment;
        pendingRelationships.push(rel);
        renderRelationships();
        flashRelationship(key);
        relComposer.reset();
    }

    if (relAddBtn) { relAddBtn.addEventListener('click', addRelationship); }

    /* Posted one by one once the object has an id. A reference that fails is
     * reported rather than swallowed: the object itself is already saved. */
    function createRelationships(objectId, csrfToken) {
        if (!pendingRelationships.length || !data.relationshipAddUrl) {
            return Promise.resolve([]);
        }
        if (!objectId) {
            return Promise.resolve(pendingRelationships.map(function (rel) {
                return { rel: rel, reason: 'the object id did not come back' };
            }));
        }
        /* The token the save answered with: csrfUseOnce means the one the
         * layout rendered may long since have been spent or evicted. */
        var token = csrfToken || (typeof getCsrfToken === 'function' ? getCsrfToken() : '');
        return Promise.all(pendingRelationships.map(function (rel) {
            var params = new URLSearchParams();
            params.set('data[ObjectReference][referenced_uuid]', rel.uuid);
            params.set('data[ObjectReference][relationship_type]', rel.type);
            params.set('data[ObjectReference][comment]', rel.comment);
            return fetch(data.relationshipAddUrl + encodeURIComponent(objectId), {
                method: 'POST',
                credentials: 'same-origin',
                headers: {
                    'Content-Type': 'application/x-www-form-urlencoded',
                    'X-Requested-With': 'XMLHttpRequest',
                    'X-CSRF-Token': token
                },
                body: params.toString()
            })
                .then(function (r) {
                    /* A blackholed post answers with an error page, not JSON. */
                    if (!r.ok) {
                        return { saved: false, errors: 'HTTP ' + r.status };
                    }
                    return r.json().catch(function () {
                        return { saved: false, errors: 'unreadable answer' };
                    });
                })
                .then(function (res) {
                    return (res && res.saved) ? null : { rel: rel, reason: (res && res.errors) || 'refused' };
                })
                .catch(function () {
                    return { rel: rel, reason: 'request failed' };
                });
        })).then(function (list) {
            return list.filter(Boolean);
        });
    }

    /* The saved ones removed on the Relationships step, deleted once the
     * object is saved: discarding the form keeps them. */
    function deleteRelationships(csrfToken) {
        if (!removedRelationships.length || !data.relationshipDeleteUrl) {
            return Promise.resolve([]);
        }
        var token = csrfToken || (typeof getCsrfToken === 'function' ? getCsrfToken() : '');
        return Promise.all(removedRelationships.map(function (id) {
            var rel = savedRelationships.find(function (r) { return String(r.id) === id; }) || { type: id };
            return fetch(data.relationshipDeleteUrl + encodeURIComponent(id), {
                method: 'POST',
                credentials: 'same-origin',
                headers: {
                    'X-Requested-With': 'XMLHttpRequest',
                    'X-CSRF-Token': token
                }
            })
                .then(function (r) {
                    if (!r.ok) {
                        return { saved: false, errors: 'HTTP ' + r.status };
                    }
                    return r.json().catch(function () {
                        return { saved: false, errors: 'unreadable answer' };
                    });
                })
                .then(function (res) {
                    return (res && res.saved) ? null : { rel: rel, reason: (res && res.errors) || 'refused' };
                })
                .catch(function () {
                    return { rel: rel, reason: 'request failed' };
                });
        })).then(function (list) {
            return list.filter(Boolean);
        });
    }

    /* ---- submit ---------------------------------------------------------- */

    /* Land on the objects tab: the objects one only needs its contents
     * refreshed, any other has to be switched to. Reloading the page would drop
     * the user back on the tab they started from.
     * @return {boolean} whether the event view took care of it
     */
    function showObjectsTab() {
        var btn = document.querySelector('.nav-link[data-bs-toggle="tab"][href="#tab-objects"]');
        if (!btn) { return false; }
        var tabPane = document.querySelector('#tab-objects .ajax-tab-content');
        if (!btn.classList.contains('active')) {
            /* loadAjaxContainer() caches a fragment on data-loaded. */
            if (tabPane) { delete tabPane.dataset.loaded; }
            bootstrap.Tab.getOrCreateInstance(btn).show();
            return true;
        }
        if (reloadEventViewIndexTab()) { return true; }
        if (tabPane && typeof loadAjaxContainer === 'function') {
            delete tabPane.dataset.loaded;
            loadAjaxContainer(tabPane);
            return true;
        }
        return false;
    }

    function finishSending() {
        sending = false;
        renderSteps();
    }

    form.addEventListener('submit', function (event) {
        if (event.defaultPrevented) {
            /* The date guard refused a date: the dates are on the first step. */
            var bad = Array.prototype.find.call(form.querySelectorAll('[data-date-field]'), function (wrap) {
                return wrap.ovDateField && wrap.ovDateField.validate(true);
            });
            if (bad) {
                go('template');
                bad.ovDateField.focus();
            }
            return;
        }
        event.preventDefault();
        if (sending) { return; }
        sending = true;
        if (submitBtn) { submitBtn.disabled = true; }
        runChecks().then(function (sound) {
            if (sound) {
                sendForm();
            } else {
                finishSending();
            }
        });
    });

    /* No `Accept: application/json`: _isRest() reads that header, and the REST
     * branch of add()/edit() answers in another shape. This is the
     * session-backed ajax branch. */
    function sendForm() {
        fetch(form.action, {
            method: 'POST',
            body: new FormData(form),
            headers: { 'X-Requested-With': 'XMLHttpRequest' }
        })
            .then(function (r) { return r.json(); })
            .then(function (result) {
                if (!result || !result.saved) {
                    /* csrfUseOnce spends the token this post carried, and the
                     * form stays up, so the next attempt needs the replacement. */
                    if (result && result.csrfToken) {
                        var field = form.querySelector('input[name="data[_Token][key]"]');
                        if (field) { field.value = result.csrfToken; }
                    }
                    finishSending();
                    showError((result && result.errors) || 'Object could not be saved.');
                    return;
                }
                /* The object exists now, so its relationships can hang off it. */
                Promise.all([
                    createRelationships(result.id, result.csrfToken),
                    deleteRelationships(result.csrfToken)
                ]).then(function (outcome) {
                    var failed = outcome[0];
                    var notRemoved = outcome[1];
                    var modalEl = document.getElementById('mainModal');
                    var modal = modalEl ? bootstrap.Modal.getInstance(modalEl) : null;
                    if (modal) { modal.hide(); }

                    showToast(result.success || 'Object saved.', 'success');
                    /* Composed from loose attributes: those moved out of the
                     * attributes tab, whose cached fragment would still list them. */
                    if (form.querySelector('[name="data[Object][group_attribute_ids]"]')) {
                        var attrsPane = document.querySelector('.ajax-tab-content[data-url*="viewAttributes"]');
                        if (attrsPane) { delete attrsPane.dataset.loaded; }
                    }
                    if (failed.length) {
                        showToast(failed.length + ' relationship'
                            + (failed.length === 1 ? '' : 's')
                            + ' could not be created — '
                            + failed.map(function (f) { return f.rel.type + ': ' + f.reason; }).join('; '),
                            'danger');
                    }
                    if (notRemoved.length) {
                        showToast(notRemoved.length + ' relationship'
                            + (notRemoved.length === 1 ? '' : 's')
                            + ' could not be removed — '
                            + notRemoved.map(function (f) { return f.rel.type + ': ' + f.reason; }).join('; '),
                            'danger');
                    }
                    if (!showObjectsTab()) {
                        window.location.href = baseurl + '/events/view/'
                            + encodeURIComponent(data.eventId) + '#tab-objects';
                    }
                });
            })
            .catch(function () {
                finishSending();
                showError('Request failed — please try again.');
            });
    }

    /* ---- start ----------------------------------------------------------- */

    makeClearable(form.querySelector('#ObjectComment'), txt.clear);

    if (pane.querySelector('.ov-obj-step-attrs')) {
        bindAttributesPane();
    }
    initTemplatePicker();
    renderRelationships();
    go('template');
}

/* A full-page render of objects/add or objects/edit - a rejected save on a
 * plain navigation, or a bookmarked URL - gets the same wiring as the modal. */
document.addEventListener('DOMContentLoaded', function () {
    initObjectForm(document);
});

/**
 * A card header whose action buttons no longer fit on its first line folds
 * them into a "⋯" dropdown instead of letting them wrap under the title.
 *
 * Markup contract, inside the header's flex row:
 *   <div data-card-actions> the buttons </div>
 *   <div class="dropdown d-none" data-card-actions-menu>
 *       <button data-bs-toggle="dropdown">…</button>
 *       <ul class="dropdown-menu"></ul>
 *   </div>
 * Elements/genericElementsBS5/Cards/actions_overflow_menu draws the second part.
 * The menu entries are built from the buttons each time it opens, so a button
 * enabled later (Download All) or replaced is mirrored, and a click on an entry
 * clicks the real button.
 */
function initCardActionOverflow(container) {
    (container || document).querySelectorAll('[data-card-actions]:not([data-overflow-bound])').forEach(function (actions) {
        actions.setAttribute('data-overflow-bound', '');
        var row = actions.parentElement;
        var menu = row.querySelector('[data-card-actions-menu]');
        var list = menu ? menu.querySelector('.dropdown-menu') : null;
        var anchor = row.firstElementChild;
        if (!menu || !list || !anchor || !actions.children.length) {
            return;
        }

        function wrapped() {
            var line = anchor.getBoundingClientRect().bottom - 2;
            return Array.prototype.some.call(row.children, function (child) {
                if (child === anchor || child.classList.contains('d-none')) {
                    return false;
                }
                return child.getBoundingClientRect().top >= line;
            });
        }

        // Laid out inline first; folded only if that pushes something down.
        function update() {
            actions.classList.remove('d-none');
            menu.classList.add('d-none');
            if (wrapped()) {
                actions.classList.add('d-none');
                menu.classList.remove('d-none');
            }
        }

        menu.addEventListener('show.bs.dropdown', function () {
            list.replaceChildren();
            Array.prototype.forEach.call(actions.querySelectorAll('button, a'), function (source) {
                var li = document.createElement('li');
                var item = document.createElement('button');
                item.type = 'button';
                item.className = 'dropdown-item d-flex align-items-center gap-2';
                item.innerHTML = source.innerHTML;
                item.disabled = source.disabled || source.classList.contains('disabled');
                if (source.title) {
                    item.title = source.title;
                }
                item.addEventListener('click', function () {
                    source.click();
                });
                li.appendChild(item);
                list.appendChild(li);
            });
        });

        var lastWidth = null;
        if (typeof ResizeObserver === 'function') {
            new ResizeObserver(function (entries) {
                var width = Math.round(entries[0].contentRect.width);
                if (width !== lastWidth) {
                    lastWidth = width;
                    update();
                }
            }).observe(row);
        } else {
            window.addEventListener('resize', update);
        }
        update();
    });
}
window.initCardActionOverflow = initCardActionOverflow;

document.addEventListener('DOMContentLoaded', function () {
    initCardActionOverflow(document);
});
