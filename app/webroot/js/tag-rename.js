/*
 * Renames a tag where it is drawn. A double-click on a chip the tag_name
 * field wraps for it (`rename` option: .tg-rename[data-tag-rename]) opens
 * its name in a field: Enter posts it, Escape or a click elsewhere gives the
 * chip back. Once renamed, the index reloads in place (IndexFilters).
 */
(function () {
    'use strict';
    if (window.TagRename) { return; }

    var open = null;

    function esc(s) {
        return String(s).replace(/[&<>"']/g, function (c) {
            return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
        });
    }

    function close() {
        if (!open) { return; }
        open.form.remove();
        open.host.classList.remove('is-editing');
        open.host.setAttribute('title', open.title);
        open = null;
    }

    function fail(message) {
        open.busy = false;
        open.form.classList.remove('is-busy');
        open.input.disabled = false;
        open.error.textContent = message;
        open.error.hidden = false;
        open.input.setAttribute('aria-invalid', 'true');
        open.input.focus();
    }

    function reason(body) {
        var errors = body && body.errors;
        if (errors && typeof errors === 'object') {
            var first = errors.name || errors[Object.keys(errors)[0]];
            if (Array.isArray(first) && first.length) { return String(first[0]); }
            if (typeof first === 'string') { return first; }
        }
        if (typeof errors === 'string' && errors) { return errors; }
        return (body && body.message) || 'The tag could not be renamed.';
    }

    function save() {
        var name = open.input.value.trim();
        if (name === open.name) { close(); return; }
        if (name === '') { fail('A tag needs a name.'); return; }
        var state = open;
        state.busy = true;
        state.form.classList.add('is-busy');
        state.input.disabled = true;
        state.error.hidden = true;
        fetch(state.host.getAttribute('data-tag-rename'), {
            method: 'POST',
            credentials: 'same-origin',
            headers: {
                'Accept': 'application/json',
                'Content-Type': 'application/x-www-form-urlencoded',
                'X-Requested-With': 'XMLHttpRequest',
                'X-CSRF-Token': window.csrfToken || ''
            },
            body: 'name=' + encodeURIComponent(name)
        }).then(function (res) {
            return res.json().catch(function () { return null; }).then(function (body) {
                return { ok: res.ok, body: body };
            });
        }, function () {
            return { ok: false, body: { message: 'The new name could not be sent.' } };
        }).then(function (res) {
            if (open !== state) { return; }
            if (!res.ok) { fail(reason(res.body)); return; }
            var host = state.host;
            close();
            if (typeof showMessage === 'function') { showMessage('success', 'Tag renamed.'); }
            if (window.IndexFilters && host.closest('[data-ifp-scope]')) {
                window.IndexFilters.load(host, window.location.pathname + window.location.search, false);
            } else {
                window.location.reload();
            }
        });
    }

    function edit(host) {
        close();
        var name = host.getAttribute('data-tag-name') || '';
        var form = document.createElement('form');
        form.className = 'tg-rename-form';
        form.noValidate = true;
        form.innerHTML =
            '<input type="text" class="form-control form-control-sm" spellcheck="false" autocomplete="off"' +
            ' aria-label="Tag name" maxlength="255" value="' + esc(name) + '">' +
            '<button type="submit" class="btn btn-sm btn-primary" title="Save (Enter)" aria-label="Save">' +
            '<i class="fas fa-check" aria-hidden="true"></i></button>' +
            '<button type="button" class="btn btn-sm btn-outline-secondary" data-tg-cancel title="Cancel (Esc)" aria-label="Cancel">' +
            '<i class="fas fa-times" aria-hidden="true"></i></button>' +
            '<div class="tg-rename-error" role="alert" hidden></div>';
        open = {
            host: host,
            form: form,
            name: name,
            title: host.getAttribute('title') || '',
            input: form.querySelector('input'),
            error: form.querySelector('.tg-rename-error'),
            busy: false
        };
        host.removeAttribute('title');
        host.classList.add('is-editing');
        host.appendChild(form);
        open.input.focus();
        open.input.select();
    }

    document.addEventListener('dblclick', function (e) {
        var host = e.target.closest('.tg-rename[data-tag-rename]');
        if (!host || host.classList.contains('is-editing') || e.target.closest('.tag-star')) { return; }
        e.preventDefault();
        e.stopPropagation();
        if (window.getSelection) { window.getSelection().removeAllRanges(); }
        edit(host);
    });

    document.addEventListener('submit', function (e) {
        if (!open || e.target !== open.form) { return; }
        e.preventDefault();
        if (!open.busy) { save(); }
    });

    document.addEventListener('click', function (e) {
        if (open && !open.busy && e.target.closest('[data-tg-cancel]') && open.form.contains(e.target)) {
            close();
        }
    });

    document.addEventListener('keydown', function (e) {
        if (!open || e.key !== 'Escape' || !open.form.contains(e.target)) { return; }
        e.preventDefault();
        e.stopPropagation();
        if (!open.busy) { close(); }
    }, true);

    document.addEventListener('mousedown', function (e) {
        if (open && !open.busy && !open.form.contains(e.target)) { close(); }
    });

    window.TagRename = { close: close };
}());
