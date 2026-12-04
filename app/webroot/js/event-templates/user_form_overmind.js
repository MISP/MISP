/*
 * MISP Event Templates — the Overmind user form's controls, layered on
 * event-templates/user_form.js, which collects, checks and posts the answers
 * from the .et-value[data-et-path] inputs:
 *
 *   - a tag or galaxy field opens the column browser of the filter bars and
 *     the event's tag and galaxy pickers (index-filter-browser.js), held to
 *     the field's taxonomies or galaxy types; the browser is one per page, so
 *     it moves to the field opened, and each pick is one hidden .et-value;
 *   - a list of values (an object template's values_list or sane_default, a
 *     boolean) becomes a TomSelect in its shared box;
 *   - an object's file relation reads its file(s) onto its hidden .et-value;
 *   - an answer added to a repeatable field is dressed the same way;
 *   - a mandatory field shows it is missing once the reporter has been
 *     through it, and the footer counts what is left.
 *
 * Listeners hang on the form's root, which each modal load replaces, so a
 * second opening does not double them.
 */
(function () {
    'use strict';

    const cfg = window.ET_USER_FORM_CONFIG || {};
    const T = cfg.texts || {};
    const root = document.querySelector('.event-template-user-form');
    if (!root || root.dataset.etDressed) { return; }
    root.dataset.etDressed = '1';

    const form = root.querySelector('#et-user-form');

    // ---------- tags and galaxy clusters ----------

    let open = null;

    function onlyOf(field) {
        return (field.getAttribute('data-et-only') || '').split(',')
            .map((s) => s.trim()).filter(Boolean);
    }

    function withOnly(url, only) {
        if (!url || !only.length) { return url; }
        return url + (url.indexOf('?') === -1 ? '?' : '&') + 'only=' + encodeURIComponent(only.join(','));
    }

    function picks(field) {
        if (!field._etPicks) { field._etPicks = []; }
        return field._etPicks;
    }

    function isTlp(name) { return /^tlp:/i.test(name || ''); }

    function writeValues(field) {
        const box = field.querySelector('[data-et-label-values]');
        const path = field.getAttribute('data-et-element-id');
        box.innerHTML = '';
        picks(field).forEach((p) => {
            const input = document.createElement('input');
            input.type = 'hidden';
            input.className = 'et-value';
            input.setAttribute('data-et-path', path);
            input.value = p.value;
            box.appendChild(input);
        });
        // user_form.js rechecks the mandatory fields on input.
        box.dispatchEvent(new Event('input', {bubbles: true}));
    }

    function removeButton(onRemove) {
        const b = document.createElement('button');
        b.type = 'button';
        b.className = 'hg-act';
        b.title = T.remove || 'Remove';
        b.setAttribute('aria-label', T.remove || 'Remove');
        b.innerHTML = '&times;';
        b.addEventListener('click', (e) => {
            e.preventDefault();
            e.stopPropagation();
            onRemove();
        });
        return b;
    }

    function drawChips(field) {
        const kind = field.getAttribute('data-et-kind');
        const el = field.querySelector('[data-et-label-chips]');
        const list = picks(field);
        if (!window.TagChips) {
            el.textContent = list.map((p) => p.label || p.value).join(', ');
            return;
        }
        if (kind === 'tag') {
            el.innerHTML = list.length ? window.TagChips.collection(list.map((p) => ({
                name: p.value, colour: p.colour || '#0088cc'
            })), {searchUrl: ''}) : '';
            el.querySelectorAll('.hg-unit[data-tag-name]').forEach((unit) => {
                const p = list.find((x) => x.value.toLowerCase() === unit.getAttribute('data-tag-name'));
                if (p) { unit.appendChild(removeButton(() => unpick(field, p.value))); }
            });
        } else {
            el.innerHTML = list.length ? window.TagChips.clusters(list.map((p) => ({
                value: p.label, galaxy: p.galaxy, iconClass: p.icon
            })), {href: () => null}) : '';
            el.querySelectorAll('.hg-unit[data-cluster-name]').forEach((unit) => {
                const value = unit.getAttribute('data-cluster-name');
                const galaxy = unit.getAttribute('data-galaxy-name');
                const p = list.find((x) => String(x.label).toLowerCase() === value
                    && String(x.galaxy || '').toLowerCase() === galaxy);
                if (p) { unit.appendChild(removeButton(() => unpick(field, p.value))); }
            });
        }
    }

    function toPick(kind, row) {
        const style = row.style || {};
        if (kind === 'tag') { return {value: row.value, colour: style.colour || null}; }
        const m = /^misp-galaxy:([^=]+)=/.exec(String(row.value || ''));
        return {
            value: row.value,
            label: row.label || row.value,
            galaxy: style.galaxy || (m ? m[1] : ''),
            icon: style.icon || null
        };
    }

    function setPicks(field, list) {
        field._etPicks = list;
        drawChips(field);
        writeValues(field);
        if (open && open.field === field && open.handle) {
            open.handle.select(list.map((p) => ({value: p.value})));
        }
    }

    function unpick(field, value) {
        setPicks(field, picks(field).filter((p) => p.value !== value));
        touch(field);
    }

    // A row of the browser ticked or unticked; a tag collection brings its tags.
    function toggle(field, row, on) {
        const kind = field.getAttribute('data-et-kind');
        const multiple = field.getAttribute('data-et-multiple') === '1';
        let list = picks(field).slice();
        const incoming = row.collection
            ? row.collection.tags.map((t) => ({value: t.name, colour: t.colour || null}))
            : [toPick(kind, row)];
        incoming.forEach((p) => {
            const i = list.findIndex((x) => x.value === p.value);
            if (on) {
                if (!multiple) {
                    list = [];
                } else if (kind === 'tag' && isTlp(p.value)) {
                    // One TLP level at a time.
                    list = list.filter((x) => !isTlp(x.value));
                }
                if (!list.some((x) => x.value === p.value)) { list.push(p); }
            } else if (i !== -1) {
                list.splice(i, 1);
            }
        });
        setPicks(field, list);
        if (on && !multiple && open && open.field === field) {
            // One answer: it is given, the browser can go.
            window.setTimeout(() => {
                if (open && open.field === field) {
                    closeBrowser();
                    field.querySelector('.et-label-box').focus();
                }
            }, 150);
        }
    }

    function openBrowser(field) {
        if (open && open.field === field) {
            closeBrowser();
            return;
        }
        closeBrowser();
        const kind = field.getAttribute('data-et-kind');
        const labels = cfg.labels || {};
        const conf = labels[kind];
        const host = field.querySelector('[data-et-label-host]');
        const box = field.querySelector('.et-label-box');
        if (!conf || !host || typeof window.loadIndexFilterBrowser !== 'function') { return; }
        const only = onlyOf(field);
        const state = {field: field, handle: null};
        open = state;
        host.hidden = false;
        box.setAttribute('aria-expanded', 'true');
        window.loadIndexFilterBrowser(cfg.browserAssets).then(() => {
            if (open !== state || !host.isConnected) { return; }
            host.innerHTML = '';
            state.handle = window.IndexFilterBrowser.mount(host, {
                kind: conf.kind,
                scopes: withOnly(conf.scopes, only),
                source: withOnly(conf.source, only),
                tree: conf.tree,
                label: conf.label,
                strings: labels.strings || {},
                selection: picks(field).map((p) => ({value: p.value})),
                open: only.length === 1 ? only[0] : null,
                onToggle: (row, on) => toggle(field, row, on),
                reserve: 420
            });
            state.handle.focus();
        }, () => {
            host.textContent = T.browserFailed || 'The browser could not be loaded.';
        });
    }

    function closeBrowser() {
        if (!open) { return; }
        const state = open;
        open = null;
        if (state.handle) { state.handle.destroy(); }
        const host = state.field.querySelector('[data-et-label-host]');
        host.hidden = true;
        host.innerHTML = '';
        state.field.querySelector('.et-label-box').setAttribute('aria-expanded', 'false');
        touch(state.field);
    }

    root.addEventListener('click', (e) => {
        const box = e.target.closest('.et-label-box');
        if (box && !e.target.closest('.hg-act')) {
            e.preventDefault();
            openBrowser(box.closest('.et-label-field'));
        }
    });
    root.addEventListener('keydown', (e) => {
        const box = e.target.closest('.et-label-box');
        if (box && (e.key === 'Enter' || e.key === ' ')) {
            e.preventDefault();
            openBrowser(box.closest('.et-label-field'));
            return;
        }
        // The browser leaves Escape to its host: close it, not the modal.
        if (e.key === 'Escape' && open && e.target.closest('[data-et-label-host]')) {
            e.preventDefault();
            e.stopPropagation();
            const field = open.field;
            closeBrowser();
            field.querySelector('.et-label-box').focus();
        }
    });

    // ---------- lists of values ----------

    function dressSelects(scope) {
        if (typeof window.TomSelect === 'undefined') { return; }
        scope.querySelectorAll('select[data-et-choices]').forEach((el) => {
            if (el.tomselect) { return; }
            const suggest = el.getAttribute('data-et-choices') === 'suggest';
            const empty = el.querySelector('option[value=""]');
            new window.TomSelect(el, {
                create: suggest,
                createOnBlur: suggest,
                persist: false,
                allowEmptyOption: true,
                maxOptions: 300,
                placeholder: empty ? empty.textContent : '',
                render: {
                    item: (data, escape) => data.value === ''
                        ? '<div class="text-body-secondary">' + escape(data.text) + '</div>'
                        : '<div>' + escape(data.text) + '</div>',
                    option_create: (data, escape) => '<div class="create">' + escape(data.input) + '</div>'
                }
            });
        });
    }

    // ---------- files of an object's attachment relations ----------

    function humanSize(n) {
        if (n < 1024) { return n + ' B'; }
        if (n < 1024 * 1024) { return (n / 1024).toFixed(1) + ' KiB'; }
        return (n / (1024 * 1024)).toFixed(1) + ' MiB';
    }

    function readFile(file) {
        return new Promise((resolve, reject) => {
            const reader = new FileReader();
            reader.onload = () => resolve({
                filename: file.name,
                data: String(reader.result || '').split(',')[1] || ''
            });
            reader.onerror = () => reject(reader.error);
            reader.readAsDataURL(file);
        });
    }

    function fileRow(name, state, text) {
        const row = document.createElement('div');
        row.className = 'et-file-row' + (state ? ' is-' + state : '');
        const n = document.createElement('span');
        n.className = 'text-truncate';
        n.textContent = name;
        const s = document.createElement('span');
        s.className = 'et-file-state';
        s.textContent = text;
        row.appendChild(n);
        row.appendChild(s);
        return row;
    }

    function showNames(wrap, files) {
        const names = wrap.querySelector('[data-et-file-names]');
        if (!names) { return; }
        names.textContent = files.length ? files.map((f) => f.name).join(', ') : names.getAttribute('data-empty');
        names.classList.toggle('is-set', files.length > 0);
    }

    root.addEventListener('change', (e) => {
        const input = e.target;
        if (!input.matches || !input.matches('.et-file input[type="file"]')) { return; }
        const wrap = input.closest('.et-file');
        const files = Array.prototype.slice.call(input.files || []);
        showNames(wrap, files);
        if (!input.classList.contains('et-rel-file')) { return; }
        const hidden = wrap.querySelector('.et-value');
        const list = wrap.querySelector('[data-et-rel-file-list]');
        hidden._etFiles = [];
        hidden.value = '';
        list.innerHTML = '';
        files.forEach((f) => list.appendChild(fileRow(f.name, '', (T.reading || 'Reading…') + ' ' + humanSize(f.size))));
        hidden.dispatchEvent(new Event('input', {bubbles: true}));
        Promise.all(files.map(readFile)).then((read) => {
            if (input.files.length !== files.length) { return; }
            hidden._etFiles = read;
            hidden.value = read.map((f) => f.filename).join(', ');
            list.innerHTML = '';
            files.forEach((f) => list.appendChild(fileRow(f.name, 'done', '✓ ' + humanSize(f.size))));
            hidden.dispatchEvent(new Event('input', {bubbles: true}));
        }, () => {
            list.innerHTML = '';
            files.forEach((f) => list.appendChild(fileRow(f.name, 'error', T.readFailed || 'The file could not be read.')));
        });
    });

    // ---------- repeatable answers ----------

    function numberEntries(field) {
        const marks = field.querySelectorAll('.et-entries > .et-entry [data-et-entry-n]');
        marks.forEach((mark, i) => { mark.textContent = marks.length > 1 ? '#' + (i + 1) : ''; });
    }

    root.addEventListener('et:entry-added', (e) => {
        const entry = e.target;
        if (typeof window.initDateFields === 'function') { window.initDateFields(entry); }
        dressSelects(entry);
        numberEntries(entry.closest('.et-field'));
        const first = entry.querySelector('input:not([type="hidden"]):not(.d-none), textarea, select');
        if (first && !first.classList.contains('visually-hidden')) { first.focus(); }
        refresh();
    });
    root.addEventListener('et:entry-removed', (e) => {
        numberEntries(e.target);
        refresh();
    });
    // The last answer is emptied rather than removed: empty its dressed controls too.
    root.addEventListener('et:entry-cleared', (e) => {
        const entry = e.target;
        entry.querySelectorAll('select[data-et-choices]').forEach((el) => {
            if (el.tomselect) { el.tomselect.clear(true); }
        });
        entry.querySelectorAll('[data-date-field]').forEach((wrap) => {
            const display = wrap.querySelector('[data-date-display]');
            if (display) { display.value = ''; }
        });
        entry.querySelectorAll('.et-file').forEach((wrap) => {
            const file = wrap.querySelector('input[type="file"]');
            if (file) { file.value = ''; }
            const hidden = wrap.querySelector('.et-value');
            if (hidden) { hidden._etFiles = []; hidden.value = ''; }
            const list = wrap.querySelector('[data-et-rel-file-list]');
            if (list) { list.innerHTML = ''; }
            showNames(wrap, []);
        });
        refresh();
    });

    // ---------- what is still missing ----------

    function isFilled(field) {
        if (field.getAttribute('data-et-element-type') === 'file_field') {
            return !field.classList.contains('et-missing');
        }
        return Array.prototype.some.call(field.querySelectorAll('.et-value[data-et-path]'),
            (input) => (input.value || '').trim() !== '');
    }

    function touch(field) {
        if (field) { field.classList.add('et-touched'); }
        refresh();
    }

    function showMissing(field, missing) {
        field.classList.toggle('et-missing-shown', missing);
        // An object is missing as a whole: its frame says so, not each of its attributes.
        if (field.getAttribute('data-et-element-type') === 'object_field') { return; }
        const boxes = field.querySelectorAll('.et-entries > .et-entry:first-child .ov-form-field, .et-label-box, .et-file-box');
        boxes.forEach((box) => box.classList.toggle('is-invalid-field', missing));
        field.querySelectorAll('.et-entries > .et-entry:first-child .ov-date-box').forEach((box) => {
            box.classList.toggle('is-invalid', missing);
        });
        let msg = field.querySelector(':scope > .et-field-error');
        if (missing) {
            if (!msg) {
                msg = document.createElement('div');
                msg.className = 'ov-field-error et-field-error';
                msg.innerHTML = '<i class="fas fa-circle-exclamation"></i><span></span>';
                msg.querySelector('span').textContent = T.required || 'This field is required.';
                field.appendChild(msg);
            }
        } else if (msg) {
            msg.remove();
        }
    }

    function refresh() {
        let left = 0;
        root.querySelectorAll('#et-user-form .et-field[data-et-mandatory="1"]').forEach((field) => {
            const missing = !isFilled(field);
            if (missing) { left++; }
            showMissing(field, missing && field.classList.contains('et-touched'));
        });
        // A step with mandatory fields, all of them answered, gets its tick.
        root.querySelectorAll('.et-step-item').forEach((step) => {
            const fields = step.querySelectorAll('.et-field[data-et-mandatory="1"]');
            const done = fields.length > 0 && Array.prototype.every.call(fields, isFilled);
            step.classList.toggle('et-step-done', done);
        });
        const status = root.querySelector('#et-user-form-status');
        if (status && !cfg.isPreview) {
            status.className = 'ms-2 ' + (left ? 'text-body-secondary' : 'text-success');
            status.textContent = left
                ? '· ' + (T.missingCount || '%s mandatory field(s) left').replace('%s', left)
                : '· ' + (T.ready || 'Every mandatory field is filled');
        }
    }

    if (form) {
        form.addEventListener('input', () => window.requestAnimationFrame(refresh));
        form.addEventListener('change', () => window.requestAnimationFrame(refresh));
        // A field is gone through once the focus leaves it after a change.
        form.addEventListener('focusout', (e) => {
            const field = e.target.closest && e.target.closest('.et-field');
            if (!field || field.contains(e.relatedTarget)) { return; }
            if (field.classList.contains('et-label-field') && open && open.field === field) { return; }
            touch(field);
        });
    }

    // Leaving a step shows what it still misses; the browser goes with it.
    const accordion = root.querySelector('#etStepAccordion');
    if (accordion) {
        accordion.addEventListener('hide.bs.collapse', (e) => {
            if (open && e.target.contains(open.field)) { closeBrowser(); }
            e.target.querySelectorAll('.et-field').forEach((field) => field.classList.add('et-touched'));
            refresh();
        });
    }

    const modal = root.closest('.modal');
    if (modal) { modal.addEventListener('hidden.bs.modal', closeBrowser, {once: true}); }

    // ---------- start ----------

    dressSelects(root);
    root.querySelectorAll('.et-field[data-et-repeatable="1"]').forEach(numberEntries);
    refresh();
})();
