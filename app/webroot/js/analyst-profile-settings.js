/*
 * The analyst profile page on the server settings frame: the section
 * list, a search over every parameter, and editing a parameter where it
 * is shown.
 *
 * A parameter is edited where it is shown, and every change waits in one
 * draft, previewed against the saved profile, until Save posts the
 * draft's inputs together: `edit` merges them into the stored document,
 * and the board is redrawn from the saved profile.
 */
(function () {
    'use strict';

    var XHR = { 'X-Requested-With': 'XMLHttpRequest' };
    var SEARCH_LIMIT = 40;

    var config;
    var L;
    var board;
    var pane = null;
    var current = null;
    var busy = false;
    var editCache = {};
    var index = null;
    var searchModal;
    var searchInput;
    var searchResults;

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', start);
    } else {
        start();
    }

    function start() {
        board = document.querySelector('[data-ap-settings]');
        var holder = document.getElementById('ap-settings-config');
        if (!board || !holder) {
            return;
        }
        config = JSON.parse(holder.textContent);
        L = config.labels;
        var open = board.querySelector('[data-ap-pane]:not([hidden])');
        pane = open ? open.getAttribute('data-ap-pane') : null;
        decorate();
        watchLive();
        jsonBoxes();
        board.addEventListener('click', onClick);
        board.addEventListener('dblclick', onDblclick);
        board.addEventListener('keydown', onKeydown);
        board.addEventListener('input', onInput);
        board.addEventListener('change', onChange);
        board.addEventListener('dragstart', onDragstart);
        board.addEventListener('dragover', onDragover);
        board.addEventListener('drop', onDrop);
        board.addEventListener('dragend', onDragend);
        document.addEventListener('keydown', onGlobalKeydown);
        window.addEventListener('resize', fitRaw);
        initSearch();
        revealRequested();
    }

    // A link that named the setting it is about: ?section=…&item=….
    function revealRequested() {
        var id = query('item');
        if (!id || !pane) {
            return;
        }
        var scope = '[data-ap-pane="' + CSS.escape(pane) + '"] ';
        var node = board.querySelector(scope + '[data-ap-item="' + CSS.escape(id) + '"], '
            + scope + '[data-ap-block="' + CSS.escape(id) + '"]');
        if (node) {
            reveal({ pane: pane, node: node });
        }
    }

    /* ------------------------------------------------------------ helpers */

    function esc(text) {
        var div = document.createElement('div');
        div.textContent = text == null ? '' : String(text);
        return div.innerHTML;
    }

    function text(node) {
        return node ? node.textContent.replace(/\s+/g, ' ').trim() : '';
    }

    // A cell's reading for the search, without the dash an empty cell shows.
    function reading(node) {
        var value = text(node);
        return value === '—' || value === '-' ? '' : value;
    }

    // A cell drawn as a select reads as its choice, not as every option it offers.
    function cellValue(cell) {
        var chips = cell.querySelectorAll('.mod-chips .wb-id');
        if (chips.length) {
            return Array.prototype.map.call(chips, text).join(' ');
        }
        var select = cell.querySelector('select');
        if (select) {
            return select.selectedIndex < 0 ? '' : text(select.options[select.selectedIndex]);
        }
        var segments = cell.querySelectorAll('.mod-seg-in:checked');
        if (segments.length) {
            return Array.prototype.map.call(segments, function (radio) {
                return text(radio.closest('.mod-row').querySelector('.wb-id'));
            }).join(' ');
        }
        return reading(cell);
    }

    function fmt(template, value) {
        return String(template).replace('%s', value);
    }

    function toast(message, variant) {
        if (typeof showToast === 'function') {
            showToast(esc(message), variant || 'success');
        }
    }

    function query(name) {
        return new URL(window.location.href).searchParams.get(name);
    }

    /* ---------------------------------------------------------- sections */

    function show(id) {
        var found = false;
        board.querySelectorAll('[data-ap-pane]').forEach(function (node) {
            var on = node.getAttribute('data-ap-pane') === id;
            node.hidden = !on;
            found = found || on;
        });
        if (!found) {
            return;
        }
        pane = id;
        board.querySelectorAll('[data-ap-nav]').forEach(function (link) {
            var on = link.getAttribute('data-ap-nav') === id;
            link.classList.toggle('active', on);
            if (on) {
                link.setAttribute('aria-current', 'page');
            } else {
                link.removeAttribute('aria-current');
            }
        });
        var kept = board.querySelector('[data-ap-vbar-section]');
        if (kept) {
            kept.value = id;
        }
        board.querySelectorAll('a[data-ap-vbar-try]').forEach(function (link) {
            var to = new URL(link.href);
            to.searchParams.set('section', id);
            link.href = to.toString();
        });
        fitRaw();
        var url = new URL(window.location.href);
        url.searchParams.set('section', id);
        window.history.replaceState(null, '', url.toString());
    }

    /* ------------------------------------------------------ inline edit */

    // What a click edits: a row of a palette, one field, or a whole list.
    function decorate() {
        if (!config.mayEdit) {
            return;
        }
        board.querySelectorAll('.ap-pane .wb-sec').forEach(function (sec) {
            sec.querySelectorAll('[data-ap-kind="items"] tr[data-ap-item],'
                + ' .wb-field[data-ap-unit]').forEach(function (unit) {
                // A live block's inputs are on the page already.
                if (unit.closest('[data-ap-live]')) {
                    return;
                }
                unit.classList.add('ap-unit');
                unit.tabIndex = 0;
                unit.title = L.editHint;
            });
            sec.querySelectorAll('.wb-block[data-ap-kind="map"]:not([data-ap-live]),'
                + ' .wb-block[data-ap-kind="order"]:not([data-ap-live]),'
                + ' .wb-block[data-ap-kind="strip"]:not([data-ap-live])').forEach(function (block) {
                // The band strip's two numbers are fields, edited one at a time.
                if (block.querySelector('.ap-unit')) {
                    return;
                }
                var button = document.createElement('button');
                button.type = 'button';
                button.className = 'btn btn-sm btn-outline-primary ap-blk-edit';
                button.setAttribute('data-ap-blk-edit', '');
                button.innerHTML = '<i class="fas fa-pen me-1" aria-hidden="true"></i>'
                    + esc(L.edit);
                block.insertBefore(button, block.firstChild);
            });
        });
    }

    function locate(unit) {
        var sec = unit.closest('.wb-sec').getAttribute('data-sec');
        var base = '.wb-sec[data-sec="' + CSS.escape(sec) + '"] ';
        var block = unit.closest('[data-ap-block]');
        if (unit.matches('tr[data-ap-item]')) {
            return { sec: sec, sel: base + '[data-ap-block="'
                + CSS.escape(block.getAttribute('data-ap-block')) + '"] tr[data-ap-item="'
                + CSS.escape(unit.getAttribute('data-ap-item')) + '"]' };
        }
        if (unit.matches('.wb-field')) {
            return { sec: sec, sel: base + '.wb-field[data-ap-unit="'
                + CSS.escape(unit.getAttribute('data-ap-unit')) + '"]' };
        }
        return { sec: sec, sel: base + '.wb-block[data-ap-block="'
            + CSS.escape(unit.getAttribute('data-ap-block')) + '"]', block: true };
    }

    function loadSection(sec) {
        if (!editCache[sec]) {
            var url = new URL(config.editUrl, window.location.href);
            url.searchParams.set('section', sec);
            if (query('value')) {
                url.searchParams.set('value', query('value'));
            }
            editCache[sec] = fetch(url.toString(), { headers: XHR, credentials: 'same-origin' })
                .then(function (response) {
                    if (!response.ok) {
                        throw new Error('HTTP ' + response.status);
                    }
                    return response.text();
                })
                .then(function (html) {
                    return new DOMParser().parseFromString(html, 'text/html');
                })
                .catch(function (error) {
                    delete editCache[sec];
                    throw error;
                });
        }
        return editCache[sec];
    }

    function openUnit(unit) {
        if (busy || unit.classList.contains('is-loading')) {
            return;
        }
        if (current && draftRoots().indexOf(current.edit) !== -1) {
            saveUnit();
        } else {
            closeUnit();
        }
        var at = locate(unit);
        unit.classList.add('is-loading');
        loadSection(at.sec).then(function (doc) {
            unit.classList.remove('is-loading');
            var twin = doc.querySelector(at.sel);
            if (!twin) {
                throw new Error('No editor for ' + at.sel);
            }
            var edit = document.importNode(twin, true);
            edit.classList.add('ap-unit-editing');
            unit.replaceWith(edit);
            current = { view: unit, edit: edit, at: at };
            bar(edit);
            if (typeof window.analystProfileInitEditors === 'function') {
                window.analystProfileInitEditors(edit);
            }
            var first = edit.querySelector('input:not([type="hidden"]):not([disabled]),'
                + ' select:not([disabled]), textarea');
            if (first) {
                first.focus();
            }
        }).catch(function () {
            unit.classList.remove('is-loading');
            toast(L.formFailed, 'danger');
        });
    }

    // Save and Cancel: beside the box for one field, under a row or a list.
    function bar(edit) {
        var inline = edit.matches('.wb-field') && edit.querySelector('.wb-inline');
        if (inline) {
            var buttons = document.createElement('span');
            buttons.className = 'ap-unit-bar ap-unit-bar-inline';
            buttons.innerHTML = '<button type="button" class="btn btn-sm btn-success" data-ap-unit-save'
                + ' title="' + esc(L.save) + '" aria-label="' + esc(L.save) + '">'
                + '<i class="fas fa-check" aria-hidden="true"></i></button>'
                + '<button type="button" class="btn btn-sm btn-outline-secondary" data-ap-unit-cancel'
                + ' title="' + esc(L.cancel) + '" aria-label="' + esc(L.cancel) + '">'
                + '<i class="fas fa-xmark" aria-hidden="true"></i></button>';
            inline.appendChild(buttons);
            var slot = document.createElement('span');
            slot.className = 'ap-unit-msg';
            slot.setAttribute('role', 'alert');
            edit.appendChild(slot);
            current.bar = buttons;
            current.msg = slot;
            return;
        }
        var html = '<div class="ap-unit-bar-in">'
            + '<span class="ap-unit-msg" role="alert"></span>'
            + (current.at.block ? '' : '<span class="ap-unit-keys">' + esc(L.keys) + '</span>')
            + '<button type="button" class="btn btn-sm btn-outline-secondary" data-ap-unit-cancel>'
            + esc(L.cancel) + '</button>'
            + '<button type="button" class="btn btn-sm btn-success" data-ap-unit-save>'
            + '<i class="fas fa-check me-1" aria-hidden="true"></i>' + esc(L.save) + '</button>'
            + '</div>';
        var node;
        if (edit.tagName === 'TR') {
            node = document.createElement('tr');
            node.className = 'ap-unit-bar';
            var cell = document.createElement('td');
            cell.colSpan = edit.cells.length;
            cell.innerHTML = html;
            node.appendChild(cell);
            edit.parentNode.insertBefore(node, edit.nextSibling);
        } else {
            node = document.createElement('div');
            node.className = 'ap-unit-bar';
            node.innerHTML = html;
            edit.appendChild(node);
        }
        current.bar = node;
        current.msg = node.querySelector('.ap-unit-msg');
    }

    function closeUnit() {
        if (!current || busy) {
            return;
        }
        delist(current.edit);
        if (current.bar.parentNode && current.bar.tagName === 'TR') {
            current.bar.parentNode.removeChild(current.bar);
        }
        current.edit.replaceWith(current.view);
        current = null;
    }

    // What the edited inputs would post as a form, and nothing else.
    function collect(root, data) {
        root.querySelectorAll('input, select, textarea').forEach(function (field) {
            var type = (field.type || '').toLowerCase();
            if (!field.name || field.disabled
                || ['button', 'submit', 'reset', 'file'].indexOf(type) !== -1
            ) {
                return;
            }
            if ((type === 'checkbox' || type === 'radio') && !field.checked) {
                return;
            }
            if (field.tagName === 'SELECT' && field.multiple) {
                Array.prototype.forEach.call(field.selectedOptions, function (option) {
                    data.append(field.name, option.value);
                });
                return;
            }
            data.append(field.name, field.value);
        });
    }

    function errorsOf(answer) {
        var out = [];
        (function walk(node) {
            if (node == null) {
                return;
            }
            if (typeof node === 'string') {
                out.push(node);
            } else if (typeof node === 'object') {
                Object.keys(node).forEach(function (key) {
                    walk(node[key]);
                });
            }
        })(answer && answer.errors);
        return out.length ? out : [L.saveFailed];
    }

    // The inputs under root with the page's CSRF token; `extra`, when
    // given, is a second part of the page sent with the first.
    function formData(root, extra) {
        var data = new FormData();
        var token = document.getElementById('ap-token');
        if (token) {
            token.querySelectorAll('input[type="hidden"]').forEach(function (field) {
                if (field.name) {
                    data.append(field.name, field.value);
                }
            });
        }
        collect(root, data);
        if (extra) {
            collect(extra, data);
        }
        return data;
    }

    // The inputs under root, posted to `edit`.
    function post(root, extra) {
        var data = formData(root, extra);
        return fetch(config.editUrl, {
            method: 'POST',
            body: data,
            credentials: 'same-origin',
            headers: { 'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
        }).then(function (response) {
            return response.json();
        });
    }

    function announce(answer) {
        toast(answer.parameters_changed
            ? fmt(L.saved, answer.profile ? answer.profile.revision : '')
            : L.unchanged, answer.parameters_changed ? 'success' : 'info');
    }

    // Its change kept in the draft: the inputs stay as typed and the bar goes.
    function saveUnit() {
        if (!current || busy) {
            return;
        }
        if (draftRoots().indexOf(current.edit) === -1) {
            closeUnit();
            return;
        }
        if (current.bar.parentNode) {
            current.bar.parentNode.removeChild(current.bar);
        }
        if (current.msg && current.msg.parentNode) {
            current.msg.parentNode.removeChild(current.msg);
        }
        current = null;
    }

    /* ------------------------------------------------------- live lists */

    /*
     * A list drawn with its inputs on the read page. Edit shows what
     * changes it: a remove button per entry and the frame that adds
     * one. Any change is said by a bar under the list, and its Save or
     * Discard is the way out; the list's own search only narrows it.
     */
    function watchLive(only) {
        (only ? [only] : board.querySelectorAll('.wb-block[data-ap-live]')).forEach(function (block) {
            var watch = new MutationObserver(function () {
                var box = block.querySelector('[data-ap-live-filter]');
                narrow(block, box ? box.value : '');
                sortable(block);
                // A row added, removed or moved changes the document like a field does.
                if (block.classList.contains('is-editing')) {
                    enlist(block);
                }
            });
            block.querySelectorAll('table.wb-tbl tbody, [data-ap-order-list]').forEach(function (body) {
                watch.observe(body, { childList: true });
            });
        });
    }

    // Edit opens the list; its changes wait in the draft, and its Discard puts the saved list back.
    function liveEdit(block) {
        block.classList.add('is-editing');
        var toggle = block.querySelector('[data-ap-live-edit]');
        if (toggle) {
            toggle.hidden = true;
        }
        liveBar(block).hidden = false;
        sortable(block);
        var pick = block.querySelector('.ap-map-add input[type="search"], .ap-map-add select');
        if (pick) {
            pick.focus();
        }
    }

    function liveBar(block) {
        var bar = block.querySelector('.ap-live-bar');
        if (!bar) {
            bar = document.createElement('div');
            bar.className = 'ap-unit-bar ap-live-bar';
            bar.hidden = true;
            bar.innerHTML = '<div class="ap-unit-bar-in">'
                + '<span class="ap-unit-msg" role="alert"></span>'
                + '<button type="button" class="btn btn-sm btn-outline-secondary" data-ap-live-discard>'
                + esc(L.discard) + '</button>'
                + '</div>';
            (block.querySelector('.ap-live-tools') || block).appendChild(bar);
        }
        return bar;
    }

    // The list alone, as saved: drawn again from the board and swapped in.
    function discardLive(block) {
        var at = locate(block);
        delist(block);
        fetchBoard().then(function (doc) {
            var saved = doc.querySelector(at.sel);
            if (!saved || !block.isConnected) {
                return;
            }
            var fresh = document.importNode(saved, true);
            block.replaceWith(fresh);
            if (typeof window.analystProfileInitEditors === 'function') {
                window.analystProfileInitEditors(fresh);
            }
            watchLive(fresh);
        }).catch(function () {
            toast(L.refreshFailed, 'warning');
        });
    }

    // Whether a field no longer holds what the page was drawn with.
    function moved(field) {
        var was = field.getAttribute('data-ap-was');
        if (was === null) {
            return false;
        }
        if (field.type === 'checkbox') {
            return String(field.checked) !== was;
        }
        if (field.type === 'radio') {
            return field.checked && field.value !== was;
        }
        return String(field.value) !== was;
    }

    // Hide the entries the search does not match, and a group left empty; recount the groups.
    function narrow(block, query) {
        var body = block.querySelector('table.wb-tbl:not([data-ap-new-table]) tbody');
        if (!body) {
            return;
        }
        query = query.trim().toLowerCase();
        var heading = null;
        var shown = 0;
        var members = 0;
        var matched = 0;
        var total = 0;
        var close = function () {
            if (heading) {
                heading.hidden = shown === 0;
                var n = heading.querySelector('.ap-map-grp-n');
                if (n) {
                    n.textContent = members;
                }
            }
        };
        Array.prototype.forEach.call(body.rows, function (row) {
            if (row.classList.contains('ap-map-grp')) {
                close();
                heading = row;
                shown = 0;
                members = 0;
                return;
            }
            members += 1;
            var hay = ((row.getAttribute('data-ap-key') || '') + ' ' + text(row)).toLowerCase();
            row.hidden = query !== '' && hay.indexOf(query) === -1;
            shown += row.hidden ? 0 : 1;
            matched += row.hidden ? 0 : 1;
            total += 1;
        });
        close();
        // While a search narrows the list, it says how much is left.
        var count = block.querySelector('[data-ap-find-count]');
        if (count) {
            count.hidden = query === '';
            count.textContent = matched === 0 && count.getAttribute('data-none')
                ? count.getAttribute('data-none')
                : count.getAttribute('data-of')
                    .replace('%1$s', matched).replace('%2$s', total);
        }
    }

    function onInput(event) {
        var box = event.target;
        if (!box.matches || box.matches('[data-ap-pick-topic]')) {
            return;
        }
        if (box.matches('[data-ap-live-filter]')) {
            narrow(box.closest('.wb-block'), box.value);
            return;
        }
        if (box.matches('[data-ap-reuse-range], [data-ap-reuse-hours]')) {
            var scope = box.closest('[data-ap-reuse]');
            // Moving the slider leaves Custom: it is the slider's value again.
            if (box.matches('[data-ap-reuse-range]')) {
                scope.classList.remove('is-custom');
            }
            paintReuse(scope);
            saveReuse(scope);
            return;
        }
        track(box);
    }

    function onChange(event) {
        var field = event.target;
        if (!field.matches || field.matches('[data-ap-live-filter], [data-ap-pick-topic]')) {
            return;
        }
        if (field.matches('.wb-block[data-ap-live] .wb-field .wb-switch input[type="checkbox"]')) {
            var block = field.closest('.wb-block');
            if (block.classList.contains('is-editing')) {
                paintSwitch(field.closest('.wb-field'), field.checked);
                enlist(block);
                return;
            }
            saveSwitch(field);
            return;
        }
        if (field.matches('.ap-map[data-ap-group-by-value] tr[data-ap-key] select')) {
            regroup(field);
        }
        // A choice is made as it is picked.
        if (field.matches('[data-ap-set].is-open .ap-set-in select[data-ap-field]')) {
            keepSet(field.closest('[data-ap-set]'));
            return;
        }
        if (field.matches('[data-ap-reuse-range], [data-ap-reuse-hours]')) {
            saveReuse(field.closest('[data-ap-reuse]'));
            return;
        }
        track(field);
    }

    // A field changed: its setting, its edited list or its open row joins the draft.
    function track(field) {
        var set = field.closest('[data-ap-set]');
        if (set && field.closest('.ap-set-in')) {
            trackSet(set);
            return;
        }
        var block = field.closest('.wb-block[data-ap-live].is-editing');
        if (block) {
            enlist(block);
            return;
        }
        if (current && current.edit.contains(field)) {
            enlist(current.edit);
        }
    }

    /* ------------------------------------------- settings changed in place */

    // A setting opens where it is read (inline_value.ctp), one at a time; the others keep their change.
    function openSet(set) {
        board.querySelectorAll('[data-ap-set].is-open').forEach(function (other) {
            if (other !== set) {
                keepSet(other);
            }
        });
        set.classList.add('is-open');
        set.querySelector('.ap-set-in').hidden = false;
        var box = set.querySelector('.ap-set-in [data-ap-field]');
        if (box) {
            box.focus();
            if (box.tagName === 'INPUT') {
                box.select();
            }
        }
    }

    function shut(set) {
        set.classList.remove('is-open');
        set.querySelector('.ap-set-in').hidden = true;
        var value = set.querySelector('[data-ap-set-edit]');
        if (value) {
            value.focus();
        }
    }

    // Cancelled: the saved value again, and out of the draft.
    function closeSet(set) {
        set.querySelectorAll('.ap-set-in [data-ap-field]').forEach(function (field) {
            var was = field.getAttribute('data-ap-was');
            if (was !== null) {
                field.value = was;
            }
        });
        trackSet(set);
        shut(set);
    }

    // Closed with its change kept in the draft, the value shown as changed.
    function keepSet(set) {
        var box = set.querySelector('.ap-set-in [data-ap-field]');
        if (box && !box.checkValidity()) {
            box.reportValidity();
            return;
        }
        trackSet(set);
        shut(set);
    }

    // In the draft while its box differs from the saved value; a rule's goes with its switch.
    function trackSet(set) {
        var box = set.querySelector('.ap-set-in [data-ap-field]');
        var button = set.querySelector('[data-ap-set-edit]');
        if (button && !button.hasAttribute('data-ap-shown')) {
            button.setAttribute('data-ap-shown', button.innerHTML);
        }
        if (!box || !moved(box)) {
            if (button) {
                button.innerHTML = button.getAttribute('data-ap-shown');
            }
            delist(set);
            return;
        }
        if (button) {
            var shown = box.tagName === 'SELECT' && box.selectedOptions.length
                ? box.selectedOptions[0].textContent.trim()
                : box.value;
            // Points read signed on the page, so a kept one does too.
            var was = document.createElement('span');
            was.innerHTML = button.getAttribute('data-ap-shown');
            var number = Number(shown);
            if (/^[+−-]/.test(was.textContent.trim()) && shown !== '' && !isNaN(number)) {
                shown = number > 0 ? '+' + number : (number < 0 ? '−' + Math.abs(number) : '0');
            }
            var unit = button.querySelector('.ap-set-u');
            button.innerHTML = esc(shown) + (unit ? ' ' + unit.outerHTML : '')
                + ' <i class="fas fa-pen" aria-hidden="true"></i>';
        }
        var rule = set.closest('.ap-rule');
        enlist(set, rule ? rule.querySelector('.ap-rule-sw .wb-field') : null);
    }

    /* ------------------------------------------------- module exceptions */

    // One module's own window (tuning_by_kind.ctp); the whole map is posted each time.
    function exceptionForm(scope, open) {
        var add = scope.querySelector('[data-ap-exc-add]');
        scope.querySelector('[data-ap-exc-form]').hidden = !open;
        add.hidden = open;
        (open ? scope.querySelector('[data-ap-exc-module]') : add).focus();
    }

    // The map's inputs join the draft with the rule's switch, as its Save posted them.
    function draftExceptions(scope) {
        var rule = scope.closest('.ap-rule');
        enlist(scope.querySelector('[data-ap-exc-inputs]'),
            rule ? rule.querySelector('.ap-rule-sw .wb-field') : null);
        var quiet = scope.querySelector('.ap-kinds-quiet');
        if (quiet) {
            quiet.hidden = scope.querySelectorAll('.ap-kinds-chip').length > 0;
        }
    }

    function exceptionChip(scope, name, hours) {
        var chip = document.createElement('span');
        chip.className = 'ap-kinds-chip is-pending';
        chip.setAttribute('data-ap-exc-chip', name);
        var said = hours === '0'
            ? scope.getAttribute('data-ap-exc-never')
            : fmt(scope.getAttribute('data-ap-exc-after'), hours);
        chip.innerHTML = '<b class="wb-id">' + esc(name) + '</b><span>' + esc(said) + '</span>'
            + '<button type="button" class="ap-kinds-chip-x" data-ap-exc-remove="' + esc(name) + '"'
            + ' title="' + esc(L.remove) + '" aria-label="' + esc(L.remove) + '">'
            + '<i class="fas fa-xmark" aria-hidden="true"></i></button>';
        return chip;
    }

    function addException(scope) {
        var module = scope.querySelector('[data-ap-exc-module]');
        var hours = scope.querySelector('[data-ap-exc-hours]');
        if (!module.checkValidity()) {
            module.reportValidity();
            return;
        }
        if (!hours.checkValidity()) {
            hours.reportValidity();
            return;
        }
        var name = module.value.trim();
        var inputs = scope.querySelector('[data-ap-exc-inputs]');
        var existing = inputs.querySelector('[data-ap-exc-entry="' + CSS.escape(name) + '"]');
        var input = existing || document.createElement('input');
        input.type = 'hidden';
        input.name = scope.getAttribute('data-ap-exc-name') + '[' + name + ']';
        input.value = hours.value;
        input.setAttribute('data-ap-exc-entry', name);
        if (!existing) {
            inputs.appendChild(input);
        }
        var chip = exceptionChip(scope, name, hours.value);
        var old = chipOf(scope, name);
        if (old) {
            old.replaceWith(chip);
        } else {
            scope.insertBefore(chip, scope.querySelector('[data-ap-exc-add]'));
        }
        module.value = '';
        hours.value = '';
        exceptionForm(scope, false);
        draftExceptions(scope);
    }

    function chipOf(scope, name) {
        var found = null;
        scope.querySelectorAll('.ap-kinds-chip').forEach(function (chip) {
            var x = chip.querySelector('[data-ap-exc-remove]');
            if (x && x.getAttribute('data-ap-exc-remove') === name) {
                found = chip;
            }
        });
        return found;
    }

    function removeException(scope, name) {
        var input = scope.querySelector('[data-ap-exc-inputs] [data-ap-exc-entry="' + CSS.escape(name) + '"]');
        if (!input) {
            return;
        }
        input.remove();
        var chip = chipOf(scope, name);
        if (chip) {
            chip.remove();
        }
        draftExceptions(scope);
    }

    /* ------------------------------------------------------ reuse window */

    function duration(scope, hours) {
        var text = fmt(scope.getAttribute(hours === 1 ? 'data-hour' : 'data-hours'), hours);
        if (hours > 24) {
            var days = Math.round(hours / 24 * 10) / 10;
            text += ' · ' + fmt(scope.getAttribute(days <= 1 ? 'data-day' : 'data-days'), days);
        }
        return text;
    }

    // The slider, the box behind it and the step that says the window, kept in step.
    function paintReuse(scope) {
        var range = scope.querySelector('[data-ap-reuse-range]');
        var box = scope.querySelector('[data-ap-reuse-hours]');
        var custom = scope.classList.contains('is-custom');
        if (!range || !box) {
            return;
        }
        if (!custom) {
            box.value = range.value;
        }
        range.style.setProperty('--ratio', (range.value - 1) / 23);
        var hours = parseInt(box.value, 10);
        var text = hours >= 1 ? duration(scope, hours) : '—';
        scope.querySelector('[data-ap-reuse-value]').textContent = text;
        scope.querySelector('[data-ap-reuse-kept]').textContent = fmt(scope.getAttribute('data-kept'), text);
        scope.querySelector('[data-ap-reuse-custom]').hidden = !custom;
        scope.querySelector('[data-ap-reuse-toggle]').setAttribute('aria-pressed', custom ? 'true' : 'false');
    }

    function toggleReuse(scope) {
        scope.classList.toggle('is-custom');
        paintReuse(scope);
        var box = scope.querySelector('[data-ap-reuse-hours]');
        if (scope.classList.contains('is-custom')) {
            box.focus();
            box.select();
        } else {
            saveReuse(scope);
        }
    }

    // In the draft while it differs from where it started.
    function saveReuse(scope) {
        var box = scope.querySelector('[data-ap-reuse-hours]');
        var unit = box.closest('.wb-field');
        if (box.value === box.getAttribute('data-ap-reuse-from') || !box.checkValidity()) {
            delist(unit);
            return;
        }
        enlist(unit);
    }

    // A tile whose value heads its group goes under its new heading once that value changes.
    function regroup(select) {
        var row = select.closest('tr[data-ap-key]');
        var body = row.parentNode;
        if (!body || body.closest('[data-ap-new-table]')) {
            return;
        }
        var heading = body.querySelector('tr.ap-map-grp[data-ap-grp-value="'
            + CSS.escape(select.value) + '"]');
        if (!heading) {
            return;
        }
        var next = heading.nextElementSibling;
        while (next && !next.classList.contains('ap-map-grp')) {
            next = next.nextElementSibling;
        }
        body.insertBefore(row, next);
        row.classList.add('is-moved');
    }

    /* ---------------------------------------------------------- sorting */

    var dragged = null;

    // An ordered list's tiles, picked ones included, are dragged into place while it is edited.
    function sortable(block) {
        if (!block.classList.contains('is-editing')) {
            return;
        }
        block.querySelectorAll('.ap-map.is-sortable table.wb-tbl:not([data-ap-new-table])'
            + ' tr[data-ap-key], .ap-order.is-sortable [data-ap-order-row]').forEach(function (row) {
            row.draggable = true;
            row.tabIndex = 0;
        });
    }

    // The keyboard's way of dragging: an arrow moves the focused tile one place.
    function nudge(row, key) {
        var back = key === 'ArrowLeft' || key === 'ArrowUp';
        var next = back ? row.previousElementSibling : row.nextElementSibling;
        if (!next || !next.hasAttribute('data-ap-key')) {
            return;
        }
        row.parentNode.insertBefore(row, back ? next : next.nextSibling);
        row.focus();
    }

    function onDragstart(event) {
        var row = event.target.closest ? event.target.closest('[draggable="true"][data-ap-key]') : null;
        if (!row || !row.closest('.wb-block.is-editing .is-sortable')) {
            return;
        }
        dragged = row;
        row.classList.add('is-dragging');
        event.dataTransfer.effectAllowed = 'move';
        event.dataTransfer.setData('text/plain', row.getAttribute('data-ap-key'));
    }

    // Before the tile under the pointer when on its first half, after it otherwise.
    function onDragover(event) {
        if (!dragged) {
            return;
        }
        var body = dragged.parentNode;
        var over = event.target.closest ? event.target.closest('[data-ap-key]') : null;
        if (!over || over.parentNode !== body) {
            if (event.target.closest && event.target.closest('tbody, ol') === body) {
                event.preventDefault();
            }
            return;
        }
        event.preventDefault();
        event.dataTransfer.dropEffect = 'move';
        if (over === dragged) {
            return;
        }
        var box = over.getBoundingClientRect();
        var first = event.clientX < box.left + box.width / 2;
        body.insertBefore(dragged, first ? over : over.nextSibling);
    }

    function onDrop(event) {
        if (dragged) {
            event.preventDefault();
        }
    }

    function onDragend() {
        if (dragged) {
            dragged.classList.remove('is-dragging');
            dragged = null;
        }
    }

    /* ---------------------------------------------------------- switches */

    function paintSwitch(unit, on) {
        var state = unit.querySelector('.wb-switch-t');
        if (state) {
            state.textContent = state.getAttribute(on ? 'data-on' : 'data-off');
        }
        // What the switch governs reads its new state before the save returns.
        var scope = unit.closest('[data-ap-switch-scope]');
        if (scope) {
            scope.classList.toggle('is-off', !on);
        }
    }

    // A switch on the read page joins the draft as it is flipped; flipped back, it leaves it.
    function saveSwitch(input) {
        var unit = input.closest('.wb-field');
        paintSwitch(unit, input.checked);
        if (moved(input)) {
            enlist(unit);
        } else {
            delist(unit);
        }
    }

    // The board from the saved profile: badges, readings and the row itself.
    function boardText() {
        var url = new URL(config.viewUrl, window.location.href);
        url.searchParams.set('fragment', 'board');
        url.searchParams.set('section', pane);
        if (query('value')) {
            url.searchParams.set('value', query('value'));
        }
        return fetch(url.toString(), { headers: XHR, credentials: 'same-origin' })
            .then(function (response) {
                if (!response.ok) {
                    throw new Error('HTTP ' + response.status);
                }
                return response.text();
            });
    }

    function fetchBoard() {
        return boardText().then(function (html) {
            return new DOMParser().parseFromString(html, 'text/html');
        });
    }

    function redraw(at) {
        return boardText()
            .then(function (html) {
                var y = window.scrollY;
                dropPreview();
                dropDraft();
                board.innerHTML = html;
                editCache = {};
                index = null;
                // A live list's pickers are drawn as selects until the editor upgrades them.
                if (typeof window.analystProfileInitEditors === 'function') {
                    window.analystProfileInitEditors(board);
                }
                decorate();
                watchLive();
                jsonBoxes();
                show(pane);
                window.scrollTo(0, y);
                var node = at ? board.querySelector(at.sel) : null;
                if (node) {
                    flash(node);
                }
            })
            .catch(function () {
                toast(L.refreshFailed, 'warning');
            });
    }

    function flash(node) {
        var cls = node.tagName === 'TR' ? 'ss-row-flash' : 'ap-flash';
        node.classList.remove(cls);
        void node.offsetWidth;
        node.classList.add(cls);
        window.setTimeout(function () {
            node.classList.remove(cls);
        }, 6000);
    }

    /* ------------------------------------------------------------ draft */

    /*
     * Every change waits in one draft until Save writes them together:
     * the roots whose inputs carry a change, each with the part its own
     * Save used to post beside it (a rule's switch). The preview scores
     * the whole draft against the saved profile; the bar at the bottom
     * says how many changes wait and what they move.
     */
    var draft = { roots: [], extras: new Map() };

    function enlist(root, extra) {
        if (!root) {
            return;
        }
        if (draft.roots.indexOf(root) === -1) {
            draft.roots.push(root);
        }
        if (extra) {
            draft.extras.set(root, extra);
        }
        root.classList.add('is-pending');
        draftChanged();
    }

    function delist(root) {
        if (!root || draft.roots.indexOf(root) === -1) {
            return;
        }
        draft.roots = draft.roots.filter(function (other) {
            return other !== root;
        });
        draft.extras.delete(root);
        root.classList.remove('is-pending');
        draftChanged();
    }

    // The roots still on the page, an enclosing one standing for what it holds.
    function draftRoots() {
        var on = draft.roots.filter(function (root) {
            return root.isConnected;
        });
        return on.filter(function (root) {
            return !on.some(function (other) {
                return other !== root && other.contains(root);
            });
        });
    }

    function draftData() {
        var roots = draftRoots();
        var data = formData(document.createElement('div'));
        roots.forEach(function (root) {
            collect(root, data);
            var extra = draft.extras.get(root);
            if (extra && extra.isConnected && !roots.some(function (other) {
                return other.contains(extra);
            })) {
                collect(extra, data);
            }
        });
        return data;
    }

    // The draft as the comparison posts it, or null when nothing waits.
    window.analystProfilePendingEdit = function () {
        return board && draftRoots().length ? draftData() : null;
    };

    function draftChanged() {
        var count = draftRoots().length;
        board.classList.toggle('has-draft', count > 0);
        paintBar(count);
        if (count === 0) {
            clearPreview();
            return;
        }
        previewSoon();
    }

    // The board is about to be drawn from the saved profile: the draft is gone with it.
    function dropDraft() {
        draft.roots = [];
        draft.extras = new Map();
        board.classList.remove('has-draft');
        paintBar(0);
    }

    function saveAll() {
        var roots = draftRoots();
        if (!roots.length || busy) {
            return;
        }
        // A row added without its value, a tier say, is asked for rather than posted empty.
        var missing = null;
        roots.some(function (root) {
            missing = root.querySelector('select:invalid, input:invalid');
            return missing !== null;
        });
        if (missing) {
            missing.focus();
            missing.reportValidity();
            return;
        }
        var bar = draftBar();
        busy = true;
        bar.classList.add('is-saving');
        var release = function (lines) {
            busy = false;
            bar.classList.remove('is-saving');
            bar.querySelector('.ap-draft-msg').textContent = lines.join(' ');
        };
        fetch(config.editUrl, {
            method: 'POST',
            body: draftData(),
            credentials: 'same-origin',
            headers: { 'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
        }).then(function (response) {
            return response.json();
        }).then(function (answer) {
            if (!answer || !answer.saved) {
                release(errorsOf(answer));
                return;
            }
            busy = false;
            bar.classList.remove('is-saving');
            announce(answer);
            // Each setting the draft held says it was saved, where it is read.
            var sets = roots.filter(function (root) {
                return root.matches('[data-ap-set]');
            }).map(function (root) {
                return root.getAttribute('data-ap-set');
            });
            redraw(null).then(function () {
                sets.forEach(function (address) {
                    var node = board.querySelector('[data-ap-set="' + CSS.escape(address) + '"]');
                    if (node) {
                        node.classList.add('is-saved');
                        window.setTimeout(function () {
                            node.classList.remove('is-saved');
                        }, 4000);
                    }
                });
            });
        }).catch(function () {
            release([L.saveFailed]);
        });
    }

    function discardAll() {
        if (busy) {
            return;
        }
        redraw(null);
    }

    function draftBar() {
        var bar = document.getElementById('ap-draft');
        if (!bar) {
            bar = document.createElement('div');
            bar.id = 'ap-draft';
            bar.className = 'ap-draft';
            bar.hidden = true;
            bar.setAttribute('role', 'region');
            bar.setAttribute('aria-label', L.unsaved);
            bar.innerHTML = '<div class="ap-draft-in">'
                + '<span class="ap-draft-n"></span>'
                + '<span class="ap-draft-note" aria-live="polite"></span>'
                + '<span class="ap-draft-msg" role="alert"></span>'
                + '<span class="ap-draft-acts">'
                + '<button type="button" class="btn btn-sm btn-outline-secondary" data-ap-draft-discard>'
                + esc(L.discardAll) + '</button>'
                + '<button type="button" class="btn btn-sm btn-success" data-ap-draft-save>'
                + '<i class="fas fa-check me-1" aria-hidden="true"></i>' + esc(L.save) + '</button>'
                + '</span></div>';
            bar.addEventListener('click', function (event) {
                if (event.target.closest('[data-ap-draft-save]')) {
                    saveAll();
                } else if (event.target.closest('[data-ap-draft-discard]')) {
                    discardAll();
                }
            });
            document.body.appendChild(bar);
        }
        return bar;
    }

    function paintBar(count) {
        var bar = draftBar();
        bar.hidden = count === 0;
        document.body.classList.toggle('ap-has-draft', count > 0);
        bar.querySelector('.ap-draft-n').textContent = fmt(count === 1 ? L.pendingOne : L.pendingMany, count);
        bar.querySelector('.ap-draft-msg').textContent = '';
        if (count === 0) {
            bar.querySelector('.ap-draft-note').textContent = '';
        }
    }

    window.addEventListener('beforeunload', function (event) {
        if (board && draftRoots().length && !busy) {
            event.preventDefault();
            event.returnValue = '';
        }
    });

    /* ---------------------------------------------------------- preview */

    // The draft, previewed: its parts (preview.ctp) laid over the page's own until it is saved or dropped.
    var pv = { timer: null, ctrl: null, gen: 0, sent: null, swaps: [], cells: [], styles: [] };

    function previewSoon() {
        window.clearTimeout(pv.timer);
        pv.timer = window.setTimeout(runPreview, 250);
    }

    function runPreview() {
        if (!draftRoots().length) {
            clearPreview();
            return;
        }
        var body = draftData();
        // Leaving a box fires `change` for what `input` already previewed.
        var sent = new URLSearchParams(body).toString();
        if (sent === pv.sent && board.classList.contains('is-pv-open')) {
            return;
        }
        pv.sent = sent;
        var gen = ++pv.gen;
        if (pv.ctrl) {
            pv.ctrl.abort();
        }
        pv.ctrl = new AbortController();
        var url = new URL(config.simulateUrl, window.location.href);
        url.searchParams.set('preview', '1');
        url.searchParams.set('against', 'saved');
        if (query('value')) {
            url.searchParams.set('value', query('value'));
        }
        board.classList.add('is-pv-busy');
        fetch(url.toString(), {
            method: 'POST',
            body: body,
            credentials: 'same-origin',
            headers: XHR,
            signal: pv.ctrl.signal,
        }).then(function (response) {
            if (!response.ok) {
                throw new Error('HTTP ' + response.status);
            }
            return response.text();
        }).then(function (html) {
            if (gen === pv.gen) {
                applyPreview(html);
            }
        }).catch(function () {
            // A preview that does not arrive leaves the saved readings standing.
        }).then(function () {
            if (gen === pv.gen) {
                board.classList.remove('is-pv-busy');
            }
        });
    }

    function swap(node, replacement) {
        node.replaceWith(replacement);
        pv.swaps.push([replacement, node]);
    }

    function fill(cell, html) {
        pv.cells.push([cell, cell.innerHTML]);
        cell.innerHTML = html;
    }

    // Puts every part the preview replaced back as the page drew it.
    function restore() {
        pv.swaps.reverse().forEach(function (pair) {
            if (pair[0].isConnected) {
                pair[0].replaceWith(pair[1]);
            }
        });
        pv.cells.reverse().forEach(function (pair) {
            pair[0].innerHTML = pair[1];
        });
        pv.styles.reverse().forEach(function (pair) {
            if (pair[1] === null) {
                pair[0].removeAttribute('style');
            } else {
                pair[0].setAttribute('style', pair[1]);
            }
        });
        pv.swaps = [];
        pv.cells = [];
        pv.styles = [];
    }

    function applyPreview(html) {
        var doc = new DOMParser().parseFromString(html, 'text/html');
        var root = doc.querySelector('[data-ap-preview]');
        if (!root) {
            return;
        }
        var part = function (name) {
            return root.querySelector('template[data-ap-pv="' + name + '"]');
        };
        restore();
        note(part('note'));
        if (root.hasAttribute('data-ap-pv-empty')) {
            return;
        }
        board.classList.add('is-pv-open');

        var read = part('read');
        var shown = board.querySelector('[data-ap-vbar-read]');
        if (read && shown) {
            swap(shown, document.importNode(read.content, true).firstElementChild);
        }

        var direction = root.getAttribute('data-ap-pv-direction');
        board.querySelectorAll('.wb-sec[data-sec="signals"] table.wb-tbl, .ap-rules.is-scored')
            .forEach(function (table) {
                pv.styles.push([table, table.getAttribute('style')]);
                if (direction) {
                    table.setAttribute('style', direction);
                } else {
                    table.removeAttribute('style');
                }
            });
        var none = part('none') ? part('none').innerHTML : '';
        board.querySelectorAll('[data-ap-contrib]').forEach(function (cell) {
            var id = cell.getAttribute('data-ap-contrib');
            var cellPart = root.querySelector('template[data-ap-pv="contrib"][data-ap-id="'
                + CSS.escape(id) + '"]');
            fill(cell, cellPart ? cellPart.innerHTML : none);
        });

        var strip = part('strip');
        if (strip) {
            var drawn = strip.content.firstElementChild;
            board.querySelectorAll('.wb-strip').forEach(function (bar) {
                var scale = bar.nextElementSibling;
                swap(bar, drawn.querySelector('.wb-strip').cloneNode(true));
                if (scale && scale.classList.contains('wb-scale')) {
                    swap(scale, drawn.querySelector('.wb-scale').cloneNode(true));
                }
            });
        }

        var curve = part('curve');
        if (curve) {
            board.querySelectorAll('.ttl-grid .ttl-curve').forEach(function (figure) {
                swap(figure, document.importNode(curve.content, true).firstElementChild);
            });
        }
    }

    // What the draft moves on the value tried, in the bar.
    function note(said) {
        var slot = draftBar().querySelector('.ap-draft-note');
        slot.textContent = '';
        if (!said || !said.content.textContent.trim()) {
            return;
        }
        slot.innerHTML = '<i class="fas fa-flask" aria-hidden="true"></i>';
        var words = document.createElement('span');
        words.appendChild(document.importNode(said.content, true));
        slot.appendChild(words);
    }

    // Nothing waits: the page reads the saved profile again.
    function clearPreview() {
        window.clearTimeout(pv.timer);
        pv.gen++;
        pv.sent = null;
        if (pv.ctrl) {
            pv.ctrl.abort();
            pv.ctrl = null;
        }
        restore();
        if (board) {
            board.classList.remove('is-pv-open', 'is-pv-busy');
        }
        note(null);
    }

    // The board is about to be redrawn from the saved profile: nothing to put back.
    function dropPreview() {
        pv.swaps = [];
        pv.cells = [];
        pv.styles = [];
        clearPreview();
    }

    /* ----------------------------------------------------------- events */

    function onClick(event) {
        var target = event.target;
        var nav = target.closest('[data-ap-nav]');
        if (nav) {
            event.preventDefault();
            closeUnit();
            show(nav.getAttribute('data-ap-nav'));
            return;
        }
        if (target.closest('[data-ap-search-open]')) {
            openSearch();
            return;
        }
        if (target.closest('[data-ap-unit-save]')) {
            saveUnit();
            return;
        }
        if (target.closest('[data-ap-unit-cancel]')) {
            closeUnit();
            return;
        }
        var toggle = target.closest('[data-ap-live-edit]');
        if (toggle) {
            liveEdit(toggle.closest('.wb-block'));
            return;
        }
        var exc = target.closest('[data-ap-exc-add], [data-ap-exc-cancel], [data-ap-exc-save], [data-ap-exc-remove]');
        if (exc) {
            var excScope = exc.closest('[data-ap-kinds-exc]');
            if (exc.hasAttribute('data-ap-exc-add')) {
                exceptionForm(excScope, true);
            } else if (exc.hasAttribute('data-ap-exc-cancel')) {
                exceptionForm(excScope, false);
            } else if (exc.hasAttribute('data-ap-exc-save')) {
                addException(excScope);
            } else {
                removeException(excScope, exc.getAttribute('data-ap-exc-remove'));
            }
            return;
        }
        var setButton = target.closest('[data-ap-set-edit], [data-ap-set-save], [data-ap-set-cancel]');
        if (setButton) {
            var set = setButton.closest('[data-ap-set]');
            if (setButton.hasAttribute('data-ap-set-edit')) {
                openSet(set);
            } else if (setButton.hasAttribute('data-ap-set-save')) {
                keepSet(set);
            } else {
                closeSet(set);
            }
            return;
        }
        var custom = target.closest('[data-ap-reuse-toggle]');
        if (custom) {
            toggleReuse(custom.closest('[data-ap-reuse]'));
            return;
        }
        var press = target.closest('[data-ap-live-save], [data-ap-live-discard]');
        if (press) {
            if (press.hasAttribute('data-ap-live-save')) {
                saveAll();
            } else {
                discardLive(press.closest('.wb-block'));
            }
            return;
        }
        if (target.closest('[data-ap-raw-cancel]')) {
            raw(false);
            return;
        }
        if (target.closest('[data-ap-raw-save]')) {
            saveRaw();
            return;
        }
        var edit = target.closest('[data-ap-blk-edit]');
        if (edit) {
            openUnit(edit.closest('.wb-block'));
            return;
        }
        var unit = target.closest('.ap-unit');
        if (!unit || target.closest('a, button, summary, input, select, textarea')) {
            return;
        }
        openUnit(unit);
    }

    function onKeydown(event) {
        var target = event.target;
        // An open setting takes Enter to keep its change and Escape to leave it as it was.
        if ((event.key === 'Enter' || event.key === 'Escape') && target.closest
            && target.closest('[data-ap-set].is-open .ap-set-in')
        ) {
            event.preventDefault();
            if (event.key === 'Enter') {
                keepSet(target.closest('[data-ap-set]'));
            } else {
                closeSet(target.closest('[data-ap-set]'));
            }
            return;
        }
        var excForm = target.closest && target.closest('[data-ap-exc-form]');
        if (excForm && (event.key === 'Enter' || event.key === 'Escape')) {
            event.preventDefault();
            if (event.key === 'Enter') {
                addException(excForm.closest('[data-ap-kinds-exc]'));
            } else {
                exceptionForm(excForm.closest('[data-ap-kinds-exc]'), false);
            }
            return;
        }
        // Enter in the custom box commits it, as leaving it does.
        if (event.key === 'Enter' && target.matches && target.matches('[data-ap-reuse-hours]')) {
            event.preventDefault();
            target.blur();
            return;
        }
        if (/^Arrow(Left|Right|Up|Down)$/.test(event.key) && target.matches
            && target.matches('.wb-block.is-editing .is-sortable [draggable="true"][data-ap-key]')
        ) {
            event.preventDefault();
            nudge(target, event.key);
            return;
        }
        if (event.key === 'Escape' && target.closest && target.closest('[data-ap-raw].is-editing')) {
            event.preventDefault();
            raw(false);
            return;
        }
        if (current && current.edit.contains(target)) {
            // A list's own pickers take Enter and Escape for themselves.
            if (current.at.block || target.closest('.ap-pick') || target.tagName === 'TEXTAREA') {
                return;
            }
            if (event.key === 'Enter') {
                event.preventDefault();
                saveUnit();
            } else if (event.key === 'Escape') {
                event.preventDefault();
                closeUnit();
            }
            return;
        }
        if (event.key === 'Enter' && target.classList.contains('ap-unit')) {
            event.preventDefault();
            openUnit(target);
        }
    }

    function onGlobalKeydown(event) {
        if ((event.ctrlKey || event.metaKey) && !event.altKey && event.key.toLowerCase() === 'k') {
            event.preventDefault();
            openSearch();
        }
    }

    /* ------------------------------------------------------------ raw */

    // The document box is the modals' JSON field, bound like theirs.
    function jsonBoxes() {
        if (typeof initJsonFields === 'function') {
            initJsonFields(board);
        }
        fitRaw();
    }

    // The document card ends where the section list does, on a wide page.
    function fitRaw() {
        var doc = board.querySelector('[data-ap-raw]');
        var list = board.querySelector('.ss-nav-sticky');
        var layout = board.querySelector('.ss-layout');
        if (!doc || !list || !layout) {
            return;
        }
        var wide = window.matchMedia('(min-width: 992px)').matches;
        if (!wide || doc.offsetParent === null) {
            doc.classList.remove('is-fitted');
            doc.style.height = '';
            return;
        }
        var top = doc.getBoundingClientRect().top - layout.getBoundingClientRect().top;
        doc.classList.add('is-fitted');
        doc.style.height = Math.max(list.offsetHeight - top, 320) + 'px';
    }

    function onDblclick(event) {
        var doc = event.target.closest ? event.target.closest('[data-ap-raw].is-editable') : null;
        if (doc && !doc.classList.contains('is-editing')) {
            // The JSON is the saved profile: a draft would be lost under it.
            if (draftRoots().length) {
                toast(L.draftFirst, 'warning');
                return;
            }
            raw(true);
        }
    }

    // The document read, or open for editing with its Save and Cancel up top.
    function raw(open) {
        var doc = board.querySelector('[data-ap-raw]');
        var box = doc ? doc.querySelector('textarea') : null;
        if (!box) {
            return;
        }
        if (open && !doc.classList.contains('is-editing')) {
            box.setAttribute('data-ap-raw-was', box.value);
        }
        if (!open && box.hasAttribute('data-ap-raw-was')) {
            box.value = box.getAttribute('data-ap-raw-was');
            box.dispatchEvent(new Event('input', { bubbles: true }));
        }
        box.readOnly = !open;
        doc.classList.toggle('is-editing', open);
        var acts = board.querySelector('[data-ap-raw-acts]');
        var hint = board.querySelector('[data-ap-raw-hint]');
        var msg = board.querySelector('[data-ap-raw-msg]');
        if (acts) {
            acts.hidden = !open;
        }
        if (hint) {
            hint.hidden = open;
        }
        if (msg && !open) {
            msg.hidden = true;
        }
        if (open) {
            box.focus();
        }
    }

    function saveRaw() {
        var doc = board.querySelector('[data-ap-raw]');
        var msg = board.querySelector('[data-ap-raw-msg]');
        var buttons = board.querySelectorAll('[data-ap-raw-acts] button');
        if (!doc || busy) {
            return;
        }
        busy = true;
        buttons.forEach(function (button) {
            button.disabled = true;
        });
        var failed = function (lines) {
            busy = false;
            buttons.forEach(function (button) {
                button.disabled = false;
            });
            if (msg) {
                msg.textContent = lines.join(' ');
                msg.hidden = false;
            }
        };
        post(doc).then(function (answer) {
            var parse = answer && answer.data ? answer.data.parse : null;
            if (parse) {
                failed([L.notSaved, parse.error].concat(parse.line ? [fmt(L.atLine, parse.line)] : []));
                return;
            }
            if (!answer || !answer.saved) {
                failed([L.notSaved].concat(errorsOf(answer)));
                return;
            }
            busy = false;
            announce(answer);
            redraw(null);
        }).catch(function () {
            failed([L.saveFailed]);
        });
    }

    /* ----------------------------------------------------------- search */

    function initSearch() {
        searchModal = document.getElementById('ssSearchModal');
        searchInput = document.getElementById('apSearchInput');
        searchResults = document.getElementById('apSearchResults');
        if (!searchModal) {
            return;
        }
        searchModal.addEventListener('shown.bs.modal', function () {
            searchInput.focus();
            searchInput.select();
        });
        searchInput.addEventListener('input', renderSearch);
        searchInput.addEventListener('keydown', function (event) {
            var items = Array.prototype.slice.call(searchResults.querySelectorAll('.ss-search-result'));
            var at = items.indexOf(searchResults.querySelector('.ss-search-result.active'));
            if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
                event.preventDefault();
                if (!items.length) {
                    return;
                }
                at = event.key === 'ArrowDown' ? Math.min(at + 1, items.length - 1) : Math.max(at - 1, 0);
                pick(items, at);
            } else if (event.key === 'Enter' && at >= 0) {
                event.preventDefault();
                items[at].click();
            }
        });
        searchResults.addEventListener('click', function (event) {
            var result = event.target.closest('.ss-search-result');
            if (!result || !index) {
                return;
            }
            var entry = index[Number(result.getAttribute('data-i'))];
            bootstrap.Modal.getOrCreateInstance(searchModal).hide();
            reveal(entry);
        });
    }

    function openSearch() {
        if (!searchModal || !window.bootstrap) {
            return;
        }
        bootstrap.Modal.getOrCreateInstance(searchModal).show();
        renderSearch();
    }

    function buildIndex() {
        var out = [];
        board.querySelectorAll('[data-ap-pane]').forEach(function (node) {
            var id = node.getAttribute('data-ap-pane');
            var where = text(board.querySelector('[data-ap-nav="' + CSS.escape(id) + '"] .ss-nav-label')) || id;
            var add = function (target, name, path, value, about) {
                var entry = { pane: id, where: where, node: target, name: name, path: path,
                    value: value, about: about };
                entry.hay = [name, path, value, about].join(' ').toLowerCase();
                entry.lowerName = (name + ' ' + path).toLowerCase();
                out.push(entry);
            };
            node.querySelectorAll('tr[data-ap-item]').forEach(function (row) {
                var help = row.querySelector('.sig-more[title], .wb-i[title]');
                add(row, text(row.querySelector('.wb-name')) || row.getAttribute('data-ap-item'),
                    row.getAttribute('data-ap-item'),
                    Array.prototype.slice.call(row.cells, 2).map(reading).filter(Boolean).join(' · '),
                    help ? help.getAttribute('title') : '');
            });
            node.querySelectorAll('.ap-rule[data-ap-item]').forEach(function (rule) {
                add(rule, text(rule.querySelector('.wb-name')), rule.getAttribute('data-ap-item'),
                    Array.prototype.map.call(rule.querySelectorAll('.ap-rule-set'), function (set) {
                        return text(set.querySelector('.ap-rule-k')) + ' '
                            + text(set.querySelector('.ap-set-v, .ap-rule-v'));
                    }).join(' · '),
                    text(rule.querySelector('.ap-rule-desc')));
            });
            node.querySelectorAll('.ap-grade[data-ap-unit]').forEach(function (grade) {
                add(grade, text(grade.querySelector('.ap-grade-badge')) + ' · '
                    + text(grade.querySelector('.ap-grade-m')), grade.getAttribute('data-ap-unit'),
                    '×' + (text(grade.querySelector('.ap-set-v')) || text(grade.querySelector('.ap-grade-v b'))), '');
            });
            node.querySelectorAll('.wb-field[data-ap-unit]').forEach(function (field) {
                // A rule's switch is found as the rule.
                if (field.closest('.ap-rule')) {
                    return;
                }
                // A setting changed in place reads as its value, not as every option its box holds.
                add(field, text(field.querySelector('label')), field.getAttribute('data-ap-unit'),
                    text(field.querySelector('.ap-set-v')) || text(field.querySelector('.wb-inline')),
                    text(field.querySelector('.help')));
            });
            node.querySelectorAll('tr[data-ap-key]').forEach(function (row) {
                var block = row.closest('[data-ap-block]');
                add(row, text(row.cells[0].querySelector('.fw-semibold')) || text(row.cells[0]),
                    (block ? block.getAttribute('data-ap-block') + ' · ' : '')
                    + row.getAttribute('data-ap-key'),
                    Array.prototype.slice.call(row.cells, 1).map(cellValue).filter(Boolean).join(' · '),
                    text(row.cells[0].querySelector('.ap-map-desc')));
            });
            node.querySelectorAll('[data-ap-order-row]').forEach(function (row) {
                var block = row.closest('[data-ap-block]');
                add(row, text(row.querySelector('.fw-semibold')) || row.getAttribute('data-ap-key'),
                    (block ? block.getAttribute('data-ap-block') + ' · ' : '') + row.getAttribute('data-ap-key'),
                    text(row.querySelector('[data-ap-order-rank]')), '');
            });
        });
        return out;
    }

    function renderSearch() {
        var q = searchInput.value.trim().toLowerCase();
        if (!q) {
            searchResults.innerHTML = '<p class="text-muted small p-2 mb-0">' + esc(L.searchHint) + '</p>';
            return;
        }
        if (!index) {
            index = buildIndex();
        }
        var terms = q.split(/\s+/);
        var hits = [];
        index.forEach(function (entry, i) {
            for (var t = 0; t < terms.length; t++) {
                if (entry.hay.indexOf(terms[t]) === -1) {
                    return;
                }
            }
            hits.push({ i: i, score: entry.lowerName.indexOf(terms[0]) !== -1 ? 10 : 0 });
        });
        hits.sort(function (a, b) {
            return b.score - a.score || a.i - b.i;
        });
        if (!hits.length) {
            searchResults.innerHTML = '<p class="text-muted small p-2 mb-0">' + esc(L.searchEmpty) + '</p>';
            return;
        }
        var html = '';
        var last = null;
        hits.slice(0, SEARCH_LIMIT).forEach(function (hit) {
            var entry = index[hit.i];
            if (entry.where !== last) {
                html += (last === null ? '' : '</div>') + '<div class="ss-search-group">'
                    + '<div class="ss-eyebrow px-2 pt-2 pb-1">' + esc(entry.where) + '</div>';
                last = entry.where;
            }
            html += '<button type="button" class="ss-search-result" role="option" aria-selected="false"'
                + ' data-i="' + hit.i + '">'
                + '<span class="min-w-0 flex-grow-1"><span class="d-block fw-semibold">' + esc(entry.name) + '</span>'
                + '<span class="ss-setting-name d-block">' + esc(entry.path) + '</span>'
                + (entry.about ? '<span class="d-block text-muted small text-truncate">' + esc(entry.about) + '</span>' : '')
                + '</span>'
                + (entry.value ? '<span class="ap-search-v">' + esc(entry.value) + '</span>' : '')
                + '</button>';
        });
        html += '</div>';
        if (hits.length > SEARCH_LIMIT) {
            html += '<p class="text-muted small p-2 mb-0">' + esc(fmt(L.searchMore, hits.length - SEARCH_LIMIT)) + '</p>';
        }
        searchResults.innerHTML = html;
        pick(Array.prototype.slice.call(searchResults.querySelectorAll('.ss-search-result')), 0);
    }

    function pick(items, at) {
        items.forEach(function (item, i) {
            item.classList.toggle('active', i === at);
            item.setAttribute('aria-selected', i === at ? 'true' : 'false');
        });
        if (items[at]) {
            items[at].scrollIntoView({ block: 'nearest' });
        }
    }

    function reveal(entry) {
        closeUnit();
        show(entry.pane);
        var node = entry.node;
        if (!node.isConnected) {
            return;
        }
        for (var up = node.parentElement; up; up = up.parentElement) {
            if (up.tagName === 'DETAILS') {
                up.open = true;
            }
        }
        node.scrollIntoView({ block: 'center' });
        flash(node);
    }
})();
