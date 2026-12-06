/*
 * The galaxy cluster elements editor (GalaxyElements/edit.ctp). The form and
 * the JSON box are two views of one list of rows, and Save posts the live
 * rows, which replace the cluster's elements. The JSON is the document the
 * cluster view's JSON tab shows (GalaxyElement::getExpandedJSONFromElements).
 */
(function (global) {
    'use strict';

    var DIGITS = /^\d+$/;

    var pairId = function (key, value) {
        return key + '\u0000' + value;
    };

    var dict = function () {
        return Object.create(null);
    };

    var clean = function (text) {
        return String(text === undefined || text === null ? '' : text).trim();
    };

    /*
     * The rows a document stands for: object keys join with '.', list items
     * are values of the key above them, and so are numeric object keys, which
     * is how PHP encodes a key that holds values and dotted keys at once.
     */
    function flattenDocument(doc) {
        if (doc === null || typeof doc !== 'object' || Array.isArray(doc)) {
            throw new TypeError('A JSON object is expected');
        }
        var rows = [];
        var walk = function (node, path) {
            if (node === null || node === undefined) {
                return;
            }
            if (Array.isArray(node)) {
                node.forEach(function (item) { walk(item, path); });
                return;
            }
            if (typeof node === 'object') {
                Object.keys(node).forEach(function (name) {
                    var next = path === '' ? name : (DIGITS.test(name) ? path : path + '.' + name);
                    walk(node[name], next);
                });
                return;
            }
            rows.push({ key: path, value: String(node) });
        };
        walk(doc, '');
        return rows;
    }

    /* The inverse, as Hash::expand() builds it from key => [values]. */
    function expandRows(rows) {
        var byKey = new Map();
        rows.forEach(function (row) {
            if (!byKey.has(row.key)) {
                byKey.set(row.key, []);
            }
            byKey.get(row.key).push(row.value);
        });
        var doc = dict();
        byKey.forEach(function (values, key) {
            var parts = key.split('.');
            var node = doc;
            for (var i = 0; i < parts.length - 1; i++) {
                var part = parts[i];
                if (Array.isArray(node[part])) {
                    node[part] = Object.assign(dict(), node[part]);
                } else if (node[part] === undefined) {
                    node[part] = dict();
                }
                node = node[part];
            }
            var last = parts[parts.length - 1];
            var held = node[last];
            if (held === undefined) {
                node[last] = values.slice();
                return;
            }
            // Dotted keys came first: the values take the next numeric slots
            var next = 0;
            Object.keys(held).forEach(function (name) {
                if (DIGITS.test(name)) {
                    next = Math.max(next, Number(name) + 1);
                }
            });
            values.forEach(function (value) { held[next++] = value; });
        });
        return doc;
    }

    /*
     * Rows for a list of pairs, each tied to the original element it repeats
     * (origin) so the editor can tell new from kept; originals no pair repeats
     * come back removed.
     */
    function reconcile(original, pairs) {
        var pool = new Map();
        original.forEach(function (row, i) {
            var id = pairId(clean(row.key), clean(row.value));
            if (!pool.has(id)) {
                pool.set(id, []);
            }
            pool.get(id).push(i);
        });
        var used = new Set();
        var rows = pairs.map(function (pair) {
            var free = pool.get(pairId(clean(pair.key), clean(pair.value)));
            var origin = free && free.length ? free.shift() : null;
            if (origin !== null) {
                used.add(origin);
            }
            return { key: pair.key, value: pair.value, origin: origin, removed: false };
        });
        original.forEach(function (row, i) {
            if (!used.has(i)) {
                rows.push({ key: row.key, value: row.value, origin: i, removed: true });
            }
        });
        return rows;
    }

    /* What Save sends: the live rows, trimmed, empty values out, pairs once. */
    function payload(rows) {
        var seen = new Set();
        var out = [];
        rows.forEach(function (row) {
            if (row.removed) {
                return;
            }
            var key = clean(row.key);
            var value = clean(row.value);
            if (key === '' || value === '' || seen.has(pairId(key, value))) {
                return;
            }
            seen.add(pairId(key, value));
            out.push({ key: key, value: value });
        });
        return out;
    }

    /* Added, removed and edited rows against the original elements. */
    function changes(original, rows) {
        var count = { added: 0, removed: 0, edited: 0 };
        var before = new Set(original.map(function (row) { return pairId(clean(row.key), clean(row.value)); }));
        var after = new Set(payload(rows).map(function (row) { return pairId(row.key, row.value); }));
        rows.forEach(function (row) {
            var value = clean(row.value);
            if (row.origin === null) {
                if (!row.removed && value !== '') {
                    count.added++;
                }
            } else if (row.removed || value === '') {
                count.removed++;
            } else {
                var was = original[row.origin];
                if (clean(was.key) !== clean(row.key) || clean(was.value) !== value) {
                    count.edited++;
                }
            }
        });
        // The set is what is saved: a change undone by hand is no change
        var same = before.size === after.size;
        if (same) {
            before.forEach(function (id) {
                if (!after.has(id)) {
                    same = false;
                }
            });
        }
        count.dirty = !same;
        if (same) {
            count.added = count.removed = count.edited = 0;
        }
        return count;
    }

    /* ── The editor ─────────────────────────────────────────────── */

    var esc = function (text) {
        return String(text).replace(/[&<>"']/g, function (c) {
            return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
        });
    };

    function mount(root, data) {
        if (!root || root.geeEditor) {
            return root ? root.geeEditor : null;
        }
        var L = data.labels || {};
        var fmt = function (text) {
            var args = Array.prototype.slice.call(arguments, 1);
            var i = 0;
            return String(text || '').replace(/%s/g, function () { return args[i++]; });
        };
        var plural = function (forms, n) {
            return fmt(n === 1 ? forms[0] : forms[1], n.toLocaleString());
        };

        var original = (data.elements || []).map(function (row) {
            return { key: String(row.key), value: String(row.value) };
        });
        var uid = 0;
        var stamp = function (row) {
            row.uid = ++uid;
            return row;
        };
        var rows = original.map(function (row, i) {
            return stamp({ key: row.key, value: row.value, origin: i, removed: false });
        });
        var labels = data.keyLabels || {};
        var valueHints = data.valueSuggestions || {};
        var view = 'form';
        var filter = '';
        var saving = false;
        var nodes = new Map();
        var lastJson = null;

        var $ = function (sel) { return root.querySelector(sel); };
        var groupsEl = $('[data-gee-groups]');
        var emptyEl = $('[data-gee-empty]');
        var noMatchEl = $('[data-gee-nomatch]');
        var summaryEl = $('[data-gee-summary]');
        var filterWrap = $('[data-gee-filter-wrap]');
        var filterEl = $('[data-gee-filter]');
        var addForm = $('[data-gee-add]');
        var keySelect = $('[data-gee-add-key]');
        var valueInput = $('[data-gee-add-value]');
        var valueList = $('[data-gee-values]');
        var addError = $('[data-gee-add-error]');
        var jsonInput = $('[data-gee-json] [data-json-input]');
        var modal = root.closest('.modal');
        var saveBtn = (modal || document).querySelector('[data-gee-save]');
        var changesEl = (modal || document).querySelector('[data-gee-changes]');
        var autosize = !(global.CSS && CSS.supports && CSS.supports('field-sizing', 'content'));

        var rowByUid = function (id) {
            id = Number(id);
            for (var i = 0; i < rows.length; i++) {
                if (rows[i].uid === id) {
                    return rows[i];
                }
            }
            return null;
        };
        var groupKeys = function () {
            var keys = [];
            rows.forEach(function (row) {
                if (keys.indexOf(row.key) === -1) {
                    keys.push(row.key);
                }
            });
            return keys;
        };
        var fit = function (area) {
            if (!autosize || !area) {
                return;
            }
            area.style.height = 'auto';
            area.style.height = area.scrollHeight + 'px';
        };

        /* ── Rendering ── */

        var rowHtml = function (row) {
            var label = labels[row.key] || row.key;
            var tool = row.removed
                ? '<button type="button" class="gee-x" data-gee-restore title="' + esc(L.restore) + '" aria-label="' + esc(L.restore) + '"><i class="fas fa-rotate-left" aria-hidden="true"></i></button>'
                : '<button type="button" class="gee-x" data-gee-remove title="' + esc(L.remove) + '" aria-label="' + esc(L.remove) + '"><i class="fas fa-xmark" aria-hidden="true"></i></button>';
            return '<div class="gee-row" data-uid="' + row.uid + '">'
                + '<span class="gee-mark" aria-hidden="true"></span>'
                + '<textarea class="gee-val" rows="1" spellcheck="false" aria-label="' + esc(fmt(L.valueOf, label)) + '"'
                + (row.removed ? ' readonly tabindex="-1"' : '') + '>' + esc(row.value) + '</textarea>'
                + '<span class="gee-flag" data-gee-flag></span>'
                + tool
                + '</div>';
        };

        var groupHtml = function (key, members) {
            var label = labels[key];
            var allRemoved = members.every(function (row) { return row.removed; });
            var tools = allRemoved
                ? '<button type="button" class="btn btn-sm gee-tool" data-gee-restore-key title="' + esc(L.restoreKey) + '"><i class="fas fa-rotate-left" aria-hidden="true"></i><span>' + esc(L.restoreShort) + '</span></button>'
                : '<button type="button" class="btn btn-sm gee-tool" data-gee-add-to title="' + esc(fmt(L.addValue, key)) + '"><i class="fas fa-plus" aria-hidden="true"></i><span>' + esc(L.valueShort) + '</span></button>'
                + '<button type="button" class="btn btn-sm gee-tool gee-icon" data-gee-rename title="' + esc(L.renameKey) + '" aria-label="' + esc(L.renameKey) + '"><i class="fas fa-pen" aria-hidden="true"></i></button>'
                + '<button type="button" class="btn btn-sm gee-tool gee-icon gee-danger" data-gee-drop title="' + esc(L.dropKey) + '" aria-label="' + esc(L.dropKey) + '"><i class="fas fa-trash-can" aria-hidden="true"></i></button>';
            return '<section class="gee-group' + (allRemoved ? ' is-removed' : '') + '" data-key="' + esc(key) + '">'
                + '<header class="gee-group-h">'
                + '<span class="gee-key" data-gee-key-label><code>' + esc(key) + '</code>'
                + (label ? '<span class="gee-label">' + esc(label) + '</span>' : '') + '</span>'
                + '<span class="gee-n" data-gee-count></span>'
                + '<span class="gee-tools">' + tools + '</span>'
                + '</header>'
                + '<div class="gee-rows">' + members.map(rowHtml).join('') + '</div>'
                + '</section>';
        };

        var matches = function (text) {
            return filter === '' || String(text).toLowerCase().indexOf(filter) !== -1;
        };

        var render = function (focus) {
            var keys = groupKeys();
            var html = [];
            var shown = 0;
            keys.forEach(function (key) {
                var members = rows.filter(function (row) { return row.key === key; });
                if (filter !== '') {
                    var keyHit = matches(key) || matches(labels[key] || '');
                    if (!keyHit) {
                        members = members.filter(function (row) { return matches(row.value); });
                    }
                }
                if (members.length) {
                    shown++;
                    html.push(groupHtml(key, members));
                }
            });
            groupsEl.innerHTML = html.join('');
            nodes = new Map();
            groupsEl.querySelectorAll('.gee-row').forEach(function (el) {
                nodes.set(Number(el.dataset.uid), el);
            });
            emptyEl.hidden = rows.length !== 0;
            noMatchEl.hidden = !(rows.length !== 0 && shown === 0);
            groupsEl.querySelectorAll('.gee-val').forEach(fit);
            refresh();
            if (focus) {
                var el = nodes.get(focus.uid);
                var area = el && el.querySelector('.gee-val');
                if (area) {
                    area.focus();
                    var at = focus.at === undefined ? area.value.length : focus.at;
                    area.setSelectionRange(at, at);
                    if (focus.flash) {
                        flash([focus.uid]);
                    }
                }
            }
        };

        var flash = function (uids) {
            var first = null;
            uids.forEach(function (id) {
                var el = nodes.get(id);
                if (!el) {
                    return;
                }
                first = first || el;
                el.classList.remove('is-flash');
                void el.offsetWidth;
                el.classList.add('is-flash');
            });
            if (first) {
                first.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
            }
        };

        /* Marks, counts, the summary and the footer — everything typing moves. */
        var refresh = function () {
            var seen = new Set();
            rows.forEach(function (row) {
                var el = nodes.get(row.uid);
                var value = clean(row.value);
                var id = pairId(clean(row.key), value);
                var dup = !row.removed && value !== '' && seen.has(id);
                if (!row.removed && value !== '') {
                    seen.add(id);
                }
                if (!el) {
                    return;
                }
                var state = '';
                if (row.removed) {
                    state = 'removed';
                } else if (value === '') {
                    state = row.origin === null ? 'blank' : 'emptied';
                } else if (dup) {
                    state = 'dup';
                } else if (row.origin === null) {
                    state = 'new';
                } else if (clean(original[row.origin].value) !== value || original[row.origin].key !== row.key) {
                    state = 'edited';
                }
                if (el.dataset.state !== state) {
                    el.dataset.state = state;
                    var flag = el.querySelector('[data-gee-flag]');
                    var text = { removed: L.flagRemoved, emptied: L.flagEmptied, dup: L.flagDup, new: L.flagNew, edited: L.flagEdited }[state] || '';
                    flag.textContent = text;
                    flag.title = { dup: L.flagDupTitle, emptied: L.flagEmptiedTitle, removed: L.flagRemovedTitle }[state] || '';
                }
            });
            groupsEl.querySelectorAll('.gee-group').forEach(function (group) {
                var key = group.dataset.key;
                var n = rows.filter(function (row) { return row.key === key && !row.removed && clean(row.value) !== ''; }).length;
                group.querySelector('[data-gee-count]').textContent = n.toLocaleString();
            });

            filterWrap.hidden = rows.length <= 8 && filter === '';
            emptyEl.hidden = rows.length !== 0;
            var c = changes(original, rows);
            showTotals(payload(rows), c);
            return c;
        };

        /* The counts above the editor, the changes in the footer, Save. */
        var showTotals = function (live, c) {
            var keyCount = new Set(live.map(function (row) { return row.key; })).size;
            summaryEl.textContent = plural(L.keys, keyCount) + ' \u00b7 ' + plural(L.values, live.length);
            if (changesEl) {
                var chip = function (kind, text) {
                    return '<span class="gee-c gee-c-' + kind + '">' + esc(text) + '</span>';
                };
                var parts = [];
                if (c.added) { parts.push(chip('add', fmt(L.added, c.added))); }
                if (c.removed) { parts.push(chip('del', fmt(L.removed, c.removed))); }
                if (c.edited) { parts.push(chip('edit', fmt(L.edited, c.edited))); }
                changesEl.innerHTML = !c.dirty
                    ? '<span class="gee-c gee-c-none"><i class="fas fa-circle-check" aria-hidden="true"></i>' + esc(L.noChanges) + '</span>'
                    : parts.join('') || chip('edit', L.reordered);
            }
            if (saveBtn) {
                saveBtn.disabled = saving || !c.dirty;
            }
        };

        /* ── Editing ── */

        var splitLines = function (text) {
            return String(text).split(/\r?\n/).map(clean).filter(function (line) { return line !== ''; });
        };

        /* Adds values under a key; one already live is pointed at, a removed
           original is brought back rather than duplicated. */
        var addValues = function (key, values) {
            var touched = [];
            values.forEach(function (value) {
                var live = rows.find(function (row) { return !row.removed && row.key === key && clean(row.value) === value; });
                if (live) {
                    touched.push(live.uid);
                    return;
                }
                var gone = rows.find(function (row) { return row.removed && row.key === key && clean(row.value) === value; });
                if (gone) {
                    gone.removed = false;
                    touched.push(gone.uid);
                    return;
                }
                var row = stamp({ key: key, value: value, origin: null, removed: false });
                var last = -1;
                rows.forEach(function (r, i) {
                    if (r.key === key) {
                        last = i;
                    }
                });
                if (last === -1) {
                    rows.push(row);
                } else {
                    rows.splice(last + 1, 0, row);
                }
                touched.push(row.uid);
            });
            if (filter !== '' && !matches(key)) {
                filter = '';
                filterEl.value = '';
            }
            render();
            flash(touched);
        };

        var insertBlank = function (key, after) {
            if (filter !== '' && !matches(key)) {
                filter = '';
                filterEl.value = '';
            }
            var row = stamp({ key: key, value: '', origin: null, removed: false });
            var at = after ? rows.indexOf(after) : -1;
            if (at === -1) {
                rows.forEach(function (r, i) {
                    if (r.key === key) {
                        at = i;
                    }
                });
            }
            rows.splice(at + 1, 0, row);
            render({ uid: row.uid });
        };

        var dropBlank = function (row) {
            if (row && row.origin === null && clean(row.value) === '' && rows.indexOf(row) !== -1) {
                rows.splice(rows.indexOf(row), 1);
                return true;
            }
            return false;
        };

        var showAddError = function (text, target) {
            addError.textContent = text || '';
            addError.hidden = !text;
            if (target) {
                target.focus();
            }
        };

        var currentKey = function () {
            return clean(keySelect.tomselect ? keySelect.tomselect.getValue() : keySelect.value);
        };

        var syncValueHints = function () {
            var hints = valueHints[currentKey()] || [];
            valueList.innerHTML = hints.slice(0, 250).map(function (value) {
                return '<option value="' + esc(value) + '"></option>';
            }).join('');
        };

        var submitAdd = function () {
            var key = currentKey();
            var values = splitLines(valueInput.value);
            if (key === '') {
                showAddError(L.keyRequired, keySelect.tomselect ? keySelect.tomselect.control_input : keySelect);
                return;
            }
            if (!values.length) {
                showAddError(L.valueRequired, valueInput);
                return;
            }
            showAddError('');
            addValues(key, values);
            valueInput.value = '';
            valueInput.focus();
        };

        var renameGroup = function (group) {
            var key = group.dataset.key;
            var holder = group.querySelector('[data-gee-key-label]');
            var input = document.createElement('input');
            input.type = 'text';
            input.className = 'gee-rename';
            input.value = key;
            input.maxLength = 255;
            input.setAttribute('aria-label', L.renameKey);
            holder.replaceWith(input);
            input.focus();
            input.select();
            var done = false;
            var finish = function (commit) {
                if (done) {
                    return;
                }
                done = true;
                var next = clean(input.value);
                if (commit && next !== '' && next !== key) {
                    // Into an existing key: the rows join its group, after it
                    var moved = rows.filter(function (row) { return row.key === key; });
                    rows = rows.filter(function (row) { return row.key !== key; });
                    moved.forEach(function (row) { row.key = next; });
                    var last = -1;
                    rows.forEach(function (r, i) {
                        if (r.key === next) {
                            last = i;
                        }
                    });
                    if (last === -1) {
                        rows = rows.concat(moved);
                    } else {
                        Array.prototype.splice.apply(rows, [last + 1, 0].concat(moved));
                    }
                    render();
                    flash(moved.map(function (row) { return row.uid; }));
                    return;
                }
                render();
            };
            input.addEventListener('keydown', function (e) {
                if (e.key === 'Enter') {
                    e.preventDefault();
                    finish(true);
                } else if (e.key === 'Escape') {
                    e.preventDefault();
                    e.stopPropagation();
                    finish(false);
                }
            });
            input.addEventListener('blur', function () { finish(true); });
        };

        groupsEl.addEventListener('click', function (e) {
            var btn = e.target.closest('button');
            if (!btn) {
                return;
            }
            var rowEl = btn.closest('.gee-row');
            var group = btn.closest('.gee-group');
            var row = rowEl ? rowByUid(rowEl.dataset.uid) : null;
            if (btn.hasAttribute('data-gee-remove') && row) {
                if (!dropBlank(row)) {
                    if (row.origin === null) {
                        rows.splice(rows.indexOf(row), 1);
                    } else {
                        row.removed = true;
                    }
                }
                render();
            } else if (btn.hasAttribute('data-gee-restore') && row) {
                row.removed = false;
                render();
                flash([row.uid]);
            } else if (btn.hasAttribute('data-gee-add-to') && group) {
                insertBlank(group.dataset.key);
            } else if (btn.hasAttribute('data-gee-rename') && group) {
                renameGroup(group);
            } else if (btn.hasAttribute('data-gee-drop') && group) {
                var key = group.dataset.key;
                rows = rows.filter(function (r) { return r.key !== key || r.origin !== null; });
                rows.forEach(function (r) {
                    if (r.key === key) {
                        r.removed = true;
                    }
                });
                render();
            } else if (btn.hasAttribute('data-gee-restore-key') && group) {
                rows.forEach(function (r) {
                    if (r.key === group.dataset.key) {
                        r.removed = false;
                    }
                });
                render();
            }
        });

        groupsEl.addEventListener('input', function (e) {
            var area = e.target.closest('.gee-val');
            if (!area) {
                return;
            }
            var row = rowByUid(area.closest('.gee-row').dataset.uid);
            if (row && !row.removed) {
                row.value = area.value;
                fit(area);
                refresh();
            }
        });

        groupsEl.addEventListener('paste', function (e) {
            var area = e.target.closest('.gee-val');
            var text = e.clipboardData && e.clipboardData.getData('text');
            if (!area || !text || !/\r?\n/.test(text.trim())) {
                return;
            }
            e.preventDefault();
            var row = rowByUid(area.closest('.gee-row').dataset.uid);
            var lines = splitLines(text);
            if (row && clean(row.value) === '' && row.origin === null) {
                rows.splice(rows.indexOf(row), 1);
            }
            addValues(row ? row.key : '', lines);
        });

        groupsEl.addEventListener('keydown', function (e) {
            var area = e.target.closest('.gee-val');
            if (!area || e.ctrlKey || e.metaKey) {
                return;
            }
            var row = rowByUid(area.closest('.gee-row').dataset.uid);
            if (!row) {
                return;
            }
            if (e.key === 'Enter') {
                // A value is one line: Enter moves on, past the last row a new one
                e.preventDefault();
                var members = rows.filter(function (r) { return r.key === row.key && !r.removed; });
                var next = members[members.indexOf(row) + 1];
                if (next) {
                    var el = nodes.get(next.uid);
                    if (el) {
                        el.querySelector('.gee-val').focus();
                    }
                } else if (clean(row.value) !== '') {
                    insertBlank(row.key, row);
                }
            } else if (e.key === 'Backspace' && area.value === '' && row.origin === null) {
                e.preventDefault();
                var siblings = rows.filter(function (r) { return r.key === row.key && !r.removed; });
                var prev = siblings[siblings.indexOf(row) - 1];
                rows.splice(rows.indexOf(row), 1);
                render(prev ? { uid: prev.uid } : null);
            }
        });

        // A blank row left behind goes, without redrawing what was clicked
        groupsEl.addEventListener('focusout', function (e) {
            var area = e.target.closest('.gee-val');
            if (!area) {
                return;
            }
            var row = rowByUid(area.closest('.gee-row').dataset.uid);
            setTimeout(function () {
                if (!row || row.origin !== null || clean(row.value) !== '' || rows.indexOf(row) === -1) {
                    return;
                }
                var active = document.activeElement;
                var activeRow = active && active.closest ? active.closest('.gee-row') : null;
                if (activeRow && Number(activeRow.dataset.uid) === row.uid) {
                    return;
                }
                rows.splice(rows.indexOf(row), 1);
                var el = nodes.get(row.uid);
                if (el) {
                    var group = el.closest('.gee-group');
                    el.remove();
                    nodes.delete(row.uid);
                    if (group && !group.querySelector('.gee-row')) {
                        group.remove();
                    }
                }
                refresh();
            }, 0);
        });

        addForm.addEventListener('submit', function (e) {
            e.preventDefault();
            submitAdd();
        });
        valueInput.addEventListener('keydown', function (e) {
            if (e.key === 'Enter' && !e.ctrlKey && !e.metaKey) {
                e.preventDefault();
                submitAdd();
            }
        });
        valueInput.addEventListener('paste', function (e) {
            var text = e.clipboardData && e.clipboardData.getData('text');
            if (!text || !/\r?\n/.test(text.trim())) {
                return;
            }
            e.preventDefault();
            var key = currentKey();
            if (key === '') {
                valueInput.value = splitLines(text).join(' ');
                showAddError(L.keyRequired, keySelect.tomselect ? keySelect.tomselect.control_input : keySelect);
                return;
            }
            showAddError('');
            addValues(key, splitLines(text));
            valueInput.value = '';
        });
        valueInput.addEventListener('input', function () {
            if (!addError.hidden) {
                showAddError('');
            }
        });

        filterEl.addEventListener('input', function () {
            filter = clean(filterEl.value).toLowerCase();
            render();
        });

        /* ── The key picker ── */

        if (global.TomSelect) {
            var known = new Map();
            groupKeys().forEach(function (key) {
                known.set(key, { key: key, label: labels[key] || '', clusters: null, here: true });
            });
            (data.keySuggestions || []).forEach(function (s) {
                var entry = known.get(s.key) || { key: s.key, label: labels[s.key] || '', here: false };
                entry.clusters = s.clusters;
                known.set(s.key, entry);
            });
            var picker = new TomSelect(keySelect, {
                create: true,
                createOnBlur: true,
                persist: false,
                maxItems: 1,
                maxOptions: 300,
                // Enter right after typing must act on what was typed
                refreshThrottle: 0,
                valueField: 'key',
                labelField: 'key',
                searchField: ['key', 'label'],
                options: Array.from(known.values()).map(function (option, i) {
                    option.rank = i;
                    return option;
                }),
                sortField: [{ field: '$score' }, { field: 'rank' }],
                placeholder: L.keyPlaceholder,
                render: {
                    option: function (item) {
                        var meta = item.here ? L.inCluster
                            : (item.clusters ? plural(L.clusters, item.clusters) : '');
                        return '<div class="gee-opt"><code>' + esc(item.key) + '</code>'
                            + (item.label ? '<span class="gee-opt-l">' + esc(item.label) + '</span>' : '')
                            + (meta ? '<small class="gee-opt-m">' + esc(meta) + '</small>' : '') + '</div>';
                    },
                    item: function (item) {
                        return '<div><code class="gee-item">' + esc(item.key) + '</code></div>';
                    },
                    option_create: function (input) {
                        return '<div class="create gee-opt"><i class="fas fa-plus" aria-hidden="true"></i>'
                            + esc(fmt(L.newKey, input.input)) + '</div>';
                    },
                    no_results: null,
                },
                onChange: function () {
                    syncValueHints();
                    showAddError('');
                },
                closeAfterSelect: true,
                // Straight on to the value, so what is typed next lands there
                onItemAdd: function () {
                    this.close();
                    valueInput.focus();
                },
            });
            picker.wrapper.classList.add('gee-key-picker');
            // TomSelect replays a focus it queued even once the caret has moved
            // on to the value field, and would pull it back
            var onFocus = picker.onFocus;
            picker.onFocus = function (e) {
                if (!picker.wrapper.contains(document.activeElement)) {
                    return;
                }
                return onFocus.call(picker, e);
            };
        } else {
            keySelect.addEventListener('change', syncValueHints);
        }

        /* ── Views ── */

        var jsonApi = function () {
            return jsonInput ? jsonInput.jsonField : null;
        };

        var pushJson = function () {
            lastJson = JSON.stringify(expandRows(payload(rows)), null, 4);
            jsonInput.value = lastJson;
            var api = jsonApi();
            if (api) {
                api.refresh();
            }
        };

        /* Reads the box back into rows; false while it does not parse. */
        var pullJson = function () {
            if (jsonInput.value === lastJson) {
                return true;
            }
            var api = jsonApi();
            var doc;
            if (clean(jsonInput.value) === '') {
                doc = {};
            } else {
                if (api && !api.isValid()) {
                    api.check();
                    jsonInput.focus();
                    return false;
                }
                try {
                    doc = JSON.parse(jsonInput.value);
                } catch (err) {
                    jsonInput.focus();
                    return false;
                }
            }
            var pairs;
            try {
                pairs = flattenDocument(doc);
            } catch (err) {
                if (api) {
                    api.setError(L.jsonObject);
                }
                jsonInput.focus();
                return false;
            }
            var next = reconcile(original, payload(pairs.map(function (p) {
                return { key: p.key, value: p.value, removed: false };
            })));
            rows = next.map(stamp);
            lastJson = jsonInput.value;
            return true;
        };

        var setView = function (next) {
            if (next === view) {
                return;
            }
            if (next === 'json') {
                pushJson();
            } else if (!pullJson()) {
                showToast(L.invalidJson, 'warning');
                return;
            }
            view = next;
            root.querySelectorAll('[data-gee-pane]').forEach(function (pane) {
                pane.hidden = pane.dataset.geePane !== view;
            });
            root.querySelectorAll('[data-gee-view]').forEach(function (btn) {
                var on = btn.dataset.geeView === view;
                btn.classList.toggle('active', on);
                btn.setAttribute('aria-pressed', on ? 'true' : 'false');
            });
            root.classList.toggle('is-json', view === 'json');
            if (view === 'form') {
                render();
            } else {
                jsonInput.focus();
                jsonInput.setSelectionRange(0, 0);
                jsonInput.scrollTop = 0;
            }
        };

        root.querySelectorAll('[data-gee-view]').forEach(function (btn) {
            btn.addEventListener('click', function () { setView(btn.dataset.geeView); });
        });

        if (jsonInput) {
            var jsonTimer = null;
            jsonInput.addEventListener('input', function () {
                clearTimeout(jsonTimer);
                jsonTimer = setTimeout(function () {
                    var api = jsonApi();
                    if (api && !api.isValid() && clean(jsonInput.value) !== '') {
                        return;
                    }
                    try {
                        var doc = clean(jsonInput.value) === '' ? {} : JSON.parse(jsonInput.value);
                        var pairs = payload(flattenDocument(doc));
                        showTotals(pairs, changes(original, reconcile(original, pairs)));
                    } catch (err) {
                        if (api && err instanceof TypeError) {
                            api.setError(L.jsonObject);
                        }
                    }
                }, 200);
            });
        }

        /* ── Saving ── */

        var save = function () {
            if (saving) {
                return;
            }
            if (view === 'json' && !pullJson()) {
                showToast(L.invalidJson, 'warning');
                return;
            }
            if (!changes(original, rows).dirty) {
                return;
            }
            saving = true;
            refresh();
            saveBtn && saveBtn.classList.add('is-busy');
            fetch(root.dataset.url, {
                method: 'POST',
                credentials: 'same-origin',
                headers: {
                    'Content-Type': 'application/json',
                    'Accept': 'application/json',
                    'X-Requested-With': 'XMLHttpRequest',
                    'X-CSRF-Token': global.getCsrfToken ? getCsrfToken() : (global.csrfToken || ''),
                },
                body: JSON.stringify({ GalaxyElement: payload(rows) }),
            }).then(function (response) {
                return response.json().catch(function () { return {}; }).then(function (body) {
                    return { ok: response.ok, body: body };
                });
            }).then(function (result) {
                if (result.ok && result.body.saved) {
                    showToast(result.body.message || L.saved, 'success');
                    if (modal && global.bootstrap) {
                        var instance = bootstrap.Modal.getInstance(modal);
                        if (instance) {
                            instance.hide();
                        }
                    }
                    if (modal) {
                        global.location.reload();
                    } else {
                        global.location.href = root.dataset.clusterUrl;
                    }
                    return;
                }
                saving = false;
                saveBtn && saveBtn.classList.remove('is-busy');
                refresh();
                showToast(result.body.errors || result.body.message || L.saveFailed, 'danger');
            }).catch(function () {
                saving = false;
                saveBtn && saveBtn.classList.remove('is-busy');
                refresh();
                showToast(L.requestFailed, 'danger');
            });
        };

        if (saveBtn) {
            saveBtn.addEventListener('click', save);
        }
        root.addEventListener('keydown', function (e) {
            if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) {
                e.preventDefault();
                save();
            }
        });

        if (modal) {
            var guard = function (e) {
                if (!root.isConnected) {
                    modal.removeEventListener('hide.bs.modal', guard);
                    return;
                }
                if (saving) {
                    return;
                }
                var dirty = view === 'json'
                    ? (jsonInput.value !== lastJson || changes(original, rows).dirty)
                    : changes(original, rows).dirty;
                if (dirty && !global.confirm(L.discard)) {
                    e.preventDefault();
                }
            };
            modal.addEventListener('hide.bs.modal', guard);
            modal.addEventListener('hidden.bs.modal', function () {
                modal.removeEventListener('hide.bs.modal', guard);
            }, { once: true });
        }

        render();
        syncValueHints();
        var api = {
            rows: function () { return rows; },
            payload: function () { return payload(rows); },
            setView: setView,
            save: save,
        };
        root.geeEditor = api;
        return api;
    }

    var GalaxyElementEditor = {
        mount: mount,
        flattenDocument: flattenDocument,
        expandRows: expandRows,
        reconcile: reconcile,
        payload: payload,
        changes: changes,
    };
    global.GalaxyElementEditor = GalaxyElementEditor;
})(typeof window !== 'undefined' ? window : globalThis);
