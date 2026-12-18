// The bar over a saved graph's canvas (Elements/AnalystGraphs/graph_bar.ctp):
// on a graph's own page (intel-graph-page.js) and over a graph drawn in an
// event's Pivot Explorer tab (event-pivot-explorer.js).
//
// What a save keeps: positions and pins, nodes kept from a pivot, nodes
// removed, links hidden in this graph, and how the canvas is grouped. A save
// on a version saved elsewhere since is refused (409); the bar offers to lay
// this canvas over the newer version, or to reload it.
//
//   IntelGraphBar.create(root, { canEdit, reload(), onState(state) }) → bar
//     reload    draws the graph again as stored (Discard, and after a conflict)
//     onState   'clean' | 'dirty' | 'saving' | 'conflict', on every change
//   bar.mountOptions(canEdit)   { menus, saveControls, onChange } for IntelGraph.mount
//   bar.attach(handle, { canEdit, savedAt })   once the mount resolves
//   bar.ready(handle)           once it is drawn
//   bar.detach()                before the graph goes
//   bar.dirty(), bar.save(), bar.release() (no leave warning)

(function () {
    'use strict';
    if (window.IntelGraphBar) return;

    var REASONS = {
        moved: 'moved', kept: 'kept from a pivot', removed: 'removed',
        hidden: 'links hidden', shown: 'links shown again', grouped: 'grouping changed',
        noted: 'notes changed'
    };

    function el(tag, cls, text) {
        var e = document.createElement(tag);
        if (cls) e.className = cls;
        if (text != null) e.textContent = text;
        return e;
    }
    function icon(cls) {
        var i = el('i', cls);
        i.setAttribute('aria-hidden', 'true');
        return i;
    }
    function message(err) {
        var body = err && err.body;
        if (body && body.errors) {
            if (typeof body.errors === 'string') return body.errors;
            var first = Object.keys(body.errors)[0];
            var v = body.errors[first];
            return Array.isArray(v) ? v[0] : String(v);
        }
        return (err && err.message) || 'error';
    }
    function plural(n, one, many) { return n + ' ' + (n === 1 ? one : many); }

    function ago(datetime) {
        // Analyst data stores its times in UTC, with no zone
        var iso = String(datetime).replace(' ', 'T');
        var t = Date.parse(/[zZ]|[+-]\d\d:?\d\d$/.test(iso) ? iso : iso + 'Z');
        if (isNaN(t)) return '';
        var s = Math.round((Date.now() - t) / 1000);
        if (s < 45) return 'just now';
        var m = Math.round(s / 60);
        if (m < 60) return m + ' min ago';
        var h = Math.round(m / 60);
        if (h < 48) return h + ' h ago';
        return new Date(t).toLocaleDateString();
    }

    function create(root, opts) {
        opts = opts || {};
        function find(name) { return root.querySelector('[data-ig-bar-' + name + ']'); }
        var statusEl = find('status');
        var saveBtn = find('save');
        var discardBtn = find('discard');
        var keepBtn = find('keep');
        var hiddenWrap = find('hidden-wrap');
        var hiddenMenu = find('hidden-menu');
        var conflictEl = find('conflict');
        var sizeWrap = find('size-wrap');
        var sizeToggle = find('size-toggle');
        var sizeMenu = find('size-menu');

        var handle = null;
        var drawn = false;   // the handle answers about its canvas only once drawn
        var canEdit = !!opts.canEdit;
        var saving = false;
        var conflict = null;
        var savedAt = null;
        var changes = {};
        var size = null;
        var sizeTimer = null;
        var lastState = null;

        function dirty() { return !!handle && handle.isDirty(); }

        function state() {
            if (conflict) return 'conflict';
            if (saving) return 'saving';
            return dirty() && canEdit ? 'dirty' : 'clean';
        }

        function renderStatus() {
            statusEl.textContent = '';
            saveBtn.hidden = !canEdit;
            if (!handle) {
                discardBtn.hidden = true;
                return;
            }
            if (saving) {
                statusEl.appendChild(el('span', 'spinner-border spinner-border-sm me-1'));
                statusEl.appendChild(document.createTextNode('Saving…'));
            } else if (dirty() && canEdit) {
                statusEl.appendChild(icon('fas fa-circle text-warning me-1'));
                var what = Object.keys(changes).map(function (k) { return REASONS[k] || k; });
                statusEl.appendChild(el('strong', null, 'Not saved'));
                statusEl.appendChild(document.createTextNode(what.length ? ': ' + what.join(', ') + '.' : '.'));
            } else if (savedAt && drawn) {
                statusEl.appendChild(icon('fas fa-check text-success me-1'));
                statusEl.appendChild(document.createTextNode('Saved ' + ago(savedAt) + ' · revision ' + handle.revision()));
            }
            if (dirty() && canEdit && tooLarge()) {
                statusEl.appendChild(el('div', 'text-danger', handle.kit().size.text(size) + '.'));
            }
            saveBtn.disabled = saving || !dirty() || !!conflict || tooLarge();
            saveBtn.title = tooLarge() ? handle.kit().size.text(size) : '';
            discardBtn.hidden = !canEdit || saving || !dirty();
            var now = state();
            if (now !== lastState) {
                lastState = now;
                if (opts.onState) opts.onState(now);
            }
        }

        /* ── the size of what a save would write ───────────────── */
        function tooLarge() { return !!size && size.state === 'over'; }

        function measureSoon() {
            if (sizeTimer) clearTimeout(sizeTimer);
            sizeTimer = setTimeout(function () {
                sizeTimer = null;
                measure();
            }, 500);
        }

        function limitBar(label, value, max, text) {
            var row = el('div', 'mb-2');
            var head = el('div', 'd-flex justify-content-between gap-2 small');
            head.appendChild(el('span', 'fw-semibold', label));
            head.appendChild(el('span', 'text-body-secondary', text));
            row.appendChild(head);
            var share = max ? value / max : 0;
            var track = el('div', 'progress');
            track.setAttribute('role', 'progressbar');
            track.setAttribute('aria-label', label);
            track.setAttribute('aria-valuemin', '0');
            track.setAttribute('aria-valuemax', String(max));
            track.setAttribute('aria-valuenow', String(value));
            var fill = el('div', 'progress-bar' + (share > 1 ? ' bg-danger' : share >= 0.75 ? ' bg-warning' : ''));
            fill.style.width = Math.min(100, share * 100) + '%';
            track.appendChild(fill);
            row.appendChild(track);
            return row;
        }

        // The viewer's own document only: what they would save, never the
        // stored size, which counts what they cannot see.
        function measure() {
            if (!handle || !drawn || !sizeWrap || !canEdit) return;
            var kit = handle.kit().size;
            var limits = (window.IntelGraphConfig && window.IntelGraphConfig.limits) || null;
            var measured = handle.measure();
            size = kit.of(measured.document, limits);
            var groups = kit.largeGroups(handle.graph(), measured.sizes, size.bytes);
            sizeWrap.hidden = false;
            find('size-label').textContent = kit.text(size);
            sizeToggle.className = 'btn btn-sm dropdown-toggle '
                + ({ near: 'btn-outline-warning', over: 'btn-outline-danger' }[size.state] || 'btn-outline-secondary');
            sizeMenu.textContent = '';
            var body = el('div', 'px-3 py-2');
            body.appendChild(limitBar('Nodes', size.nodes, size.limits.nodes,
                size.nodes.toLocaleString() + ' of ' + size.limits.nodes.toLocaleString()));
            body.appendChild(limitBar('Size', size.bytes, size.limits.bytes,
                '≈ ' + kit.formatBytes(size.bytes) + ' of ' + kit.formatBytes(size.limits.bytes)));
            if (size.limits.document_bytes && size.limits.bytes < size.limits.document_bytes) {
                body.appendChild(el('div', 'small text-body-secondary mb-2', 'This server takes a save of up to '
                    + kit.formatBytes(size.limits.bytes) + '; a graph can hold up to '
                    + kit.formatBytes(size.limits.document_bytes) + '.'));
            }
            body.appendChild(el('h6', 'dropdown-header px-0', groups.length ? 'Large groups' : 'No large group'));
            groups.forEach(function (gr) {
                var row = el('div', 'd-flex align-items-center gap-2 py-1');
                var text = el('div', 'small flex-grow-1 ig-bar-size-group');
                text.appendChild(el('div', 'text-truncate', gr.label));
                text.appendChild(el('div', 'text-body-secondary text-truncate', (gr.via ? gr.via + ' · ' : '') + kit.groupLine(gr)));
                text.title = gr.label + (gr.via ? ' · ' + gr.via : '');
                row.appendChild(text);
                var show = el('button', 'btn btn-sm btn-outline-secondary py-0', 'Show');
                show.type = 'button';
                show.addEventListener('click', function () { kit.showGroup(handle.graph(), gr.info); });
                row.appendChild(show);
                body.appendChild(row);
            });
            sizeMenu.appendChild(body);
            renderStatus();
        }

        function renderPivoted() {
            var n = handle && drawn ? handle.pivoted().length : 0;
            keepBtn.hidden = !canEdit || !n;
            find('keep-label').textContent = 'Keep ' + plural(n, 'pivoted-in node', 'pivoted-in nodes');
        }

        function nodeLabel(id) {
            var g = handle && handle.graph();
            var n = g && g.getMutableNode(id);
            var d = n && n.getData ? n.getData() : null;
            return (d && (d.label || d.value)) || id;
        }

        function renderHidden() {
            var list = handle && drawn ? handle.hiddenEdges() : [];
            hiddenWrap.hidden = !list.length;
            find('hidden-label').textContent = plural(list.length, 'hidden link', 'hidden links');
            hiddenMenu.textContent = '';
            hiddenMenu.appendChild(el('h6', 'dropdown-header', 'Hidden on this graph'));
            list.forEach(function (e) {
                var row = el('div', 'd-flex align-items-center gap-2 px-3 py-1');
                row.setAttribute('data-ig-edge', e.id);
                var text = el('span', 'small text-truncate flex-grow-1');
                text.textContent = nodeLabel(e.from) + ' → ' + ((e.data && e.data.label) || e.data.kind || 'link') + ' → ' + nodeLabel(e.to);
                text.title = text.textContent;
                row.appendChild(text);
                if (canEdit) {
                    var show = el('button', 'btn btn-sm btn-outline-secondary py-0', 'Show');
                    show.type = 'button';
                    show.addEventListener('click', function () { handle.showEdge(e.id); });
                    row.appendChild(show);
                }
                hiddenMenu.appendChild(row);
            });
        }

        function render() {
            renderStatus();
            renderPivoted();
            renderHidden();
        }

        function onChange(h, reason) {
            if (handle && h !== handle) return;
            if (reason && canEdit) changes[reason] = true;
            render();
            measureSoon();
        }

        /* ── saving ────────────────────────────────────────────── */
        function clearConflict() {
            conflict = null;
            conflictEl.hidden = true;
            conflictEl.textContent = '';
        }

        function showConflict(revision) {
            conflict = { revision: revision };
            conflictEl.hidden = false;
            conflictEl.textContent = '';
            conflictEl.appendChild(el('strong', null, 'Not saved: this graph was saved elsewhere since it opened here'
                + (revision != null ? ' (it is now at revision ' + revision + ')' : '') + '. '));
            conflictEl.appendChild(document.createTextNode('Save your changes over that version — what it added is kept — or reload it and drop them.'));
            var acts = el('div', 'mt-2 d-flex gap-2');
            var over = el('button', 'btn btn-sm btn-danger', 'Save my changes over it');
            over.type = 'button';
            var h = handle;
            over.addEventListener('click', function () {
                over.disabled = true;
                h.rebase().then(function () {
                    if (h !== handle) return;
                    clearConflict();
                    save();
                }, function (err) {
                    over.disabled = false;
                    conflictEl.appendChild(el('div', 'mt-1', 'Could not read the newer version: ' + message(err)));
                });
            });
            var reload = el('button', 'btn btn-sm btn-outline-danger', 'Reload the graph');
            reload.type = 'button';
            reload.addEventListener('click', drawAgain);
            acts.appendChild(over);
            acts.appendChild(reload);
            conflictEl.appendChild(acts);
            render();
        }

        // The bar sits outside a fullscreen canvas: there, a failure is also
        // said on the canvas.
        function notifyCanvas(title, text) {
            var g = handle && handle.graph();
            if (document.fullscreenElement && g && g.notifier) g.notifier.warning(title, text);
        }

        // Resolves once settled, saved or not: the canvas pill waits on it.
        function save() {
            if (!handle || saving || tooLarge()) return Promise.resolve();
            var h = handle;
            saving = true;
            render();
            return h.save().then(function (report) {
                if (h !== handle) return;
                saving = false;
                changes = {};
                savedAt = report.modified || savedAt;
                render();
                measureSoon();
            }, function (err) {
                if (h !== handle) return;
                saving = false;
                if (err && err.status === 409) {
                    showConflict(err.body && err.body.revision);
                    notifyCanvas('Not saved', 'This graph was saved elsewhere since it opened here.');
                    return;
                }
                render();
                statusEl.appendChild(el('div', 'text-danger', 'Not saved: ' + message(err)));
                notifyCanvas('Not saved', message(err));
            });
        }

        function drawAgain() {
            release();
            if (opts.reload) opts.reload();
        }

        function guard(e) {
            if (!dirty() || !canEdit) return;
            e.preventDefault();
            e.returnValue = '';
        }
        var guarded = false;
        function hold() {
            if (guarded) return;
            guarded = true;
            window.addEventListener('beforeunload', guard);
        }
        function release() {
            guarded = false;
            window.removeEventListener('beforeunload', guard);
        }

        saveBtn.addEventListener('click', function () {
            save().then(function () { if (handle) handle.refreshControls(); });
        });
        discardBtn.addEventListener('click', drawAgain);
        keepBtn.addEventListener('click', function () { if (handle) handle.keep(handle.pivoted()); });
        renderStatus();

        return {
            mountOptions: function (editable) {
                return {
                    menus: !!editable,
                    saveControls: editable ? { save: save } : null,
                    onChange: onChange
                };
            },
            attach: function (h, info) {
                info = info || {};
                handle = h;
                drawn = false;
                canEdit = !!info.canEdit;
                savedAt = info.savedAt || null;
                saving = false;
                changes = {};
                size = null;
                clearConflict();
                if (sizeWrap) sizeWrap.hidden = true;
                hold();
                render();
            },
            ready: function (h) {
                if (h !== handle) return;
                drawn = true;
                try {
                    h.graph().onVisibleChange(function () {
                        if (h !== handle) return;
                        renderPivoted();
                        renderHidden();
                        measureSoon();
                    });
                } catch (e) { /* counted on edits only */ }
                render();
                measure();
            },
            detach: function () {
                handle = null;
                drawn = false;
                saving = false;
                changes = {};
                if (sizeTimer) clearTimeout(sizeTimer);
                sizeTimer = null;
                clearConflict();
                if (sizeWrap) sizeWrap.hidden = true;
                release();
                render();
            },
            dirty: function () { return dirty() && canEdit; },
            save: save,
            release: release,
            state: state
        };
    }

    window.IntelGraphBar = { create: create };
}());
