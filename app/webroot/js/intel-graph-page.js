// A saved graph's own page (AnalystGraphs/view.ctp): the graph mounted at
// full size through IntelGraph, under the bar that says what is not saved yet
// (intel-graph-bar.js), and the fork and settings dialogs. Adds made from
// other pages are saved as they land and reach this page in place.

(function () {
    'use strict';

    // assetLoader puts this script above the markup it reads.
    function start() {
        var config = JSON.parse(document.getElementById('ig-page-config').textContent);
        var graph = config.graph;
        var canEdit = !!config.canEdit;
        var handle = null;
        var bar = null;

        function find(sel) { return document.querySelector(sel); }
        function el(tag, cls, text) {
            var e = document.createElement(tag);
            if (cls) e.className = cls;
            if (text != null) e.textContent = text;
            return e;
        }
        function baseurl() { return (window.IntelGraphConfig && window.IntelGraphConfig.baseurl) || ''; }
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

        /* ── forking ───────────────────────────────────────────── */
        function modal(id) {
            var m = document.getElementById(id);
            return m && window.bootstrap ? window.bootstrap.Modal.getOrCreateInstance(m) : null;
        }

        window.igGraphPageFork = function () {
            var form = find('[data-ig-page-fork-form]');
            var list = form.querySelector('[data-ig-page-fork-targets]');
            var error = form.querySelector('[data-ig-page-fork-error]');
            form.querySelector('#ig-page-fork-name').value = graph.name;
            error.textContent = '';
            list.textContent = '';
            if (!config.forkTargets.length) {
                list.appendChild(el('p', 'small text-body-secondary', 'Your organisation has no collection to attach a fork to. Open the event, collection or galaxy cluster your copy should hang off, and fork the graph from its dock there.'));
            }
            config.forkTargets.forEach(function (t, i) {
                var wrap = el('div', 'form-check');
                var input = el('input', 'form-check-input');
                input.type = 'radio';
                input.name = 'ig-fork-target';
                input.id = 'ig-fork-target-' + i;
                input.value = String(i);
                input.checked = i === 0;
                var label = el('label', 'form-check-label', (config.targetTypes[t.type] || t.type) + ' · ' + t.label);
                label.htmlFor = input.id;
                if (i === 0 && graph.target && t.uuid === graph.target.uuid) {
                    label.appendChild(el('span', 'badge text-bg-secondary ms-2', 'this graph’s'));
                }
                wrap.appendChild(input);
                wrap.appendChild(label);
                list.appendChild(wrap);
            });
            form.querySelector('[type="submit"]').disabled = !config.forkTargets.length;
            var m = modal('ig-page-fork');
            if (m) m.show();
        };

        function bindFork() {
            var form = find('[data-ig-page-fork-form]');
            if (!form) return;
            form.addEventListener('submit', function (e) {
                e.preventDefault();
                var error = form.querySelector('[data-ig-page-fork-error]');
                var picked = form.querySelector('input[name="ig-fork-target"]:checked');
                var name = form.querySelector('#ig-page-fork-name').value.trim();
                if (!name) { error.textContent = 'A graph needs a name.'; return; }
                if (!picked) { error.textContent = 'Pick what the fork attaches to.'; return; }
                var t = config.forkTargets[+picked.value];
                var submit = form.querySelector('[type="submit"]');
                submit.disabled = true;
                window.IntelGraph.fork(graph.uuid, { name: name, target: { type: t.type, uuid: t.uuid } }).then(function (fork) {
                    bar.release();
                    window.location.href = baseurl() + '/analyst_graphs/view/' + encodeURIComponent(fork.uuid);
                }, function (err) {
                    submit.disabled = false;
                    error.textContent = 'Could not fork: ' + message(err);
                });
            });
        }

        /* ── settings ──────────────────────────────────────────── */
        function sharing() {
            return (config.explorer && config.explorer.analystSharing) || { levels: [], sharingGroups: [] };
        }

        // Said when the graph would reach beyond the record it hangs on
        function sharingChanged(form) {
            var dist = form.querySelector('#ig-page-settings-distribution');
            var sg = form.querySelector('#ig-page-settings-sg');
            var wider = form.querySelector('[data-ig-page-settings-wider]');
            sg.hidden = dist.value !== '4';
            var words = window.IntelGraph.widerNote(sharing().target, {
                distribution: +dist.value,
                sharing_group_id: dist.value === '4' ? sg.value : null
            });
            wider.textContent = '';
            wider.hidden = !words;
            if (words) {
                var mark = el('i', 'fas fa-triangle-exclamation');
                mark.setAttribute('aria-hidden', 'true');
                wider.appendChild(mark);
                wider.appendChild(document.createTextNode(' ' + words));
            }
        }

        window.igGraphPageSettings = function () {
            var form = find('[data-ig-page-settings-form]');
            form.querySelector('#ig-page-settings-name').value = graph.name;
            form.querySelector('#ig-page-settings-description').value = graph.description || '';
            var dist = form.querySelector('#ig-page-settings-distribution');
            var sg = form.querySelector('#ig-page-settings-sg');
            dist.textContent = '';
            sharing().levels.forEach(function (l) {
                var o = el('option', null, l[1]);
                o.value = String(l[0]);
                o.selected = l[0] === graph.distribution;
                dist.appendChild(o);
            });
            sg.textContent = '';
            sharing().sharingGroups.forEach(function (g) {
                var o = el('option', null, g[1]);
                o.value = String(g[0]);
                o.selected = g[0] === graph.sharing_group_id;
                sg.appendChild(o);
            });
            sharingChanged(form);
            form.querySelector('[data-ig-page-settings-error]').textContent = '';
            var m = modal('ig-page-settings');
            if (m) m.show();
        };

        function bindSettings() {
            var form = find('[data-ig-page-settings-form]');
            if (!form) return;
            var dist = form.querySelector('#ig-page-settings-distribution');
            var sg = form.querySelector('#ig-page-settings-sg');
            var error = form.querySelector('[data-ig-page-settings-error]');
            dist.addEventListener('change', function () { sharingChanged(form); });
            sg.addEventListener('change', function () { sharingChanged(form); });
            form.addEventListener('submit', function (e) {
                e.preventDefault();
                var name = form.querySelector('#ig-page-settings-name').value.trim();
                if (!name) { error.textContent = 'A graph needs a name.'; return; }
                var body = { Graph: {
                    name: name,
                    description: form.querySelector('#ig-page-settings-description').value,
                    distribution: +dist.value,
                    sharing_group_id: dist.value === '4' ? +sg.value : null
                } };
                if (dist.value === '4' && !sg.value) { error.textContent = 'Pick the sharing group to share it with.'; return; }
                window.IntelGraph.request('POST', '/analystData/edit/Graph/' + graph.id + '.json', body).then(function () {
                    bar.release();
                    window.location.reload();
                }, function (err) {
                    error.textContent = 'Not saved: ' + message(err);
                });
            });
            form.querySelector('[data-ig-page-delete]').addEventListener('click', function () {
                if (!window.confirm('Delete “' + graph.name + '”? The records it shows stay in MISP; the graph and its layout are gone, here and wherever it was shared.')) return;
                window.IntelGraph.request('POST', '/analystData/delete/Graph/' + graph.id + '.json', {}).then(function () {
                    bar.release();
                    var t = graph.target;
                    window.location.href = baseurl() + (t && t.id ? config.targetPaths[t.type] + t.id : '/analystData/index/Graph');
                }, function (err) {
                    error.textContent = 'Not deleted: ' + message(err);
                });
            });
        }

        // A picture of a collection that has grown since says so.
        function sayJoined(h) {
            var slot = document.querySelector('[data-ig-joined-since]');
            var payload = h.payload && h.payload();
            var n = payload && payload.meta && payload.meta.joined_since;
            if (!slot || !n) return;
            slot.querySelector('[data-ig-joined-text]').textContent = slot.getAttribute(n === 1 ? 'data-one' : 'data-more').replace('%s', n);
            slot.classList.remove('d-none');
        }

        /* ── boot ──────────────────────────────────────────────── */
        function boot() {
            bindFork();
            bindSettings();
            bar = window.IntelGraphBar.create(find('[data-ig-bar]'), {
                canEdit: canEdit,
                reload: function () { window.location.reload(); }
            });
            var container = document.getElementById('ig-page-graph');
            var target = graph.target || {};
            window.IntelGraph.mount(container, Object.assign({}, canEdit ? config.explorer : { labelPlan: config.explorer.labelPlan, permitted: config.explorer.permitted }, {
                graph: graph.uuid,
                graphSwitch: target.uuid ? {
                    type: target.type,
                    uuid: target.uuid,
                    structureUrl: target.id && config.targetPaths[target.type]
                        ? baseurl() + config.targetPaths[target.type] + target.id + '#tab-pivot-explorer'
                        : null
                } : null,
                loaderEl: document.getElementById('ig-page-loader'),
                cardEl: document.getElementById('ig-page-card'),
                fitHeight: true
            }, bar.mountOptions(canEdit))).then(function (h) {
                handle = h;
                bar.attach(h, { canEdit: canEdit, savedAt: graph.modified });
                window.IntelGraphPage = { handle: function () { return handle; }, save: bar.save };
                return h.ready;
            }).then(function (h) {
                bar.ready(h);
                sayJoined(h);
            }).catch(function (err) {
                find('[data-ig-bar-status]').textContent = 'The graph could not be drawn: ' + message(err);
            });
        }

        boot();
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', start);
    } else {
        start();
    }
}());
