/*
 * The value page's new event: findings picked in the Enrichment tab collect
 * in a bar, and the dialog creates an event holding the value and them.
 * Picks are kept per value in the browser; the server reads the findings
 * themselves back from the organisation's stored answers.
 */
(function () {
    'use strict';

    function boot() {
        var bar = document.querySelector('[data-vp-ne-bar]');
        if (!bar) {
            return;
        }
        var d = bar.dataset;
        var storeKey = 'vp-ne-picks:' + d.key;
        var toasts = document.querySelector('.vp-ne-toasts');
        var max = parseInt(d.max, 10) || Infinity;
        var picks = load();

        function load() {
            try {
                var raw = JSON.parse(localStorage.getItem(storeKey) || '[]');
                return Array.isArray(raw) ? raw.filter(function (p) {
                    return p && typeof p.fp === 'string' && typeof p.module === 'string' && typeof p.type === 'string';
                }) : [];
            } catch (e) {
                return [];
            }
        }

        function save() {
            try {
                if (picks.length) {
                    localStorage.setItem(storeKey, JSON.stringify(picks));
                } else {
                    localStorage.removeItem(storeKey);
                }
            } catch (e) { /* storage unavailable: picks last as long as the page */ }
            paint();
        }

        function indexOf(fp) {
            for (var i = 0; i < picks.length; i++) {
                if (picks[i].fp === fp) {
                    return i;
                }
            }
            return -1;
        }

        function fmt(str) {
            var args = Array.prototype.slice.call(arguments, 1);
            return String(str).replace(/%s/g, function () { return args.length ? String(args.shift()) : ''; });
        }

        function pickedSet() {
            var set = Object.create(null);
            picks.forEach(function (p) { set[p.fp] = true; });
            return set;
        }

        // What a collection takes for the row, as IntelGraph.add() takes it.
        function itemOf(row) {
            try {
                var item = JSON.parse(row.getAttribute('data-vp-ne-item') || 'null');
                return item && typeof item === 'object' ? item : null;
            } catch (e) {
                return null;
            }
        }

        function entry(row) {
            var pick = {
                fp: row.getAttribute('data-vp-ne-fp'),
                module: row.getAttribute('data-vp-ne-module'),
                type: row.getAttribute('data-vp-ne-type')
            };
            var item = itemOf(row);
            if (item) {
                pick.item = item;
            }
            return pick;
        }

        function hiddenWithin(el, scope) {
            for (; el && el !== scope; el = el.parentElement) {
                if (el.classList.contains('d-none')) {
                    return true;
                }
            }
            return false;
        }

        // All answers shows widgets only, so its Pick all reads every module's own pane.
        function allPanel(btn) {
            return btn.closest('[data-vp-e-pane="__all"]') ? btn.closest('[data-vp-enrich]') : null;
        }

        // A stored answer whose rows are not on the page yet, and that can be loaded.
        function unloaded(panel) {
            return Array.prototype.some.call(panel.querySelectorAll('[data-vp-e-pane][data-vp-e-held]'), function (pane) {
                if (pane.querySelector('[data-vp-e-result]')) {
                    return false;
                }
                var show = pane.querySelector('[data-vp-e-run][data-vp-e-mode="stored"]');
                return !!(show && !show.disabled);
            });
        }

        // A Pick all covers its answer, or its pane, less the rows a filter hides.
        function rowsFor(btn) {
            var panel = allPanel(btn);
            var scopes;
            if (panel) {
                scopes = Array.prototype.filter.call(panel.querySelectorAll('[data-vp-e-pane]'), function (pane) {
                    var name = pane.getAttribute('data-vp-e-pane');
                    return name !== '__all' && name !== '__none';
                });
            } else {
                var scope = btn.closest('[data-vp-e-result]') || btn.closest('[data-vp-e-pane]');
                scopes = scope ? [scope] : [];
            }
            var seen = Object.create(null);
            var rows = [];
            scopes.forEach(function (scope) {
                scope.querySelectorAll('[data-vp-ne-fp]').forEach(function (row) {
                    var fp = row.getAttribute('data-vp-ne-fp');
                    if (!seen[fp] && !hiddenWithin(row, scope)) {
                        seen[fp] = true;
                        rows.push(row);
                    }
                });
            });
            return rows;
        }

        function paintPickAll(btn, set) {
            if (btn.hasAttribute('data-vp-ne-busy')) {
                return;
            }
            var rows = rowsFor(btn);
            var panel = allPanel(btn);
            var more = panel !== null && unloaded(panel);
            var on = !more && rows.length > 0 && rows.every(function (row) {
                return set[row.getAttribute('data-vp-ne-fp')] === true;
            });
            btn.classList.toggle('d-none', rows.length === 0 && !more);
            btn.classList.toggle('btn-primary', on);
            btn.classList.toggle('btn-outline-primary', !on);
            btn.setAttribute('aria-pressed', on ? 'true' : 'false');
            if (panel === null) {
                btn.title = fmt(on ? d.unpickAllTitle : d.pickAllTitle, rows.length);
            } else if (more) {
                btn.title = d.pickEveryTitle;
            } else {
                btn.title = fmt(on ? d.unpickEveryTitle : d.pickEveryTitleN, rows.length);
            }
            var icon = btn.querySelector('i');
            if (icon) {
                icon.className = 'fas ' + (on ? 'fa-check' : 'fa-plus');
            }
            var label = btn.querySelector('[data-vp-ne-pick-all-label]');
            if (label) {
                label.textContent = on ? d.allPicked
                    : (panel !== null && !more ? fmt(d.pickAllN, rows.length) : d.pickAll);
            }
        }

        function addRows(rows) {
            var set = pickedSet();
            rows.forEach(function (row) {
                var fp = row.getAttribute('data-vp-ne-fp');
                if (!set[fp] && picks.length < max) {
                    picks.push(entry(row));
                    set[fp] = true;
                }
            });
            save();
        }

        function togglePickAll(btn) {
            if (btn.hasAttribute('data-vp-ne-busy')) {
                return;
            }
            var panel = allPanel(btn);
            if (panel !== null && unloaded(panel) && window.VP && window.VP.enrich) {
                btn.setAttribute('data-vp-ne-busy', '');
                btn.disabled = true;
                var label = btn.querySelector('[data-vp-ne-pick-all-label]');
                if (label) {
                    label.textContent = d.pickAllLoading;
                }
                window.VP.enrich.loadStored(panel).then(function () {
                    btn.removeAttribute('data-vp-ne-busy');
                    btn.disabled = false;
                    addRows(rowsFor(btn));
                });
                return;
            }
            var rows = rowsFor(btn);
            var set = pickedSet();
            var every = rows.every(function (row) {
                return set[row.getAttribute('data-vp-ne-fp')] === true;
            });
            if (!every) {
                addRows(rows);
                return;
            }
            var drop = Object.create(null);
            rows.forEach(function (row) { drop[row.getAttribute('data-vp-ne-fp')] = true; });
            picks = picks.filter(function (p) { return !drop[p.fp]; });
            save();
        }

        function paintRow(row, set) {
            var on = set[row.getAttribute('data-vp-ne-fp')] === true;
            row.classList.toggle('vp-ne-is-picked', on);
            var btn = row.querySelector('[data-vp-ne-pick]');
            if (!btn) {
                return;
            }
            btn.classList.toggle('btn-primary', on);
            btn.classList.toggle('btn-outline-primary', !on);
            btn.setAttribute('aria-pressed', on ? 'true' : 'false');
            var icon = btn.querySelector('i');
            if (icon) {
                icon.className = 'fas ' + (on ? 'fa-check' : 'fa-plus');
            }
            var label = btn.querySelector('[data-vp-ne-pick-label]');
            if (label) {
                label.textContent = on ? d.picked : d.pick;
            }
        }

        function enrichmentShown() {
            var pane = document.getElementById('tab-enrichment');
            return !!(pane && pane.classList.contains('active'));
        }

        // As an index's bulk bar does: the add control carries the picks, hidden while none can go.
        function paintCollect() {
            var group = bar.querySelector('[data-intel-graph-split]');
            if (!group) {
                return;
            }
            var items = picks.map(function (p) { return p.item; }).filter(Boolean);
            group.classList.toggle('d-none', !window.IntelGraphActions || items.length === 0);
            var main = group.querySelector('[data-intel-graph-add]');
            if (main) {
                main.setAttribute('data-intel-graph-add', JSON.stringify(items));
            }
        }

        function paint() {
            var set = pickedSet();
            var bare = Object.create(null);
            picks.forEach(function (p) {
                if (!p.item) {
                    bare[p.fp] = p;
                }
            });
            document.querySelectorAll('[data-vp-ne-fp]').forEach(function (row) {
                var pick = bare[row.getAttribute('data-vp-ne-fp')];
                if (pick && !pick.item) {
                    pick.item = itemOf(row) || undefined;
                }
                paintRow(row, set);
            });
            document.querySelectorAll('[data-vp-ne-pick-all]').forEach(function (btn) { paintPickAll(btn, set); });
            paintCollect();
            var modules = {};
            picks.forEach(function (p) { modules[p.module] = true; });
            var nModules = Object.keys(modules).length;
            bar.querySelector('[data-vp-ne-count]').textContent =
                fmt(picks.length === 1 ? d.findingsOne : d.findingsMany, picks.length) + ' '
                + fmt(nModules === 1 ? d.modulesOne : d.modulesMany, nModules)
                + (picks.length >= max ? ' · ' + fmt(d.limit, max) : '');
            var on = picks.length > 0 && enrichmentShown();
            bar.classList.toggle('vp-ne-bar-on', on);
            document.body.classList.toggle('vp-ne-bar-shown', on);
        }

        // The page keeps room under its content for the bar, as tall as the bar is.
        function reserve() {
            document.body.style.setProperty('--vp-ne-bar-h', bar.offsetHeight + 'px');
        }
        if (window.ResizeObserver) {
            new ResizeObserver(reserve).observe(bar);
        }
        reserve();

        var pending = null;
        function schedule() {
            if (pending === null) {
                pending = window.requestAnimationFrame(function () {
                    pending = null;
                    paint();
                });
            }
        }
        new MutationObserver(schedule).observe(document.body, { childList: true, subtree: true });
        window.addEventListener('load', schedule);
        // A result's filter hides rows by class, which the observer above does not see.
        document.addEventListener('input', function (e) {
            if (e.target.matches('[data-vp-e-filter]')) {
                schedule();
            }
        });
        document.addEventListener('shown.bs.tab', paint);
        var pane = document.getElementById('tab-enrichment');
        if (pane) {
            new MutationObserver(paint).observe(pane, { attributes: true, attributeFilter: ['class'] });
        }

        function openDialog() {
            var body = new FormData();
            body.append('data[_Token][key]', d.token);
            body.append('data[picks]', JSON.stringify(picks.map(function (p) {
                return { fp: p.fp, module: p.module, type: p.type };
            })));
            openModalPostChained(d.url, body, 'xl');
        }

        document.addEventListener('click', function (e) {
            var pick = e.target.closest('[data-vp-ne-pick]');
            if (pick) {
                e.preventDefault();
                e.stopPropagation();
                var row = pick.closest('[data-vp-ne-fp]');
                if (!row) {
                    return;
                }
                var at = indexOf(row.getAttribute('data-vp-ne-fp'));
                if (at !== -1) {
                    picks.splice(at, 1);
                } else if (picks.length < max) {
                    picks.push(entry(row));
                }
                save();
                return;
            }
            var all = e.target.closest('[data-vp-ne-pick-all]');
            if (all) {
                e.preventDefault();
                togglePickAll(all);
                return;
            }
            if (e.target.closest('[data-vp-ne-open]')) {
                e.preventDefault();
                openDialog();
                return;
            }
            if (e.target.closest('[data-vp-ne-clear]')) {
                picks = [];
                save();
                return;
            }
            var rm = e.target.closest('[data-vp-ne-rm]');
            if (rm) {
                removeFinding(rm);
            }
        });

        function removeFinding(rm) {
            var form = rm.closest('[data-vp-ne-form]');
            var fp = rm.getAttribute('data-vp-ne-rm');
            var group = rm.closest('[data-vp-ne-group]');
            rm.closest('[data-vp-ne-row]').remove();
            if (group && !group.querySelector('[data-vp-ne-row]')) {
                group.remove();
            }
            var left = form.querySelectorAll('[data-vp-ne-row]').length;
            // The count is the event's contents: the value and what is left of the findings
            var badge = form.querySelector('[data-vp-ne-findings] .badge');
            if (badge) {
                badge.textContent = left + 1;
            }
            form.querySelector('[data-vp-ne-empty]').classList.toggle('d-none', left > 0);
            var at = indexOf(fp);
            if (at !== -1) {
                picks.splice(at, 1);
                save();
            }
        }

        function typeInfo(form) {
            var el = form.querySelector('[data-vp-ne-types]');
            try {
                return el ? JSON.parse(el.textContent) : {};
            } catch (err) {
                return {};
            }
        }

        document.addEventListener('change', function (e) {
            var select = e.target.closest('[data-vp-ne-type-for]');
            if (!select) {
                return;
            }
            var form = select.closest('[data-vp-ne-form]');
            var info = typeInfo(form)[select.value];
            var target = form.querySelector(select.getAttribute('data-vp-ne-type-for'));
            if (!info || !target) {
                return;
            }
            var keep = target.value;
            target.innerHTML = '';
            info.categories.forEach(function (category) {
                var option = document.createElement('option');
                option.value = category;
                option.textContent = category;
                target.appendChild(option);
            });
            target.value = info.categories.indexOf(keep) !== -1 ? keep : info.categories[0];
            var ids = form.querySelector('[data-vp-ne-ids-for="#' + select.id + '"]');
            if (ids) {
                ids.checked = !!info.to_ids;
            }
        });

        document.addEventListener('submit', function (e) {
            var form = e.target.closest('[data-vp-ne-form]');
            if (!form || e.defaultPrevented) {
                return;
            }
            e.preventDefault();
            var submit = form.querySelector('[type="submit"]');
            var error = form.querySelector('[data-vp-ne-error]');
            error.classList.add('d-none');
            if (submit) {
                submit.disabled = true;
            }
            fetch(form.getAttribute('action'), {
                method: 'POST',
                body: new FormData(form),
                credentials: 'same-origin',
                headers: { 'X-Requested-With': 'XMLHttpRequest', 'Accept': 'application/json' }
            }).then(function (response) {
                return response.json().catch(function () { return {}; }).then(function (json) {
                    return { ok: response.ok, json: json };
                });
            }).then(function (r) {
                if (!r.ok || !r.json.event_id) {
                    var errors = r.json.errors ? Object.keys(r.json.errors).map(function (k) { return r.json.errors[k]; }) : [d.error];
                    error.textContent = errors.join(' ');
                    error.classList.remove('d-none');
                    error.scrollIntoView({ block: 'nearest' });
                    if (submit) {
                        submit.disabled = false;
                    }
                    return;
                }
                var sent = Array.prototype.map.call(form.querySelectorAll('[data-vp-ne-row]'), function (row) {
                    return row.getAttribute('data-vp-ne-row');
                });
                picks = picks.filter(function (p) { return sent.indexOf(p.fp) === -1; });
                save();
                var modal = bootstrap.Modal.getInstance(document.getElementById('mainModal'));
                if (modal) {
                    modal.hide();
                }
                created(r.json);
            }).catch(function () {
                error.textContent = d.error;
                error.classList.remove('d-none');
                if (submit) {
                    submit.disabled = false;
                }
            });
        });

        function created(result) {
            var n = result.saved + result.existing;
            var text = n === 0 ? fmt(d.created, result.event_id)
                : n === 1 ? fmt(d.createdOne, result.event_id)
                    : fmt(d.createdMany, result.event_id, n);
            var toast = document.createElement('div');
            toast.className = 'toast vp-ne-toast';
            toast.setAttribute('role', 'status');
            toast.innerHTML = '<div class="vp-ne-toast-body">'
                + '<i class="fas fa-circle-check vp-ne-toast-ok" aria-hidden="true"></i>'
                + '<div class="vp-ne-toast-text"><div data-text></div><div class="vp-ne-toast-warn" data-warn></div>'
                + '<a class="vp-ne-toast-link" data-link><span data-open></span> <i class="fas fa-arrow-right" aria-hidden="true"></i></a></div>'
                + '<button type="button" class="btn-close" data-bs-dismiss="toast"></button></div>';
            toast.querySelector('[data-text]').textContent = text;
            var warn = toast.querySelector('[data-warn]');
            if (result.failed > 0) {
                warn.textContent = fmt(d.failed, result.failed);
            } else {
                warn.remove();
            }
            toast.querySelector('[data-link]').href = result.url;
            toast.querySelector('[data-open]').textContent = d.open;
            toast.querySelector('.btn-close').setAttribute('aria-label', d.close);
            toasts.appendChild(toast);
            toast.addEventListener('hidden.bs.toast', function () { toast.remove(); });
            bootstrap.Toast.getOrCreateInstance(toast, { delay: 9000 }).show();
        }

        paint();
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', boot);
    } else {
        boot();
    }
})();
