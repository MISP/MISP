// The Overmind event overview (General tab of /events/view): lazy cards,
// the report card and its picker, the object graph, and the inventory's
// filters into the Objects and Attributes tabs.
(function () {
    'use strict';

    function base() {
        return typeof window.baseurl === 'string' ? window.baseurl : '';
    }

    function fmt(template, values) {
        var i = 0;
        return String(template || '').replace(/%(\d+\$)?s/g, function (m, pos) {
            var at = pos ? parseInt(pos, 10) - 1 : i++;
            return values[at] === undefined ? '' : values[at];
        });
    }

    function fetchText(url) {
        return fetch(url, { credentials: 'same-origin', headers: { 'X-Requested-With': 'XMLHttpRequest' } })
            .then(function (r) {
                if (!r.ok) throw new Error('HTTP ' + r.status);
                return r.text();
            });
    }

    function fetchJson(url) {
        return fetch(url, { credentials: 'same-origin', headers: { 'Accept': 'application/json' } })
            .then(function (r) {
                if (!r.ok) throw new Error('HTTP ' + r.status);
                return r.json();
            });
    }

    function failure(el) {
        el.innerHTML = '<div class="eo-empty"><span><i class="fas fa-exclamation-triangle me-1"></i>'
            + 'Could not load this part of the event.</span></div>';
    }

    /* ── lazy cards ─────────────────────────────────────────── */
    function loadFragment(el) {
        var url = el.getAttribute('data-eo-fragment') || el.getAttribute('data-eo-fragment-lazy');
        if (!url) return Promise.resolve();
        return fetchText(url).then(function (html) {
            el.innerHTML = html;
            el.setAttribute('data-eo-loaded', '');
            afterFragment(el);
        }, function () { failure(el); });
    }

    function afterFragment(el) {
        document.dispatchEvent(new CustomEvent('misp:overview-fragment', { detail: { el: el } }));
    }

    // Hovering a group row, one of its types or a bar segment marks that group.
    function focusGroup(inventory, group) {
        if (inventory.getAttribute('data-eo-focus') === (group || null)) return;
        if (group) inventory.setAttribute('data-eo-focus', group);
        else inventory.removeAttribute('data-eo-focus');
        inventory.querySelectorAll('.eo-bar-seg, .eo-group').forEach(function (el) {
            el.classList.toggle('is-focus', !!group && el.getAttribute('data-eo-group') === group);
        });
    }

    function onHover(e) {
        var inventory = e.target.closest && e.target.closest('.eo-inventory');
        if (!inventory) return;
        var marked = e.target.closest('.eo-bar-seg, .eo-group');
        focusGroup(inventory, marked ? marked.getAttribute('data-eo-group') : null);
    }

    function onLeave(e) {
        var inventory = e.target.closest && e.target.closest('.eo-inventory');
        if (inventory && !inventory.contains(e.relatedTarget)) focusGroup(inventory, null);
    }

    function onFilterLabels(e) {
        var input = e.target.closest && e.target.closest('[data-eo-label-filter]');
        if (!input) return;
        var q = input.value.trim().toLowerCase();
        var card = input.closest('.eo-context');
        card.querySelectorAll('.eo-rows .hg-unit, .eo-rows .eo-techniques li, .eo-rows .eo-absent').forEach(function (el) {
            el.classList.toggle('d-none', q !== '' && el.textContent.toLowerCase().indexOf(q) === -1);
        });
        card.querySelectorAll('.eo-rows .hg-group').forEach(function (group) {
            group.classList.toggle('d-none', q !== '' && !group.querySelector('.hg-unit:not(.d-none)'));
        });
        card.querySelectorAll('.eo-rows .eo-tech-group').forEach(function (group) {
            group.classList.toggle('d-none', q !== '' && !group.querySelector('li:not(.d-none)'));
        });
    }

    // A group whose name matches keeps all its types.
    function onFilterTypes(e) {
        var input = e.target.closest && e.target.closest('[data-eo-type-filter]');
        if (!input) return;
        var q = input.value.trim().toLowerCase();
        var card = input.closest('.eo-inventory');
        var shownGroups = 0;
        card.querySelectorAll('.eo-group').forEach(function (group) {
            var whole = q === '' || group.querySelector('.eo-group-name').textContent.toLowerCase().indexOf(q) !== -1;
            var shown = 0;
            group.querySelectorAll('.eo-type, .eo-rule').forEach(function (el) {
                var key = el.getAttribute('data-eo-filter-types') || el.getAttribute('data-eo-filter-object') || el.textContent;
                var hit = whole || key.toLowerCase().indexOf(q) !== -1;
                el.classList.toggle('d-none', !hit);
                shown += hit ? 1 : 0;
            });
            var visible = whole || shown > 0;
            group.classList.toggle('d-none', !visible);
            shownGroups += visible && !group.matches('.eo-group-objects') ? 1 : 0;
        });
        var none = card.querySelector('[data-eo-type-none]');
        if (none) none.classList.toggle('d-none', shownGroups > 0);
    }

    // Entries past the thread's peek stay reachable while a filter is on.
    function onFilterAssessment(e) {
        var input = e.target.closest && e.target.closest('[data-eo-assessment-filter]');
        if (!input) return;
        var q = input.value.trim().toLowerCase();
        var card = input.closest('.eo-assessment');
        var expand = card.querySelector('[data-adr-expand]');
        var open = !!expand && expand.getAttribute('aria-expanded') === 'true';
        var shown = 0;
        card.querySelectorAll('[data-ad-entry]').forEach(function (el) {
            var hit = q === '' || el.textContent.toLowerCase().indexOf(q) !== -1;
            el.classList.toggle('d-none', !hit);
            if (el.classList.contains('adr-more')) el.hidden = q === '' ? !open : !hit;
            shown += hit ? 1 : 0;
        });
        card.querySelectorAll('.adr-foot').forEach(function (foot) {
            foot.classList.toggle('d-none', q !== '');
        });
        var none = card.querySelector('[data-eo-assessment-none]');
        if (none) none.classList.toggle('d-none', shown > 0);
    }

    // The onboarding tour asks for an anchor in a closed card menu.
    function onReveal(e) {
        var menu = e.target.closest && e.target.closest('.eo-context .dropdown');
        if (menu && window.bootstrap) {
            bootstrap.Dropdown.getOrCreateInstance(menu.querySelector('[data-bs-toggle="dropdown"]')).show();
        }
    }

    function reloadCards() {
        document.querySelectorAll('#eo-context-card, #eo-inventory-card, #eo-object-views, .eo-details-activity[data-eo-loaded]')
            .forEach(loadFragment);
    }

    /* ── tabs and filters ───────────────────────────────────── */
    function showTab(id) {
        var link = document.querySelector('.nav-link[href="#tab-' + id + '"]');
        if (!link || !window.bootstrap) return;
        window.bootstrap.Tab.getOrCreateInstance(link).show();
        var strip = link.closest('.nav');
        if (strip) strip.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }

    function tabContainer(id) {
        var pane = document.getElementById('tab-' + id);
        return pane ? pane.querySelector('.ajax-tab-content[data-url]') : null;
    }

    function unfilteredUrl(container) {
        if (!container.hasAttribute('data-eo-base-url')) {
            // The one object a link opened the page on is not part of the tab's scope.
            container.setAttribute('data-eo-base-url', container.getAttribute('data-url').replace(/\/object:[^/]*/, ''));
        }
        return container.getAttribute('data-eo-base-url');
    }

    // filter: named params to append, e.g. { type: 'domain,url' } or { narrower: 1 }
    function openFiltered(tab, filter) {
        var container = tabContainer(tab);
        if (container) {
            var url = unfilteredUrl(container);
            Object.keys(filter || {}).forEach(function (key) {
                url += '/' + key + ':' + encodeURIComponent(filter[key]);
            });
            if (container.getAttribute('data-url') !== url) {
                container.setAttribute('data-url', url);
                delete container.dataset.loaded;
                if (typeof window.loadAjaxContainer === 'function') window.loadAjaxContainer(container);
            }
        }
        showTab(tab);
    }

    function onClick(e) {
        var keepTab = e.target.closest('a[data-eo-keep-tab]');
        if (keepTab) {
            // A #tab-<id> hash would make the browser scroll to that pane on load.
            var tabId = (window.location.hash.match(/^#tab-(.+)$/) || [])[1];
            keepTab.href = keepTab.href.split('#')[0] + (tabId ? '#open-tab-' + tabId : '');
            return;
        }
        var tagFilter = e.target.closest('[data-eo-filter-tags]');
        if (tagFilter) {
            e.preventDefault();
            openFiltered(tagFilter.getAttribute('data-eo-filter-tab') || 'attributes', { tags: tagFilter.getAttribute('data-eo-filter-tags') });
            return;
        }
        var objectFilter = e.target.closest('[data-eo-filter-object]');
        if (objectFilter) {
            e.preventDefault();
            var name = objectFilter.getAttribute('data-eo-filter-object');
            openFiltered('objects', name ? { name: name } : {});
            return;
        }
        var filter = e.target.closest('[data-eo-filter-types]');
        if (filter) {
            e.preventDefault();
            openFiltered(filter.getAttribute('data-eo-filter-tab') || 'objects', { type: filter.getAttribute('data-eo-filter-types') });
            return;
        }
        var rollup = e.target.closest('[data-eo-rollup]');
        if (rollup) {
            var card = rollup.closest('[data-eo-fragment]');
            if (!card) return;
            rollup.disabled = true;
            card.setAttribute('data-eo-fragment', rollup.getAttribute('data-eo-rollup'));
            loadFragment(card).then(function () {
                document.dispatchEvent(new CustomEvent('misp:overview-rolled-up', { detail: { source: 'context' } }));
            });
            return;
        }
        var tab = e.target.closest('[data-eo-tab]');
        if (tab) {
            showTab(tab.getAttribute('data-eo-tab'));
        }
    }

    /* ── report ─────────────────────────────────────────────── */
    // The lead report renders on load; the picker swaps another one in.
    function initReport() {
        var card = document.getElementById('eo-report-card');
        var reader = window.MispReportReader;
        if (!card || !card.hasAttribute('data-eo-report-id') || !reader) return;
        var preview = card.querySelector('[data-eo-report-preview]');
        var clamp = card.querySelector('.eo-report-clamp');
        var title = card.querySelector('[data-eo-report-name]');
        var sub = card.querySelector('[data-eo-report-sub]');
        var read = card.querySelector('[data-report-read]');
        var shown = card.getAttribute('data-eo-report-id');
        var token = 0;

        reader.seed({
            id: shown,
            eventId: card.getAttribute('data-eo-event-id'),
            name: title.textContent,
            content: card.getAttribute('data-eo-report-content') || ''
        });

        function show(id) {
            var t = ++token;
            card.classList.remove('is-clamped');
            return reader.load(id).then(function (report) {
                if (t !== token) return null;
                return reader.render(report, preview);
            }).then(function () {
                if (t !== token) return;
                clamp.style.minHeight = '';
                reader.fade(card, clamp);
            }, function () {
                if (t !== token) return;
                clamp.style.minHeight = '';
                failure(preview);
            });
        }

        card.addEventListener('click', function (e) {
            var item = e.target.closest('[data-eo-report-pick]');
            if (!item) return;
            var id = item.getAttribute('data-eo-report-pick');
            if (id === shown) return;
            shown = id;
            card.querySelectorAll('[data-eo-report-pick]').forEach(function (other) {
                other.setAttribute('aria-current', other === item ? 'true' : 'false');
            });
            ['data-report-name', 'data-report-sub'].forEach(function (attr) {
                read.setAttribute(attr, item.getAttribute(attr));
            });
            read.setAttribute('data-report-read', id);
            title.textContent = item.getAttribute('data-report-name');
            title.title = title.textContent;
            sub.innerHTML = item.getAttribute('data-report-sub');
            // Hold the card's height while the next report loads.
            clamp.style.minHeight = clamp.offsetHeight + 'px';
            preview.innerHTML = '<div class="text-center text-muted py-4"><div class="misp-loader misp-loader-sm" role="status"></div></div>';
            show(id);
        });

        show(shown);
    }

    /* ── graph ──────────────────────────────────────────────── */
    function readJson(raw, fallback) {
        try { return JSON.parse(raw || fallback); } catch (e) { return JSON.parse(fallback); }
    }

    function explorerConfig(eventId) {
        var pe = document.getElementById('pe-card');
        var d = pe ? pe.dataset : {};
        return {
            eventId: String(eventId),
            baseurl: base(),
            canEdit: false,
            canAnalyst: false,
            uiPriorities: readJson(d.peUiPriorities, '{}'),
            labelPlan: readJson(d.peLabelPlan, 'null'),
            permitted: readJson(d.pePermitted, 'null'),
            valueCard: d.peValueCard === '1',
            canEnrich: false,
            orgUuid: d.peOrgUuid || '',
            siteAdmin: d.peSiteAdmin === '1'
        };
    }

    // A handful of nodes can afford the room a heavy graph cannot.
    var ROOMY_GRAPH_MAX = 12;

    // Fewer alike nodes than this stay drawn one by one.
    var FOLD_MIN_SIZE = 3;

    function viewerOptions(opts, kit, seed) {
        var nodes = (seed && seed.data && seed.data.nodes) || [];
        opts.UI.mode = 'viewer';
        opts.UI.extraPanels = [];
        opts.UI.sidebar = { collapsed: true };
        // Alike objects hanging off the same nodes fold into one group; a
        // double-click opens it.
        opts.UI.simplify.rules = [
            { kind: 'neighbours', minSize: FOLD_MIN_SIZE },
            { kind: 'chains', minSize: FOLD_MIN_SIZE }
        ];
        opts.simulation.layout = { type: 'structured', gap: nodes.length <= ROOMY_GRAPH_MAX ? 30 : 10 };
        opts.render.maxZoom = 1.5;
    }

    // The palette's colours lean on CSS variables, which a canvas cannot read.
    function resolvedOrigins(origins, host) {
        if (!origins) return null;
        var probe = document.createElement('span');
        host.appendChild(probe);
        var out = {};
        Object.keys(origins).forEach(function (id) {
            probe.style.color = '';
            probe.style.color = origins[id].color;
            out[id] = Object.assign({}, origins[id], { color: getComputedStyle(probe).color });
        });
        probe.remove();
        return out;
    }

    // Pivotick lays a graph out in its container's size: one in a tab not
    // shown waits until it has one. Measured a frame later, once the page
    // has opened the tab its address names.
    function whenSized(el, fn) {
        requestAnimationFrame(function () {
            if (el.offsetWidth > 0 || typeof ResizeObserver !== 'function') {
                fn();
                return;
            }
            var watcher = new ResizeObserver(function () {
                if (el.offsetWidth > 0) {
                    watcher.disconnect();
                    fn();
                }
            });
            watcher.observe(el);
        });
    }

    function initGraph() {
        var card = document.getElementById('eo-graph-card');
        if (!card) return;
        var loader = card.querySelector('[data-eo-graph-loader]');
        var canvases = {
            structure: card.querySelector('[data-eo-graph-canvas="structure"]'),
            saved: card.querySelector('[data-eo-graph-canvas="saved"]')
        };
        var stage = card.querySelector('.eo-graph-stage');
        var message = card.querySelector('[data-eo-graph-message]');
        var blank = card.querySelector('[data-eo-graph-empty]');
        // What the structure view shows instead of a graph: 'message', 'blank' or nothing.
        var instead = null;
        var mode = 'structure';
        var sub = card.querySelector('[data-eo-graph-sub]');
        var buttons = card.querySelectorAll('[data-eo-graph-mode]');
        var structureSub = '';
        var saved = null;
        var savedCount = 0;
        var savedShown = null;
        var savedHandle = null;
        var savedToken = 0;
        var pick = card.querySelector('[data-eo-graph-pick]');
        var open = card.querySelector('[data-eo-graph-open]');
        var strip = card.parentElement.querySelector('[data-eo-graph-strip]');
        var reportCol = document.querySelector('[data-eo-col="report"]');
        var structureEmpty = card.getAttribute('data-eo-structure-empty') === '1';
        var foldable = card.getAttribute('data-eo-graph-foldable') === '1';
        var savedDrawn = false;

        // With nothing to draw, the card folds into a strip under a full-width report.
        function layout() {
            var compact = foldable && structureEmpty && !savedDrawn;
            card.classList.toggle('d-none', compact);
            if (strip) strip.classList.toggle('d-none', !compact);
            if (reportCol) reportCol.classList.toggle('col-xl-5', !compact);
            card.parentElement.classList.toggle('col-xl-7', !compact);
        }

        function noStructure() {
            structureEmpty = true;
            showBlank();
            layout();
        }

        function showInstead() {
            var structure = mode === 'structure';
            stage.classList.toggle('is-empty', structure && !!instead);
            message.classList.toggle('d-none', !structure || instead !== 'message');
            if (blank) blank.classList.toggle('d-none', !structure || instead !== 'blank');
        }

        function say(text) {
            if (loader) loader.classList.add('d-none');
            message.textContent = text;
            instead = 'message';
            showInstead();
        }

        function showBlank() {
            if (loader) loader.classList.add('d-none');
            instead = 'blank';
            showInstead();
        }

        function select(next) {
            mode = next;
            buttons.forEach(function (b) { b.classList.toggle('active', b.getAttribute('data-eo-graph-mode') === mode); });
            Object.keys(canvases).forEach(function (k) { canvases[k].classList.toggle('d-none', k !== mode); });
            showInstead();
            sub.textContent = mode === 'saved' && saved
                ? fmt(card.getAttribute('data-eo-text-saved'), [saved.name || saved.uuid, (saved.Orgc && saved.Orgc.name) || ''])
                    + ' · ' + nodeCount(saved.node_count || 0)
                    + (savedCount > 1 ? ' · ' + fmt(card.getAttribute('data-eo-text-saved-count'), [savedCount]) : '')
                : structureSub;
            sub.title = sub.textContent;
            if (mode === 'saved') mountSaved();
            pointOpen();
        }

        // Opens the graph shown here in this page's Pivot Explorer tab.
        function pointOpen() {
            if (!open) return;
            var url = new URL(window.location.href);
            if (mode === 'saved' && saved) {
                url.searchParams.set('graph', saved.uuid);
                open.title = fmt(open.getAttribute('data-eo-title-saved'), [saved.name || saved.uuid]);
            } else {
                url.searchParams.delete('graph');
                open.title = open.getAttribute('data-eo-title-structure');
            }
            url.hash = 'tab-pivot-explorer';
            open.href = url.toString();
            open.setAttribute('aria-label', open.title);
        }

        if (open) {
            open.addEventListener('click', function (e) {
                if (e.button !== 0 || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
                e.preventDefault();
                var uuid = mode === 'saved' && saved ? saved.uuid : null;
                if (window.MispEventPivot) window.MispEventPivot.open(uuid);
                else showTab('pivot-explorer');
            });
        }
        pointOpen();

        function nodeCount(n) {
            return fmt(card.getAttribute(n === 1 ? 'data-eo-text-node-one' : 'data-eo-text-node-count'), [n]);
        }

        function mountSaved() {
            if (!saved || savedShown === saved.uuid || !window.IntelGraph) return;
            savedShown = saved.uuid;
            if (savedHandle) savedHandle.destroy();
            savedHandle = null;
            canvases.saved.textContent = '';
            var token = ++savedToken;
            window.IntelGraph.mount(canvases.saved, { graph: saved.uuid, ui: { mode: 'viewer' } }).then(function (handle) {
                if (token === savedToken) savedHandle = handle;
                else handle.destroy();
            }, function () {
                if (token === savedToken) canvases.saved.textContent = card.getAttribute('data-eo-text-failed');
            });
        }

        function fillPick(graphs) {
            pick.textContent = '';
            graphs.forEach(function (g) {
                var item = document.createElement('button');
                item.type = 'button';
                item.className = 'dropdown-item';
                item.setAttribute('aria-current', g === saved ? 'true' : 'false');
                var mark = document.createElement('span');
                mark.className = 'eo-graph-pick-mark';
                if (g === saved) {
                    var check = document.createElement('i');
                    check.className = 'fas fa-check';
                    mark.appendChild(check);
                }
                var name = document.createElement('span');
                name.className = 'eo-graph-pick-name';
                name.textContent = g.name || g.uuid;
                var org = document.createElement('span');
                org.className = 'eo-graph-pick-org';
                org.textContent = (g.Orgc && g.Orgc.name) || '';
                var label = document.createElement('span');
                label.className = 'eo-graph-pick-label';
                label.append(name, org);
                var size = document.createElement('span');
                size.className = 'badge rounded-pill text-bg-secondary';
                size.textContent = String(g.node_count || 0);
                size.title = nodeCount(g.node_count || 0);
                item.append(mark, label, size);
                item.addEventListener('click', function () {
                    saved = g;
                    fillPick(graphs);
                    select('saved');
                });
                var li = document.createElement('li');
                li.appendChild(item);
                pick.appendChild(li);
            });
        }

        buttons.forEach(function (b) {
            b.addEventListener('click', function () {
                if (!b.disabled && !b.hasAttribute('data-bs-toggle')) select(b.getAttribute('data-eo-graph-mode'));
            });
        });

        // An event held in memory brings its graph along.
        var inline = card.getAttribute('data-eo-graph-data');
        if (structureEmpty) showBlank();
        else (inline ? Promise.resolve(readJson(inline, '{}')) : fetchJson(card.getAttribute('data-eo-graph-url'))).then(function (res) {
            if (!res.graph) {
                if (res.total > 0) say(fmt(card.getAttribute('data-eo-text-summary'), [res.total]));
                else noStructure();
                return;
            }
            var objects = res.graph.Event.Object || [];
            var refs = objects.reduce(function (n, o) { return n + (o.ObjectReference || []).length; }, 0);
            // Analyst relationships come on both ends, outbound and inbound.
            var relationships = {};
            var collect = function (record) {
                (record.Relationship || []).concat(record.RelationshipInbound || []).forEach(function (rel) {
                    if (rel.uuid) relationships[rel.uuid] = true;
                });
            };
            (res.graph.Event.Attribute || []).forEach(collect);
            objects.forEach(function (o) {
                collect(o);
                (o.Attribute || []).forEach(collect);
            });
            refs += Object.keys(relationships).length;
            if (!refs) {
                noStructure();
                return;
            }
            structureSub = fmt(card.getAttribute('data-eo-text-counts'), [objects.length, refs]);
            if (!saved) sub.textContent = sub.title = structureSub;
            if (!window.MispPivotExplorer || typeof window.Pivotick !== 'function') {
                say(card.getAttribute('data-eo-text-failed'));
                return;
            }
            var explorer = window.MispPivotExplorer.create({
                containerEl: canvases.structure,
                loaderEl: loader,
                fitHeight: false,
                provenance: false,
                chips: false,
                origins: resolvedOrigins(res.origins, card),
                event: res.graph,
                config: explorerConfig(card.getAttribute('data-eo-event-id')),
                options: viewerOptions,
                afterMount: function () {}
            });
            card.eoExplorer = explorer;
            whenSized(canvases.structure, function () { explorer.init(); });
        }, function () { say(card.getAttribute('data-eo-text-failed')); });

        var uuid = card.getAttribute('data-eo-event-uuid');
        if (uuid) {
            fetchJson(base() + '/analyst_graphs/forTarget/Event/' + encodeURIComponent(uuid) + '.json').then(function (res) {
                var graphs = (res && res.Graph) || [];
                if (!graphs.length) return;
                // The organisation's own, else the event creator's; anyone
                // else's stays in the picker.
                var picked = graphs.filter(function (g) { return res.pick && g.uuid === res.pick; })[0] || null;
                saved = picked || graphs[0];
                var button = card.querySelector('[data-eo-graph-mode="saved"]');
                button.disabled = false;
                button.title = button.getAttribute('data-eo-title-ready');
                savedCount = graphs.length;
                if (graphs.length > 1 && pick) {
                    button.title = button.getAttribute('data-eo-title-pick');
                    button.setAttribute('data-bs-toggle', 'dropdown');
                    button.setAttribute('aria-expanded', 'false');
                    card.querySelector('[data-eo-graph-caret]').classList.remove('d-none');
                    fillPick(graphs);
                }
                if (picked) {
                    savedDrawn = true;
                    layout();
                    select('saved');
                }
            }, function () { /* no saved graphs to offer */ });
        }
    }

    /* ── boot ───────────────────────────────────────────────── */
    function reopenTab() {
        var tabId = (window.location.hash.match(/^#open-tab-(.+)$/) || [])[1];
        if (!tabId) return;
        var link = document.querySelector('.nav-link[href="#tab-' + CSS.escape(tabId) + '"]');
        if (link && window.bootstrap) bootstrap.Tab.getOrCreateInstance(link).show();
        // Chrome still scrolls to a fragment that turns up before load.
        var settle = function () {
            setTimeout(function () {
                history.replaceState(null, '', window.location.pathname + window.location.search + '#tab-' + tabId);
            }, 0);
        };
        if (document.readyState === 'complete') {
            settle();
        } else {
            window.addEventListener('load', settle, { once: true });
        }
    }

    window.MispEventOverview = { openFiltered: openFiltered };

    function boot() {
        // index-filters.js takes the URL a tab first loads as its scope, with no chips: pin it
        // to the unfiltered URL so openFiltered() and a link to one object stay removable.
        document.querySelectorAll('[id^="tab-"] .ajax-tab-content[data-url]').forEach(function (container) {
            container.dataset.ifpOrigin = unfilteredUrl(container);
        });
        reopenTab();
        if (!document.querySelector('.eo-card')) return;
        document.querySelectorAll('#eo-context-card, #eo-inventory-card, #eo-object-views')
            .forEach(loadFragment);
        document.querySelectorAll('[data-eo-fragment-lazy]').forEach(function (el) {
            var holder = el.closest('.collapse');
            if (!holder) return;
            holder.addEventListener('show.bs.collapse', function once() {
                holder.removeEventListener('show.bs.collapse', once);
                loadFragment(el);
            });
        });
        document.addEventListener('click', onClick);
        document.addEventListener('input', onFilterLabels);
        document.addEventListener('input', onFilterTypes);
        document.addEventListener('input', onFilterAssessment);
        document.addEventListener('onboarding:reveal', onReveal);
        document.addEventListener('mouseover', onHover);
        document.addEventListener('mouseout', onLeave);
        document.addEventListener('misp:attributes-changed', reloadCards);
        document.addEventListener('misp:overview-rolled-up', function (e) {
            if (e.detail && e.detail.source !== 'context') {
                document.querySelectorAll('#eo-context-card').forEach(loadFragment);
            }
        });
        initReport();
        initGraph();
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', boot);
    } else {
        boot();
    }
})();
