// The event page's Pivot Explorer tab (Elements/Events/View/event_pivot_explorer.ctp):
// the event's own graph, its structure, or a graph saved on it, one at a time.
// The head's picker swaps one for the other in place. A saved graph is drawn
// as on its own page, under the same bar (intel-graph-bar.js); the URL carries
// ?graph=<uuid> while one is drawn.
//
// #pe-card's data-* attributes:
//   [data-pe-event-id]     event whose graph is fetched from /events/graph/{id}.json
//   [data-pe-event-uuid]   the same event, whose saved graphs the picker lists
//   [data-pe-baseurl]      MISP $baseurl, prefixed onto every request
//   [data-pe-can-edit]     "1" when the viewer may add object references
//   [data-pe-can-modify]   "1" when the viewer may draw references on a saved graph
//   [data-pe-can-tag]      "1" when the viewer may edit the event's tags
//   [data-pe-can-cluster]  "1" when the viewer may edit its galaxy clusters
//   [data-pe-value-card]   "1" when MISP.value_hover_card is on
//   [data-pe-can-enrich]   "1" when the viewer may run enrichment modules
//   [data-pe-lib-missing]  translated error: pivotick failed to load
//   [data-pe-load-failed]  translated error: the event fetch failed
//   [data-pe-text]         the head's words, translated
//
//   window.MispEventPivot.open(uuid)  draws that saved graph (null: the
//                                     structure) and shows the tab
//   window.MispEventPivot.eventUuid   the event the tab draws

(function () {
    'use strict';

    var UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

    function readJson(raw, fallback, what) {
        try {
            return JSON.parse(raw || fallback);
        } catch (e) {
            console.error('[event-pivot-explorer] unreadable ' + what + ':', e);
            return JSON.parse(fallback);
        }
    }
    function lower(s) { return String(s || '').toLowerCase(); }
    function fmt(template, value) { return String(template || '').replace('%s', value); }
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
    function dispose(h) {
        try { h.destroy(); } catch (e) { /* not drawn yet */ }
        if (h.ready) h.ready.then(function () { try { h.destroy(); } catch (e) { /* gone */ } }, function () {});
    }

    function start() {
        var card = document.getElementById('pe-card');
        if (!card || window.MispEventPivot) return;
        var d = card.dataset;
        var text = readJson(d.peText, '{}', 'words');
        var eventUuid = lower(d.peEventUuid);
        var baseurl = d.peBaseurl || '';
        var config = {
            eventId:        d.peEventId || '',
            baseurl:        baseurl,
            canEdit:        d.peCanEdit === '1',
            canAnalyst:     d.peCanAnalyst === '1',
            canTag:         d.peCanTag === '1',
            canCluster:     d.peCanCluster === '1',
            analystSharing: readJson(d.peAnalystSharing, '{}', 'analyst sharing options'),
            graphSharing:   readJson(d.peGraphSharing, 'null', 'graph sharing options'),
            uiPriorities:   readJson(d.peUiPriorities, '{}', 'object template priorities'),
            labelPlan:      readJson(d.peLabelPlan, 'null', 'analyst profile priorities'),
            permitted:      readJson(d.pePermitted, 'null', 'analyst profile priorities'),
            valueCard:      d.peValueCard === '1',
            canEnrich:      d.peCanEnrich === '1',
            orgUuid:        d.peOrgUuid || '',
            siteAdmin:      d.peSiteAdmin === '1',
            text: {
                extend: text.extend, collapse: text.collapse, comment: text.comment, more: text.more,
                libMissing: d.peLibMissing || 'Graph library failed to load.',
                loadFailed: d.peLoadFailed || 'Failed to load event graph.'
            }
        };
        // A saved graph's editors get what its own page gives them; anyone
        // else reads it.
        var editorOptions = {
            canEdit:        d.peCanModify === '1',
            canAnalyst:     config.canAnalyst,
            analystSharing: config.analystSharing,
            graphSharing:   config.graphSharing,
            labelPlan:      config.labelPlan,
            permitted:      config.permitted
        };
        var readerOptions = { labelPlan: config.labelPlan, permitted: config.permitted };

        var head = card.querySelector('[data-pe-head]');
        var whatIcon = head.querySelector('[data-pe-what-icon]');
        var pickBtn = head.querySelector('[data-pe-pick]');
        var pickName = head.querySelector('[data-pe-pick-name]');
        var menu = head.querySelector('[data-pe-pick-menu]');
        var say = head.querySelector('[data-pe-say]');
        var barWrap = head.querySelector('[data-pe-bar]');
        var structureEl = card.querySelector('[data-pe-structure]');
        var savedEl = card.querySelector('[data-pe-saved]');
        var savedLoader = savedEl.querySelector('[data-pe-saved-loader]');
        var savedGraph = savedEl.querySelector('[data-pe-saved-graph]');
        var loaderMarkup = savedLoader.innerHTML;

        var structure = window.MispPivotExplorer.create({
            cardEl:      card,
            loaderEl:    document.getElementById('pivot-explorer-loader'),
            containerEl: document.getElementById('pivot-explorer-graph'),
            collect:     true,
            openGraph:   open,
            config:      config
        });

        // Icons until asked: cards cost more to draw and lay out on a large event.
        var cardsBtn = head.querySelector('[data-pe-cards]');
        cardsBtn.addEventListener('click', function () {
            var on = cardsBtn.getAttribute('aria-pressed') !== 'true';
            cardsBtn.setAttribute('aria-pressed', String(on));
            cardsBtn.classList.toggle('active', on);
            structure.setCards(on);
        });

        var bar = window.IntelGraphBar.create(barWrap.querySelector('[data-ig-bar]'), {
            reload: function () { drawSaved(true); },
            onState: function (state) {
                head.classList.toggle('is-dirty', state === 'dirty');
                head.classList.toggle('is-conflict', state === 'conflict');
            }
        });

        // uuid: the saved graph drawn, null for the structure; graph: its
        // summary; mounted: the uuid the canvas holds or is building
        var S = { uuid: null, graph: null, handle: null, mounted: null, token: 0 };
        var asked = lower(new URLSearchParams(window.location.search).get('graph'));
        if (UUID.test(asked)) S.uuid = asked;

        function IG() { return window.IntelGraph; }
        function graphs() {
            if (!IG() || !eventUuid) return Promise.resolve([]);
            return IG().forTarget('Event', eventUuid).then(function (out) { return (out && out.Graph) || []; });
        }
        function nodes(n) { return fmt(n === 1 ? text.nodeOne : text.nodeMany, n); }
        function shownName() { return S.graph ? (S.graph.name || S.graph.uuid) : ''; }

        function tabShown() {
            var pane = document.getElementById('tab-pivot-explorer');
            return !!pane && pane.classList.contains('active');
        }
        function showTab() {
            var link = document.querySelector('.nav-link[href="#tab-pivot-explorer"]');
            if (!link || !window.bootstrap) return;
            window.bootstrap.Tab.getOrCreateInstance(link).show();
            var strip = link.closest('.nav');
            if (strip) strip.scrollIntoView({ behavior: 'smooth', block: 'start' });
        }
        function setUrl() {
            var url = new URL(window.location.href);
            if (S.uuid) url.searchParams.set('graph', S.uuid);
            else url.searchParams.delete('graph');
            history.replaceState(history.state, '', url.toString());
        }
        // Unsaved changes to the graph drawn are dropped only once asked.
        function mayLeave() {
            return !bar.dirty() || window.confirm(fmt(text.dropUnsaved, shownName()));
        }

        /* ── the head ──────────────────────────────────────────── */
        function renderHead() {
            var saved = !!S.uuid;
            whatIcon.className = saved ? 'misp-icon misp-icon-analyst-graph misp-simple' : 'fas fa-circle-nodes';
            pickName.textContent = saved ? (shownName() || text.loading) : text.structure;
            barWrap.hidden = !saved;
            cardsBtn.hidden = saved;
            say.textContent = '';
            if (!saved) {
                say.textContent = text.structureSub;
                return;
            }
            var g = S.graph;
            if (!g) return;
            var payload = S.handle && S.handle.payload();
            var count = payload && payload.document ? payload.document.nodes.length : (g.node_count || 0);
            var org = (g.Orgc && g.Orgc.name) || '';
            say.appendChild(document.createTextNode([org, nodes(count)].filter(Boolean).join(' · ') + ' · '));
            if (!g._canEdit) {
                var lock = el('span', 'pe-head-readonly');
                lock.appendChild(icon('fas fa-lock me-1'));
                lock.appendChild(document.createTextNode(fmt(text.readOnly, org)));
                say.appendChild(lock);
                say.appendChild(document.createTextNode(' · '));
            }
            var a = el('a', null, text.openPage);
            a.href = baseurl + '/analyst_graphs/view/' + encodeURIComponent(g.uuid);
            a.title = text.openPageTitle;
            say.appendChild(a);
        }

        function pickRow(name, sub, current, iconCls, onPick) {
            var b = el('button', 'dropdown-item igw-pick-row');
            b.type = 'button';
            if (current) b.setAttribute('aria-current', 'true');
            b.appendChild(icon((current ? 'fas fa-check' : iconCls) + ' igw-pick-mark'));
            var body = el('span', 'igw-pick-body');
            body.appendChild(el('span', 'igw-pick-name', name));
            if (sub) body.appendChild(el('span', 'igw-pick-sub', sub));
            b.appendChild(body);
            b.addEventListener('click', onPick);
            return b;
        }
        function note(words, failed) {
            return el('p', 'dropdown-item-text igw-pick-note' + (failed ? ' text-danger-emphasis' : ''), words);
        }

        function fillPick() {
            menu.textContent = '';
            if (bar.dirty()) menu.appendChild(note(fmt(text.unsaved, shownName())));
            menu.appendChild(pickRow(text.structure, text.structureSub, !S.uuid, 'fas fa-circle-nodes',
                function () { choose(null, null); }));
            menu.appendChild(el('div', 'dropdown-divider'));
            menu.appendChild(el('h6', 'dropdown-header', text.savedHead));
            var list = el('div');
            list.appendChild(note(text.loading));
            menu.appendChild(list);
            graphs().then(function (all) {
                list.textContent = '';
                if (!all.length) list.appendChild(note(text.none));
                all.forEach(function (g) {
                    var sub = [(g.Orgc && g.Orgc.name) || '', nodes(g.node_count || 0)].filter(Boolean).join(' · ');
                    list.appendChild(pickRow(g.name || g.uuid, sub, lower(g.uuid) === S.uuid,
                        'misp-icon misp-icon-analyst-graph misp-simple', function () { choose(lower(g.uuid), g); }));
                });
            }, function () {
                list.textContent = '';
                list.appendChild(note(text.listFailed, true));
            });
        }
        pickBtn.addEventListener('show.bs.dropdown', fillPick);

        /* ── what is drawn ─────────────────────────────────────── */
        function choose(uuid, g) {
            if (uuid === S.uuid || !mayLeave()) return;
            S.uuid = uuid;
            S.graph = g;
            setUrl();
            draw();
        }

        function open(uuid) {
            uuid = UUID.test(lower(uuid)) ? lower(uuid) : null;
            if (uuid !== S.uuid) {
                if (!mayLeave()) return;
                S.uuid = uuid;
                S.graph = null;
                setUrl();
            }
            if (tabShown()) draw();
            else showTab();
        }

        function draw() {
            renderHead();
            if (S.uuid) drawSaved(false);
            else drawStructure();
        }

        function drawStructure() {
            stopSaved();
            savedEl.hidden = true;
            structureEl.hidden = false;
            structure.init().then(function (drawn) { cardsBtn.disabled = !drawn; });
        }

        function stopSaved() {
            S.token++;
            S.mounted = null;
            var h = S.handle;
            S.handle = null;
            bar.detach();
            if (h) dispose(h);
        }

        function drawSaved(force) {
            structureEl.hidden = true;
            savedEl.hidden = false;
            if (!force && S.mounted === S.uuid) return;
            stopSaved();
            var mine = S.token;
            var uuid = S.uuid;
            S.mounted = uuid;
            savedLoader.innerHTML = loaderMarkup;
            savedLoader.style.display = '';
            savedGraph.style.display = 'none';
            var editable = false;
            var summary = null;
            graphs().then(function (all) {
                if (mine !== S.token) return null;
                summary = all.filter(function (g) { return lower(g.uuid) === uuid; })[0] || null;
                // Not, or no longer, a graph of this event
                if (!summary) {
                    S.uuid = null;
                    S.graph = null;
                    setUrl();
                    draw();
                    return null;
                }
                S.graph = summary;
                renderHead();
                editable = !!summary._canEdit;
                return IG().mount(savedGraph, Object.assign({}, editable ? editorOptions : readerOptions, {
                    graph:     uuid,
                    loaderEl:  savedLoader,
                    cardEl:    card,
                    fitHeight: true,
                    openGraph: open
                }, bar.mountOptions(editable))).then(function (h) {
                    if (mine !== S.token) {
                        dispose(h);
                        return null;
                    }
                    S.handle = h;
                    bar.attach(h, { canEdit: editable, savedAt: summary.modified });
                    return h.ready;
                });
            }).then(function (h) {
                if (!h || mine !== S.token) return;
                bar.ready(h);
                renderHead();
            }).catch(function () {
                if (mine !== S.token) return;
                savedGraph.style.display = 'none';
                savedLoader.style.display = '';
                savedLoader.textContent = '';
                var line = el('p', 'mb-2');
                line.appendChild(icon('fas fa-triangle-exclamation text-danger me-2'));
                line.appendChild(document.createTextNode(text.drawFailed));
                savedLoader.appendChild(line);
                var again = el('button', 'btn btn-sm btn-outline-secondary', text.tryAgain);
                again.type = 'button';
                again.addEventListener('click', function () { drawSaved(true); });
                savedLoader.appendChild(again);
            });
        }

        // Build only once the tab is shown: the canvas lays out in its size.
        document.addEventListener('shown.bs.tab', function (e) {
            if (e.target && e.target.getAttribute('href') === '#tab-pivot-explorer') draw();
        });

        window.MispEventPivot = { open: open, eventUuid: eventUuid };
        renderHead();
        if (tabShown()) draw();
    }

    // assetLoader puts this script above the markup it reads.
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', start);
    } else {
        start();
    }
}());
