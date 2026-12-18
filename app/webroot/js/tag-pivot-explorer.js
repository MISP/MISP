// Tag Pivot Explorer — a tag drawn with the events that carry it, on the
// event or on one of its attributes, newest first.
//
// Built on window.MispPivotExplorer (pivot-explorer.js): this file is the
// tag's host — its seed, its pivots and its options — and the explorer's
// builders do the drawing. The page (Tags/view_graph.ctp) owns the markup;
// its config is read off #tpe-card's data-* attributes.
//
//   MispTagPivotExplorer.explorer(config)  the graph, into config.containerEl

(function () {
    'use strict';

    // The events carrying the tag, as the "Events with this tag" pivot asks.
    function fetchSeed(kit, name) {
        return kit.postJson('/events/taggedEvents/0.json', { tags: [name] });
    }

    function dataOf(node) {
        return (node && node.getData ? node.getData() : node) || {};
    }

    function graphData(tag, seed, kit) {
        var land = kit.landing();
        var centre = kit.tagNode(tag);
        centre.data.centre = true;
        land.node(centre);
        (seed.events || []).forEach(function (card) {
            var id = land.node(kit.eventCardNode(card));
            var how = (card.matched || {})[tag.name];
            land.edge(kit.tagEdge(id, centre.id, how === 'attribute' ? 'via attribute' : ''));
        });
        return land.result();
    }

    function tagPivots(kit) {
        var p = kit.pivots;
        return [p.taggedEvents(), p.tags(), p.relatedClusters(), p.relatingClusters(), p.feedEvents(),
                p.surroundings(), p.cardElements('ids'), p.cardElements('network'), p.cardElements('all'),
                p.whereElse(), p.enrich()].filter(Boolean);
    }

    function tagOptions(config) {
        return function (opts, kit) {
            opts.render.fitAnchor = kit.tagNodeId(config.tag);
            opts.exportName = 'tag-' + config.tag.id;
            opts.UI.extraPanels = [kit.sharedPanel()];
            var dbclick = opts.callbacks.onNodeDbclick;
            opts.callbacks.onNodeDbclick = function (e, node) {
                var d = dataOf(node);
                if (d.type === 'cluster' && kit.clusterRef(d)) {
                    window.location.href = config.baseurl + '/galaxy_clusters/view/' + encodeURIComponent(kit.clusterRef(d));
                    return;
                }
                dbclick(e, node);
            };
        };
    }

    function afterMount(config) {
        return function (graph, kit, seed) {
            if (!graph.notifier) return;
            var drawn = (seed.raw.events || []).length;
            var total = seed.raw.total || 0;
            if (!drawn) {
                graph.notifier.info(config.text.emptyTitle, config.text.empty);
            } else if (total > drawn) {
                graph.notifier.info(config.text.truncatedTitle,
                    config.text.truncated.replace('%s', String(drawn)).replace('%s', String(total)));
            }
        };
    }

    function host(config) {
        return {
            cardEl:      config.cardEl,
            containerEl: config.containerEl,
            loaderEl:    config.loaderEl,
            provenance:  false,
            links:       true,
            config: {
                baseurl:        config.baseurl,
                canAnalyst:     config.canAnalyst,
                analystSharing: config.analystSharing,
                labelPlan:      config.labelPlan,
                permitted:      config.permitted,
                orgUuid:        config.orgUuid,
                siteAdmin:      config.siteAdmin,
                valueCard:      config.valueCard,
                canEnrich:      config.canEnrich,
                text:           config.text
            },
            load: function (kit) {
                return fetchSeed(kit, config.tag.name).then(function (seed) {
                    return { raw: seed, event: { Event: {} }, data: graphData(config.tag, seed, kit) };
                });
            },
            collect:    true,
            pivots:     tagPivots,
            options:    tagOptions(config),
            afterMount: afterMount(config)
        };
    }

    function explorer(config) {
        return window.MispPivotExplorer.create(host(config));
    }

    function readJson(raw, fallback, what) {
        try {
            return JSON.parse(raw || fallback);
        } catch (e) {
            console.error('[tag-pivot-explorer] unreadable ' + what + ':', e);
            return JSON.parse(fallback);
        }
    }

    function boot() {
        var cardEl = document.getElementById('tpe-card');
        if (!cardEl || !window.MispPivotExplorer) return;
        var d = cardEl.dataset;
        explorer({
            cardEl:         cardEl,
            loaderEl:       document.getElementById('tag-pivot-explorer-loader'),
            containerEl:    document.getElementById('tag-pivot-explorer-graph'),
            tag:            readJson(d.tpeTag, '{}', 'tag'),
            baseurl:        d.tpeBaseurl || '',
            canAnalyst:     d.tpeCanAnalyst === '1',
            analystSharing: readJson(d.tpeAnalystSharing, '{}', 'analyst sharing options'),
            labelPlan:      readJson(d.tpeLabelPlan, 'null', 'analyst profile priorities'),
            permitted:      readJson(d.tpePermitted, 'null', 'analyst profile priorities'),
            orgUuid:        d.tpeOrgUuid || '',
            siteAdmin:      d.tpeSiteAdmin === '1',
            valueCard:      d.tpeValueCard === '1',
            canEnrich:      d.tpeCanEnrich === '1',
            text: {
                libMissing:     d.tpeLibMissing || 'Graph library failed to load.',
                loadFailed:     d.tpeLoadFailed || 'Failed to load the tag graph.',
                emptyTitle:     d.tpeEmptyTitle || 'No event carries this tag',
                empty:          d.tpeEmpty || 'Neither an event you can see nor one of its attributes carries it.',
                truncatedTitle: d.tpeTruncatedTitle || 'Not every event is drawn',
                truncated:      d.tpeTruncated || 'The newest %s of %s events are on the canvas.'
            }
        }).init();
    }

    window.MispTagPivotExplorer = { explorer: explorer, host: host, graphData: graphData };

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', boot);
    } else {
        boot();
    }
}());
