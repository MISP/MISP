/*
 * The Enrichment tab's timeline, at the top of Summary: every date the
 * stored answers returned, read off the Findings rows, one lane per topic.
 * This draws a plain line per dated lane; value-intelligence.js and
 * value-findings.js call in through window.VP.timeline.
 */
(function () {
    'use strict';

    function fmt(str) {
        var args = Array.prototype.slice.call(arguments, 1);
        return String(str).replace(/%(?:(\d)\$)?s/g, function (m, pos) {
            return pos ? args[pos - 1] : args.shift();
        });
    }

    function num(n) {
        return Number(n).toLocaleString('en-US');
    }

    function day(at) {
        return new Date(at * 1000).toISOString().slice(0, 10);
    }

    function strings(panel) {
        var node = panel.querySelector('[data-vp-e-strings]');
        try {
            return node ? JSON.parse(node.textContent).timeline || {} : {};
        } catch (e) {
            return {};
        }
    }

    /**
     * The timeline's data, or null when the Summary has none.
     *
     * @param {Element} panel
     * @return {?Object}
     */
    function read(panel) {
        var node = panel.querySelector('[data-vp-etl-data]');
        if (!node) {
            return null;
        }
        try {
            return JSON.parse(node.textContent);
        } catch (e) {
            return null;
        }
    }

    /**
     * Draw into Summary's timeline mount, unless something else has taken
     * it over (`data-vp-etl-ready`).
     *
     * @param {Element} panel
     */
    function mount(panel) {
        var root = panel.querySelector('[data-vp-etl-root]');
        var data = read(panel);
        if (!root || !data || root.dataset.vpEtlReady) {
            return;
        }
        var S = strings(panel);
        root.textContent = '';
        var dated = data.lanes.filter(function (lane) { return lane.dated > 0; });
        if (!data.lanes.length) {
            return;
        }
        var title = document.createElement('div');
        title.className = 'vp-etl-title';
        title.textContent = S.title || '';
        root.appendChild(title);
        if (!dated.length) {
            var none = document.createElement('div');
            none.className = 'vp-etl-none';
            none.textContent = S.none || '';
            root.appendChild(none);
            return;
        }
        dated.forEach(function (lane) {
            var parts = [];
            if (lane.spans) {
                parts.push(lane.spans === 1 ? S.span : fmt(S.spans, num(lane.spans)));
            }
            if (lane.instants) {
                parts.push(lane.instants === 1 ? S.instant : fmt(S.instants, num(lane.instants)));
            }
            var line = document.createElement('div');
            line.className = 'vp-etl-lane';
            line.textContent = fmt(S.lane, lane.label, num(lane.dated),
                num(lane.dated + lane.undated), day(lane.from), day(lane.to))
                + (parts.length ? ' · ' + parts.join(', ') : '');
            root.appendChild(line);
        });
    }

    window.VP = window.VP || {};
    window.VP.timeline = {mount: mount, read: read};
})();
