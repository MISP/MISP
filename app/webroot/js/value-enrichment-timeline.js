/*
 * The Enrichment tab's timeline, at the top of Summary: one time axis for
 * every date the stored answers hold, read off the Findings rows. Behind
 * it, one band of the crowded topics' rows current each month; on it, the
 * notable spans, every date of the small topics, the asks, MISP's own
 * first and last record, and today. A topic opens on its own lane from
 * the key. Brushing the axis sets a window that scopes the widgets below
 * and Findings. value-intelligence.js calls in through window.VP.timeline.
 */
(function () {
    'use strict';

    var DAY = 86400;
    var PAD = 8;
    var RAIL = 27;
    var AXIS = 18;
    var TRACK = 6;
    var BAR = 3.5;
    var DROW = 13;
    var BODY_MIN = 46;
    var LANE_ROW = 16;
    var LANE_BAND = 26;
    var GROUP_GAP = 6;
    var LABEL_CAP = 26;
    var PUSH_MS = 220;
    var SLOTS = 7;
    var SHAPES = ['circle', 'diamond', 'square', 'triangle', 'hexagon', 'plus', 'star'];
    var WHY = ['current', 'newest', 'longest', 'known'];
    // A topic keeps its colour from one value to the next.
    var SLOT_OF = {
        'shape:resolution-timeline': 0,
        'shape:network-ownership': 1,
        'shape:registration': 2,
        'shape:vulnerability': 0,
        'template:vulnerability-sighting': 1,
        'template:known-exploited-vulnerability': 4,
        'template:annotation': 2,
        'template:epss-score': 3
    };
    var NS = 'http://www.w3.org/2000/svg';

    // The page's words, from the Enrichment frame's strings block.
    var S = {};

    /* ---------------------------------------------------------------
     * Helpers
     * ------------------------------------------------------------- */

    function fmt(str) {
        var args = Array.prototype.slice.call(arguments, 1);
        var i = 0;
        return String(str).replace(/%(?:(\d)\$)?s/g, function (m, pos) {
            return String(pos ? args[pos - 1] : args[i++]);
        });
    }

    function num(n) {
        return Number(n).toLocaleString('en-US');
    }

    function day(at) {
        return new Date(at * 1000).toISOString().slice(0, 10);
    }

    function mon(at) {
        var d = new Date(at * 1000);
        return (S.months || [])[d.getUTCMonth()] + ' ' + d.getUTCFullYear();
    }

    function dur(seconds) {
        var n = Math.round(seconds / DAY);
        if (n <= 0) {
            return S.sameDay;
        }
        return n === 1 ? S.day1 : fmt(S.days, num(n));
    }

    function el(tag, cls, text) {
        var node = document.createElement(tag);
        if (cls) {
            node.className = cls;
        }
        if (text !== undefined && text !== null) {
            node.textContent = text;
        }
        return node;
    }

    function sv(tag, attrs, parent) {
        var node = document.createElementNS(NS, tag);
        Object.keys(attrs || {}).forEach(function (k) {
            node.setAttribute(k, attrs[k]);
        });
        if (parent) {
            parent.appendChild(node);
        }
        return node;
    }

    function button(cls, text) {
        var b = el('button', cls, text);
        b.type = 'button';
        return b;
    }

    // What the known-values request returned, once it has.
    function knownPayload(panel) {
        return panel.vpKnown && panel.vpKnown.state === 'ready' ? panel.vpKnown.known : null;
    }

    // `events` or `common` when MISP holds this row's key value, else ''.
    function knownState(panel, row) {
        var kn = knownPayload(panel);
        var v = kn && row && row.key ? kn.values[row.key.value] : null;
        return !v ? '' : v.events ? 'events' : v.common ? 'common' : '';
    }

    function copy(o) {
        var out = {};
        Object.keys(o).forEach(function (k) {
            out[k] = o[k];
        });
        return out;
    }

    function readJSON(node) {
        try {
            return node ? JSON.parse(node.textContent) : null;
        } catch (e) {
            return null;
        }
    }

    function strings(panel) {
        var all = readJSON(panel.querySelector('[data-vp-e-strings]'));
        return all && all.timeline ? all.timeline : {};
    }

    var measurer = null;
    var families = null;

    function textW(text, size, weight, mono) {
        if (!measurer) {
            measurer = document.createElement('canvas').getContext('2d');
            var cs = getComputedStyle(document.body);
            families = {
                sans: cs.fontFamily,
                mono: cs.getPropertyValue('--bs-font-monospace') || 'monospace'
            };
        }
        measurer.font = (weight || 400) + ' ' + size + 'px ' + (mono ? families.mono : families.sans);
        return measurer.measureText(text).width;
    }

    function clamp(v, lo, hi) {
        return Math.max(lo, Math.min(hi, v));
    }

    // Findings' overlap rule: a span touching the window, or a single date in it.
    function touches(row, w) {
        if (row.first && row.last) {
            if (row.last >= w.from && row.first <= w.to) {
                return true;
            }
        } else {
            var at = row.first || row.last;
            if (at && at >= w.from && at <= w.to) {
                return true;
            }
        }
        var dates = row.dates || [];
        for (var i = 0; i < dates.length; i++) {
            if (dates[i].at && dates[i].at >= w.from && dates[i].at <= w.to) {
                return true;
            }
        }
        return false;
    }

    function hasDate(row) {
        return !!(row.first || row.last || (row.dates && row.dates.length));
    }

    function keyText(row) {
        return row.key ? String(row.key.label || row.key.value) : (row.template || row.kind || '');
    }

    function kindText(row) {
        return (row.template || row.kind || '') + (row.record ? ' · ' + row.record : '');
    }

    // Long keys differ at their end, so the cut keeps it; a URL is named by
    // its last two path parts.
    function shortKey(text) {
        var t = String(text).split('\n')[0];
        var url = /^[a-z][a-z0-9+.-]*:\/\/[^/]+\/(.+)$/i.exec(t);
        if (url) {
            var parts = url[1].replace(/\/+$/, '').split('/');
            var last = parts.pop();
            var head = parts.length ? parts[parts.length - 1] + '/' : '';
            if ((head + last).length <= LABEL_CAP) {
                return head + last;
            }
            var room = LABEL_CAP - head.length - 1;
            if (room < 8) {
                head = '';
                room = LABEL_CAP - 1;
            }
            return head + '…' + last.slice(-room);
        }
        if (t.length <= LABEL_CAP) {
            return t;
        }
        return t.slice(0, 10) + '…' + t.slice(-(LABEL_CAP - 11));
    }

    /* ---------------------------------------------------------------
     * Model: the payload, the rows, what is drawn
     * ------------------------------------------------------------- */

    function build(panel) {
        var data = read(panel);
        if (!data) {
            return null;
        }
        var fd = readJSON(panel.querySelector('[data-vp-ef-data]')) || {};
        var rows = fd.rows || [];
        var byId = {};
        var byTopic = {};
        rows.forEach(function (r) {
            byId[r.id] = r;
            (byTopic[r.topic] = byTopic[r.topic] || []).push(r);
        });
        var topicMods = {};
        (fd.topics || []).forEach(function (t) {
            topicMods[t.id] = t.modules || [];
        });
        var okAt = {};
        (data.asked || []).forEach(function (a) {
            if (a.state === 'ok' && (!okAt[a.module] || a.at > okAt[a.module])) {
                okAt[a.module] = a.at;
            }
        });
        var laneOf = {};
        var lanes = (data.lanes || []).map(function (l) {
            var lane = copy(l);
            lane.rows = byTopic[l.topic] || [];
            var mods = topicMods[l.topic];
            if (!mods) {
                mods = [];
                lane.rows.forEach(function (r) {
                    r.sources.forEach(function (s) {
                        if (mods.indexOf(s) === -1) {
                            mods.push(s);
                        }
                    });
                });
            }
            lane.modules = mods;
            lane.known = null;
            mods.forEach(function (mod) {
                if (okAt[mod] && (lane.known === null || okAt[mod] > lane.known)) {
                    lane.known = okAt[mod];
                }
            });
            var kn = knownPayload(panel);
            if (kn && kn.notable && kn.notable[l.topic] && !lane.bars) {
                lane.notable = lane.notable || {};
                lane.notable.known = kn.notable[l.topic];
            }
            laneOf[l.topic] = lane;
            return lane;
        });
        var dated = lanes.filter(function (l) { return l.dated > 0; });
        var taken = {};
        dated.forEach(function (lane) {
            var s = SLOT_OF[lane.topic];
            if (s === undefined || taken[s]) {
                s = 0;
                while (taken[s] && s < SLOTS - 1) {
                    s++;
                }
            }
            taken[s] = true;
            lane.slot = s;
        });
        dated.forEach(function (lane) {
            lane.why = {};
            if (!lane.bars && lane.notable) {
                WHY.forEach(function (k) {
                    (lane.notable[k] || []).forEach(function (id) {
                        (lane.why[id] = lane.why[id] || []).push(k);
                    });
                });
            }
            lane.drawn = lane.bars
                ? lane.rows.filter(hasDate)
                : Object.keys(lane.why).map(function (id) { return byId[id]; }).filter(function (r) {
                    return r && r.topic === lane.topic;
                });
        });
        return {
            data: data,
            rows: rows,
            byId: byId,
            lanes: lanes,
            laneOf: laneOf,
            dated: dated,
            total: fd.total || rows.length,
            pairs: data.pairs || {}
        };
    }

    // Every date a drawn row holds: a span (both ends) or a single date.
    function entriesOf(m, lanes) {
        var out = [];
        lanes.forEach(function (lane) {
            lane.drawn.forEach(function (row) {
                Array.prototype.push.apply(out, rowEntries(m, lane, row));
            });
        });
        return out;
    }

    function rowEntries(m, lane, row) {
        var out = [];
        var pair = row.template && m.pairs[row.template] ? m.pairs[row.template] : ['first_seen', 'last_seen'];
        var why = lane.why[row.id] || [];
        if (row.first && row.last) {
            out.push({lane: lane, row: row, why: why, kind: 'span', from: Math.min(row.first, row.last),
                to: Math.max(row.first, row.last), field: fmt(S.fromTo, pair[0], pair[1])});
        } else if (row.first || row.last) {
            out.push({lane: lane, row: row, why: why, kind: 'date', at: row.first || row.last,
                field: row.first ? pair[0] : pair[1]});
        }
        (row.dates || []).forEach(function (d) {
            out.push({lane: lane, row: row, why: why, kind: 'date', at: d.at, field: d.relation});
        });
        return out;
    }

    /* ---------------------------------------------------------------
     * Scale: calendar months (weeks or days for a short range), each
     * bucket the same width, so the brush's buckets are the axis's.
     * ------------------------------------------------------------- */

    function makeScale(from, to) {
        var span = to - from;
        var unit = span >= 700 * DAY ? 'month' : span >= 70 * DAY ? 'week' : 'day';
        var starts = [];
        var s;
        if (unit === 'month') {
            var d = new Date(from * 1000);
            var y = d.getUTCFullYear();
            var mo = d.getUTCMonth();
            for (;;) {
                s = Date.UTC(y, mo, 1) / 1000;
                if (s > to) {
                    break;
                }
                starts.push(s);
                mo++;
                if (mo === 12) {
                    mo = 0;
                    y++;
                }
            }
            starts.push(Date.UTC(y, mo, 1) / 1000);
        } else {
            var step = unit === 'week' ? 7 * DAY : DAY;
            var s0 = Math.floor(from / DAY) * DAY;
            if (unit === 'week') {
                s0 -= ((new Date(s0 * 1000).getUTCDay() + 6) % 7) * DAY;
            }
            for (s = s0; s <= to; s += step) {
                starts.push(s);
            }
            starts.push(starts[starts.length - 1] + step);
        }
        var n = starts.length - 1;
        function index(t) {
            var lo = 0;
            var hi = n - 1;
            while (lo < hi) {
                var mid = (lo + hi + 1) >> 1;
                if (starts[mid] <= t) {
                    lo = mid;
                } else {
                    hi = mid - 1;
                }
            }
            return lo;
        }
        return {
            unit: unit,
            starts: starts,
            n: n,
            page: unit === 'month' ? 12 : unit === 'week' ? 13 : 7,
            index: index,
            frac: function (t) {
                var i = index(t);
                return clamp(i + (t - starts[i]) / (starts[i + 1] - starts[i]), 0, n);
            },
            bucketFrom: function (i) { return starts[i]; },
            bucketTo: function (i) { return starts[i + 1] - 1; }
        };
    }

    /* ---------------------------------------------------------------
     * Mount
     * ------------------------------------------------------------- */

    /**
     * Draw the timeline into Summary's mount. Safe to call again on a fresh
     * Summary body: the window and the opened lanes are kept per panel.
     *
     * @param {Element} panel
     */
    function mount(panel) {
        var root = panel.querySelector('[data-vp-etl-root]');
        if (!root) {
            return;
        }
        S = strings(panel);
        root.textContent = '';
        var st = panel.vpEtl || (panel.vpEtl = {window: null, open: {}, kb: null});
        if (st.ro) {
            st.ro.disconnect();
            st.ro = null;
        }
        cancelPaint(st);
        hideTip(st, true);
        st.card = null;
        st.items = null;
        st.nav = null;
        st.W = 0;
        st.root = root;
        st.panel = panel;
        st.m = build(panel);
        if (!panel.vpEtlWired) {
            panel.vpEtlWired = true;
            wirePanel(panel);
        }
        if (!st.m || !st.m.data.lanes.length) {
            st.m = null;
            annotate(panel);
            return;
        }
        if (!st.m.dated.length) {
            var line = el('div', 'vp-etl-none');
            line.append(el('span', 'vp-etl-title', S.title), el('span', 'vp-etl-none-t', S.none));
            root.appendChild(line);
            st.m.empty = true;
            annotate(panel);
            return;
        }
        var t = st.m.data;
        st.scale = makeScale(Math.min(t.range.from, t.today), Math.max(t.range.to, t.today));
        st.entries = entriesOf(st.m, st.m.dated);
        st.band = bandOf(st.m, st.scale);
        keepWindow(panel);
        frame(panel);
        st.ro = new ResizeObserver(function () {
            var w = st.plot ? st.plot.clientWidth : 0;
            if (w && w !== st.width) {
                st.width = w;
                layout(panel);
            }
        });
        st.ro.observe(st.wrap);
        st.width = st.plot.clientWidth;
        if (st.width) {
            layout(panel);
        }
        annotate(panel);
        paintNow(panel);
    }

    // A window kept from before a run, snapped to the new axis's buckets.
    function keepWindow(panel) {
        var st = panel.vpEtl;
        var w = st.window;
        if (!w) {
            st.kb = null;
            return;
        }
        var sc = st.scale;
        if (w.to < sc.starts[0] || w.from > sc.starts[sc.n]) {
            st.window = null;
            st.kb = null;
            push(panel);
            return;
        }
        var bk = bucketsOf(st, w);
        st.kb = {anchor: bk.a, caret: bk.b};
        st.window = windowOf(st, bk.a, bk.b);
        if (st.window.from !== w.from || st.window.to !== w.to) {
            push(panel);
        }
    }

    function wirePanel(panel) {
        panel.addEventListener('vp-known', function (e) {
            var st = panel.vpEtl;
            if (!e.detail || !st || !st.root || !st.root.isConnected) {
                return;
            }
            if (e.detail.state === 'ready') {
                mount(panel);
            } else {
                paintKnownStrip(panel);
            }
        });
        panel.addEventListener('vp-ef-window', function (e) {
            var st = panel.vpEtl;
            if (!e.detail && st && st.window) {
                setWindow(panel, null, false);
            }
        });
        document.addEventListener('pointerdown', function (e) {
            var st = panel.vpEtl;
            if (st && st.pinned && st.card && !st.card.contains(e.target)
                && !(st.strip && st.strip.contains(e.target))
                && !(e.target.closest && e.target.closest('.vp-etl-lrow'))) {
                hideTip(st, true);
            }
        });
        document.addEventListener('keydown', function (e) {
            var st = panel.vpEtl;
            if (e.key === 'Escape' && st && st.pinned) {
                hideTip(st, true);
            }
        });
    }

    // Counts per bucket over the crowded topics: rows current in it, dates in it.
    function bandOf(m, sc) {
        var crowded = m.dated.filter(function (l) { return !l.bars; });
        var per = crowded.map(function (lane) {
            var diff = new Float64Array(sc.n + 1);
            var dots = new Float64Array(sc.n);
            lane.rows.forEach(function (row) {
                if (row.first && row.last) {
                    diff[sc.index(Math.min(row.first, row.last))] += 1;
                    diff[sc.index(Math.max(row.first, row.last)) + 1] -= 1;
                } else if (row.first || row.last) {
                    dots[sc.index(row.first || row.last)] += 1;
                }
                (row.dates || []).forEach(function (d) {
                    dots[sc.index(d.at)] += 1;
                });
            });
            var cur = new Float64Array(sc.n);
            var run = 0;
            var peak = 0;
            var peakAt = 0;
            for (var i = 0; i < sc.n; i++) {
                run += diff[i];
                cur[i] = run;
                if (cur[i] + dots[i] > peak) {
                    peak = cur[i] + dots[i];
                    peakAt = i;
                }
            }
            return {lane: lane, cur: cur, dots: dots, peak: peak, peakAt: peakAt};
        });
        var sum = new Float64Array(sc.n);
        var max = 0;
        per.forEach(function (p) {
            for (var i = 0; i < sc.n; i++) {
                sum[i] += p.cur[i] + p.dots[i];
            }
        });
        for (var i = 0; i < sc.n; i++) {
            max = Math.max(max, sum[i]);
        }
        return {per: per, sum: sum, max: max};
    }

    /* ---------------------------------------------------------------
     * The frame: head with the key, the plot, the window line, lanes
     * ------------------------------------------------------------- */

    function frame(panel) {
        var st = panel.vpEtl;
        var m = st.m;
        var wrap = el('div', 'vp-etl-frame');
        st.wrap = wrap;

        var head = el('div', 'vp-etl-head');
        head.appendChild(el('span', 'vp-etl-title', S.title));
        var key = el('div', 'vp-etl-key');
        m.dated.forEach(function (lane) {
            var chip = button('vp-etl-chip');
            chip.dataset.vpEtlTopic = lane.topic;
            chip.setAttribute('aria-expanded', st.open[lane.topic] ? 'true' : 'false');
            chip.title = st.open[lane.topic] ? S.collapse : S.expand;
            chip.append(icon(lane), el('span', 'vp-etl-chip-l', lane.label),
                el('span', 'vp-etl-chip-n', laneCount(lane)));
            var quiet = quietOf(lane);
            if (quiet) {
                chip.appendChild(el('span', 'vp-etl-chip-q', fmt(S.lastSeen, day(lane.to), dur(quiet.gap))));
            }
            chip.appendChild(el('i', 'fas fa-chevron-down vp-etl-chip-c'));
            key.appendChild(chip);
        });
        var undated = m.lanes.filter(function (l) { return l.dated === 0 && l.undated > 0; });
        if (undated.length) {
            var nd = el('span', 'vp-etl-nodate');
            nd.appendChild(el('span', 'vp-etl-nodate-l', S.noDate));
            undated.forEach(function (l) {
                var b = button('vp-etl-nodate-t');
                b.dataset.vpETopicfind = l.topic;
                b.title = S.viewInFindings;
                b.append(el('span', null, l.label), el('span', 'vp-etl-nodate-n', num(l.undated)));
                nd.appendChild(b);
            });
            key.appendChild(nd);
        }
        head.appendChild(key);
        wrap.appendChild(head);
        st.ref = refKey(st);

        var plot = el('div', 'vp-etl-plot');
        st.plot = plot;
        st.bg = sv('svg', {'class': 'vp-etl-bg', 'aria-hidden': 'true'});
        plot.appendChild(st.bg);
        var strip = el('div', 'misp-brush vp-etl-strip');
        strip.setAttribute('data-misp-brush', '');
        strip.tabIndex = 0;
        strip.setAttribute('role', 'group');
        strip.setAttribute('aria-label', S.stripLabel);
        strip.append(el('div', 'misp-brush-mask'), el('div', 'misp-brush-window'), el('div', 'misp-brush-mask'));
        strip.children[0].setAttribute('data-misp-brush-mask-left', '');
        strip.children[1].setAttribute('data-misp-brush-handle', '');
        strip.children[2].setAttribute('data-misp-brush-mask-right', '');
        st.strip = strip;
        plot.appendChild(strip);
        st.fg = sv('svg', {'class': 'vp-etl-fg', tabindex: '0', role: 'group', 'aria-label': S.marksLabel});
        plot.appendChild(st.fg);
        wrap.appendChild(plot);
        st.ks = el('div', 'vp-etl-ks');
        st.ks.hidden = true;
        wrap.appendChild(st.ks);

        var win = el('div', 'vp-etl-win');
        win.setAttribute('aria-live', 'polite');
        st.winRow = win;
        wrap.appendChild(win);

        st.lanesBox = el('div', 'vp-etl-lanes');
        wrap.appendChild(st.lanesBox);
        st.root.appendChild(wrap);

        wireKey(panel, key);
        wireBrush(panel);
        wireMarks(panel);
        wireWindowRow(panel);
        wireKnownStrip(panel);
    }

    function laneCount(lane) {
        var parts = [];
        if (lane.bars) {
            parts.push(fmt(S.drawnAll, num(lane.drawn.length), num(lane.dated)));
        } else {
            parts.push(fmt(S.notable, num(lane.drawn.length), num(lane.dated)));
        }
        if (lane.undated) {
            parts.push(fmt(S.undated, num(lane.undated)));
        }
        if (lane.cut) {
            parts.push(fmt(S.cut, num(lane.rows.length), num(lane.dated + lane.undated)));
        }
        return parts.join(' · ');
    }

    // Spans that ended more than a week before their topic was asked.
    function quietOf(lane) {
        if (!lane.spans || !lane.to || !lane.known) {
            return null;
        }
        var gap = lane.known - lane.to;
        return gap > 7 * DAY ? {from: lane.to, to: lane.known, gap: gap} : null;
    }

    function refKey(st) {
        var box = el('div', 'vp-etl-ref');
        function item(cls, label) {
            var it = el('span', 'vp-etl-ref-i');
            it.append(el('span', 'vp-etl-sw ' + cls), el('span', null, label));
            box.appendChild(it);
        }
        if (st.band && st.band.max > 0) {
            item('vp-etl-sw-band', S.keyBand);
        }
        if (st.m.dated.some(quietOf)) {
            item('vp-etl-sw-quiet', S.keyQuiet);
        }
        item('vp-etl-sw-unknown', S.keyUnknown);
        item('vp-etl-sw-ask', S.keyAsked);
        if (st.m.data.record) {
            item('vp-etl-sw-misp', S.keyMisp);
        }
        return box;
    }

    function icon(lane) {
        var s = sv('svg', {'class': 'vp-etl-ico vp-etl-c' + lane.slot, width: lane.spans ? 22 : 12, height: 12,
            viewBox: (lane.spans ? '0 0 22 12' : '0 0 12 12'), 'aria-hidden': 'true'});
        if (lane.spans) {
            sv('rect', {x: 0.5, y: 4.25, width: 12, height: BAR, rx: 1.75, 'class': 'vp-etl-fill'}, s);
            glyph(s, lane.slot, 17, 6, 1);
        } else {
            glyph(s, lane.slot, 6, 6, 1);
        }
        return s;
    }

    // A topic's mark for a single date, centred on (x, y).
    function glyph(parent, slot, x, y, scale) {
        var k = scale || 1;
        var shape = SHAPES[slot % SHAPES.length];
        var node;
        var p = function (pts) {
            return pts.map(function (q) {
                return (x + q[0] * k).toFixed(2) + ',' + (y + q[1] * k).toFixed(2);
            }).join(' ');
        };
        if (shape === 'circle') {
            node = sv('circle', {cx: x, cy: y, r: 4 * k}, parent);
        } else if (shape === 'diamond') {
            node = sv('polygon', {points: p([[0, -5], [5, 0], [0, 5], [-5, 0]])}, parent);
        } else if (shape === 'square') {
            node = sv('rect', {x: x - 3.6 * k, y: y - 3.6 * k, width: 7.2 * k, height: 7.2 * k, rx: 1}, parent);
        } else if (shape === 'triangle') {
            node = sv('polygon', {points: p([[0, -4.8], [4.8, 3.8], [-4.8, 3.8]])}, parent);
        } else if (shape === 'star') {
            var star = [];
            for (var i = 0; i < 10; i++) {
                var r = i % 2 ? 2.3 : 5.2;
                var a = -Math.PI / 2 + i * Math.PI / 5;
                star.push([r * Math.cos(a), r * Math.sin(a) + 0.4]);
            }
            node = sv('polygon', {points: p(star)}, parent);
        } else if (shape === 'hexagon') {
            node = sv('polygon', {points: p([[-2.4, -4.2], [2.4, -4.2], [4.8, 0], [2.4, 4.2], [-2.4, 4.2],
                [-4.8, 0]])}, parent);
        } else {
            node = sv('polygon', {points: p([[-1.6, -4.6], [1.6, -4.6], [1.6, -1.6], [4.6, -1.6], [4.6, 1.6],
                [1.6, 1.6], [1.6, 4.6], [-1.6, 4.6], [-1.6, 1.6], [-4.6, 1.6], [-4.6, -1.6], [-1.6, -1.6]])}, parent);
        }
        node.setAttribute('class', 'vp-etl-fill vp-etl-gl');
        return node;
    }

    /* ---------------------------------------------------------------
     * Layout: everything that depends on the width
     * ------------------------------------------------------------- */

    function layout(panel) {
        var st = panel.vpEtl;
        var sc = st.scale;
        var W = st.plot.clientWidth - 2 * PAD;
        if (W <= 40) {
            return;
        }
        st.W = W;
        st.x = function (t) { return PAD + (sc.frac(t) / sc.n) * W; };
        var x = st.x;

        // Marks: long spans in thin tracks, the rest as glyphs on date rows.
        var spans = [];
        var points = [];
        st.entries.forEach(function (e) {
            if (e.kind === 'span') {
                var x0 = x(e.from);
                var x1 = x(e.to);
                if (x1 - x0 >= 4) {
                    spans.push({kind: 'span', lane: e.lane, x0: x0, x1: x1, members: [e]});
                    return;
                }
                points.push({e: e, x: (x0 + x1) / 2});
                return;
            }
            points.push({e: e, x: x(e.at)});
        });
        spans.sort(function (a, b) { return a.x0 - b.x0 || b.x1 - a.x1; });
        var tracks = [];
        spans.forEach(function (s) {
            for (var i = 0; i < tracks.length; i++) {
                if (tracks[i] + 4 < s.x0) {
                    break;
                }
            }
            tracks[i] = s.x1;
            s.track = i;
        });
        var nTracks = tracks.length;
        var trackH = nTracks > 8 ? 4.5 : TRACK;

        // Same-topic glyphs within a few pixels share one mark and say how many.
        points.sort(function (a, b) { return a.x - b.x; });
        var dots = [];
        var open = {};
        points.forEach(function (p) {
            var c = open[p.e.lane.topic];
            if (c && p.x - c.xa <= 9) {
                c.members.push(p.e);
                c.xs.push(p.x);
                return;
            }
            c = {kind: 'dot', lane: p.e.lane, xa: p.x, xs: [p.x], members: [p.e]};
            open[p.e.lane.topic] = c;
            dots.push(c);
        });
        dots.forEach(function (d) {
            d.x = d.xs.reduce(function (a, b) { return a + b; }, 0) / d.xs.length;
            var rowsHere = uniqRows(d.members).length;
            d.count = rowsHere > 1 ? rowsHere : (d.members.length > 1 ? d.members.length : 0);
            d.label = d.count ? String(d.count) : '';
            d.lw = d.label ? textW(d.label, 9.5, 600) + 3 : 0;
        });
        dots.sort(function (a, b) { return a.x - b.x; });
        var rowsEnd = [];
        dots.forEach(function (d) {
            var a = d.x - 6;
            var b = d.x + 6 + d.lw;
            if (b > PAD + W + 4) {
                d.flip = true;
                a = d.x - 6 - d.lw;
                b = d.x + 6;
            }
            var r = 0;
            while (r < rowsEnd.length && rowsEnd[r] > a) {
                r++;
            }
            if (r >= 4) {
                r = 0;
                for (var k = 1; k < rowsEnd.length; k++) {
                    if (rowsEnd[k] < rowsEnd[r]) {
                        r = k;
                    }
                }
            }
            rowsEnd[r] = Math.max(rowsEnd[r] || -1e9, b);
            d.row = r;
        });
        var nRows = dots.length ? Math.max(1, rowsEnd.length) : 0;

        var spansH = nTracks ? nTracks * trackH + 4 : 0;
        var body = Math.max(BODY_MIN, spansH + nRows * DROW + 6);
        var H = RAIL + body;
        st.H = H;
        var base = H - 1;
        spans.forEach(function (s) {
            s.y = RAIL + 4 + s.track * trackH + (trackH - BAR) / 2;
            s.h = BAR;
        });
        dots.forEach(function (d) {
            d.y = base - 7 - d.row * DROW;
        });
        st.plot.style.height = (H + AXIS) + 'px';
        st.strip.style.setProperty('--misp-brush-floor', AXIS + 'px');

        drawBg(st, H, base);
        st.items = drawFg(st, spans, dots, H);
        st.nav = st.items.slice().sort(function (a, b) { return a.cx - b.cx || a.cy - b.cy; });
        paintNow(panel);
        drawLanes(panel);
        paintKnownStrip(panel);
        panel.dispatchEvent(new CustomEvent('vp-etl-layout'));
    }

    function uniqRows(entries) {
        var seen = {};
        var out = [];
        entries.forEach(function (e) {
            if (!seen[e.row.id]) {
                seen[e.row.id] = true;
                out.push(e.row);
            }
        });
        return out;
    }

    function drawBg(st, H, base) {
        var g = st.bg;
        var x = st.x;
        var W = st.W;
        var sc = st.scale;
        var t = st.m.data;
        g.textContent = '';
        g.setAttribute('width', W + 2 * PAD);
        g.setAttribute('height', H + AXIS);
        var defs = sv('defs', {}, g);
        var pat = sv('pattern', {id: 'vp-etl-hatch-' + uid(st), width: 5, height: 5,
            patternUnits: 'userSpaceOnUse', patternTransform: 'rotate(45)'}, defs);
        sv('line', {x1: 0, y1: 0, x2: 0, y2: 5, 'class': 'vp-etl-hatch-l'}, pat);
        var pat2 = sv('pattern', {id: 'vp-etl-hatch2-' + uid(st), width: 9, height: 9,
            patternUnits: 'userSpaceOnUse', patternTransform: 'rotate(45)'}, defs);
        sv('line', {x1: 0, y1: 0, x2: 0, y2: 9, 'class': 'vp-etl-hatch-l'}, pat2);

        var top = RAIL;
        var right = PAD + W;
        var tks = ticks(st);
        st.zones = [];

        tks.forEach(function (tk) {
            if (tk.major) {
                sv('line', {x1: tk.x, x2: tk.x, y1: top, y2: base, 'class': 'vp-etl-grid'}, g);
            }
        });

        var band = st.band;
        var xt = x(t.today);
        // A month bucket runs past today; the band stops at the last date.
        var xClip = Math.max(xt, x(t.range.to));
        if (band.max > 0) {
            var bh = H - RAIL - 6;
            var d = 'M' + PAD + ',' + base;
            for (var i = 0; i < sc.n; i++) {
                var xa = PAD + (i / sc.n) * W;
                if (xa >= xClip) {
                    break;
                }
                var xb = Math.min(xClip, PAD + ((i + 1) / sc.n) * W);
                var v = band.sum[i];
                var y = base - (v > 0 ? Math.max(1.5, Math.sqrt(v / band.max) * bh) : 0);
                d += ' L' + xa.toFixed(2) + ',' + y.toFixed(2) + ' L' + xb.toFixed(2) + ',' + y.toFixed(2);
            }
            d += ' L' + xClip.toFixed(2) + ',' + base + ' Z';
            sv('path', {d: d, 'class': 'vp-etl-band'}, g);
        }

        // After today (only when a date lies there), and unknown past the asks.
        if (t.range.to > t.today + DAY) {
            sv('rect', {x: xt, y: top, width: right - xt, height: base - top, 'class': 'vp-etl-future'}, g);
            st.zones.push({kind: 'future', x0: xt, x1: right});
        }
        var known = st.m.dated.map(function (l) { return l.known; }).filter(Boolean);
        var kMin = known.length ? Math.min.apply(null, known) : null;
        var kMax = known.length ? Math.max.apply(null, known) : null;
        if (kMin !== null) {
            var xa2 = x(kMin);
            var xb2 = x(kMax);
            if (xb2 - xa2 >= 1) {
                sv('rect', {x: xa2, y: top, width: xb2 - xa2, height: base - top,
                    fill: 'url(#vp-etl-hatch2-' + uid(st) + ')', 'class': 'vp-etl-unknown is-partly'}, g);
                st.zones.push({kind: 'partly', x0: xa2, x1: xb2});
            }
            if (xt - xb2 > 0) {
                sv('rect', {x: xb2, y: top, width: Math.max(1.5, xt - xb2), height: base - top,
                    fill: 'url(#vp-etl-hatch-' + uid(st) + ')', 'class': 'vp-etl-unknown'}, g);
                sv('line', {x1: xb2, x2: xb2, y1: top, y2: base, 'class': 'vp-etl-known-edge'}, g);
                st.zones.push({kind: 'unknown', x0: xb2, x1: Math.max(xb2 + 3, xt), at: kMax});
            }
        }

        // Quiet before the ask: the topic was asked, and had not been seen for a while.
        var railLabels = [];
        st.m.dated.forEach(function (lane) {
            var q = quietOf(lane);
            if (!q) {
                return;
            }
            var qa = x(q.from);
            var qb = x(q.to);
            var c = ' vp-etl-c' + lane.slot;
            sv('rect', {x: qa, y: top, width: Math.max(0, qb - qa), height: base - top,
                'class': 'vp-etl-quiet-z' + c}, g);
            sv('line', {x1: qa, x2: qb, y1: base - 1.5, y2: base - 1.5, 'class': 'vp-etl-quiet' + c}, g);
            sv('line', {x1: qa, x2: qa, y1: base - 6, y2: base, 'class': 'vp-etl-quiet-t' + c}, g);
            st.zones.push({kind: 'quiet', x0: qa, x1: qb, lane: lane, q: q});
            railLabels.push({x: qb - 6, text: fmt(S.quietLabel, dur(q.gap)), pref: 'end', cls: 'vp-etl-rl-quiet',
                prio: 1});
        });

        // MISP's own first and last record.
        var rec = t.record;
        st.misp = [];
        if (rec) {
            var same = day(rec.first) === day(rec.last);
            var marks = same ? [{at: rec.first, which: 'both', obs: rec.first_observed}]
                : [{at: rec.first, which: 'first', obs: rec.first_observed},
                    {at: rec.last, which: 'last', obs: rec.last_observed}];
            marks.forEach(function (mk) {
                var mx = x(mk.at);
                sv('line', {x1: mx, x2: mx, y1: 4, y2: base, 'class': 'vp-etl-misp' + (mk.obs ? ' is-obs' : '')}, g);
                mk.x = mx;
                st.misp.push(mk);
                railLabels.push({x: mx, text: mispName(mk.which), pref: mk.which === 'last' ? 'end' : 'start',
                    cls: 'vp-etl-rl-misp', prio: 2});
            });
        }

        sv('line', {x1: xt, x2: xt, y1: 4, y2: base + 4, 'class': 'vp-etl-today'}, g);
        sv('line', {x1: PAD, x2: right, y1: base + 0.5, y2: base + 0.5, 'class': 'vp-etl-base'}, g);

        // Words on the rail's upper line, kept apart from each other and the lines they cross.
        var taken = [[xt - 1, xt + 1, 2]];
        var unk = st.zones.filter(function (z) { return z.kind === 'unknown'; })[0];
        if (unk) {
            railLabels.push({x: unk.x0, text: S.unknown, pref: 'start', only: true, cls: 'vp-etl-rl-unk',
                prio: 3, max: unk.x1 - 3});
        }
        var fut = st.zones.filter(function (z) { return z.kind === 'future'; })[0];
        if (fut) {
            railLabels.push({x: fut.x0 + 2, text: S.afterToday, pref: 'start', only: true, cls: 'vp-etl-rl-fut',
                prio: 4, max: fut.x1});
        }
        railLabels.sort(function (a, b) { return a.prio - b.prio; });
        railLabels.forEach(function (lb) {
            var w = textW(lb.text, 10, 400);
            var opts = lb.only ? [lb.pref] : (lb.pref === 'end' ? ['end', 'start'] : ['start', 'end']);
            for (var k = 0; k < opts.length; k++) {
                var a = opts[k] === 'start' ? lb.x + 4 : lb.x - 4 - w;
                var b = a + w;
                if (a < 2 || b > right + PAD - 2 || (lb.max && b > lb.max + 1)) {
                    continue;
                }
                var hit = taken.some(function (iv) {
                    var gap = iv[2] === undefined ? 8 : iv[2];
                    return a < iv[1] + gap && b > iv[0] - gap;
                });
                if (!hit) {
                    taken.push([a, b]);
                    var tx = sv('text', {x: a, y: 10, 'class': 'vp-etl-rl ' + lb.cls}, g);
                    tx.textContent = lb.text;
                    break;
                }
            }
        });

        // Axis ticks and labels; today's label wins its place.
        var tw = textW(S.today, 10, 600);
        var todayA = clamp(xt - tw / 2, PAD, right + PAD - tw);
        var used = [[todayA - 6, todayA + tw + 6]];
        var lab = sv('text', {x: todayA, y: base + 14, 'class': 'vp-etl-tick-today'}, g);
        lab.textContent = S.today;
        tks.forEach(function (tk) {
            if (!tk.lead) {
                sv('line', {x1: tk.x, x2: tk.x, y1: base, y2: base + (tk.major ? 5 : 3), 'class': 'vp-etl-tick'}, g);
            }
        });
        tks.forEach(function (tk) {
            if (!tk.label) {
                return;
            }
            var w = textW(tk.label, 10, tk.major ? 600 : 400);
            var a = tk.x + 3;
            var b = a + w;
            if (b > right + PAD || a < 0) {
                return;
            }
            if (used.some(function (iv) { return a < iv[1] + 6 && b > iv[0] - 6; })) {
                return;
            }
            used.push([a, b]);
            var node = sv('text', {x: a, y: base + 14, 'class': tk.major ? 'vp-etl-tick-y' : 'vp-etl-tick-m'}, g);
            node.textContent = tk.label;
        });
    }

    function mispName(which) {
        return which === 'both' ? S.mispBoth : which === 'first' ? S.mispFirst : S.mispLast;
    }

    var uidN = 0;

    function uid(st) {
        if (!st.uid) {
            st.uid = ++uidN;
        }
        return st.uid;
    }

    function ticks(st) {
        var sc = st.scale;
        var per = st.W / sc.n;
        var out = [];
        var monthPx = sc.unit === 'month' ? per : sc.unit === 'week' ? per * 4.35 : per * 30.4;
        var every = monthPx >= 46 ? 1 : monthPx >= 11 ? 3 : 0;
        var yearEvery = monthPx * 12 >= 40 ? 1 : monthPx * 12 >= 20 ? 2 : 5;
        var first = new Date(sc.starts[0] * 1000);
        var y = first.getUTCFullYear();
        var mo = first.getUTCMonth();
        var end = sc.starts[sc.n];
        var months = S.months || [];
        for (;;) {
            var at = Date.UTC(y, mo, 1) / 1000;
            if (at > end) {
                break;
            }
            if (at >= sc.starts[0]) {
                var xx = st.x(at);
                if (mo === 0) {
                    out.push({x: xx, major: true, label: y % yearEvery === 0 ? String(y) : ''});
                } else if (every && mo % every === 0) {
                    out.push({x: xx, major: false, label: months[mo]});
                }
            }
            mo++;
            if (mo === 12) {
                mo = 0;
                y++;
            }
        }
        // The partial first year names itself at the start when it has room.
        if (first.getUTCMonth() !== 0) {
            out.unshift({x: PAD - 3, major: false, label: String(first.getUTCFullYear()), lead: true});
        }
        return out;
    }

    // Asks grouped where they would overlap.
    function askSpots(st) {
        if (st.askCache && st.askCache.W === st.W) {
            return st.askCache.list;
        }
        var list = [];
        (st.m.data.asked || []).slice().sort(function (a, b) { return a.at - b.at; }).forEach(function (a) {
            var ax = st.x(a.at);
            var last = list[list.length - 1];
            if (last && ax - last.x0 <= 6) {
                last.asks.push(a);
                last.xs.push(ax);
                return;
            }
            list.push({x0: ax, xs: [ax], asks: [a]});
        });
        list.forEach(function (s) {
            s.x = s.xs.reduce(function (a, b) { return a + b; }, 0) / s.xs.length;
            s.ok = s.asks.filter(function (a) { return a.state === 'ok'; }).length;
        });
        st.askCache = {W: st.W, list: list};
        return list;
    }

    function drawFg(st, spans, dots, H) {
        var g = st.fg;
        g.textContent = '';
        g.setAttribute('width', st.W + 2 * PAD);
        g.setAttribute('height', H);
        var items = [];
        st.askCache = null;
        st.col = sv('rect', {'class': 'vp-etl-col', x: 0, y: RAIL, width: 0, height: H - RAIL - 1}, g);

        var isKnown = function (m) {
            return m.members.some(function (e) { return knownState(st.panel, e.row) !== ''; });
        };
        spans.forEach(function (s) {
            var node = sv('g', {'class': 'vp-etl-mk vp-etl-c' + s.lane.slot + (isKnown(s) ? ' is-known' : '')}, g);
            sv('rect', {x: s.x0 - 2, y: s.y - 2, width: s.x1 - s.x0 + 4, height: s.h + 4, rx: 3,
                'class': 'vp-etl-halo'}, node);
            sv('rect', {x: s.x0, y: s.y, width: s.x1 - s.x0, height: s.h, rx: s.h / 2, 'class': 'vp-etl-fill'}, node);
            s.node = node;
            s.cx = (s.x0 + s.x1) / 2;
            s.cy = s.y + s.h / 2;
            s.box = [s.x0 - 3, s.y - 3, s.x1 + 3, s.y + s.h + 3];
            items.push(s);
        });
        dots.forEach(function (d) {
            var node = sv('g', {'class': 'vp-etl-mk vp-etl-c' + d.lane.slot + (isKnown(d) ? ' is-known' : '')}, g);
            sv('circle', {cx: d.x, cy: d.y, r: 7, 'class': 'vp-etl-halo'}, node);
            glyph(node, d.lane.slot, d.x, d.y, 1);
            if (d.label) {
                var tx = sv('text', {x: d.flip ? d.x - 7 : d.x + 7, y: d.y + 3.5,
                    'class': 'vp-etl-count' + (d.flip ? ' is-flip' : '')}, node);
                tx.textContent = d.label;
            }
            d.node = node;
            d.cx = d.x;
            d.cy = d.y;
            d.box = d.flip ? [d.x - 7 - d.lw, d.y - 7, d.x + 7, d.y + 7] : [d.x - 7, d.y - 7, d.x + 7 + d.lw, d.y + 7];
            items.push(d);
        });
        askSpots(st).forEach(function (a) {
            var cls = a.ok === a.asks.length ? '' : a.ok ? ' is-mixed' : ' is-fail';
            var node = sv('g', {'class': 'vp-etl-mk vp-etl-ask' + cls}, g);
            sv('polygon', {points: [[a.x - 4.5, RAIL - 9], [a.x + 4.5, RAIL - 9], [a.x, RAIL - 2.5]].map(function (q) {
                return q[0].toFixed(2) + ',' + q[1];
            }).join(' '), 'class': 'vp-etl-ask-g'}, node);
            items.push({kind: 'ask', spot: a, node: node, cx: a.x, cy: RAIL - 6,
                box: [a.x - 6, RAIL - 11, a.x + 6, RAIL]});
        });
        (st.misp || []).forEach(function (mk) {
            var node = sv('g', {'class': 'vp-etl-mk vp-etl-mispk'}, g);
            sv('rect', {x: mk.x - 1.5, y: 2, width: 3, height: H - 4, 'class': 'vp-etl-misp-hit'}, node);
            items.push({kind: 'misp', mark: mk, node: node, cx: mk.x, cy: RAIL / 2, box: [mk.x - 3, 0, mk.x + 3, RAIL],
                weak: true});
        });
        st.ring = sv('rect', {'class': 'vp-etl-ring', rx: 4, x: 0, y: 0, width: 0, height: 0}, g);
        return items;
    }

    /* ---------------------------------------------------------------
     * Reading a mark: hover, focus, the pinned card
     * ------------------------------------------------------------- */

    function isMark(hit) {
        return !!hit && hit.kind !== 'bucket' && hit.kind !== 'zone';
    }

    function hitAt(st, px, py) {
        if (!st.items) {
            return null;
        }
        var best = null;
        var bestD = 1e9;
        st.items.forEach(function (it) {
            var b = it.box;
            var dx = px < b[0] ? b[0] - px : px > b[2] ? px - b[2] : 0;
            var dy = py < b[1] ? b[1] - py : py > b[3] ? py - b[3] : 0;
            var dd = dx * dx + dy * dy + (it.weak ? 6 : 0);
            if (dd < bestD && dd <= (it.weak ? 6 : 16)) {
                best = it;
                bestD = dd;
            }
        });
        if (best) {
            return best;
        }
        if (py >= RAIL && py <= st.H) {
            var zone = null;
            (st.zones || []).forEach(function (z) {
                if (px >= z.x0 - 1 && px <= z.x1 + 1 && (!zone || z.kind === 'quiet')) {
                    zone = z;
                }
            });
            if (zone) {
                return {kind: 'zone', zone: zone, cx: px, cy: py};
            }
            if (st.band.max > 0 && px >= PAD && px <= PAD + st.W) {
                var i = clamp(Math.floor(((px - PAD) / st.W) * st.scale.n), 0, st.scale.n - 1);
                return {kind: 'bucket', i: i, cx: PAD + ((i + 0.5) / st.scale.n) * st.W, cy: py};
            }
        }
        return null;
    }

    function showTip(st, item, pinned) {
        if (!item) {
            hideTip(st, true);
            return;
        }
        if (st.hot && st.hot.node) {
            st.hot.node.classList.remove('is-hot');
        }
        if (st.hot && st.hot.rowEl) {
            st.hot.rowEl.classList.remove('is-on');
        }
        st.hot = item;
        if (item.node) {
            item.node.classList.add('is-hot');
        }
        if (item.rowEl) {
            item.rowEl.classList.add('is-on');
        }
        if (st.col) {
            var bw = item.kind === 'bucket' ? st.W / st.scale.n : 0;
            st.col.setAttribute('x', item.kind === 'bucket' ? PAD + item.i * bw : 0);
            st.col.setAttribute('width', bw);
        }
        var card = st.card;
        if (!card || !card.isConnected) {
            card = el('div', 'vp-etl-card');
            card.setAttribute('role', 'dialog');
            st.card = card;
            st.wrap.appendChild(card);
            card.addEventListener('click', function (e) {
                var go = e.target.closest('[data-vp-etl-go]');
                if (go) {
                    openRow(st.panel, st.m.byId[go.dataset.vpEtlGo]);
                    return;
                }
                if (e.target.closest('[data-vp-etl-close]')) {
                    hideTip(st, true);
                    if (st.fg) {
                        st.fg.focus({preventScroll: true});
                    }
                }
            });
        }
        st.pinned = !!pinned;
        card.classList.toggle('is-pinned', !!pinned);
        card.textContent = '';
        fillCard(st, card, item, !!pinned);
        card.hidden = false;
        placeCard(st, card, item);
        if (pinned) {
            var go = card.querySelector('[data-vp-etl-go]');
            if (go) {
                go.focus({preventScroll: true});
            }
        }
    }

    function hideTip(st, force) {
        if (st.pinned && !force) {
            return;
        }
        st.pinned = false;
        if (st.hot && st.hot.node) {
            st.hot.node.classList.remove('is-hot');
        }
        if (st.hot && st.hot.rowEl) {
            st.hot.rowEl.classList.remove('is-on');
        }
        st.hot = null;
        if (st.col) {
            st.col.setAttribute('width', 0);
        }
        if (st.card) {
            st.card.hidden = true;
        }
    }

    // Under the axis; too tall for the viewport, it widens into columns, then
    // rises over the anchor, and only then drops rows behind a "+N" line.
    function placeCard(st, card, item) {
        var wrapW = st.wrap.clientWidth;
        var wrapBox = st.wrap.getBoundingClientRect();
        var body = card.querySelector('.vp-etl-card-b');
        var blocks = body ? body.querySelectorAll(':scope > .vp-etl-row') : [];
        card.style.left = '0px';
        card.style.top = '0px';
        card.style.maxWidth = wrapW + 'px';
        var top;
        var anchorX = st.plot.offsetLeft + item.cx;
        if (item.rowEl) {
            var rb = item.rowEl.getBoundingClientRect();
            top = rb.bottom - wrapBox.top + 4;
            anchorX = rb.left - wrapBox.left + item.cx;
        } else {
            top = st.plot.offsetTop + st.H + AXIS + 2;
        }
        var ceiling = stickTop() + 8;
        var room = window.innerHeight - 8 - (wrapBox.top + top);
        if (blocks.length > 1) {
            var maxCols = Math.max(1, Math.min(4, Math.floor(wrapW / 260)));
            var cols = 1;
            body.style.columnCount = 1;
            while (card.offsetHeight > room && cols < maxCols && cols < blocks.length) {
                cols++;
                body.style.columnCount = cols;
            }
            card.classList.toggle('is-wide', cols > 1);
            if (card.offsetHeight > room) {
                var lift = Math.min(card.offsetHeight - room, (wrapBox.top + top) - ceiling);
                if (lift > 0) {
                    top -= lift;
                    room += lift;
                    card.classList.add('is-over');
                }
            }
            var cut = 0;
            while (card.offsetHeight > room && blocks.length - cut > 1) {
                cut++;
                blocks[blocks.length - cut].hidden = true;
                var more = body.querySelector('.vp-etl-card-more')
                    || body.appendChild(el('div', 'vp-etl-card-more'));
                more.textContent = fmt(S.more, num(cut));
            }
        }
        var w = card.offsetWidth;
        var left = clamp(anchorX - w / 2, 0, Math.max(0, wrapW - w));
        card.style.left = left + 'px';
        card.style.top = top + 'px';
        card.style.setProperty('--vp-etl-arrow', clamp(anchorX - left, 12, w - 12) + 'px');
    }

    function stickTop() {
        var tabs = document.querySelector('.ov-view-tabs');
        if (tabs) {
            var cs = getComputedStyle(tabs);
            if (cs.position === 'sticky' || cs.position === 'fixed') {
                return (parseFloat(cs.top) || 0) + tabs.offsetHeight;
            }
        }
        var nav = document.querySelector('.rc-nav');
        return nav ? nav.offsetHeight : 0;
    }

    function fillCard(st, card, item, pinned) {
        card.classList.remove('is-wide', 'is-over');
        var head = el('div', 'vp-etl-card-h');
        var body = el('div', 'vp-etl-card-b');
        card.append(head, body);
        if (item.kind === 'span' || item.kind === 'dot' || item.kind === 'row') {
            var lane = item.lane;
            head.append(icon(lane), el('span', 'vp-etl-card-t', lane.label));
            var rows = uniqRows(item.members);
            if (rows.length > 1) {
                head.appendChild(el('span', 'vp-etl-card-n', fmt(S.here, num(rows.length))));
            }
            rows.forEach(function (row) {
                body.appendChild(rowBlock(st, lane, row, item.members, pinned));
            });
        } else if (item.kind === 'ask') {
            head.append(el('i', 'fas fa-paper-plane vp-etl-card-i'), el('span', 'vp-etl-card-t',
                fmt(S.askedHead, day(item.spot.asks[0].at))));
            item.spot.asks.forEach(function (a) {
                var line = el('div', 'vp-etl-card-ask');
                line.append(el('span', 'vp-etl-mono', a.module),
                    el('span', 'vp-etl-card-st' + (a.state === 'ok' ? '' : ' is-fail'),
                        (S.states || {})[a.state] || a.state),
                    el('span', 'vp-etl-card-d', day(a.at)));
                body.appendChild(line);
            });
        } else if (item.kind === 'misp') {
            var mk = item.mark;
            var rec = st.m.data.record;
            head.append(el('i', 'fas fa-database vp-etl-card-i'), el('span', 'vp-etl-card-t', mispName(mk.which)));
            if (mk.which !== 'last') {
                body.appendChild(el('div', 'vp-etl-card-p', fmt(S.mispFirstTip, day(rec.first)) + ' · '
                    + (rec.first_observed ? S.observed : S.recordDate)));
            }
            if (mk.which !== 'first') {
                body.appendChild(el('div', 'vp-etl-card-p', fmt(S.mispLastTip, day(rec.last)) + ' · '
                    + (rec.last_observed ? S.observed : S.recordDate)));
            }
        } else if (item.kind === 'zone') {
            var z = item.zone;
            var text;
            if (z.kind === 'unknown') {
                text = fmt(S.unknownTip, day(z.at), dur(st.m.data.today - z.at));
            } else if (z.kind === 'partly') {
                text = fmt(S.partlyTip, st.m.dated.map(function (l) {
                    return fmt(S.partlyEach, l.label, l.known ? day(l.known) : '?');
                }).join('; '));
            } else if (z.kind === 'quiet') {
                text = fmt(S.quietTip, z.lane.label, dur(z.q.gap), day(z.q.from), day(z.q.to));
            } else {
                text = S.futureTip;
            }
            body.appendChild(el('div', 'vp-etl-card-p', text));
        } else if (item.kind === 'bucket') {
            var sc = st.scale;
            var at = sc.bucketFrom(item.i);
            head.append(el('span', 'vp-etl-sw vp-etl-sw-band'), el('span', 'vp-etl-card-t',
                sc.unit === 'month' ? mon(at) : day(at)));
            var any = false;
            st.band.per.forEach(function (p) {
                var c = p.cur[item.i];
                var d = p.dots[item.i];
                if (!c && !d) {
                    return;
                }
                any = true;
                var parts = [];
                if (c) {
                    parts.push(fmt(S.bandCurrent, num(c)));
                }
                if (d) {
                    parts.push(fmt(S.bandDates, num(d)));
                }
                var line = el('div', 'vp-etl-card-ask');
                line.append(icon(p.lane), el('span', null, p.lane.label),
                    el('span', 'vp-etl-card-d', parts.join(' · ')));
                body.appendChild(line);
            });
            if (!any) {
                body.appendChild(el('div', 'vp-etl-card-p', S.bandNone));
            }
        }
        if (pinned) {
            var x = button('vp-etl-card-x');
            x.dataset.vpEtlClose = '';
            x.title = S.close;
            x.setAttribute('aria-label', S.close);
            x.appendChild(el('i', 'fas fa-xmark'));
            head.appendChild(x);
        }
    }

    function rowBlock(st, lane, row, here, pinned) {
        var box = el('div', 'vp-etl-row');
        var top = el('div', 'vp-etl-row-top');
        var k = el('span', 'vp-etl-row-k vp-etl-mono', keyText(row));
        k.title = row.key ? row.key.value : '';
        top.appendChild(k);
        if (pinned) {
            var go = button('vp-etl-go');
            go.dataset.vpEtlGo = row.id;
            go.title = S.openTitle;
            go.append(el('span', null, S.openInFindings), el('i', 'fas fa-arrow-right'));
            top.appendChild(go);
        }
        box.appendChild(top);
        var meta = el('div', 'vp-etl-row-m');
        meta.appendChild(el('span', null, [kindText(row), row.sources.join(', ')].filter(Boolean).join(' · ')));
        (lane.why[row.id] || []).forEach(function (w) {
            meta.appendChild(el('span', 'vp-etl-tag', S.reasons[w]));
        });
        box.appendChild(meta);
        rowEntries(st.m, lane, row).forEach(function (e) {
            var on = here.some(function (h) { return h.row === row && h.field === e.field && h.at === e.at; });
            var line = el('div', 'vp-etl-row-d' + (on ? ' is-here' : ''));
            line.appendChild(el('span', 'vp-etl-row-f vp-etl-mono', e.field));
            if (e.kind === 'span') {
                line.appendChild(el('span', 'vp-etl-row-v', fmt(S.fromTo, day(e.from), day(e.to))));
                line.appendChild(el('span', 'vp-etl-row-x', dur(e.to - e.from)));
            } else {
                line.appendChild(el('span', 'vp-etl-row-v', day(e.at)));
            }
            box.appendChild(line);
        });
        return box;
    }

    /* ---------------------------------------------------------------
     * The window
     * ------------------------------------------------------------- */

    function bucketsOf(st, w) {
        return w ? {a: st.scale.index(w.from), b: st.scale.index(w.to)} : null;
    }

    // Whole buckets, except that the last one stops at the last day the axis holds.
    function windowOf(st, a, b) {
        var t = st.m.data;
        var end = Math.floor(Math.max(t.today, t.range.to) / DAY) * DAY + DAY - 1;
        return {from: st.scale.bucketFrom(a), to: Math.min(st.scale.bucketTo(b), end)};
    }

    function push(panel) {
        var st = panel.vpEtl;
        clearTimeout(st.pushTimer);
        if (window.VP.findings) {
            window.VP.findings.window(panel, st.window);
        }
        panel.dispatchEvent(new CustomEvent('vp-etl-window', {detail: st.window}));
    }

    // Findings is told once the keys settle, not on every press.
    function pushSoon(panel) {
        var st = panel.vpEtl;
        clearTimeout(st.pushTimer);
        st.pushTimer = setTimeout(function () {
            push(panel);
        }, PUSH_MS);
    }

    function setWindow(panel, w, tell) {
        var st = panel.vpEtl;
        st.window = w;
        if (!w) {
            st.kb = null;
        }
        paintNow(panel);
        if (tell) {
            push(panel);
        }
    }

    // While the pointer moves, the window is painted once per frame.
    function paintSoon(panel) {
        var st = panel.vpEtl;
        if (!st.raf) {
            st.raf = requestAnimationFrame(function () {
                st.raf = 0;
                paintWindow(panel);
            });
        }
    }

    function cancelPaint(st) {
        if (st.raf) {
            cancelAnimationFrame(st.raf);
            st.raf = 0;
        }
    }

    function paintNow(panel) {
        cancelPaint(panel.vpEtl);
        paintWindow(panel);
    }

    function paintWindow(panel) {
        var st = panel.vpEtl;
        if (!st || !st.m || st.m.empty) {
            return;
        }
        dimKnownStrip(st);
        var w = st.window;
        if (st.strip && st.scale) {
            var bk = bucketsOf(st, w);
            if (bk) {
                window.MispBrush.paint(st.plot, {from: bk.a, to: bk.b}, st.scale.n);
            } else {
                window.MispBrush.clear(st.plot);
            }
        }
        (st.items || []).forEach(function (it) {
            if (!it.node) {
                return;
            }
            var out = false;
            if (w && (it.kind === 'span' || it.kind === 'dot')) {
                out = !it.members.some(function (e) {
                    return e.kind === 'span' ? (e.to >= w.from && e.from <= w.to) : (e.at >= w.from && e.at <= w.to);
                });
            }
            it.node.classList.toggle('is-out', out);
        });
        st.counts = w ? counts(st) : null;
        paintWindowRow(panel);
        annotate(panel);
        paintLaneWindows(panel);
    }

    function counts(st) {
        var w = st.window;
        var by = {};
        var all = 0;
        var rows = st.m.rows;
        for (var i = 0; i < rows.length; i++) {
            if (touches(rows[i], w)) {
                by[rows[i].topic] = (by[rows[i].topic] || 0) + 1;
                all++;
            }
        }
        return {by: by, all: all};
    }

    function paintWindowRow(panel) {
        var st = panel.vpEtl;
        var row = st.winRow;
        if (!row) {
            return;
        }
        row.textContent = '';
        var w = st.window;
        row.classList.toggle('is-set', !!w);
        var left = el('span', 'vp-etl-win-l');
        row.append(left, st.ref);
        if (!w) {
            left.appendChild(el('span', 'vp-etl-win-hint', st.stripFocus ? S.keysHint
                : st.marksFocus ? S.marksHint : S.hint));
            return;
        }
        var c = st.counts || counts(st);
        left.append(el('span', 'vp-etl-win-k', S.windowLabel),
            el('span', 'vp-etl-win-r', fmt(S.windowRange, day(w.from), day(w.to))),
            el('span', 'vp-etl-win-c', fmt(S.windowCount, num(c.all), num(st.m.total))));
        var acts = el('span', 'vp-etl-win-a');
        var go = button('vp-etl-win-go');
        go.dataset.vpEtlWinGo = '';
        go.append(el('i', 'fas fa-table-list'), el('span', null, S.showInFindings),
            el('span', 'vp-etl-win-go-n', num(c.all)));
        var clr = button('vp-etl-win-x');
        clr.dataset.vpEtlWinClear = '';
        clr.title = S.clearWindowTitle;
        clr.append(el('i', 'fas fa-xmark'), el('span', null, S.clearWindow));
        acts.append(go, clr);
        left.appendChild(acts);
        if (st.stripFocus) {
            left.appendChild(el('span', 'vp-etl-win-hint', S.keysHint));
        }
    }

    function wireWindowRow(panel) {
        var st = panel.vpEtl;
        st.winRow.addEventListener('click', function (e) {
            if (e.target.closest('[data-vp-etl-win-go]')) {
                goFindings(panel);
            } else if (e.target.closest('[data-vp-etl-win-clear]')) {
                setWindow(panel, null, true);
                st.strip.focus({preventScroll: true});
            }
        });
    }

    function goFindings(panel, topic) {
        var st = panel.vpEtl;
        hideTip(st, true);
        var tab = panel.querySelector('[data-vp-e-view="findings"]');
        if (tab) {
            tab.click();
        }
        push(panel);
        // The count the button promised is every row in the window.
        if (window.VP.findings) {
            window.VP.findings.topic(panel, topic || '');
        }
        var host = panel.querySelector('[data-vp-ef]');
        if (host) {
            var r = host.getBoundingClientRect();
            if (r.top < 0 || r.top > window.innerHeight) {
                host.scrollIntoView({block: 'start'});
            }
        }
    }

    // A mark's row, opened in Findings; Findings lets the window go if the
    // row lies outside it, and tells the axis so.
    function openRow(panel, row) {
        if (!row) {
            return;
        }
        hideTip(panel.vpEtl, true);
        var tab = panel.querySelector('[data-vp-e-view="findings"]');
        if (tab) {
            tab.click();
        }
        if (window.VP.findings && window.VP.findings.reveal) {
            window.VP.findings.reveal(panel, row.id);
        }
    }

    /* ---------------------------------------------------------------
     * Brush, keys, marks
     * ------------------------------------------------------------- */

    function local(st, e) {
        var r = st.plot.getBoundingClientRect();
        return {x: e.clientX - r.left, y: e.clientY - r.top};
    }

    function wireBrush(panel) {
        var st = panel.vpEtl;
        var strip = st.strip;
        var down = null;
        strip.addEventListener('pointerdown', function (e) {
            var p = local(st, e);
            down = {before: st.window, kb: st.kb, hit: hitAt(st, p.x, p.y), pinned: st.pinned};
            st.dragging = true;
            if (!st.pinned) {
                hideTip(st, true);
            }
        });
        window.MispBrush.attach(strip, {
            count: function () { return st.scale ? st.scale.n : 0; },
            range: function (a, b) {
                if (down && isMark(down.hit) && a === b) {
                    return;
                }
                if (st.pinned) {
                    hideTip(st, true);
                }
                st.window = windowOf(st, a, b);
                st.kb = {anchor: a, caret: b};
                paintSoon(panel);
            },
            clear: function () {
                st.dragging = false;
                var d = down;
                down = null;
                if (d && (isMark(d.hit) || d.pinned)) {
                    st.window = d.before;
                    st.kb = d.kb;
                    paintNow(panel);
                    if (isMark(d.hit)) {
                        showTip(st, d.hit, true);
                    } else {
                        hideTip(st, true);
                    }
                    return;
                }
                setWindow(panel, null, true);
            },
            settle: function () {
                st.dragging = false;
                down = null;
                paintNow(panel);
                push(panel);
            }
        });
        strip.addEventListener('pointermove', function (e) {
            if (st.dragging || e.buttons) {
                return;
            }
            var p = local(st, e);
            var hit = hitAt(st, p.x, p.y);
            strip.style.cursor = isMark(hit) ? 'pointer' : '';
            if (st.pinned) {
                return;
            }
            if (!hit) {
                hideTip(st);
                return;
            }
            if (st.hot && sameItem(st.hot, hit)) {
                return;
            }
            showTip(st, hit, false);
        });
        strip.addEventListener('pointerleave', function () {
            if (!st.dragging) {
                hideTip(st);
            }
        });
        strip.addEventListener('pointerup', function () {
            st.dragging = false;
        });
        strip.addEventListener('focus', function () {
            st.stripFocus = true;
            paintWindowRow(panel);
        });
        strip.addEventListener('blur', function () {
            st.stripFocus = false;
            paintWindowRow(panel);
        });
        strip.addEventListener('keydown', function (e) {
            var n = st.scale.n;
            var kb = st.kb;
            if (!kb && st.window) {
                var bk = bucketsOf(st, st.window);
                kb = {anchor: bk.a, caret: bk.b};
            }
            var move = 0;
            var grow = 0;
            var key = e.key;
            if (key === 'ArrowLeft' || key === 'ArrowRight') {
                var d = key === 'ArrowLeft' ? -1 : 1;
                if (e.shiftKey) {
                    grow = d;
                } else {
                    move = d;
                }
            } else if (key === 'PageUp' || key === 'PageDown') {
                move = (key === 'PageUp' ? -1 : 1) * st.scale.page;
            } else if (key === 'Home' || key === 'End') {
                move = key === 'Home' ? -n : n;
            } else if (key === 'Escape' || key === 'Delete' || key === 'Backspace') {
                if (st.window) {
                    e.preventDefault();
                    e.stopPropagation();
                    setWindow(panel, null, true);
                }
                return;
            } else if (key === 'Enter') {
                if (st.window) {
                    e.preventDefault();
                    goFindings(panel);
                }
                return;
            } else {
                return;
            }
            e.preventDefault();
            if (!kb) {
                var start = key === 'Home' || (key === 'ArrowLeft' && !e.shiftKey) ? 0 : n - 1;
                kb = {anchor: start, caret: start};
                if (key !== 'PageUp' && key !== 'PageDown') {
                    move = 0;
                    grow = 0;
                }
            }
            if (grow) {
                kb.caret = clamp(kb.caret + grow, 0, n - 1);
            }
            if (move) {
                var lo = Math.min(kb.anchor, kb.caret);
                var hi = Math.max(kb.anchor, kb.caret);
                var shift = clamp(move, -lo, n - 1 - hi);
                kb.anchor += shift;
                kb.caret += shift;
            }
            st.kb = kb;
            st.window = windowOf(st, Math.min(kb.anchor, kb.caret), Math.max(kb.anchor, kb.caret));
            paintSoon(panel);
            pushSoon(panel);
        });
    }

    function sameItem(a, b) {
        if (a.kind !== b.kind) {
            return false;
        }
        if (a.kind === 'bucket') {
            return a.i === b.i;
        }
        if (a.kind === 'zone') {
            return a.zone === b.zone;
        }
        return a === b;
    }

    function wireMarks(panel) {
        var st = panel.vpEtl;
        var g = st.fg;
        g.addEventListener('focus', function () {
            st.marksFocus = true;
            paintWindowRow(panel);
            if (!st.nav || !st.nav.length) {
                return;
            }
            st.navAt = clamp(st.navAt || 0, 0, st.nav.length - 1);
            focusMark(st, false);
        });
        g.addEventListener('blur', function () {
            st.marksFocus = false;
            paintWindowRow(panel);
            if (st.ring) {
                st.ring.setAttribute('width', 0);
            }
            if (!st.pinned) {
                hideTip(st);
            }
        });
        g.addEventListener('keydown', function (e) {
            if (!st.nav || !st.nav.length) {
                return;
            }
            var k = e.key;
            if (k === 'ArrowRight' || k === 'ArrowDown') {
                st.navAt = Math.min(st.nav.length - 1, st.navAt + 1);
            } else if (k === 'ArrowLeft' || k === 'ArrowUp') {
                st.navAt = Math.max(0, st.navAt - 1);
            } else if (k === 'Home') {
                st.navAt = 0;
            } else if (k === 'End') {
                st.navAt = st.nav.length - 1;
            } else if (k === 'Enter' || k === ' ') {
                e.preventDefault();
                focusMark(st, true);
                return;
            } else if (k === 'Escape') {
                hideTip(st, true);
                focusMark(st, false);
                return;
            } else {
                return;
            }
            e.preventDefault();
            focusMark(st, false);
        });
    }

    function focusMark(st, pin) {
        var it = st.nav[st.navAt];
        var b = it.box;
        st.ring.setAttribute('x', b[0] - 2);
        st.ring.setAttribute('y', b[1] - 2);
        st.ring.setAttribute('width', b[2] - b[0] + 4);
        st.ring.setAttribute('height', b[3] - b[1] + 4);
        showTip(st, it, pin);
    }

    function wireKey(panel, key) {
        key.addEventListener('click', function (e) {
            var chip = e.target.closest('[data-vp-etl-topic]');
            if (!chip) {
                return;
            }
            var st = panel.vpEtl;
            var t = chip.dataset.vpEtlTopic;
            st.open[t] = !st.open[t];
            chip.setAttribute('aria-expanded', st.open[t] ? 'true' : 'false');
            chip.title = st.open[t] ? S.collapse : S.expand;
            drawLanes(panel);
        });
    }

    /* ---------------------------------------------------------------
     * A topic on its own lane: its own band, every drawn row labelled.
     * A crowded topic's notable rows come in three named groups.
     * ------------------------------------------------------------- */

    function drawLanes(panel) {
        var st = panel.vpEtl;
        if (!st.lanesBox || !st.W) {
            return;
        }
        st.lanesBox.textContent = '';
        st.m.dated.forEach(function (lane) {
            if (st.open[lane.topic]) {
                st.lanesBox.appendChild(drawLane(st, lane));
            }
        });
        paintLaneWindows(panel);
    }

    function drawLane(st, lane) {
        var x = st.x;
        var W = st.W;
        var sc = st.scale;
        var box = el('section', 'vp-etl-lane vp-etl-c' + lane.slot);
        box.dataset.vpEtlLane = lane.topic;
        var head = el('div', 'vp-etl-lane-h');
        head.append(icon(lane), el('span', 'vp-etl-lane-t', lane.label),
            el('span', 'vp-etl-lane-n', laneCount(lane)));
        var per = st.band.per.filter(function (p) { return p.lane === lane; })[0];
        if (per && per.peak) {
            head.appendChild(el('span', 'vp-etl-lane-n', fmt(S.peak, num(per.peak), sc.unit === 'month'
                ? mon(sc.bucketFrom(per.peakAt)) : day(sc.bucketFrom(per.peakAt)))));
        }
        if (lane.bars) {
            head.appendChild(el('span', 'vp-etl-lane-n', fmt(S.laneRows, num(lane.drawn.length))));
        }
        var find = button('vp-e-allopen vp-etl-lane-f', S.viewInFindings);
        find.dataset.vpETopicfind = lane.topic;
        var close = button('vp-etl-lane-x');
        close.title = S.collapse;
        close.setAttribute('aria-label', S.collapse);
        close.appendChild(el('i', 'fas fa-xmark'));
        close.addEventListener('click', function () {
            st.open[lane.topic] = false;
            var chip = st.wrap.querySelector('[data-vp-etl-topic="' + lane.topic + '"]');
            if (chip) {
                chip.setAttribute('aria-expanded', 'false');
                chip.title = S.expand;
            }
            drawLanes(st.panel);
        });
        head.append(find, close);
        box.appendChild(head);

        var bandH = per ? LANE_BAND : 0;
        var plan = lane.bars ? listPlan(st, lane, bandH) : groupPlan(st, lane, bandH);
        var H = plan.bottom + 4;
        var bodyEl = el('div', 'vp-etl-lane-b');
        bodyEl.style.height = H + 'px';
        var g = sv('svg', {'class': 'vp-etl-lane-svg', width: W + 2 * PAD, height: H, 'aria-hidden': 'true'});
        bodyEl.appendChild(g);
        ticks(st).forEach(function (tk) {
            if (tk.major) {
                sv('line', {x1: tk.x, x2: tk.x, y1: 0, y2: H, 'class': 'vp-etl-grid'}, g);
            }
        });
        var xt = x(st.m.data.today);
        if (per && per.peak) {
            var xClip = Math.max(xt, x(st.m.data.range.to));
            var d = 'M' + PAD + ',' + (bandH - 2);
            for (var i = 0; i < sc.n; i++) {
                var xa = PAD + (i / sc.n) * W;
                if (xa >= xClip) {
                    break;
                }
                var v = per.cur[i] + per.dots[i];
                var y = bandH - 2 - (v > 0 ? Math.max(1, (v / per.peak) * (bandH - 6)) : 0);
                d += ' L' + xa.toFixed(2) + ',' + y.toFixed(2)
                    + ' L' + Math.min(xClip, PAD + ((i + 1) / sc.n) * W).toFixed(2) + ',' + y.toFixed(2);
            }
            d += ' L' + xClip.toFixed(2) + ',' + (bandH - 2) + ' Z';
            sv('path', {d: d, 'class': 'vp-etl-lane-band'}, g);
        }
        if (lane.known && xt - x(lane.known) > 0) {
            sv('rect', {x: x(lane.known), y: 0, width: Math.max(1.5, xt - x(lane.known)), height: H,
                fill: 'url(#vp-etl-hatch-' + uid(st) + ')', 'class': 'vp-etl-unknown'}, g);
        }
        var q = quietOf(lane);
        if (q) {
            sv('rect', {x: x(q.from), y: 0, width: x(q.to) - x(q.from), height: H, 'class': 'vp-etl-lane-quiet'}, g);
        }
        sv('line', {x1: xt, x2: xt, y1: 0, y2: H, 'class': 'vp-etl-today'}, g);
        (plan.rules || []).forEach(function (ry) {
            sv('line', {x1: PAD, x2: PAD + W, y1: ry, y2: ry, 'class': 'vp-etl-grule'}, g);
        });
        var dimL = sv('rect', {'class': 'vp-etl-lane-dim', x: PAD, y: 0, width: 0, height: H}, g);
        var dimR = sv('rect', {'class': 'vp-etl-lane-dim', x: PAD, y: 0, width: 0, height: H}, g);
        box.vpEtlDims = [dimL, dimR];
        plan.draw(bodyEl);
        box.appendChild(bodyEl);
        return box;
    }

    // A small topic: one full-width row per dated row, oldest first.
    function listPlan(st, lane, top) {
        var x = st.x;
        var right = Math.max(x(st.m.data.today), x(st.m.data.range.to));
        var rows = lane.drawn.slice().sort(function (a, b) { return first(a) - first(b); });
        return {
            bottom: top + rows.length * LANE_ROW,
            draw: function (bodyEl) {
                rows.forEach(function (row, idx) {
                    var ents = rowEntries(st.m, lane, row);
                    var b = button('vp-etl-lrow');
                    b.style.top = (top + idx * LANE_ROW) + 'px';
                    b.style.height = LANE_ROW + 'px';
                    b.dataset.vpEtlRow = row.id;
                    if (knownState(st.panel, row)) {
                        b.dataset.vpEtlKnown = knownState(st.panel, row);
                    }
                    var lo = 1e9;
                    var hi = -1e9;
                    var marks = sv('svg', {'class': 'vp-etl-lrow-g', width: st.W + 2 * PAD, height: LANE_ROW,
                        'aria-hidden': 'true'});
                    ents.forEach(function (e) {
                        if (e.kind === 'span') {
                            var x0 = x(e.from);
                            var x1 = Math.max(x(e.to), x0 + 4);
                            sv('rect', {x: x0, y: (LANE_ROW - BAR) / 2, width: x1 - x0, height: BAR, rx: BAR / 2,
                                'class': 'vp-etl-fill'}, marks);
                            lo = Math.min(lo, x0);
                            hi = Math.max(hi, x1);
                        } else {
                            var xx = x(e.at);
                            glyph(marks, lane.slot, xx, LANE_ROW / 2, 0.85);
                            lo = Math.min(lo, xx - 5);
                            hi = Math.max(hi, xx + 5);
                        }
                    });
                    b.appendChild(marks);
                    var text = keyText(row);
                    var lab = el('span', 'vp-etl-lrow-l');
                    lab.appendChild(el('span', 'vp-etl-mono', text));
                    var lw = textW(text, 11, 400, true) + 4;
                    if (hi + 8 + lw <= right - 4) {
                        lab.style.left = (hi + 6) + 'px';
                    } else if (lo - 8 - lw >= 0) {
                        lab.style.left = (lo - 6 - lw) + 'px';
                    } else {
                        lab.style.left = '2px';
                    }
                    b.appendChild(lab);
                    b.setAttribute('aria-label', text);
                    b.addEventListener('click', function () {
                        pressRow(st, {kind: 'row', lane: lane, members: ents, cx: (lo + hi) / 2, rowEl: b});
                    });
                    bodyEl.appendChild(b);
                });
            }
        };
    }

    // A crowded topic: its notable rows in the payload's three groups, each
    // row drawn once under its first reason and counted above in the others.
    function groupPlan(st, lane, top) {
        var x = st.x;
        var right = PAD + st.W;
        var askX = lane.known ? x(lane.known) : right;
        var y = top + 4;
        var rules = [];
        var groups = [];
        notableGroups(st.m, lane).forEach(function (g) {
            if (groups.length) {
                rules.push(y - GROUP_GAP / 2);
            }
            var caption = g.above
                ? fmt(S.groupAbove, S.reasons[g.why], num(g.rows.length), num(g.above))
                : fmt(S.group, S.reasons[g.why], num(g.rows.length));
            var lines = [[[0, 4 + textW(caption, 10, 400) + 8]]];
            var items = g.rows.map(function (row) { return rowItem(st, lane, row); });
            items.sort(function (a, b) { return a.x0 - b.x0; });
            items.forEach(function (it) {
                placeLabel(it, right, askX);
                it.line = fitLine(lines, it.a, it.b);
            });
            groups.push({caption: caption, top: y, items: items});
            y += lines.length * LANE_ROW + GROUP_GAP;
        });
        return {
            bottom: y - GROUP_GAP,
            rules: rules,
            draw: function (bodyEl) {
                groups.forEach(function (g) {
                    var cap = el('span', 'vp-etl-grp', g.caption);
                    cap.style.top = g.top + 'px';
                    bodyEl.appendChild(cap);
                    g.items.forEach(function (it) {
                        bodyEl.appendChild(packedRow(st, lane, it, g.top + it.line * LANE_ROW));
                    });
                });
            }
        };
    }

    function notableGroups(m, lane) {
        var seen = {};
        var out = [];
        WHY.forEach(function (why) {
            var g = {why: why, rows: [], above: 0};
            ((lane.notable || {})[why] || []).forEach(function (id) {
                var row = m.byId[id];
                if (!row || row.topic !== lane.topic) {
                    return;
                }
                if (seen[id]) {
                    g.above++;
                } else {
                    seen[id] = true;
                    g.rows.push(row);
                }
            });
            if (g.rows.length || g.above) {
                out.push(g);
            }
        });
        return out;
    }

    function rowItem(st, lane, row) {
        var x = st.x;
        var it = {row: row, ents: rowEntries(st.m, lane, row), gapW: 0};
        var lo = 1e9;
        var hi = -1e9;
        var pts = [];
        it.ents.forEach(function (e) {
            if (e.kind === 'span') {
                e.x0 = x(e.from);
                e.x1 = Math.max(x(e.to), e.x0 + 4);
                lo = Math.min(lo, e.x0);
                hi = Math.max(hi, e.x1);
            } else {
                e.x = x(e.at);
                lo = Math.min(lo, e.x - 5);
                hi = Math.max(hi, e.x + 5);
                pts.push(e.x);
            }
        });
        it.x0 = lo;
        it.x1 = hi;
        it.span = it.ents.length === 1 && it.ents[0].kind === 'span';
        pts.sort(function (a, b) { return a - b; });
        for (var i = 1; i < pts.length; i++) {
            if (pts[i] - pts[i - 1] - 10 > it.gapW) {
                it.gapW = pts[i] - pts[i - 1] - 10;
                it.gapX = pts[i - 1] + 5;
            }
        }
        it.label = shortKey(keyText(row));
        it.lw = textW(it.label, 11, 400, true);
        return it;
    }

    // After the marks unless that runs past the ask into the unknown; else
    // between the row's dates, before them, inside a long bar, or nowhere.
    function placeLabel(it, right, askX) {
        var gap = 5;
        it.side = null;
        if (it.x1 + gap + it.lw <= Math.min(right, Math.max(askX, it.x1 + gap))) {
            it.side = 'r';
            it.lx = it.x1 + gap;
        } else if (it.gapW >= it.lw + 16) {
            it.side = 'in';
            it.lx = it.gapX + 8;
        } else if (it.x0 - gap - it.lw >= 2) {
            it.side = 'l';
            it.lx = it.x0 - gap - it.lw;
        } else if (it.span && it.x1 - it.x0 >= it.lw + 12) {
            it.side = 'in';
            it.lx = it.x0 + 6;
        }
        it.a = (it.side === 'l' ? it.lx : it.x0) - 6;
        it.b = (it.side === 'r' ? it.lx + it.lw : it.x1) + 6;
    }

    function fitLine(lines, a, b) {
        for (var i = 0; i < lines.length; i++) {
            if (lines[i].every(function (s) { return b <= s[0] || a >= s[1]; })) {
                lines[i].push([a, b]);
                return i;
            }
        }
        lines.push([[a, b]]);
        return lines.length - 1;
    }

    function packedRow(st, lane, it, top) {
        var left = Math.max(0, it.a + 2);
        var width = Math.max(8, Math.min(st.W + 2 * PAD, it.b - 2) - left);
        var b = button('vp-etl-lrow is-packed');
        b.style.left = left + 'px';
        b.style.width = width + 'px';
        b.style.top = top + 'px';
        b.style.height = LANE_ROW + 'px';
        b.dataset.vpEtlRow = it.row.id;
        if (knownState(st.panel, it.row)) {
            b.dataset.vpEtlKnown = knownState(st.panel, it.row);
        }
        var marks = sv('svg', {'class': 'vp-etl-lrow-g', width: width, height: LANE_ROW, 'aria-hidden': 'true'});
        var mid = LANE_ROW / 2;
        if (it.ents.length > 1) {
            sv('line', {x1: it.x0 + 5 - left, x2: it.x1 - 5 - left, y1: mid, y2: mid, 'class': 'vp-etl-hair'}, marks);
        }
        it.ents.forEach(function (e) {
            if (e.kind === 'span') {
                sv('rect', {x: e.x0 - left, y: (LANE_ROW - BAR) / 2, width: e.x1 - e.x0, height: BAR, rx: BAR / 2,
                    'class': 'vp-etl-fill'}, marks);
            } else {
                glyph(marks, lane.slot, e.x - left, mid, 0.85);
            }
        });
        b.appendChild(marks);
        if (it.side) {
            var lab = el('span', 'vp-etl-lrow-l' + (it.side === 'in' ? ' is-in' : ''));
            lab.appendChild(el('span', 'vp-etl-mono', it.label));
            lab.style.left = (it.lx - left) + 'px';
            b.appendChild(lab);
        }
        var why = (lane.why[it.row.id] || []).map(function (w) { return S.reasons[w]; }).join(', ');
        b.setAttribute('aria-label', keyText(it.row) + (why ? ', ' + why : ''));
        b.addEventListener('click', function () {
            pressRow(st, {kind: 'row', lane: lane, members: it.ents, cx: (it.x0 + it.x1) / 2 - left, rowEl: b});
        });
        return b;
    }

    function pressRow(st, item) {
        if (st.pinned && st.hot && st.hot.rowEl === item.rowEl) {
            hideTip(st, true);
            return;
        }
        showTip(st, item, true);
    }

    function first(row) {
        var all = [row.first, row.last].concat((row.dates || []).map(function (d) { return d.at; }))
            .filter(Boolean);
        return all.length ? Math.min.apply(null, all) : 0;
    }

    function paintLaneWindows(panel) {
        var st = panel.vpEtl;
        if (!st.lanesBox || !st.W) {
            return;
        }
        var w = st.window;
        var bk = bucketsOf(st, w);
        st.lanesBox.querySelectorAll('.vp-etl-lane').forEach(function (box) {
            var dims = box.vpEtlDims;
            if (!dims) {
                return;
            }
            if (!bk) {
                dims[0].setAttribute('width', 0);
                dims[1].setAttribute('width', 0);
            } else {
                var xa = PAD + (bk.a / st.scale.n) * st.W;
                var xb = PAD + ((bk.b + 1) / st.scale.n) * st.W;
                dims[0].setAttribute('x', PAD);
                dims[0].setAttribute('width', Math.max(0, xa - PAD));
                dims[1].setAttribute('x', xb);
                dims[1].setAttribute('width', Math.max(0, PAD + st.W - xb));
            }
            box.querySelectorAll('.vp-etl-lrow').forEach(function (b) {
                var row = st.m.byId[b.dataset.vpEtlRow];
                b.classList.toggle('is-out', !!(w && row && !touches(row, w)));
            });
        });
    }

    /* ---------------------------------------------------------------
     * The widgets below: their topic's mark, what the window holds
     * ------------------------------------------------------------- */

    function annotate(panel) {
        var st = panel.vpEtl;
        var grid = panel.querySelector('[data-vp-e-sumgrid]');
        var m = st && st.m && !st.m.empty ? st.m : null;
        var w = m ? st.window : null;
        var c = w ? (st.counts || (st.counts = counts(st))) : null;
        if (grid) {
            grid.querySelectorAll(':scope > .vp-e-shape[data-vp-e-shape-topic]').forEach(function (cell) {
                var topic = cell.dataset.vpEShapeTopic;
                var lane = m ? m.laneOf[topic] : null;
                var head = cell.querySelector(':scope > .vp-e-shape-head');
                if (!head) {
                    return;
                }
                var ico = head.querySelector(':scope > .vp-etl-wkey');
                if (lane && lane.dated && lane.slot !== undefined) {
                    if (!ico) {
                        ico = el('span', 'vp-etl-wkey');
                        ico.appendChild(icon(lane));
                        head.insertBefore(ico, head.firstChild);
                    }
                } else if (ico) {
                    ico.remove();
                }
                var chip = head.querySelector(':scope > .vp-etl-wc');
                if (!chip) {
                    chip = button('vp-etl-wc');
                    chip.title = S.wcTitle;
                    var name = head.querySelector(':scope > .vp-e-shape-name');
                    head.insertBefore(chip, name ? name.nextSibling : head.firstChild);
                    chip.addEventListener('click', function () {
                        goFindings(panel, topic);
                    });
                }
                if (!w || !lane) {
                    chip.hidden = true;
                    cell.classList.remove('vp-etl-wout');
                    return;
                }
                var total = lane.dated + lane.undated;
                var n = c.by[topic] || 0;
                chip.hidden = false;
                chip.classList.toggle('is-none', n === 0);
                chip.textContent = lane.dated === 0 ? S.wcUndated
                    : n ? fmt(S.wcIn, num(n), num(total)) : fmt(S.wcNone, num(total));
                chip.disabled = n === 0;
                cell.classList.toggle('vp-etl-wout', n === 0);
            });
        }
        panel.querySelectorAll('.vp-e-sumrest [data-vp-e-topicfind]').forEach(function (chip) {
            var topic = chip.dataset.vpETopicfind;
            var lane = m ? m.laneOf[topic] : null;
            var tag = chip.querySelector('.vp-etl-rc');
            if (!w || !lane) {
                if (tag) {
                    tag.remove();
                }
                chip.classList.remove('vp-etl-rout');
                return;
            }
            if (!tag) {
                tag = el('span', 'vp-etl-rc');
                chip.appendChild(tag);
            }
            var n = c.by[topic] || 0;
            tag.textContent = fmt(S.rcIn, num(n));
            chip.classList.toggle('vp-etl-rout', n === 0);
        });
    }

    /**
     * The timeline's data, or null when the Summary has none.
     *
     * @param {Element} panel
     * @return {?Object}
     */
    function read(panel) {
        return readJSON(panel.querySelector('[data-vp-etl-data]'));
    }

    window.VP = window.VP || {};
    /* ---------------------------------------------------------------
     * Known to MISP: a thin strip under the axis, one mark per dated row
     * whose key or another value MISP holds, named when there is room.
     * ------------------------------------------------------------- */

    var KS_GAP = 9;

    function hoverCardOn(panel) {
        var all = readJSON(panel.querySelector('[data-vp-e-strings]'));
        return !!(all && all.known && all.known.hoverCard);
    }

    function factsOf(k, value) {
        return k && value !== null && value !== undefined
            && Object.prototype.hasOwnProperty.call(k.values, value) ? k.values[value] : null;
    }

    function heldFacts(f) {
        return !!(f && (f.events || f.common));
    }

    // A row's span, or its earliest single date.
    function spanOf(row) {
        if (row.first && row.last) {
            return {from: Math.min(row.first, row.last), to: Math.max(row.first, row.last)};
        }
        var ats = [];
        if (row.first || row.last) {
            ats.push(row.first || row.last);
        }
        (row.dates || []).forEach(function (d) {
            if (d.at) {
                ats.push(d.at);
            }
        });
        if (!ats.length) {
            return null;
        }
        var at = Math.min.apply(null, ats);
        return {from: at, to: at};
    }

    // The dated rows MISP holds a value of, each led by that value.
    function knownMarks(m, k) {
        var out = [];
        m.rows.forEach(function (row) {
            var key = row.key ? factsOf(k, row.key.value) : null;
            var lead = heldFacts(key)
                ? {value: row.key.value, label: row.key.label || row.key.value, f: key} : null;
            if (!lead) {
                (row.others || []).forEach(function (o) {
                    var f = factsOf(k, o.value);
                    if (heldFacts(f) && (!lead || (f.events || 1e9) < (lead.f.events || 1e9))) {
                        lead = {value: o.value, label: o.value, f: f};
                    }
                });
            }
            var d = lead ? spanOf(row) : null;
            if (d) {
                var listed = (key && key.lists && key.lists.length) || (row.others || []).some(function (o) {
                    var f = factsOf(k, o.value);
                    return f && f.lists && f.lists.length;
                });
                out.push({row: row, lead: lead, from: d.from, to: d.to, listed: !!listed});
            }
        });
        return out;
    }

    function knownCount(f) {
        return f.events ? (f.events === 1 ? S.stripEvent : fmt(S.stripEvents, num(f.events))) : S.stripCommon;
    }

    function paintKnownStrip(panel) {
        var st = panel.vpEtl;
        var ks = st && st.ks;
        if (!ks || !st.x) {
            return;
        }
        hideKnownTip(st);
        ks.textContent = '';
        var status = panel.vpKnown || null;
        var k = status ? status.known : null;
        var state = status ? status.state : null;
        if (!state || (state === 'ready' && !(k && (k.counted || k.common)))) {
            ks.hidden = true;
            return;
        }
        ks.hidden = false;
        ks.dataset.vpEtlKs = state;
        ks.setAttribute('role', 'group');
        ks.setAttribute('aria-label', S.stripLabel);
        var track = el('div', 'vp-etl-ks-track');
        track.appendChild(el('span', 'vp-etl-ks-line'));
        var labels = el('div', 'vp-etl-ks-labels');
        var cap = el('span', 'vp-etl-ks-cap');
        cap.append(el('i', 'misp-icon misp-icon-misp misp-hexagone vp-etl-ks-hex'), el('span', null, S.strip));
        labels.appendChild(cap);
        ks.append(track, labels);
        if (state !== 'ready') {
            labels.appendChild(el('span', 'vp-etl-ks-st', state === 'loading' ? S.stripChecking : S.stripNotChecked));
            return;
        }
        var marks = knownMarks(st.m, k);
        if (!marks.length) {
            labels.appendChild(el('span', 'vp-etl-ks-st', S.stripNoDates));
            return;
        }
        var x = st.x;
        marks.forEach(function (mk) {
            mk.x0 = x(mk.from);
            mk.x1 = Math.max(x(mk.to), mk.x0);
        });
        marks.sort(function (a, b) { return a.x0 - b.x0 || a.x1 - b.x1; });
        // Two tracks: a mark takes the first whose last mark it clears.
        var ends = [-1e9, -1e9];
        marks.forEach(function (mk) {
            var t = ends[0] + KS_GAP <= mk.x0 ? 0 : ends[1] + KS_GAP <= mk.x0 ? 1 : (ends[0] <= ends[1] ? 0 : 1);
            mk.track = t;
            ends[t] = mk.x1;
        });
        marks.forEach(function (mk) {
            var b = button('vp-etl-ks-mk' + (mk.lead.f.events ? '' : ' is-common') + (mk.listed ? ' is-listed' : '')
                + (mk.track ? ' is-t2' : ''));
            b.dataset.vpEtlKsRow = mk.row.id;
            b.style.left = mk.x0 + 'px';
            if (mk.x1 - mk.x0 >= 6) {
                b.style.setProperty('--vp-etl-ks-span', (mk.x1 - mk.x0) + 'px');
            }
            b.setAttribute('aria-label', mk.lead.label + ', ' + knownCount(mk.lead.f) + ', '
                + (mk.from === mk.to ? day(mk.from) : fmt(S.fromTo, day(mk.from), day(mk.to))));
            b.vpMark = mk;
            track.appendChild(b);
        });
        // Labels under their marks, rarest first; one that would collide is left out.
        var W = st.plot.clientWidth;
        var taken = [[0, cap.offsetLeft + cap.offsetWidth + 10]];
        var cardOn = hoverCardOn(panel);
        marks.slice().sort(function (a, b) {
            return (a.lead.f.events || 1e9) - (b.lead.f.events || 1e9) || a.x0 - b.x0;
        }).forEach(function (mk) {
            var lb = el('a', 'vp-etl-ks-lb', mk.lead.label);
            lb.href = (typeof baseurl === 'string' ? baseurl : '') + '/values/view/' + mk.lead.f.address;
            if (cardOn) {
                lb.classList.add('vp-hc-trigger');
                lb.dataset.vpHcValue = mk.lead.f.address;
            }
            labels.appendChild(lb);
            var w = lb.offsetWidth;
            var a = [mk.x0 - 3, mk.x0 + 3 - w].filter(function (at) {
                return at >= 2 && at + w <= W - 6 && !taken.some(function (iv) {
                    return at < iv[1] + 8 && at + w > iv[0] - 8;
                });
            })[0];
            if (a === undefined) {
                lb.remove();
                return;
            }
            taken.push([a, a + w]);
            lb.style.left = a + 'px';
            mk.label = lb;
        });
        dimKnownStrip(st);
    }

    // Marks outside the window fade, as the band's do.
    function dimKnownStrip(st) {
        if (!st.ks || st.ks.hidden) {
            return;
        }
        var w = st.window;
        st.ks.querySelectorAll('.vp-etl-ks-mk').forEach(function (b) {
            var mk = b.vpMark;
            var out = !!w && !(mk.to >= w.from && mk.from <= w.to);
            b.classList.toggle('is-out', out);
            if (mk.label) {
                mk.label.classList.toggle('is-out', out);
            }
        });
    }

    function showKnownTip(st, b) {
        hideKnownTip(st);
        var mk = b.vpMark;
        if (!mk) {
            return;
        }
        var tip = el('div', 'vp-etl-kstip');
        tip.setAttribute('role', 'tooltip');
        tip.appendChild(el('div', 'vp-etl-kstip-v', mk.lead.label));
        var kind = (mk.row.template || mk.row.kind || '') + (mk.row.record ? ' · ' + mk.row.record : '');
        if (mk.lead.value !== (mk.row.key ? mk.row.key.value : null)) {
            kind = (mk.row.key ? (mk.row.key.label || mk.row.key.value) + ' · ' : '') + kind;
        }
        if (kind) {
            tip.appendChild(el('div', 'vp-etl-kstip-k', kind));
        }
        var line = el('div', 'vp-etl-kstip-s');
        var n = el('span', 'vp-etl-kstip-n' + (mk.lead.f.events ? '' : ' is-common'));
        n.append(el('i', 'misp-icon misp-icon-misp misp-hexagone vp-etl-ks-hex'),
            el('span', null, knownCount(mk.lead.f)));
        line.append(n, el('span', 'vp-etl-kstip-d',
            mk.from === mk.to ? day(mk.from) : fmt(S.fromTo, day(mk.from), day(mk.to))));
        tip.appendChild(line);
        tip.appendChild(el('div', 'vp-etl-kstip-go', S.stripOpen));
        st.wrap.appendChild(tip);
        var fr = st.wrap.getBoundingClientRect();
        var br = b.getBoundingClientRect();
        var left = Math.max(4, Math.min(br.left - fr.left - 10, fr.width - tip.offsetWidth - 4));
        tip.style.left = left + 'px';
        tip.style.top = (br.top - fr.top - tip.offsetHeight - 8) + 'px';
        st.ksTip = {el: tip, anchor: b};
        b.classList.add('is-hot');
        if (mk.label) {
            mk.label.classList.add('is-hot');
        }
    }

    function hideKnownTip(st) {
        if (!st || !st.ksTip) {
            return;
        }
        var t = st.ksTip;
        st.ksTip = null;
        t.anchor.classList.remove('is-hot');
        if (t.anchor.vpMark && t.anchor.vpMark.label) {
            t.anchor.vpMark.label.classList.remove('is-hot');
        }
        t.el.remove();
    }

    function wireKnownStrip(panel) {
        var st = panel.vpEtl;
        var ks = st.ks;
        ks.addEventListener('mouseover', function (e) {
            var b = e.target.closest('.vp-etl-ks-mk');
            if (b && (!st.ksTip || st.ksTip.anchor !== b)) {
                showKnownTip(st, b);
            }
        });
        ks.addEventListener('mouseout', function (e) {
            var b = e.target.closest('.vp-etl-ks-mk');
            if (b && st.ksTip && st.ksTip.anchor === b && !b.contains(e.relatedTarget)) {
                hideKnownTip(st);
            }
        });
        ks.addEventListener('focusin', function (e) {
            var b = e.target.closest('.vp-etl-ks-mk');
            if (b) {
                showKnownTip(st, b);
            }
        });
        ks.addEventListener('focusout', function (e) {
            if (e.target.closest('.vp-etl-ks-mk')) {
                hideKnownTip(st);
            }
        });
        ks.addEventListener('click', function (e) {
            var b = e.target.closest('.vp-etl-ks-mk');
            if (b) {
                hideKnownTip(st);
                openRow(panel, b.vpMark.row);
            }
        });
    }

    /**
     * Where a date sits on the drawn axis: `x(at)` in pixels from the left
     * of `plot`, the element the marks are drawn in. Null until drawn.
     *
     * @param {Element} panel
     * @return {?{x: Function, plot: Element}}
     */
    function scale(panel) {
        var st = panel.vpEtl;
        return st && st.x && st.plot && st.plot.isConnected ? {x: st.x, plot: st.plot} : null;
    }

    window.VP.timeline = {mount: mount, read: read, scale: scale};
})();
