// The event page's Timeline tab: events/viewEventTimeline drawn with
// MispTimeline, built the first time the tab is shown. Filters and the
// brushed window are asked of the server, which caps what it returns.
// Rows are placed by their seen dates, their timestamp or when the attribute
// was created, the basis; analyst data at one instant, when it was written
// or last modified.
//
// The search, the Filters panel and the basis switch sit in the filter bar
// over the card (Elements/Events/View/event_timeline): `scope` is the tab's
// whole block, `root` the card the script redraws.
(function () {
    'use strict';

    var DAY = 86400000;
    var MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug',
        'Sep', 'Oct', 'Nov', 'Dec'];
    var SEARCH_DELAY = 250;
    var BASIS_KEY = 'misp.eventTimeline.basis';
    var ANALYST_KEY = 'misp.eventTimeline.analyst';

    var KINDS = [
        { key: 'attribute', label: 'Attributes', count: 'attributes' },
        { key: 'object', label: 'Objects', count: 'objects' },
        { key: 'analyst', label: 'Analyst data', count: 'analyst',
            icon: 'misp-icon misp-icon-analyst-note misp-simple' }
    ];

    var ANALYST_TYPES = {
        Note: { word: 'note', icon: 'misp-icon misp-icon-analyst-note misp-simple' },
        Opinion: { word: 'opinion', icon: 'misp-icon misp-icon-analyst-opinion misp-simple' },
        Relationship: { word: 'relationship', icon: 'fas fa-diagram-project' }
    };

    var BASES = {
        seen: {
            button: 'Seen',
            icon: 'fa-eye',
            title: 'Place rows by their first and last seen dates',
            item: ['dated item', 'dated items'],
            datesHead: 'First seen → last seen, UTC',
            perBar: 'rows seen per ',
            order: 'by start',
            emptyTitle: ' has a first or last seen date',
            emptyText: 'An attribute or object appears here once it records'
                + ' when it was first or last seen.',
            undated: ' no seen dates'
        },
        timestamp: {
            button: 'Modified',
            icon: 'fa-pen-to-square',
            title: 'Place rows by when they were last modified',
            item: ['item', 'items'],
            datesHead: 'Last modified, UTC',
            perBar: 'rows last modified per ',
            order: 'by modification time',
            emptyTitle: ' has a modification time',
            emptyText: 'Attributes and objects appear here at the time they'
                + ' were last modified.',
            undated: ' no modification time'
        },
        created: {
            button: 'Created',
            icon: 'fa-circle-plus',
            title: 'Place attributes by when this instance created them',
            item: ['item', 'items'],
            datesHead: 'Created, UTC',
            perBar: 'rows created per ',
            order: 'by creation time',
            emptyTitle: ' has a creation time',
            emptyText: 'Attributes appear here at the time this instance'
                + ' created them, objects with their attributes. Those'
                + ' added before MISP 3.0 have no creation time.',
            undated: ' no creation time'
        }
    };

    // Under these bases a row is one instant.
    function pointBasis(basis) {
        return basis === 'timestamp' || basis === 'created';
    }

    function storedBasis() {
        try {
            var basis = window.localStorage.getItem(BASIS_KEY);
            return BASES[basis] ? basis : 'seen';
        } catch (e) {
            return 'seen';
        }
    }

    function storeBasis(basis) {
        try {
            window.localStorage.setItem(BASIS_KEY, basis);
        } catch (e) {
            // Remembering the choice is a convenience only
        }
    }

    function storedAnalyst() {
        try {
            return window.localStorage.getItem(ANALYST_KEY) !== '0';
        } catch (e) {
            return true;
        }
    }

    function storeAnalyst(on) {
        try {
            window.localStorage.setItem(ANALYST_KEY, on ? '1' : '0');
        } catch (e) {
            // As storeBasis
        }
    }

    function allKinds() {
        return { attribute: true, object: true, analyst: true };
    }

    function esc(s) {
        return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
            return {
                '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;',
                "'": '&#39;'
            }[c];
        });
    }

    function pad(n) {
        return n < 10 ? '0' + n : '' + n;
    }

    function num(n) {
        return Number(n || 0).toLocaleString('en-GB');
    }

    function plural(n, one, many) {
        return num(n) + ' ' + (n === 1 ? one : many);
    }

    function ms(us) {
        return us == null ? null : Math.round(us / 1000);
    }

    function isoDay(t) {
        var d = new Date(t);
        return d.getUTCFullYear() + '-' + pad(d.getUTCMonth() + 1) + '-'
            + pad(d.getUTCDate());
    }

    function hms(t) {
        var d = new Date(t);
        return pad(d.getUTCHours()) + ':' + pad(d.getUTCMinutes()) + ':'
            + pad(d.getUTCSeconds());
    }

    function hm(t) {
        var d = new Date(t);
        return pad(d.getUTCHours()) + ':' + pad(d.getUTCMinutes());
    }

    function longDay(t) {
        var d = new Date(t);
        return d.getUTCDate() + ' ' + MONTHS[d.getUTCMonth()] + ' '
            + d.getUTCFullYear();
    }

    function full(t) {
        return t % DAY === 0 ? isoDay(t) : isoDay(t) + ' ' + hms(t);
    }

    // A seen date as the date field's posted value (UTC ISO), to the second.
    function toInput(us) {
        if (us == null) {
            return '';
        }
        var t = ms(us);
        return isoDay(t) + ' ' + hms(t);
    }

    // The date field's posted value read as UTC: null when empty, NaN when
    // invalid.
    function fromInput(value) {
        if (!value) {
            return null;
        }
        var m = /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2}))?/
            .exec(value);
        return m ? Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +(m[6] || 0))
            : NaN;
    }

    function toSecond(us) {
        return us == null ? null : Math.floor(ms(us) / 1000) * 1000;
    }

    function errorText(body) {
        var e = body && (body.errors || body.message || body.name);
        if (!e) {
            return 'The change could not be saved.';
        }
        if (typeof e === 'string') {
            return e;
        }
        return Object.keys(e).map(function (k) {
            return [].concat(e[k]).join(' ');
        }).join(' ');
    }

    function parseDay(s) {
        var p = s.split('-');
        return Date.UTC(+p[0], +p[1] - 1, +p[2]);
    }

    function rangeText(from, to) {
        var a = new Date(from);
        var b = new Date(to - 1);
        if (to - from <= DAY) {
            return 'on ' + longDay(from);
        }
        if (a.getUTCFullYear() === b.getUTCFullYear()) {
            return a.getUTCDate() + ' ' + MONTHS[a.getUTCMonth()] + ' – '
                + longDay(to - 1);
        }
        return longDay(from) + ' – ' + longDay(to - 1);
    }

    // The colour lands in a style attribute: let nothing through that could
    // close it.
    function safeColour(c) {
        return c && /^[\w#(),.%\s-]+$/.test(c) ? c : null;
    }

    function attrShape(a, basis, parent) {
        if (pointBasis(basis)) {
            return 'point';
        }
        var seen = a.inherits_seen && parent ? parent : a;
        if (seen.first_seen != null && seen.last_seen != null) {
            return 'range';
        }
        return seen.first_seen != null ? 'first' : 'last';
    }

    function objShape(o, children, basis) {
        if (pointBasis(basis)) {
            return o.end > o.start ? 'range' : 'point';
        }
        if (o.end > o.start) {
            return 'range';
        }
        var first = o.first_seen != null;
        var last = o.last_seen != null;
        (children || []).forEach(function (c) {
            first = first || c.first_seen != null;
            last = last || c.last_seen != null;
        });
        if (first && !last) {
            return 'first';
        }
        if (last && !first) {
            return 'last';
        }
        return 'range';
    }

    function ownDates(o, basis) {
        if (basis === 'created') {
            return null;
        }
        if (basis === 'timestamp') {
            var ts = ms(o.timestamp);
            return ts == null ? null : { start: ts, end: ts, shape: 'point' };
        }
        var fs = ms(o.first_seen);
        var ls = ms(o.last_seen);
        if (fs != null && ls != null) {
            return { start: fs, end: ls, shape: 'range' };
        }
        if (fs != null) {
            return { start: fs, end: fs, shape: 'first' };
        }
        if (ls != null) {
            return { start: ls, end: ls, shape: 'last' };
        }
        return null;
    }

    function openTab(tab, filter) {
        if (window.MispEventOverview) {
            window.MispEventOverview.openFiltered(tab, filter);
        }
    }

    function Tab(root) {
        var self = this;
        this.root = root;
        this.scope = root.closest('[data-timeline-index]') || root;
        this.panel = this.scope.querySelector('[data-etl-panel]');
        this.url = root.getAttribute('data-url');
        this.state = {
            basis: storedBasis(), q: '', facet: '', category: '', event: '',
            win: null
        };
        this.state.kinds = allKinds();
        this.state.kinds.analyst = storedAnalyst();
        this.request = null;
        this.reset();
        var group = this.scope.querySelector('[data-etl-basis-group]');
        if (group) {
            group.innerHTML = this.basisHtml();
        }
        this.bindBar();
        window.addEventListener('resize', function () {
            self.syncOverview();
            self.fitLedger();
        });
        this.load(true);
    }

    // Forgets what was drawn from the last unfiltered answer.
    Tab.prototype.reset = function () {
        this.closeSeen();
        this.ledger = null;
        this.overview = null;
        this.overviewShown = false;
        this.domain = null;
        this.wholeSpan = false;
        this.response = null;
    };

    Tab.prototype.words = function () {
        return BASES[this.state.basis];
    };

    Tab.prototype.setBasis = function (basis) {
        if (!BASES[basis] || basis === this.state.basis) {
            return;
        }
        this.state.basis = basis;
        this.state.win = null;
        storeBasis(basis);
        this.markBasis();
        this.reset();
        this.load(true);
    };

    Tab.prototype.markBasis = function () {
        var basis = this.state.basis;
        this.scope.querySelectorAll('.etl-basis [data-etl-basis]')
            .forEach(function (b) {
                var on = b.getAttribute('data-etl-basis') === basis;
                b.classList.toggle('active', on);
                b.setAttribute('aria-pressed', on ? 'true' : 'false');
            });
    };

    Tab.prototype.query = function () {
        var s = this.state;
        var params = new URLSearchParams();
        if (s.basis !== 'seen') {
            params.set('basis', s.basis);
        }
        if (s.win) {
            params.set('from', isoDay(s.win.from));
            params.set('to', isoDay(s.win.to - DAY));
        }
        if (s.q) {
            params.set('q', s.q);
        }
        if (this.kindsFiltered()) {
            KINDS.forEach(function (k) {
                if (s.kinds[k.key]) {
                    params.append('kinds[]', k.key);
                }
            });
        }
        if (s.facet) {
            var f = s.facet.split(/:(.*)/);
            params.append(f[0] === 't' ? 'types[]' : 'objects[]', f[1]);
        }
        if (s.category) {
            params.append('categories[]', s.category);
        }
        if (s.event) {
            params.append('events[]', s.event);
        }
        var q = params.toString();
        return q ? '?' + q : '';
    };

    Tab.prototype.fetch = function (suffix, signal) {
        return fetch(this.url + suffix, {
            credentials: 'same-origin',
            signal: signal,
            headers: {
                'Accept': 'application/json',
                'X-Requested-With': 'XMLHttpRequest'
            }
        }).then(function (r) {
            if (!r.ok) {
                throw new Error('HTTP ' + r.status);
            }
            return r.json();
        });
    };

    Tab.prototype.load = function (first) {
        var self = this;
        if (this.request) {
            this.request.abort();
        }
        var request = new AbortController();
        this.request = request;
        this.root.classList.add('etl-busy');
        this.fetch(this.query(), request.signal).then(function (data) {
            if (self.request !== request) {
                return;
            }
            self.request = null;
            self.root.classList.remove('etl-busy');
            if (first) {
                self.build(data);
            }
            self.show(data);
        }, function (error) {
            if (error.name === 'AbortError') {
                return;
            }
            self.request = null;
            self.root.classList.remove('etl-busy');
            self.fail(first);
        });
    };

    Tab.prototype.fail = function (first) {
        var self = this;
        var html = '<div class="etl-notice etl-notice-error" role="alert">'
            + '<i class="fas fa-triangle-exclamation"></i><div>'
            + 'The timeline could not be loaded. '
            + '<button type="button" class="btn btn-link" data-etl-retry>'
            + 'Try again</button></div></div>';
        if (first) {
            this.root.innerHTML = '<div class="etl-body">' + html + '</div>';
        } else {
            this.noticeEl.innerHTML = html;
        }
        this.root.querySelector('[data-etl-retry]')
            .addEventListener('click', function () {
                if (first) {
                    self.root.innerHTML = '';
                }
                self.load(first);
            });
    };

    /* ── the parts drawn once, from the unfiltered first answer ─────── */

    Tab.prototype.build = function (data) {
        var self = this;
        this.events = data.events || {};
        this.eventIds = Object.keys(this.events);
        this.extended = this.eventIds.length > 1;
        this.counts = data.counts || {};
        this.histogram = data.histogram;
        this.span = data.span ? {
            from: parseDay(data.span.from),
            to: parseDay(data.span.to) + DAY
        } : null;
        this.initialWindow = data.window ? {
            from: parseDay(data.window.from),
            to: parseDay(data.window.to) + DAY
        } : null;
        this.initiallyCapped = !!data.capped;
        var span = this.span;
        this.barBounds = (data.histogram ? data.histogram.bars : [])
            .map(function (b) {
                return {
                    from: Math.max(parseDay(b.from), span.from),
                    to: Math.min(parseDay(b.to) + DAY, span.to)
                };
            });

        var dated = (this.counts.dated || 0) + (this.counts.analyst || 0);
        var words = this.words();
        this.root.innerHTML = '<div class="p-3 border-bottom">'
            + '<div class="d-flex flex-wrap align-items-center gap-2">'
            + '<div class="etl-tile rounded-2 d-flex align-items-center'
            + ' justify-content-center"><i class="fas fa-clock"></i></div>'
            + '<div class="me-2"><div class="fw-bold lh-1">Timeline</div>'
            + '<div class="small text-muted mt-1">' + this.subLine()
            + '</div></div>'
            + '</div></div><div class="etl-body"></div>';
        // Nothing dated, nothing to filter: the bar keeps the basis switch only.
        this.scope.classList.toggle('etl-nothing', !dated);
        this.showPanel(false);
        if (this.panel) {
            this.panel.innerHTML = dated ? this.toolbar(data.facets || {}) : '';
        }
        var body = this.root.querySelector('.etl-body');
        body.addEventListener('click', function (e) {
            var undated = e.target.closest('[data-etl-undated]');
            if (undated) {
                openTab(undated.getAttribute('data-etl-undated'), { seen: 2 });
            } else if (e.target.closest('[data-etl-toggle-span]')) {
                self.wholeSpan = !self.wholeSpan;
                self.show(self.response);
            } else if (e.target.closest('[data-etl-reset-window]')) {
                self.resetWindow();
            } else if (e.target.closest('[data-etl-clear]')) {
                self.clearFilters();
            }
        });

        if (!dated) {
            var other = this.state.basis !== 'timestamp' && this.counts.undated
                ? '<button type="button" class="btn btn-sm etl-empty-switch"'
                    + ' data-etl-basis="timestamp"><i class="fas '
                    + BASES.timestamp.icon + '"></i>Place them by when they'
                    + ' were last modified</button>'
                : '';
            this.syncFilterUi();
            body.innerHTML = '<div class="etl-empty" data-timeline-empty>'
                + '<div class="etl-empty-ico">'
                + '<i class="fas fa-calendar-xmark"></i></div>'
                + '<div class="etl-empty-box"><h3>Nothing in '
                + (this.extended
                    ? 'these ' + this.eventIds.length + ' events'
                    : 'this event')
                + words.emptyTitle + '</h3>'
                + '<p>' + words.emptyText + '</p>'
                + this.undatedHtml() + other + '</div></div>';
            return;
        }

        this.noticeEl = document.createElement('div');
        this.overviewHost = document.createElement('div');
        this.windowEl = document.createElement('div');
        this.windowEl.className = 'etl-window';
        var ledgerHost = document.createElement('div');
        ledgerHost.className = 'etl-ledger';
        body.appendChild(this.noticeEl);
        body.appendChild(this.overviewHost);
        body.appendChild(this.windowEl);
        body.appendChild(ledgerHost);
        body.insertAdjacentHTML('beforeend', this.undatedHtml());

        this.ledger = new window.MispTimeline.Ledger(ledgerHost, {
            rowHeight: 32,
            labelHead: 'Item',
            datesHead: words.datesHead,
            label: this.labelHtml.bind(this),
            dates: this.datesHtml.bind(this),
            tooltip: this.tooltipHtml.bind(this),
            onClick: this.open.bind(this),
            loadChildren: this.loadChildren.bind(this),
            loadingText: function (p) {
                return 'Loading ' + plural(p.childCount, 'attribute',
                    'attributes') + '…';
            },
            failedText: 'Could not load this object\'s attributes',
            emptyHtml: function () {
                return '<div class="tl-nomatch">Nothing in this window'
                    + ' matches. <button type="button" class="btn btn-link'
                    + ' btn-sm p-0 align-baseline" data-etl-clear>'
                    + 'Clear the filters</button></div>';
            }
        });
        this.ledgerHost = ledgerHost;
        this.fitLedger();
        ledgerHost.addEventListener('click', function (e) {
            if (e.target.closest('[data-etl-clear]')) {
                self.clearFilters();
            }
        });
        // Captured, so the ledger does not take it as a click on the row.
        ledgerHost.addEventListener('click', function (e) {
            var button = e.target.closest('[data-etl-seen]');
            if (button) {
                e.stopPropagation();
                self.openSeen(button);
            }
        }, true);
        ledgerHost.addEventListener('scroll', function () {
            self.closeSeen();
        }, true);
        var dropped = this.restoreFilters();
        this.syncFilterUi();
        if (dropped) {
            this.load(false);
        }
    };

    // The ledger fills the screen below what stays pinned on scroll: the
    // navbar and, under it, the event's sticky tab strip.
    Tab.prototype.fitLedger = function () {
        if (!this.ledger) {
            return;
        }
        var strip = document.querySelector('.ov-view-tabs');
        var style = strip && window.getComputedStyle(strip);
        if (style && style.position === 'sticky') {
            var pinned = (parseFloat(style.top) || 0) + strip.offsetHeight;
            this.ledgerHost.style.setProperty('--etl-pinned', pinned + 'px');
        }
        if (this.ledger.flat.length) {
            this.ledger.draw();
        }
    };

    // After a rebuild, puts the kept filters back on the new toolbar, and
    // drops those it no longer offers. True when one was dropped.
    Tab.prototype.restoreFilters = function () {
        var s = this.state;
        var root = this.scope;
        var dropped = false;
        root.querySelector('[data-timeline-search]').value = s.q;
        var self = this;
        if (!KINDS.some(function (k) { return s.kinds[k.key] && self.kindCount(k.key); })) {
            dropped = this.kindsFiltered();
            s.kinds = allKinds();
        }
        this.markKind();
        root.querySelectorAll('select[data-etl-filter]').forEach(function (el) {
            var key = el.getAttribute('data-etl-filter');
            el.value = s[key];
            if (el.value !== s[key]) {
                dropped = true;
                s[key] = '';
                el.value = '';
            }
        });
        return dropped;
    };

    Tab.prototype.basisHtml = function () {
        var basis = this.state.basis;
        return Object.keys(BASES).map(function (key) {
            var b = BASES[key];
            var on = key === basis;
            return '<button type="button" class="ifp-segv-btn'
                + (on ? ' active' : '') + '" data-etl-basis="' + key
                + '" aria-pressed="' + on + '" title="' + esc(b.title)
                + '"><i class="fas ' + b.icon + '" aria-hidden="true"></i>'
                + '<span>' + esc(b.button) + '</span></button>';
        }).join('');
    };

    Tab.prototype.subLine = function () {
        var across = this.extended
            ? ', across ' + this.eventIds.length + ' events'
            : '';
        var dated = this.counts.dated || 0;
        var analyst = this.counts.analyst || 0;
        if (!dated && !analyst) {
            return 'Nothing dated' + across;
        }
        var item = this.words().item;
        var parts = [];
        if (dated) {
            parts.push(plural(dated, item[0], item[1]));
        }
        if (analyst) {
            parts.push(plural(analyst, 'analyst entry', 'analyst entries'));
        }
        return parts.join(' + ')
            + (this.state.basis === 'seen' ? ''
                : ', ' + rangeText(this.span.from, this.span.to) + ' UTC')
            + '<span class="etl-sub-events">' + across + '</span>';
    };

    Tab.prototype.toolbar = function (facets) {
        var counts = this.counts;
        var events = this.events;
        function options(map, prefix) {
            return Object.keys(map || {}).sort(function (a, b) {
                return map[b] - map[a];
            }).map(function (k) {
                return '<option value="' + esc(prefix + k) + '">' + esc(k)
                    + ' (' + num(map[k]) + ')</option>';
            }).join('');
        }
        var typeOptions = '';
        if (Object.keys(facets.types || {}).length) {
            typeOptions += '<optgroup label="Attribute types">'
                + options(facets.types, 't:') + '</optgroup>';
        }
        if (Object.keys(facets.objects || {}).length) {
            typeOptions += '<optgroup label="Object names">'
                + options(facets.objects, 'o:') + '</optgroup>';
        }
        var eventOptions = this.eventIds.map(function (id) {
            return '<option value="' + esc(id) + '">#' + esc(id) + ' '
                + esc(events[id].info) + ' ('
                + num((facets.events || {})[id]) + ')</option>';
        }).join('');
        function kind(k) {
            var n = counts[k.count] || 0;
            return '<button type="button" class="ifp-segv-btn"'
                + ' data-etl-kind="' + k.key + '" aria-pressed="false"'
                + (n ? '' : ' disabled') + '>'
                + (k.icon ? '<i class="' + k.icon + '" aria-hidden="true"></i>' : '')
                + k.label + '<span class="etl-kind-n">' + num(n)
                + '</span></button>';
        }
        function field(label, select) {
            return '<label class="etl-field"><span>' + label + '</span>'
                + select + '</label>';
        }
        return '<div class="ifp-panel-body">'
            + '<section class="ifp-sec"><div class="ifp-sec-label">Rows</div>'
            + '<div class="ifp-segv etl-kind" role="group"'
            + ' aria-label="Rows shown">' + KINDS.map(kind).join('')
            + '</div></section>'
            + '<section class="ifp-sec"><div class="ifp-sec-label">'
            + 'Attributes and objects</div><div class="ifp-grid etl-fields">'
            + field('Type or object', '<select class="form-select form-select-sm"'
                + ' data-etl-filter="facet" aria-label="Type or object name"'
                + (typeOptions ? '' : ' disabled') + '>'
                + '<option value="">Any type</option>' + typeOptions + '</select>')
            + field('Category', '<select class="form-select form-select-sm"'
                + ' data-etl-filter="category" aria-label="Category">'
                + '<option value="">Any category</option>'
                + options(facets.categories, '') + '</select>')
            + (this.extended
                ? field('Event', '<select class="form-select form-select-sm"'
                    + ' data-etl-filter="event" aria-label="Source event">'
                    + '<option value="">All ' + this.eventIds.length
                    + ' events</option>' + eventOptions + '</select>')
                : '')
            + '</div></section></div>'
            + '<div class="ifp-win-foot"><span class="ifp-chips-none me-auto"'
            + ' data-etl-summary></span><button type="button"'
            + ' class="btn btn-sm btn-outline-secondary" data-etl-clear>'
            + '<i class="fa-solid fa-rotate-left me-1"></i>Reset filters'
            + '</button></div>';
    };

    // Once, on the whole block: the panel's content is redrawn with the card,
    // the bar's search and basis switch are not.
    Tab.prototype.bindBar = function () {
        var self = this;
        var scope = this.scope;
        var search = scope.querySelector('[data-timeline-search]');
        var timer;
        function setQuery(value, now) {
            var box = scope.querySelector('[data-etl-query]');
            if (box) {
                box.classList.toggle('has-value', search.value !== '');
            }
            clearTimeout(timer);
            timer = setTimeout(function () {
                if (value !== self.state.q) {
                    self.state.q = value;
                    self.syncFilterUi();
                    self.load(false);
                }
            }, now ? 0 : SEARCH_DELAY);
        }
        if (search) {
            search.addEventListener('input', function () {
                setQuery(search.value.trim());
            });
            search.addEventListener('keydown', function (e) {
                if (e.key === 'Escape' && search.value !== '') {
                    e.stopPropagation();
                    search.value = '';
                    setQuery('', true);
                }
            });
        }
        scope.addEventListener('click', function (e) {
            var t = e.target;
            var basis = t.closest('[data-etl-basis]');
            if (basis) {
                self.setBasis(basis.getAttribute('data-etl-basis'));
                return;
            }
            if (t.closest('[data-etl-filters]')) {
                self.showPanel(self.panel && self.panel.hidden);
                return;
            }
            if (t.closest('[data-etl-search-clear]')) {
                search.value = '';
                setQuery('', true);
                search.focus();
                return;
            }
            var kind = t.closest('[data-etl-kind]');
            if (kind) {
                self.toggleKind(kind.getAttribute('data-etl-kind'));
                return;
            }
            var chip = t.closest('[data-etl-chip]');
            if (chip) {
                e.preventDefault();
                self.dropFilter(chip.getAttribute('data-etl-chip'));
                return;
            }
            // The card's own clear buttons are the card's (build).
            if (t.closest('[data-etl-clear]') && !self.root.contains(t)) {
                self.clearFilters();
            }
        });
        scope.addEventListener('change', function (e) {
            var select = e.target.closest('select[data-etl-filter]');
            if (select) {
                self.state[select.getAttribute('data-etl-filter')] = select.value;
                self.syncFilterUi();
                self.load(false);
            }
        });
        document.addEventListener('click', function (e) {
            if (self.panel && !self.panel.hidden && !self.panel.contains(e.target)
                && !e.target.closest('[data-etl-filters]')) {
                self.showPanel(false);
            }
        });
        document.addEventListener('keydown', function (e) {
            if (e.key === 'Escape' && self.panel && !self.panel.hidden) {
                self.showPanel(false);
                var btn = scope.querySelector('[data-etl-filters]');
                if (btn) {
                    btn.focus();
                }
            }
        });
    };

    Tab.prototype.showPanel = function (show) {
        if (!this.panel) {
            return;
        }
        this.panel.hidden = !show;
        var btn = this.scope.querySelector('[data-etl-filters]');
        if (btn) {
            btn.setAttribute('aria-expanded', show ? 'true' : 'false');
        }
    };

    // The filters' chips under the bar, the Filters button's count, the
    // panel's summary.
    Tab.prototype.syncFilterUi = function () {
        var s = this.state;
        var self = this;
        var chips = [];
        function chip(key, label, value) {
            chips.push('<span class="ifp-chip"><span class="ifp-chip-label">'
                + esc(label) + '<span class="ifp-chip-op">:</span> '
                + '<span class="ifp-chip-value">' + esc(value) + '</span></span>'
                + '<a href="#" class="ifp-chip-x" data-etl-chip="' + key + '"'
                + ' title="Remove this filter" aria-label="Remove this filter">'
                + '<i class="fas fa-times" aria-hidden="true"></i></a></span>');
        }
        if (s.q) {
            chip('q', 'Search', s.q);
        }
        if (this.kindsFiltered()) {
            chip('kinds', 'Rows', KINDS.filter(function (k) {
                return s.kinds[k.key] && self.kindCount(k.key);
            }).map(function (k) {
                return k.label;
            }).join(', '));
        }
        if (s.facet) {
            var f = s.facet.split(/:(.*)/);
            chip('facet', f[0] === 'o' ? 'Object' : 'Type', f[1]);
        }
        if (s.category) {
            chip('category', 'Category', s.category);
        }
        if (s.event) {
            var ev = this.events && this.events[s.event];
            chip('event', 'Event', '#' + s.event + (ev ? ' ' + ev.info : ''));
        }
        var panelCount = (this.kindsFiltered() ? 1 : 0) + (s.facet ? 1 : 0)
            + (s.category ? 1 : 0) + (s.event ? 1 : 0);
        var scope = this.scope;
        var box = scope.querySelector('[data-etl-chips]');
        if (box) {
            box.innerHTML = chips.join('') + (chips.length
                ? '<button type="button" class="ifp-clear" data-etl-clear>'
                    + 'Clear all</button>'
                : '');
        }
        var badge = scope.querySelector('[data-etl-filters-count]');
        if (badge) {
            badge.textContent = panelCount;
            badge.hidden = panelCount === 0;
        }
        var btn = scope.querySelector('[data-etl-filters]');
        if (btn) {
            btn.classList.toggle('is-set', panelCount > 0);
        }
        var summary = scope.querySelector('[data-etl-summary]');
        if (summary) {
            summary.textContent = panelCount === 0 ? 'No filter active'
                : plural(panelCount, 'filter', 'filters') + ' active';
        }
        var reset = scope.querySelector('[data-etl-panel] [data-etl-clear]');
        if (reset) {
            reset.disabled = panelCount === 0 && !s.q;
        }
        var row = scope.querySelector('[data-etl-row]');
        if (row) {
            row.hidden = !self.ledger;
        }
    };

    Tab.prototype.dropFilter = function (key) {
        var s = this.state;
        if (key === 'q') {
            var search = this.scope.querySelector('[data-timeline-search]');
            if (search) {
                search.value = '';
            }
            var box = this.scope.querySelector('[data-etl-query]');
            if (box) {
                box.classList.remove('has-value');
            }
        }
        if (key === 'kinds') {
            s.kinds = allKinds();
            storeAnalyst(true);
        } else if (!(key in s)) {
            return;
        } else {
            s[key] = '';
        }
        var select = this.scope.querySelector('select[data-etl-filter="' + key + '"]');
        if (select) {
            select.value = '';
        }
        this.markKind();
        this.syncFilterUi();
        this.load(false);
    };

    // The rows shown: each kind is on or off, and the last one on stays on.
    Tab.prototype.markKind = function () {
        var kinds = this.state.kinds;
        var self = this;
        var on = KINDS.filter(function (k) {
            return kinds[k.key] && self.kindCount(k.key);
        });
        this.scope.querySelectorAll('[data-etl-kind]').forEach(function (b) {
            var key = b.getAttribute('data-etl-kind');
            var active = !!kinds[key] && !b.disabled;
            var locked = active && on.length === 1;
            b.classList.toggle('active', active);
            b.classList.toggle('etl-kind-locked', locked);
            b.setAttribute('aria-pressed', active ? 'true' : 'false');
            if (locked) {
                b.setAttribute('aria-disabled', 'true');
                b.title = 'At least one kind of row stays shown';
            } else {
                b.removeAttribute('aria-disabled');
                b.removeAttribute('title');
            }
        });
    };

    // Rows of a kind in the event, or null before the first answer.
    Tab.prototype.kindCount = function (key) {
        if (!this.counts) {
            return null;
        }
        var k = KINDS.filter(function (kind) {
            return kind.key === key;
        })[0];
        return this.counts[k.count] || 0;
    };

    // Whether a kind the event has rows of is switched off.
    Tab.prototype.kindsFiltered = function () {
        var self = this;
        var kinds = this.state.kinds;
        return KINDS.some(function (k) {
            return !kinds[k.key] && self.kindCount(k.key) !== 0;
        });
    };

    Tab.prototype.toggleKind = function (key) {
        var kinds = this.state.kinds;
        var self = this;
        var others = KINDS.some(function (k) {
            return k.key !== key && kinds[k.key] && self.kindCount(k.key);
        });
        if (kinds[key] && !others) {
            return;
        }
        kinds[key] = !kinds[key];
        if (key === 'analyst') {
            storeAnalyst(kinds[key]);
        }
        this.markKind();
        this.syncFilterUi();
        this.load(false);
    };

    Tab.prototype.undatedHtml = function () {
        var c = this.counts;
        if (!c.undated) {
            return '';
        }
        var links = [];
        // The tabs filter on seen dates only.
        var linkable = this.state.basis === 'seen';
        if (linkable && c.undated_attributes) {
            links.push('<button type="button" class="btn btn-link"'
                + ' data-etl-undated="attributes">'
                + plural(c.undated_attributes, 'attribute', 'attributes')
                + '</button>');
        }
        if (linkable && c.undated_objects) {
            links.push('<button type="button" class="btn btn-link"'
                + ' data-etl-undated="objects">'
                + plural(c.undated_objects, 'object', 'objects')
                + '</button>');
        }
        return '<div class="etl-undated" data-timeline-undated>'
            + '<i class="fas fa-calendar-xmark"></i><span><b>'
            + num(c.undated) + '</b> '
            + (c.undated === 1 ? 'item has' : 'items have')
            + this.words().undated + ' and ' + (c.undated === 1 ? 'is' : 'are')
            + ' not on the timeline.</span>'
            + (links.length ? '<span>List them: ' + links.join(' · ')
                + '</span>' : '')
            + '</div>';
    };

    /* ── each answer ───────────────────────────────────────────────── */

    Tab.prototype.cue = function (item) {
        if (!this.extended || !this.events[item.event_id]) {
            return null;
        }
        return safeColour(this.events[item.event_id].color);
    };

    Tab.prototype.attrRow = function (a, parent) {
        return {
            key: 'a' + a.id,
            start: ms(a.start),
            end: ms(a.end),
            shape: attrShape(a, this.state.basis, parent),
            data: a,
            cue: this.cue(a)
        };
    };

    Tab.prototype.objRow = function (o) {
        var self = this;
        var row = {
            key: 'o' + o.id,
            start: ms(o.start),
            end: ms(o.end),
            envelope: true,
            data: Object.assign({}, o, { template: o.label, label: o.title || o.label }),
            childCount: o.children_count || 0,
            cue: this.cue(o),
            children: o.children
                ? o.children.map(function (c) { return self.attrRow(c, o); })
                : (o.children_count ? null : []),
            shape: objShape(o, o.children, this.state.basis)
        };
        if (row.childCount > 0) {
            row.own = ownDates(o, this.state.basis);
        }
        return row;
    };

    Tab.prototype.analystRow = function (it) {
        return {
            key: 'n' + it.analyst_type.charAt(0) + it.id,
            start: ms(it.start),
            end: ms(it.end),
            shape: 'point',
            cls: 'tl-row-analyst',
            data: it,
            cue: this.cue(it)
        };
    };

    Tab.prototype.show = function (data) {
        if (!this.ledger) {
            return;
        }
        var self = this;
        this.response = data;
        var rows = (data.items || []).map(function (it) {
            if (it.kind === 'analyst') {
                return self.analystRow(it);
            }
            return it.kind === 'object' ? self.objRow(it) : self.attrRow(it);
        });
        this.lastStart = rows.reduce(function (m, r) {
            return Math.max(m, r.start);
        }, 0);
        var win = data.window ? {
            from: parseDay(data.window.from),
            to: parseDay(data.window.to) + DAY
        } : this.initialWindow;
        // An explicit brush selection always takes precedence. Keep the
        // full response so outlying notes can be restored without a fetch.
        var bounds = data.seen_bounds;
        this.canFitSeen = !!bounds && !this.state.win;
        this.fitted = this.canFitSeen && !this.wholeSpan;
        this.rowCount = data.in_window;
        if (this.fitted) {
            var first = Math.max(win.from, ms(bounds.from));
            var last = Math.min(win.to, ms(bounds.to));
            rows = rows.filter(function (row) {
                return row.data.kind !== 'analyst' || (row.start >= first && row.start <= last);
            });
            this.rowCount -= data.items.length - rows.length;
            // Centre a single observation on a one-minute axis.
            win = first === last
                ? { from: first - 30000, to: last + 30000 }
                : { from: first, to: last };
        }
        this.shortWindow = win.to - win.from <= 3 * DAY;
        if (!this.domain || this.domain.from !== win.from
            || this.domain.to !== win.to) {
            this.domain = win;
            this.ledger.setDomain(win.from, win.to);
        }
        this.ledger.setRows(rows);
        this.syncOverview();
        this.windowLine(win, false);
        this.noticeEl.innerHTML = this.noticeHtml();
        var count = this.scope.querySelector('[data-etl-count]');
        if (count) {
            count.innerHTML = '<b>' + num(this.rowCount) + '</b> '
                + (this.rowCount === 1 ? 'row' : 'rows') + ' in the window'
                + (this.filtersOn() ? ', filtered' : '');
        }
        this.syncFilterUi();
    };

    Tab.prototype.filtersOn = function () {
        var s = this.state;
        return !!(s.q || this.kindsFiltered() || s.facet || s.category
            || s.event);
    };

    Tab.prototype.windowLine = function (win, live) {
        var range = win.to - win.from <= DAY
            ? longDay(win.from) + ', 00:00 – 24:00'
            : longDay(win.from) + ' – ' + longDay(win.to - 1);
        var meta;
        if (live) {
            meta = 'release to set the window';
        } else {
            if (this.fitted) {
                range = longDay(win.from) + ' ' + hms(win.from) + ' – '
                    + (isoDay(win.from) === isoDay(win.to) ? '' : longDay(win.to) + ' ')
                    + hms(win.to);
            }
            meta = plural(this.rowCount, 'row', 'rows')
                + (this.filtersOn() ? ' match the filters' : '');
        }
        this.windowEl.innerHTML = '<span class="etl-window-range">' + range
            + '</span><span class="etl-window-meta">UTC · ' + meta + '</span>'
            + (!live && this.canFitSeen
                ? '<button type="button" class="btn btn-link" data-etl-toggle-span>'
                    + (this.fitted ? 'Show the whole span' : 'Fit seen dates') + '</button>'
                : '')
            + (!live && this.state.win
                ? '<button type="button" class="btn btn-link"'
                    + ' data-etl-reset-window>Reset window</button>'
                : '');
    };

    Tab.prototype.noticeHtml = function () {
        var data = this.response;
        if (!data.capped) {
            return '';
        }
        var how = this.overviewShown
            ? 'Drag across the activity strip to narrow the window, or narrow'
                + ' by type, category or search.'
            : 'Narrow by type, category or search to reach them.';
        return '<div class="etl-notice" data-timeline-capped>'
            + '<i class="fas fa-triangle-exclamation"></i><div><b>This window'
            + ' holds ' + num(data.in_window) + ' rows; the first '
            + num(data.items.length) + ' ' + this.words().order
            + ' are listed</b>, up to '
            + full(this.lastStart) + ' UTC. Rows starting later are not'
            + ' drawn. <span class="etl-muted">' + how + '</span></div></div>';
    };

    /* ── the overview strip ────────────────────────────────────────── */

    Tab.prototype.barsFor = function (win) {
        if (!win) {
            return null;
        }
        var from = -1;
        var to = -1;
        this.barBounds.forEach(function (b, i) {
            if (b.to > win.from && b.from < win.to) {
                if (from < 0) {
                    from = i;
                }
                to = i;
            }
        });
        if (from < 0 || (from === 0 && to === this.barBounds.length - 1)) {
            return null;
        }
        return { from: from, to: to };
    };

    Tab.prototype.barLabel = function (i) {
        var bars = this.histogram.bars;
        var unit = this.histogram.unit;
        var d = new Date(parseDay(bars[i].from));
        var m = d.getUTCMonth();
        var day = d.getUTCDate();
        var y = d.getUTCFullYear();
        if (i === 0) {
            return {
                text: (unit === 'month' ? '' : day + ' ') + MONTHS[m] + ' ' + y,
                major: true
            };
        }
        var monthStart = unit === 'month'
            || (unit === 'week' ? day <= 7 : day === 1);
        if (monthStart && m === 0) {
            return { text: '' + y, major: true };
        }
        if (monthStart && (unit !== 'month' || bars.length <= 36)) {
            return { text: MONTHS[m], major: false };
        }
        if (unit === 'day' && d.getUTCDay() === 1) {
            return { text: day + ' ' + MONTHS[m], major: false };
        }
        return null;
    };

    Tab.prototype.buildOverview = function () {
        var self = this;
        var h = this.histogram;
        var analyst = h.bars.some(function (b) {
            return b.analyst;
        });
        this.overview = window.MispTimeline.overview({
            bars: h.bars.map(function (b) {
                return { count: b.count, mark: b.analyst || 0 };
            }),
            max: h.max,
            maxLabels: 12,
            tickLabel: this.barLabel.bind(this),
            selected: this.barsFor(this.state.win),
            head: '<strong>Activity across the event</strong><span>'
                + this.words().perBar + esc(h.unit)
                + (analyst ? ' (<i class="etl-ov-key" aria-hidden="true"></i>'
                    + 'analyst entries ' + (this.state.basis === 'timestamp'
                        ? 'modified' : 'written') + ')' : '')
                + ', tallest ' + num(h.max)
                + ', square-root scale. Drag to set the window below; click'
                + ' to reset it.</span>',
            onRange: function (a, b) {
                self.windowLine({
                    from: self.barBounds[a].from,
                    to: self.barBounds[b].to
                }, true);
            },
            onSettle: function (a, b) {
                self.state.win = {
                    from: self.barBounds[a].from,
                    to: self.barBounds[b].to
                };
                self.load(false);
            },
            onClear: function () {
                self.resetWindow();
            }
        });
        this.overviewHost.appendChild(this.overview.el);
    };

    // Shown once a day would be narrower than 3px on the plot, the event's
    // answer was capped, or the window is narrower than the span.
    Tab.prototype.wantOverview = function () {
        var h = this.histogram;
        if (!h || h.bars.length < 2) {
            return false;
        }
        var days = (this.span.to - this.span.from) / DAY;
        var iw = this.initialWindow;
        return days * 3 > this.ledger.plotWidth || this.initiallyCapped
            || !!this.state.win || iw.from !== this.span.from
            || iw.to !== this.span.to;
    };

    Tab.prototype.syncOverview = function () {
        if (!this.ledger) {
            return;
        }
        var want = this.wantOverview();
        if (want && !this.overview) {
            this.buildOverview();
        }
        if (this.overview) {
            this.overview.el.hidden = !want;
        }
        if (want !== this.overviewShown) {
            this.overviewShown = want;
            if (this.response) {
                this.noticeEl.innerHTML = this.noticeHtml();
            }
        }
    };

    Tab.prototype.resetWindow = function () {
        this.state.win = null;
        this.wholeSpan = false;
        if (this.overview) {
            this.overview.set(null);
        }
        this.load(false);
    };

    Tab.prototype.clearFilters = function () {
        var s = this.state;
        s.q = '';
        s.kinds = allKinds();
        storeAnalyst(true);
        s.facet = '';
        s.category = '';
        s.event = '';
        this.scope.querySelector('[data-timeline-search]').value = '';
        var box = this.scope.querySelector('[data-etl-query]');
        if (box) {
            box.classList.remove('has-value');
        }
        this.scope.querySelectorAll('select[data-etl-filter]')
            .forEach(function (select) {
                select.value = '';
            });
        this.markKind();
        this.syncFilterUi();
        this.load(false);
    };

    /* ── rows ──────────────────────────────────────────────────────── */

    Tab.prototype.originBadge = function (eventId) {
        var e = this.events[eventId];
        if (!this.extended || !e || e.role === 'self') {
            return '';
        }
        var m = /hsl\((\d+)/.exec(e.color || '');
        var hue = m ? m[1] : 210;
        var extended = e.role === 'extended';
        var title = (extended
            ? 'Comes from the event this one extends'
            : 'Comes from an event that extends this one') + ' — ' + e.info;
        return '<span class="badge etl-origin d-inline-flex align-items-center'
            + ' gap-1" title="' + esc(title) + '" style="background:hsla('
            + hue + ',65%,55%,var(--galaxy-alpha,0.12));color:hsl(' + hue
            + ',65%,var(--galaxy-text-l,28%));border:1px solid hsl(' + hue
            + ',55%,var(--galaxy-border-l,65%))"><i class="fas '
            + (extended ? 'fa-code-merge' : 'fa-code-branch') + '"></i><span>#'
            + esc(eventId) + '</span></span>';
    };

    Tab.prototype.labelHtml = function (r, ctx) {
        var it = r.data;
        if (it.kind === 'analyst') {
            return this.analystLabelHtml(r);
        }
        if (r.envelope) {
            var count = r.childCount;
            var type = it.title ? it.template : 'object';
            var detail = it.template + ' · ' + it.category + ' · '
                + plural(count, 'dated attribute', 'dated attributes');
            return '<span class="tl-val etl-object-title" title="' + esc(it.label) + '">'
                + esc(it.label) + '</span><span class="etl-chip etl-chip-obj"'
                + ' title="' + esc(detail) + '" aria-label="' + esc(detail) + '">'
                + esc(type) + (count ? ' · ' + num(count) : '') + '</span>'
                + this.originBadge(it.event_id) + this.seenButton(r);
        }
        var tail = ctx.depth > 0
            ? (it.relation ? 'as ' + it.relation : '')
            : it.category;
        return '<span class="tl-val" title="' + esc(it.label) + '">'
            + esc(it.label) + '</span><span class="etl-chip etl-chip-attr"'
            + ' title="' + esc(it.type) + '">' + esc(it.type) + '</span>'
            + (ctx.depth > 0 ? '' : this.originBadge(it.event_id))
            + '<span class="etl-cat" title="' + esc(tail) + '">' + esc(tail)
            + '</span>' + this.seenButton(r);
    };

    /* ── analyst data ──────────────────────────────────────────────── */

    // What an entry says: a note's text, an opinion's comment or score, a
    // relationship's type and, when the reader may see it, its other end.
    function analystText(it) {
        if (it.analyst_type === 'Opinion') {
            return it.label || 'Opinion ' + it.opinion + '/100';
        }
        if (it.analyst_type === 'Relationship') {
            return (it.label || 'relationship')
                + (it.related ? ' → ' + it.related.label : '');
        }
        return it.label;
    }

    Tab.prototype.isViewed = function (eventId) {
        var e = this.events[eventId];
        return !!e && (e.role === 'self' || !this.extended);
    };

    // What the entry, or its thread, is on, in a few words.
    Tab.prototype.targetText = function (t) {
        if (t.type === 'Event') {
            return this.isViewed(t.id) ? 'the event' : 'event #' + t.id;
        }
        if (t.type === 'Attribute') {
            return t.label + ' (' + t.attribute_type + ')';
        }
        if (t.type === 'Object') {
            return t.label + ' object';
        }
        return 'report ' + t.label;
    };

    Tab.prototype.analystLabelHtml = function (r) {
        var it = r.data;
        var kind = ANALYST_TYPES[it.analyst_type];
        var text = analystText(it);
        var on = it.parent
            ? 'on ' + it.parent.type.toLowerCase()
                + (it.parent.label ? ' "' + it.parent.label + '"' : '')
            : 'on ' + this.targetText(it.target);
        return '<span class="tl-val" title="' + esc(text) + '">' + esc(text)
            + '</span><span class="etl-chip etl-chip-analyst"><i class="'
            + kind.icon + '" aria-hidden="true"></i>' + kind.word
            + (it.analyst_type === 'Opinion' ? ' ' + esc(it.opinion) : '')
            + '</span>' + this.originBadge(it.event_id)
            + '<span class="etl-cat" title="' + esc(on) + '">' + esc(on)
            + '</span>';
    };

    Tab.prototype.analystTipHtml = function (r) {
        var it = r.data;
        var kind = ANALYST_TYPES[it.analyst_type];
        var e = this.events[it.event_id];
        var by = [it.authors, it.org].filter(function (x) {
            return x;
        }).join(' · ');
        var sub = '<i class="' + kind.icon + '" aria-hidden="true"></i> '
            + esc(it.analyst_type) + (by ? ' by ' + esc(by) : '');
        var target = 'On ' + esc(this.targetText(it.target));
        if (it.parent) {
            target = 'Reply to ' + esc(it.parent.type.toLowerCase())
                + (it.parent.label ? ' "' + esc(it.parent.label) + '"' : '')
                + '<br>' + target;
        }
        var written = '<dt>Written</dt><dd>' + full(ms(it.created))
            + ' UTC</dd>';
        var modified = '<dt>Last modified</dt><dd>' + full(ms(it.modified))
            + ' UTC</dd>';
        var out = '<div class="tl-tip-title">' + esc(analystText(it))
            + '</div><div class="tl-tip-sub">' + sub + '<br>' + target
            + '</div><dl>'
            + (this.state.basis === 'timestamp' ? modified + written
                : written + modified);
        if (it.analyst_type === 'Relationship' && it.related) {
            out += '<dt>Points to</dt><dd>' + esc(it.related.label) + ' ('
                + esc(it.related.detail) + ')</dd>';
        }
        if (this.state.basis === 'seen') {
            out += '<dt>Placed</dt><dd>when it was written: analyst data'
                + ' has no seen dates</dd>';
        }
        if (this.extended && e) {
            out += '<dt>Event</dt><dd>#' + esc(e.id) + ' ' + esc(e.info)
                + '</dd>';
        }
        return out + '</dl><div class="tl-tip-hint">Click to open '
            + esc(this.targetText(it.target)) + '</div>';
    };

    // The record the entry, or its thread, is on: in its tab here, or the
    // other event's page for an extension's event-level entry.
    Tab.prototype.openTarget = function (t) {
        if (t.type === 'Event') {
            if (!this.isViewed(t.id)) {
                window.location.href = this.url.replace(
                    /\/events\/viewEventTimeline\/.*$/, '')
                    + '/events/view/' + encodeURIComponent(t.id);
                return;
            }
            openTab('general', {});
            var card = document.getElementById('analyst-data-card');
            if (card) {
                card.scrollIntoView({ behavior: 'smooth', block: 'center' });
            }
            return;
        }
        if (t.type === 'EventReport') {
            openTab('reports', {});
            return;
        }
        var tab = t.type === 'Object' || t.object_id ? 'objects' : 'attributes';
        openTab(tab, { searchFor: t.uuid });
    };

    /* ── setting seen dates, on the timestamp basis ────────────────── */

    Tab.prototype.canEditSeen = function (it) {
        var e = this.events[it.event_id];
        return it.kind !== 'analyst' && this.state.basis === 'timestamp'
            && !!(e && e.may_modify);
    };

    Tab.prototype.seenButton = function (r) {
        var it = r.data;
        if (!this.canEditSeen(it)) {
            return '';
        }
        var has = it.first_seen != null || it.last_seen != null;
        var icon = r.edited ? 'fa-check'
            : (has ? 'fa-calendar-check' : 'fa-calendar-plus');
        return '<button type="button" class="etl-seen-btn'
            + (has ? ' etl-seen-has' : '') + (r.edited ? ' etl-seen-done' : '')
            + '" data-etl-seen aria-haspopup="dialog" aria-label="'
            + (has ? 'Edit' : 'Set') + ' first and last seen of '
            + esc(it.label) + '"><i class="fas ' + icon + '"></i></button>';
    };

    Tab.prototype.closeSeen = function (refocus) {
        var pop = this.seen;
        if (!pop) {
            return;
        }
        this.seen = null;
        document.removeEventListener('mousedown', pop.onDown, true);
        document.removeEventListener('keydown', pop.onKey, true);
        window.removeEventListener('resize', pop.onResize);
        pop.anchor.classList.remove('etl-seen-active');
        pop.anchor.setAttribute('aria-expanded', 'false');
        pop.el.remove();
        if (refocus) {
            this.focusSeenButton(pop.row);
        }
    };

    Tab.prototype.focusSeenButton = function (row) {
        if (!this.ledger) {
            return;
        }
        var i = this.ledger.flat.findIndex(function (entry) {
            return entry.row === row;
        });
        var button = i < 0 ? null : this.root.querySelector(
            '[data-timeline-row][data-i="' + i + '"] [data-etl-seen]');
        if (button) {
            button.focus();
        }
    };

    Tab.prototype.openSeen = function (button) {
        var self = this;
        var entry = this.ledger.entryAt(button);
        if (!entry || !entry.row) {
            return;
        }
        var reopen = this.seen && this.seen.row === entry.row;
        this.closeSeen();
        if (reopen) {
            return;
        }
        this.ledger.hideTip();
        var r = entry.row;
        var it = r.data;
        var stamp = it.timestamp == null ? null : ms(it.timestamp);
        // The markup of Elements/genericElementsBS5/Forms/date_field in its
        // datetime mode, bound by initDateFields(); a last seen may not
        // precede the first seen.
        var dateLabels = esc(JSON.stringify({
            open: 'Open calendar', prev: 'Previous', next: 'Next',
            today: 'Now', clear: 'Clear', done: 'Done', time: 'Time (UTC)',
            invalid: 'Enter a date as DD/MM/YYYY, optionally followed by'
                + ' HH:MM:SS.',
            range: 'Last seen cannot be before first seen.'
        }));
        function field(key, label) {
            var other = key === 'first_seen'
                ? ' data-date-before="#etl-seen-last_seen"'
                : ' data-date-after="#etl-seen-first_seen"';
            return '<div class="etl-seen-field">'
                + '<label for="etl-seen-' + key + 'Display">' + label + '</label>'
                + '<div class="etl-seen-input">'
                + '<div class="ov-date" data-date-field="1"'
                + ' data-date-mode="datetime"' + other
                + ' data-date-labels="' + dateLabels + '"'
                + ' style="--ov-date-accent:var(--bs-primary);">'
                + '<div class="ov-date-box" data-date-box>'
                + '<i class="fas fa-calendar-days ov-date-glyph"'
                + ' aria-hidden="true"></i>'
                + '<input type="text" id="etl-seen-' + key + 'Display"'
                + ' class="ov-date-input" data-date-display inputmode="numeric"'
                + ' autocomplete="off" aria-haspopup="dialog"'
                + ' aria-expanded="false" placeholder="DD/MM/YYYY HH:MM:SS">'
                + '<span class="ov-date-utc" aria-hidden="true">UTC</span>'
                + '<button type="button" class="ov-date-btn d-none"'
                + ' data-date-clear title="Clear" aria-label="Clear '
                + label.toLowerCase() + '"><i class="fas fa-xmark"></i></button>'
                + '<button type="button" class="ov-date-btn" data-date-toggle'
                + ' title="Open calendar" aria-label="Open calendar">'
                + '<i class="fas fa-chevron-down"></i></button></div>'
                + '<input type="text" id="etl-seen-' + key + '" name="' + key
                + '" class="d-none" tabindex="-1" aria-hidden="true"'
                + ' autocomplete="off" data-date-value="1" value="'
                + toInput(it[key]) + '"></div>'
                + (stamp == null ? ''
                    : '<button type="button" class="btn btn-sm etl-seen-tool"'
                        + ' data-etl-seen-fill="' + key + '" title="Use the'
                        + ' modification time" aria-label="Use the modification'
                        + ' time"><i class="fas fa-clock"></i></button>')
                + '</div></div>';
        }
        var chip = r.envelope
            ? '<span class="etl-chip etl-chip-obj">' + esc(it.template) + '</span>'
            : '<span class="etl-chip etl-chip-attr">' + esc(it.type)
                + '</span>';
        var el = document.createElement('div');
        el.className = 'etl-seen-pop';
        el.setAttribute('role', 'dialog');
        el.setAttribute('aria-label', 'First and last seen of ' + it.label);
        el.innerHTML = '<form novalidate>'
            + '<div class="etl-seen-head"><span class="etl-seen-title">'
            + 'Seen dates</span><button type="button" class="btn-close"'
            + ' data-etl-seen-cancel aria-label="Close"></button></div>'
            + '<div class="etl-seen-item"><span class="etl-seen-val" title="'
            + esc(it.label) + '">' + esc(it.label) + '</span>' + chip + '</div>'
            + field('first_seen', 'First seen') + field('last_seen', 'Last seen')
            + (stamp == null ? ''
                : '<div class="etl-seen-stamp"><i class="fas '
                    + BASES.timestamp.icon + '"></i>Modified ' + full(stamp)
                    + ' UTC</div>')
            + '<div class="etl-seen-error" role="alert" hidden></div>'
            + '<div class="etl-seen-foot"><span class="etl-seen-note">In UTC;'
            + ' saving counts as a modification.</span>'
            + '<button type="button" class="btn btn-sm btn-link"'
            + ' data-etl-seen-cancel>Cancel</button>'
            + '<button type="submit" class="btn btn-sm btn-primary">Save'
            + '</button></div></form>';
        document.body.appendChild(el);
        var form = el.querySelector('form');

        var pop = {
            el: el,
            row: r,
            anchor: button,
            onDown: function (e) {
                if (!el.contains(e.target)
                    && !e.target.closest('[data-etl-seen]')) {
                    self.closeSeen();
                }
            },
            onKey: function (e) {
                // An open calendar takes its own Escape first.
                if (e.key === 'Escape' && !el.querySelector('.ov-date.is-open')) {
                    e.preventDefault();
                    e.stopPropagation();
                    self.closeSeen(true);
                }
            },
            onResize: function () {
                self.closeSeen();
            }
        };
        this.seen = pop;
        button.classList.add('etl-seen-active');
        button.setAttribute('aria-expanded', 'true');
        document.addEventListener('mousedown', pop.onDown, true);
        document.addEventListener('keydown', pop.onKey, true);
        window.addEventListener('resize', pop.onResize);

        el.addEventListener('click', function (e) {
            var fill = e.target.closest('[data-etl-seen-fill]');
            if (fill) {
                var wrap = form.elements[fill.getAttribute('data-etl-seen-fill')]
                    .closest('[data-date-field]');
                if (wrap && wrap.ovDateField) {
                    wrap.ovDateField.set(toInput(it.timestamp));
                }
            } else if (e.target.closest('[data-etl-seen-cancel]')) {
                self.closeSeen(true);
            }
        });
        form.addEventListener('submit', function (e) {
            // Set by the date fields' guard when one cannot be read.
            var refused = e.defaultPrevented;
            e.preventDefault();
            if (!refused) {
                self.saveSeen(pop, form);
            }
        });

        if (window.initDateFields) {
            window.initDateFields(el);
        }
        this.placeSeen(el, button.getBoundingClientRect());
        el.querySelector('#etl-seen-first_seenDisplay').focus();
    };

    // Under the button, its right edge on the button's; above it when there
    // is no room below.
    Tab.prototype.placeSeen = function (el, anchor) {
        var w = el.offsetWidth;
        var h = el.offsetHeight;
        var left = Math.min(Math.max(8, anchor.right - w),
            window.innerWidth - w - 8);
        var top = anchor.bottom + 6;
        if (top + h > window.innerHeight - 8 && anchor.top - h - 6 >= 8) {
            top = anchor.top - h - 6;
            el.classList.add('etl-seen-above');
        }
        el.style.left = left + 'px';
        el.style.top = Math.max(8, top) + 'px';
    };

    Tab.prototype.saveSeen = function (pop, form) {
        var self = this;
        var r = pop.row;
        var it = r.data;
        var errorEl = form.querySelector('.etl-seen-error');
        function fail(text) {
            errorEl.textContent = text;
            errorEl.hidden = false;
        }
        var next = {};
        var changes = [];
        var invalid = false;
        ['first_seen', 'last_seen'].forEach(function (key) {
            var value = fromInput(form.elements[key].value);
            if (value !== value) {
                invalid = true;
                return;
            }
            next[key] = value;
            if (value !== toSecond(it[key])) {
                changes.push(key);
            }
        });
        if (invalid) {
            fail('Enter a full date and time.');
            return;
        }
        if (next.first_seen != null && next.last_seen != null
            && next.first_seen > next.last_seen) {
            fail('Last seen cannot be before first seen.');
            return;
        }
        if (!changes.length) {
            this.closeSeen(true);
            return;
        }

        function wire(key) {
            return next[key] == null ? '' : isoDay(next[key]) + 'T'
                + hms(next[key]) + '+00:00';
        }
        var base = this.url.replace(/\/events\/viewEventTimeline\/.*$/, '');
        var steps;
        if (r.envelope) {
            // One field per call; the order keeps first ≤ last valid after
            // each of them.
            var lastFirst = changes.length === 2 && next.first_seen != null
                && it.last_seen != null && next.first_seen > ms(it.last_seen);
            steps = (lastFirst ? changes.slice().reverse() : changes)
                .map(function (key) {
                    var body = {};
                    body[key] = wire(key);
                    return { path: '/objects/editField/', body: { Object: body } };
                });
        } else {
            var body = {};
            changes.forEach(function (key) {
                body[key] = wire(key);
            });
            steps = [{ path: '/attributes/editField/', body: { Attribute: body } }];
        }

        form.querySelectorAll('input, button').forEach(function (c) {
            c.disabled = true;
        });
        form.classList.add('etl-seen-saving');
        errorEl.hidden = true;
        var done = 0;
        steps.reduce(function (chain, step) {
            return chain.then(function () {
                return fetch(base + step.path + encodeURIComponent(it.id)
                    + '.json', {
                    method: 'POST',
                    credentials: 'same-origin',
                    headers: {
                        'Accept': 'application/json',
                        'Content-Type': 'application/json',
                        'X-Requested-With': 'XMLHttpRequest',
                        'X-CSRF-Token': window.csrfToken || ''
                    },
                    body: JSON.stringify(step.body)
                }).then(function (res) {
                    return res.json().catch(function () {
                        return null;
                    }).then(function (body) {
                        if (!res.ok || !body || body.saved === false
                            || (body.errors && !body.success)) {
                            throw new Error(errorText(body));
                        }
                        done += 1;
                    });
                });
            });
        }, Promise.resolve()).then(function () {
            self.applySeen(r, next);
            if (self.seen === pop) {
                self.closeSeen(true);
            }
        }, function (error) {
            if (done > 0) {
                // Part of an object's change landed: show what is saved.
                self.applySeen(r, next, changes.slice(0, done));
            }
            if (self.seen !== pop) {
                return;
            }
            form.classList.remove('etl-seen-saving');
            form.querySelectorAll('input, button').forEach(function (c) {
                c.disabled = false;
            });
            fail(error.message);
            form.querySelector('button[type="submit"]').focus();
        });
    };

    // Keeps the row where it is: a refetch would move it to now.
    Tab.prototype.applySeen = function (r, next, only) {
        var it = r.data;
        (only || ['first_seen', 'last_seen']).forEach(function (key) {
            it[key] = next[key] == null ? null : next[key] * 1000;
        });
        it.timestamp = Date.now() * 1000;
        r.edited = true;
        this.ledger.refresh();
    };

    Tab.prototype.datesHtml = function (r) {
        var none = '<span class="tl-d-none">not recorded</span>';
        var it = r.data;
        var a;
        var b;
        if (it.kind === 'analyst') {
            var when = this.shortWindow ? hms(r.start)
                : isoDay(r.start) + ' ' + hm(r.start);
            return '<span class="tl-d-at">' + (this.state.basis === 'seen'
                ? '<span class="tl-d-none">written </span>' : '') + when
                + '</span>';
        }
        if (pointBasis(this.state.basis)) {
            var at;
            if (this.shortWindow) {
                at = hms(r.start) + (r.end > r.start ? ' – ' + hms(r.end) : '');
            } else if (isoDay(r.start) === isoDay(r.end)) {
                at = isoDay(r.start) + ' ' + hm(r.start)
                    + (hm(r.end) !== hm(r.start) ? '–' + hm(r.end) : '');
            }
            if (at) {
                return '<span class="tl-d-at">' + at + '</span>';
            }
        }
        if (r.envelope || it.inherits_seen || pointBasis(this.state.basis)) {
            a = r.shape === 'last' ? null : r.start;
            b = r.shape === 'first' ? null : r.end;
        } else {
            a = ms(it.first_seen);
            b = ms(it.last_seen);
        }
        var short = this.shortWindow;
        var from = a == null ? none : (short ? hms(a) : isoDay(a));
        var to;
        if (b == null) {
            to = none;
        } else if (short) {
            to = hms(b);
        } else if (a != null && isoDay(a) === isoDay(b)) {
            to = 'same day';
        } else {
            to = isoDay(b);
        }
        return '<span class="tl-d-from">' + from + '</span>'
            + '<span class="tl-d-arrow">→</span><span class="tl-d-to">' + to
            + '</span>';
    };

    Tab.prototype.tooltipHtml = function (r, ctx) {
        var it = r.data;
        if (it.kind === 'analyst') {
            return this.analystTipHtml(r);
        }
        var e = this.events[it.event_id];
        function seen(v) {
            return v == null
                ? '<span class="tl-d-none">not recorded</span>'
                : full(ms(v)) + ' UTC';
        }
        var sub;
        if (r.envelope) {
            sub = esc(it.template) + ' · ' + esc(it.category) + ' · '
                + plural(r.childCount, 'dated attribute', 'dated attributes');
        } else {
            sub = esc(it.type) + ' · ' + esc(it.category)
                + (it.to_ids ? ' · IDS' : '');
            if (ctx.parent) {
                sub += '<br>'
                    + (it.relation ? esc(it.relation) + ' in ' : 'in ')
                    + esc(ctx.parent.data.label);
            }
        }
        var seenRows = '<dt>First seen</dt><dd>' + seen(it.first_seen)
            + '</dd><dt>Last seen</dt><dd>' + seen(it.last_seen) + '</dd>'
            + (it.inherits_seen
                ? '<dt>Placed by</dt><dd>its object\'s seen dates</dd>' : '');
        var modified = '<dt>Last modified</dt><dd>' + seen(it.timestamp)
            + '</dd>';
        var created = r.envelope ? ''
            : '<dt>Created</dt><dd>' + (it.created == null
                ? '<span class="tl-d-none">before MISP 3.0</span>'
                : full(ms(it.created)) + ' UTC') + '</dd>';
        var basis = this.state.basis;
        var rows = basis === 'timestamp' ? modified + seenRows + created
            : (basis === 'created' ? created + seenRows + modified
                : seenRows + modified + created);
        var out = '<div class="tl-tip-title">' + esc(it.label) + '</div>'
            + '<div class="tl-tip-sub">' + sub + '</div><dl>' + rows;
        if (r.envelope) {
            out += '<dt>' + ({
                timestamp: 'Modified, with its attributes',
                created: 'Its attributes created'
            }[basis] || 'With its attributes') + '</dt><dd>' + full(r.start)
                + ' → ' + full(r.end) + '</dd>';
        }
        if (this.extended && e) {
            out += '<dt>Event</dt><dd>#' + esc(e.id) + ' ' + esc(e.info)
                + '</dd>';
        }
        var tab = r.envelope || ctx.parent ? 'Objects' : 'Attributes';
        return out + '</dl><div class="tl-tip-hint">'
            + (r.edited ? 'Seen dates saved. ' : '')
            + 'Click to open it in the ' + tab + ' tab'
            + (this.canEditSeen(it)
                ? '; <i class="fas fa-calendar-plus"></i> sets its seen dates'
                : '')
            + '</div>';
    };

    Tab.prototype.open = function (r, ctx) {
        if (r.data.kind === 'analyst') {
            this.openTarget(r.data.target);
            return;
        }
        var tab = r.envelope || ctx.parent ? 'objects' : 'attributes';
        openTab(tab, { searchFor: r.data.uuid });
    };

    Tab.prototype.loadChildren = function (r) {
        var self = this;
        var basis = this.state.basis;
        var suffix = '?object=' + encodeURIComponent(r.data.id)
            + (basis === 'seen' ? '' : '&basis=' + basis);
        return this.fetch(suffix).then(function (res) {
            r.shape = objShape(r.data, res.children, basis);
            return res.children.map(function (c) { return self.attrRow(c, r.data); });
        });
    };

    function boot() {
        var root = document.querySelector('#tab-timeline [data-timeline]');
        if (!root || !window.MispTimeline) {
            return;
        }
        var started = false;
        function start() {
            if (!started) {
                started = true;
                new Tab(root);
            }
        }
        var pane = document.getElementById('tab-timeline');
        if (pane.classList.contains('active')) {
            start();
            return;
        }
        var link = document.querySelector('.nav-link[href="#tab-timeline"]');
        if (link) {
            link.addEventListener('shown.bs.tab', start);
        }
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', boot);
    } else {
        boot();
    }
})();
