/*
 * A server's pull rules as the remote's events index filter bar (Edit Server,
 * Sync rules, Pull rules). The pickers edit a draft of the rules and apply it
 * when they close; the chips under the bar are every condition in force; the
 * preview reads like the top of the remote's events index. The JSON drawer
 * holds the saved url_params beside what the remote receives.
 *
 * Saving reads the fields kept current here,
 * #SyncRuleJson_pull_{tags,orgs}_{allowedlist,blockedlist} and
 * #SyncRulePullUrlParams; serverSubmitForm() asks beforeSave() first.
 *
 * In push mode (the Push tab) only the Tag and Creator organisation pickers
 * remain, searching this instance; the rules hold ids in
 * #SyncRuleJson_push_*, and the JSON drawer is those rules themselves.
 */
(function () {
    'use strict';

    if (window.PullRulesBuilder && typeof window.PullRulesBuilder.mountAll === 'function') {
        window.PullRulesBuilder.mountAll();
        return;
    }

    var IMPORT_KEY = 'misp.pullRulesImport';
    var IMPORT_TTL = 10 * 60 * 1000;
    var MIN_TERM = 2;
    var FETCH_LIMIT = 20;
    var LINE_H = 20;
    var URL_FIELD = 'SyncRulePullUrlParams';
    var TYPE_FIELDS = {type_attributes: 'TypeFilterJson_pull_attributes', type_objects: 'TypeFilterJson_pull_objects'};
    function fieldIds(direction) {
        var id = function (type, list) { return 'SyncRuleJson_' + direction + '_' + type + '_' + list; };
        return {
            tags: {OR: id('tags', 'allowedlist'), NOT: id('tags', 'blockedlist')},
            orgs: {OR: id('orgs', 'allowedlist'), NOT: id('orgs', 'blockedlist')}
        };
    }
    var FIELD_IDS = fieldIds('pull');
    var BAR = [
        {name: 'org', fid: 'orgs', icon: 'misp-icon misp-icon-organisation misp-simple'},
        {name: 'tag', fid: 'tags', icon: 'fas fa-tag'},
        {name: 'galaxy', fid: 'galaxy', icon: 'misp-icon misp-icon-galaxy misp-simple'},
        {name: 'time', icon: 'far fa-clock'},
        {name: 'more', icon: 'fas fa-sliders'}
    ];
    var PICKER_FILTER = {org: 'orgs', tag: 'tags', galaxy: 'galaxy'};
    var TIME_IDS = ['timestamp', 'publish_timestamp', 'firstpublished', 'date'];
    var UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
    var UNIT = {d: 86400, h: 3600, m: 60, s: 1};
    var LEVEL_RANK = {error: 3, warning: 2, info: 1};
    var NOTE_ICON = {
        error: 'fa-circle-exclamation', warning: 'fa-triangle-exclamation', info: 'fa-circle-info'
    };
    var RESERVED_LEVEL = {
        forced: 'warning', pagination: 'warning', not_offered: 'info', html_only: 'warning'
    };
    var DROP_CODES = [
        'forced', 'pagination', 'not_offered', 'html_only', 'unsupported', 'unknown_key',
        'unresolved', 'duplicate_key'
    ];

    var instances = [];

    /* ── shared helpers ───────────────────────────────────────────────── */

    function esc(s) {
        return String(s === null || s === undefined ? '' : s).replace(/[&<>"']/g, function (c) {
            return {'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c];
        });
    }
    function has(o, k) { return Object.prototype.hasOwnProperty.call(o, k); }
    function isObject(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
    function clone(o) { return JSON.parse(JSON.stringify(o)); }
    function fmt(n) { return Number(n).toLocaleString(); }
    function chunk(list, n) {
        var out = [];
        for (var i = 0; i < list.length; i += n) { out.push(list.slice(i, i + n)); }
        return out;
    }

    // Strings come translated from the view; a missing one shows its key.
    function translator(strings, html) {
        return function (key) {
            var text = strings && has(strings, key) ? String(strings[key]) : key;
            var args = Array.prototype.slice.call(arguments, 1);
            var i = 0;
            return (html ? esc(text) : text).replace(/%s/g, function () {
                return i < args.length ? String(args[i++]) : '%s';
            });
        };
    }

    function cmpVersion(a, b) {
        var x = String(a).split('.').map(Number);
        var y = String(b).split('.').map(Number);
        for (var i = 0; i < 3; i++) {
            if ((x[i] || 0) !== (y[i] || 0)) { return (x[i] || 0) < (y[i] || 0) ? -1 : 1; }
        }
        return 0;
    }

    function levenshtein(a, b) {
        var d = [];
        var i, j;
        for (i = 0; i <= a.length; i++) { d[i] = [i]; }
        for (j = 0; j <= b.length; j++) { d[0][j] = j; }
        for (i = 1; i <= a.length; i++) {
            for (j = 1; j <= b.length; j++) {
                d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1,
                    d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
            }
        }
        return d[a.length][b.length];
    }

    function pieces(v) {
        if (v === null || v === undefined || v === '') { return []; }
        var list = Array.isArray(v) ? v.map(String) : String(v).split('|');
        return list.filter(function (p) { return p !== '' && p !== '!'; }).map(function (p) {
            return p.charAt(0) === '!' ? {value: p.slice(1), exclude: true} : {value: p, exclude: false};
        });
    }
    function joinPieces(vals, asArray) {
        var list = vals.map(function (x) { return (x.exclude ? '!' : '') + x.value; });
        if (asArray) { return list; }
        return list.length === 1 ? list[0] : list.join('|');
    }

    // As the remote's resolveTimeDelta reads a time; null when it matches nothing.
    function resolveTime(v, now) {
        if (typeof v === 'number') { return v; }
        v = String(v).trim();
        if (/^\d+$/.test(v)) { return parseInt(v, 10); }
        var m = /^(\d+)([dhms])$/i.exec(v);
        if (m) { return now - parseInt(m[1], 10) * UNIT[m[2].toLowerCase()]; }
        var t = Date.parse(v);
        return isNaN(t) ? null : Math.floor(t / 1000);
    }

    // url_params as saved: empty, a JSON object, or something every pull fails on.
    // A list pulls as before but adds nothing a remote reads: `list` says so.
    function parseUrlParams(raw) {
        if (raw === undefined || raw === null || raw === '') { return {value: {}}; }
        var v = raw;
        if (typeof raw === 'string') {
            if (!raw.trim()) { return {value: {}}; }
            try { v = JSON.parse(raw); } catch (e) { return {error: 'invalid_json', detail: e.message}; }
        }
        if (Array.isArray(v)) { return v.length ? {value: v, list: true} : {value: {}}; }
        if (!isObject(v)) { return {error: 'not_object'}; }
        // PHP decodes {"0": …, "1": …} as a list too.
        var keys = Object.keys(v);
        var listLike = keys.length && keys.every(function (k, i) { return k === String(i); });
        return listLike ? {value: v, list: true} : {value: v};
    }

    function catalogueIndex(cat) {
        if (!cat._index) {
            var byId = {};
            var byParam = {};
            (cat.filters || []).forEach(function (f) {
                byId[f.id] = f;
                [].concat(f.param, f.aliases || []).forEach(function (p) { byParam[p] = f; });
            });
            Object.defineProperty(cat, '_index', {value: {byId: byId, byParam: byParam}});
        }
        return cat._index;
    }

    /*
     * What a pull sends: Server::filterRuleToParameter, then the keys
     * getEventIndexFromServer forces. Null while url_params cannot be read.
     */
    function request(rules, internal) {
        var parsed = parseUrlParams(rules && rules.url_params);
        if (parsed.error) { return null; }
        var final = {};
        Object.keys(rules || {}).forEach(function (field) {
            if (field === 'url_params' || !isObject(rules[field])) { return; }
            var temp = [];
            Object.keys(rules[field]).forEach(function (op) {
                [].concat(rules[field][op] || []).forEach(function (el) {
                    if (op === 'NOT') { el = '!' + el; }
                    if (el !== '' && el !== '0' && el !== null && el !== undefined) { temp.push(el); }
                });
            });
            if (temp.length) { final[field.slice(0, -1)] = temp; }
        });
        final = mergeRecursive(final, parsed.value, true);
        final.minimal = 1;
        final.published = 1;
        if (internal) { final.include_event_tags_fingerprint = 1; }
        return final;
    }

    /*
     * PHP's array_merge_recursive over JSON values: numeric keys are appended
     * and renumbered, a string key both sides hold merges its two values (a
     * scalar counting as a one-value list). A list comes back as an array.
     */
    function mergeRecursive(a, b, asObject) {
        var entries = function (v) {
            if (Array.isArray(v)) { return v.map(function (x, i) { return [i, x]; }); }
            if (isObject(v)) {
                return Object.keys(v).map(function (k) { return [/^(0|-?[1-9]\d*)$/.test(k) ? parseInt(k, 10) : k, v[k]]; });
            }
            return [[0, v]];
        };
        var out = [];
        var at = {};
        var next = 0;
        entries(a).concat(entries(b)).forEach(function (e) {
            if (typeof e[0] === 'number') {
                out.push([next++, e[1]]);
            } else if (has(at, e[0])) {
                out[at[e[0]]][1] = mergeRecursive(out[at[e[0]]][1], e[1]);
            } else {
                at[e[0]] = out.length;
                out.push(e);
            }
        });
        if (!asObject && out.every(function (e, i) { return e[0] === i; })) {
            return out.map(function (e) { return e[1]; });
        }
        var obj = {};
        out.forEach(function (e) { obj[e[0]] = e[1]; });
        return obj;
    }

    /*
     * The checks on a rule set, as on save: `error` blocks saving, `warning`
     * and `info` explain. ctx: {T, catalogue, remote, lookup(kind, value)}.
     */
    function lint(rules, ctx) {
        var T = ctx.T;
        var cat = ctx.catalogue;
        var remote = ctx.remote || {};
        var idx = catalogueIndex(cat);
        var out = [];
        var parsed = parseUrlParams(rules && rules.url_params);
        if (parsed.error === 'invalid_json') {
            out.push({code: 'invalid_json', level: 'error', key: null,
                message: T('lintInvalidJson', parsed.detail)});
            return out;
        }
        if (parsed.error) {
            out.push({code: 'not_object', level: 'error', key: null, message: T('lintNotObject')});
            return out;
        }
        if (parsed.list) {
            out.push({code: 'list', level: 'warning', key: null, message: T('lintList')});
        }
        var url = parsed.list ? {} : parsed.value;
        var listed = ['tags', 'orgs'].some(function (k) {
            var r = (rules || {})[k] || {};
            return (r.OR || []).length || (r.NOT || []).length;
        });
        if (!listed && !Object.keys(url).length) {
            out.push({code: 'no_rules', level: 'info', key: null, message: T('lintNoRules')});
        }
        var every = cat.everyReadable || [];
        var readable = cat.readable || every;
        var reserved = cat.reserved || {};
        var seen = {};
        Object.keys(url).forEach(function (k) {
            var v = url[k];
            var key = k;
            var lower = k.toLowerCase();
            if (lower.indexOf('search') === 0 && every.indexOf(lower.slice(6)) !== -1) {
                key = lower.slice(6);
                out.push({code: 'alias', level: 'info', key: k, suggest: key, message: T('lintAlias', k, key)});
            }
            var f = idx.byParam[key];
            var same = f ? f.id + (f.store === 'date' ? ':' + key : '') : key;
            if (seen[same]) {
                out.push({code: 'duplicate_key', level: 'warning', key: k,
                    message: T('lintDuplicate', seen[same])});
                return;
            }
            seen[same] = k;
            if (reserved[key]) {
                out.push({code: reserved[key].code, level: RESERVED_LEVEL[reserved[key].code] || 'info',
                    key: k, message: reserved[key].message});
                return;
            }
            if (key === 'tag' || key === 'org') {
                var rule = T(key === 'tag' ? 'ruleTag' : 'ruleOrg');
                out.push({code: 'merged_rule', level: 'warning', key: k,
                    message: T('lintMerged', rule), hint: T('lintMergedHint', rule)});
                if (typeof v === 'string' && /[|&]/.test(v)) {
                    out.push({code: 'literal_separator', level: 'warning', key: k,
                        message: T('lintLiteral', v), hint: T('lintLiteralHint')});
                }
                return;
            }
            if (!f) {
                var near = every.concat(Object.keys(reserved)).filter(function (p) {
                    return p !== lower && levenshtein(p, lower) <= 2;
                })[0];
                out.push({code: 'unknown_key', level: 'warning', key: k, suggest: near || null,
                    message: T('lintUnknown', k), hint: near ? T('lintUnknownHint', near) : null});
                return;
            }
            if (remote.version && (f.supported === false
                || (readable.indexOf(key) === -1 && every.indexOf(key) !== -1))) {
                out.push({code: 'unsupported', level: 'warning', key: k,
                    message: T('lintUnsupported', remote.version, f.label)});
            }
            if (f.cost === 'heavy') {
                out.push({code: 'heavy', level: 'info', key: k, message: T('lintHeavy', f.label)});
            }
            if (f.kind === 'enum' || f.kind === 'bool') {
                var allowed = (f.options || []).map(function (o) { return o.value; })
                    .concat(f.kind === 'bool' ? ['2'] : []);
                pieces(v).forEach(function (p) {
                    if (allowed.indexOf(p.value) === -1) {
                        out.push({code: 'bad_value', level: 'warning', key: k,
                            message: T('lintBadValue', p.value, f.label)});
                    }
                });
            }
            if (f.kind === 'time') {
                [].concat(v).forEach(function (t) {
                    if (resolveTime(t, remote.now || 0) === null) {
                        out.push({code: 'bad_time', level: 'warning', key: k, message: T('lintBadTime', t)});
                    }
                });
            }
            if ((key === 'datefrom' || key === 'dateuntil') && !/^\d{4}-\d{2}-\d{2}$/.test(String(v))) {
                out.push({code: 'bad_date', level: 'warning', key: k, message: T('lintBadDate')});
            }
        });
        if (remote.reachable && ctx.lookup) {
            [['orgs', 'org', 'Org'], ['tags', 'tag', 'Tag']].forEach(function (s) {
                ['OR', 'NOT'].forEach(function (op) {
                    ((rules[s[0]] || {})[op] || []).forEach(function (v) {
                        var found = ctx.lookup(s[1], String(v));
                        if (found === 'missing') {
                            out.push({code: 'unresolved', level: 'info', key: s[0], value: v,
                                message: T('lintNo' + s[2] + (op === 'OR' ? '' : 'Not'))});
                        } else if (isObject(found)) {
                            // A pull reads organisation names; a push matches ids only.
                            out.push({code: 'by_name', level: ctx.push ? 'warning' : 'info', key: s[0], value: v,
                                id: found.id, message: T('lintByName' + (ctx.push ? s[2] : ''))});
                        }
                    });
                });
            });
        }
        return out;
    }

    /* ── one builder per Pull rules pane ──────────────────────────────── */

    function Builder(root, cfg) {
        var T = translator(cfg.strings, false);
        var TH = translator(cfg.strings, true);
        var BASE = typeof baseurl === 'string' ? baseurl : '';
        var form = root.closest('form');
        var modal = root.closest('.modal');
        var SID = cfg.serverId ? String(cfg.serverId) : null;
        // Push rules are checked here, against this instance's events: tag and organisation ids, nothing else.
        var PUSH = cfg.mode === 'push';
        var FIELDS = PUSH ? fieldIds('push') : FIELD_IDS;
        var EP = PUSH ? {
            catalogue: '/servers/pushFilterCatalogue',
            search: '/servers/localPickerSearch?kind=',
            preview: '/servers/previewPushRules' + (SID ? '/' + SID : '')
        } : {
            catalogue: '/servers/pullFilterCatalogue' + (SID ? '/' + SID : ''),
            search: '/servers/remotePickerSearch/' + SID + '?kind=',
            preview: '/servers/previewPullRules/' + SID
        };
        var CAT = null;
        var BYID = {};
        var BYPARAM = {};
        var REMOTE = {reachable: false, version: null, now: Math.floor(Date.now() / 1000)};
        var busy = 0;
        var OPEN = null;
        var UNITS = [];
        var pvSeq = 0;
        var catSeq = 0;
        var jsonTimer = null;
        var scrolledBy = 0;

        var S = {
            tags: {OR: [], NOT: []},
            orgs: {OR: [], NOT: []},
            url: {},
            urlText: '',
            urlBad: null,
            lint: [],
            labels: {org: {}, tag: {}, galaxy: {}, sharinggroup: {}},
            asked: {org: {}, tag: {}, galaxy: {}, sharinggroup: {}},
            jsonOpen: false,
            undo: null,
            imported: null,
            importUndo: null,
            importChecked: false,
            refused: null,
            flash: {},
            loading: true,
            pv: {status: 'idle'}
        };

        /* small things */

        function $(sel, el) { return (el || root).querySelector(sel); }
        function $$(sel, el) { return Array.prototype.slice.call((el || root).querySelectorAll(sel)); }

        function server() {
            var nameEl = form && form.querySelector('[name="data[Server][name]"]');
            var urlEl = form && form.querySelector('[name="data[Server][url]"]');
            var url = urlEl ? urlEl.value.trim() : '';
            var name = nameEl ? nameEl.value.trim() : '';
            var host = url.replace(/^[a-z]+:\/\//i, '').replace(/\/.*$/, '');
            return {name: name || host || T('theRemote'), url: url, host: host || name || T('theRemote')};
        }
        function internal() {
            var el = form && form.querySelector('#ServerInternal');
            return !!(el && el.checked);
        }

        function csrf() {
            try { return typeof getCsrfToken === 'function' ? getCsrfToken() : ''; } catch (e) { return ''; }
        }

        function call(path, init) {
            busy++;
            var opts = Object.assign({credentials: 'same-origin'}, init || {});
            opts.headers = Object.assign({Accept: 'application/json', 'X-Requested-With': 'XMLHttpRequest'},
                opts.headers || {});
            return fetch(BASE + path, opts).then(function (r) {
                return r.text().then(function (text) {
                    var body = null;
                    try { body = JSON.parse(text); } catch (e) { body = null; }
                    return {ok: r.ok, status: r.status, body: body};
                });
            }, function (err) {
                return {ok: false, status: 0, body: {error: err && err.message}};
            }).then(function (res) { busy--; return res; });
        }

        function errorOf(res) {
            return (res.body && res.body.error) || (res.status ? T('httpError', res.status) : T('networkError'));
        }

        /* the vocabulary */

        function indexCatalogue(cat) {
            CAT = cat;
            var idx = catalogueIndex(cat);
            BYID = idx.byId;
            BYPARAM = idx.byParam;
            if (cat.remote) {
                REMOTE = Object.assign({}, cat.remote);
                if (!REMOTE.now) { REMOTE.now = Math.floor(Date.now() / 1000); }
            }
        }

        // The filter a url_params key sets; tag and org there are raw: the pull merges them into the lists.
        function filterOfKey(k) {
            var f = BYPARAM[k];
            if (!f && k.toLowerCase().indexOf('search') === 0) { f = BYPARAM[k.slice(6).toLowerCase()]; }
            if (!f || f.store === 'tags' || f.store === 'orgs') { return null; }
            return f;
        }
        function canonical(k) {
            if (BYPARAM[k]) { return k; }
            return k.toLowerCase().indexOf('search') === 0 ? k.slice(6).toLowerCase() : k;
        }
        function keysOf(url, f) { return Object.keys(url).filter(function (k) { return filterOfKey(k) === f; }); }
        function keyFor(url, f, param) {
            var found = null;
            Object.keys(url).some(function (k) {
                if (filterOfKey(k) !== f) { return false; }
                if (param && canonical(k) !== param) { return false; }
                found = k;
                return true;
            });
            return found || param || f.param;
        }
        function supported(f) { return f.supported !== false; }
        function galaxyOff() { return !!(CAT && BYID.galaxy && !supported(BYID.galaxy)); }

        /* reading and writing a draft {tags, orgs, url} */

        function draftOf(s) { return {tags: clone(s.tags), orgs: clone(s.orgs), url: clone(s.url)}; }

        // The remote reads a tags value "a&b" as all of them (the index's all-of tags).
        function isAllOf(f, v) {
            return f.source === 'tag' && f.store === 'url_params' && typeof v === 'string'
                && v.indexOf('&') !== -1 && v.indexOf('|') === -1;
        }
        function splitVals(f, v) { return isAllOf(f, v) ? pieces(v.split('&')) : pieces(v); }
        function joinVals(f, vals, prev) {
            if (isAllOf(f, prev) && vals.length > 1) {
                return vals.map(function (x) { return (x.exclude ? '!' : '') + x.value; }).join('&');
            }
            return joinPieces(vals, Array.isArray(prev));
        }

        function getVals(d, f) {
            if (f.store === 'tags' || f.store === 'orgs') {
                var r = d[f.store];
                return r.OR.map(function (v) { return {value: v, exclude: false}; })
                    .concat(r.NOT.map(function (v) { return {value: v, exclude: true}; }));
            }
            var k = keyFor(d.url, f);
            return has(d.url, k) ? splitVals(f, d.url[k]) : [];
        }
        function setVals(d, f, vals) {
            if (f.store === 'tags' || f.store === 'orgs') {
                d[f.store] = {
                    OR: vals.filter(function (x) { return !x.exclude; }).map(function (x) { return x.value; }),
                    NOT: vals.filter(function (x) { return x.exclude; }).map(function (x) { return x.value; })
                };
                return;
            }
            var k = keyFor(d.url, f);
            if (!vals.length) { delete d.url[k]; return; }
            d.url[k] = joinVals(f, vals, d.url[k]);
        }
        function allOfIn(d, f) {
            return f.store === 'url_params' && isAllOf(f, d.url[keyFor(d.url, f)]);
        }
        function getOne(d, f, param) {
            var k = keyFor(d.url, f, param);
            return has(d.url, k) ? d.url[k] : null;
        }
        function setOne(d, f, v, param) {
            var k = keyFor(d.url, f, param);
            if (v === null || v === undefined || v === '') { delete d.url[k]; } else { d.url[k] = v; }
        }
        function renameKey(url, from, to) {
            var out = {};
            Object.keys(url).forEach(function (k) {
                if (k === from) {
                    if (!has(url, to)) { out[to] = url[k]; }
                } else {
                    out[k] = url[k];
                }
            });
            return out;
        }
        function isSet(d, f) {
            if (f.store === 'date') { return getOne(d, f, 'datefrom') !== null || getOne(d, f, 'dateuntil') !== null; }
            if (f.kind === 'time' || f.kind === 'bool') { return getOne(d, f) !== null; }
            return getVals(d, f).length > 0;
        }

        // In the order serverSubmitForm() stores them, which is the order a pull sends them.
        function rulesOf(s) {
            var rules = {tags: clone(s.tags), orgs: clone(s.orgs)};
            if (PUSH) { return rules; }
            Object.keys(TYPE_FIELDS).forEach(function (key) {
                var el = field(TYPE_FIELDS[key]);
                var list = [];
                try { list = el ? JSON.parse(el.value || '[]') : []; } catch (e) { list = []; }
                rules[key] = {NOT: Array.isArray(list) ? list.map(String) : []};
            });
            rules.url_params = s.urlText;
            return rules;
        }

        /* values, as the rest of Overmind draws them */

        function orgHtml(label, raw) {
            return '<span class="pib-org' + (raw ? ' is-raw' : '') + '">'
                + '<span class="misp-icon misp-icon-organisation misp-simple" aria-hidden="true"></span>'
                + '<span class="pib-org-name">' + esc(label) + '</span></span>';
        }
        function parseCluster(tn) {
            var m = /^misp-galaxy:([^=]+)="?(.*?)"?$/.exec(String(tn));
            return m ? {label: m[2], galaxy: m[1]} : {label: String(tn), galaxy: ''};
        }
        function iconClass(icon) {
            if (!icon) { return null; }
            return /\s|^fa/.test(icon) ? icon : 'fas fa-' + icon;
        }
        function tagChip(name, colour) {
            if (!window.TagChips) { return '<span class="pib-txt">' + esc(name) + '</span>'; }
            return TagChips.chip({name: name, colour: colour || undefined}, {searchUrl: '', inline: true});
        }
        function clusterChip(c) {
            if (!window.TagChips) { return '<span class="pib-txt">' + esc(c.label) + '</span>'; }
            return TagChips.cluster({value: c.label, galaxy: c.galaxy, iconClass: iconClass(c.icon)},
                {searchUrl: '', inline: true});
        }
        // Push rules hold tag ids: the label carries the name.
        function tagName(value) {
            var t = S.labels.tag[value];
            return t && t.name ? t.name : value;
        }
        // A galaxy cluster's tag reads as the cluster, never as misp-galaxy:….
        function isClusterTag(name) { return String(name).indexOf('misp-galaxy:') === 0; }
        function tagHtml(value) {
            var t = S.labels.tag[value];
            var name = tagName(value);
            if (isClusterTag(name)) { return clusterChip(S.labels.galaxy[name] || parseCluster(name)); }
            return tagChip(name, t ? t.colour : null);
        }
        function clusterHtml(tagName) {
            return clusterChip(S.labels.galaxy[tagName] || parseCluster(tagName));
        }
        function noteFor(store, value, code) {
            return S.lint.filter(function (w) {
                return w.code === code && w.key === store && w.value === value;
            })[0] || null;
        }
        function optionLabel(f, v) {
            var o = (f.options || []).filter(function (x) { return x.value === String(v); })[0];
            return o ? o.label : null;
        }
        function rawText(v) { return '<span class="pib-raw">' + esc(v) + '</span>'; }
        function sgHtml(label) {
            return '<span class="pib-sg"><span class="misp-icon misp-icon-sharing-group misp-simple"'
                + ' aria-hidden="true"></span>' + esc(label) + '</span>';
        }

        function valueHtml(f, value) {
            if (f.source === 'org') {
                if (noteFor('orgs', value, 'unresolved')) { return rawText(value); }
                var label = S.labels.org[value];
                return label ? orgHtml(label) : orgHtml(value, UUID_RE.test(value));
            }
            if (f.source === 'tag') {
                if (f.store === 'tags' && noteFor('tags', value, 'unresolved')) { return rawText(value); }
                return tagHtml(value);
            }
            if (f.source === 'galaxy') { return clusterHtml(value); }
            if (f.source === 'sharinggroup') {
                var sg = S.labels.sharinggroup[value];
                return sg ? sgHtml(sg) : rawText('#' + value);
            }
            if (f.kind === 'enum' || f.kind === 'bool') {
                var ol = optionLabel(f, value);
                return ol ? '<span class="pib-txt">' + esc(ol) + '</span>' : rawText(value);
            }
            if (f.id === 'eventid') { return '<span class="pib-mono">' + esc(value) + '</span>'; }
            return '<span class="pib-txt">' + esc(value) + '</span>';
        }
        function valueText(f, value) {
            if (f.source === 'org') { return S.labels.org[value] || value; }
            if (f.source === 'tag') {
                var name = tagName(value);
                return isClusterTag(name) ? (S.labels.galaxy[name] || parseCluster(name)).label : name;
            }
            if (f.source === 'galaxy') { return (S.labels.galaxy[value] || parseCluster(value)).label; }
            if (f.source === 'sharinggroup') { return S.labels.sharinggroup[value] || '#' + value; }
            if (f.kind === 'enum' || f.kind === 'bool') { return optionLabel(f, value) || value; }
            return value;
        }

        /* time */

        function pad(n) { return (n < 10 ? '0' : '') + n; }
        function isoDay(sec) {
            var d = new Date(sec * 1000);
            return d.getUTCFullYear() + '-' + pad(d.getUTCMonth() + 1) + '-' + pad(d.getUTCDate());
        }
        function dayOf(v) {
            v = String(v === null || v === undefined ? '' : v).trim();
            if (v === '' || v === '0') { return ''; }
            if (/^\d+$/.test(v)) { return isoDay(parseInt(v, 10)); }
            var delta = /^(\d+)([dhms])$/i.exec(v);
            if (delta) { return isoDay(REMOTE.now - delta[1] * UNIT[delta[2].toLowerCase()]); }
            var day = /^\d{4}-\d{2}-\d{2}/.exec(v);
            return day ? day[0] : '';
        }
        function timeText(v) {
            if (Array.isArray(v)) {
                var from = v.length && String(v[0]) !== '0' ? dayOf(v[0]) : '';
                var to = v.length > 1 ? dayOf(v[1]) : '';
                if (from && to) { return from + ' – ' + to; }
                if (to) { return T('timeUntil', to); }
                if (from) { return T('timeSince', from); }
                return JSON.stringify(v);
            }
            var preset = (CAT.timePresets || []).filter(function (p) { return p.value === String(v); })[0];
            if (preset) { return preset.title; }
            var m = /^(\d+)([dhms])$/i.exec(String(v).trim());
            if (m) {
                var n = parseInt(m[1], 10);
                var u = m[2].toLowerCase();
                return T('timeLast', n, T(n === 1 ? 'unit_' + u : 'units_' + u));
            }
            var d = dayOf(v);
            return d ? T('timeSince', d) : String(v);
        }
        function dateText(from, until) {
            if (from && until) { return from + ' – ' + until; }
            if (from) { return T('dateFrom', from); }
            return T('dateUntil', until);
        }
        function timeField(raw) {
            var t = {raw: raw, touched: false, mode: 'any', from: '', to: ''};
            if (raw === null || raw === undefined || raw === '') { return t; }
            if (!Array.isArray(raw) && CAT.timePresets.some(function (p) { return p.value === String(raw); })) {
                t.mode = String(raw);
                return t;
            }
            t.mode = 'custom';
            if (Array.isArray(raw)) {
                t.from = String(raw[0]) === '0' ? '' : dayOf(raw[0]);
                t.to = raw.length > 1 ? dayOf(raw[1]) : '';
            } else {
                t.from = dayOf(raw);
            }
            return t;
        }
        function timeValue(t) {
            if (!t.touched) { return t.raw === undefined ? null : t.raw; }
            if (t.mode === 'any') { return null; }
            if (t.mode !== 'custom') { return t.mode; }
            var to = t.to ? t.to + 'T23:59:59' : '';
            if (t.from && to) { return [t.from, to]; }
            if (t.from) { return t.from; }
            if (to) { return ['0', to]; }
            return null;
        }

        /* lint and the fields saving reads */

        function canAsk() { return PUSH || !!(SID && REMOTE.reachable); }
        function lookup(kind, value) {
            if (!canAsk()) { return 'unknown'; }
            return S.asked[kind][value] || 'unknown';
        }
        function relint() {
            S.lint = lint(rulesOf(S), {T: T, catalogue: CAT, remote: REMOTE, lookup: lookup, push: PUSH});
        }

        function field(id) { return form ? form.querySelector('#' + id) : document.getElementById(id); }

        function writeFields() {
            ['tags', 'orgs'].forEach(function (store) {
                ['OR', 'NOT'].forEach(function (op) {
                    var el = field(FIELDS[store][op]);
                    if (el) { el.value = JSON.stringify(S[store][op]); }
                });
            });
            var ta = PUSH ? null : field(URL_FIELD);
            if (ta) { ta.value = S.urlText; }
        }

        function readSaved() {
            var read = function (id) {
                var el = field(id);
                try {
                    var v = JSON.parse((el && el.value) || '[]');
                    return Array.isArray(v) ? v.map(String) : [];
                } catch (e) { return []; }
            };
            S.tags = {OR: read(FIELDS.tags.OR), NOT: read(FIELDS.tags.NOT)};
            S.orgs = {OR: read(FIELDS.orgs.OR), NOT: read(FIELDS.orgs.NOT)};
            if (PUSH) {
                S.urlText = pushText();
                S.urlBad = null;
                return;
            }
            var ta = field(URL_FIELD);
            var text = ta ? ta.value : '';
            S.urlText = text.trim() ? text.replace(/\s+$/, '') : '';
            parseUrlText();
        }

        /* On push, the JSON drawer is the rules themselves: {tags: {OR, NOT}, orgs: {OR, NOT}}. */

        function pushText() { return pretty({tags: S.tags, orgs: S.orgs}); }

        function parsePush(text) {
            if (!text.trim()) { return {tags: {OR: [], NOT: []}, orgs: {OR: [], NOT: []}}; }
            var v;
            try { v = JSON.parse(text); } catch (e) { return {error: 'invalid_json', message: T('lintInvalidJson', e.message)}; }
            if (!isObject(v)) { return {error: 'not_object', message: T('lintNotObject')}; }
            var out = {tags: {OR: [], NOT: []}, orgs: {OR: [], NOT: []}};
            var bad = null;
            Object.keys(v).forEach(function (store) {
                if (bad) { return; }
                if (store !== 'tags' && store !== 'orgs') { bad = T('pushJsonKey', store); return; }
                if (!isObject(v[store])) { bad = T('lintNotObject'); return; }
                Object.keys(v[store]).forEach(function (op) {
                    var list = v[store][op];
                    var plain = Array.isArray(list) && list.every(function (x) {
                        return typeof x === 'string' || typeof x === 'number';
                    });
                    if (bad) { return; }
                    if ((op !== 'OR' && op !== 'NOT') || !plain) { bad = T('pushJsonKey', store + '.' + op); return; }
                    out[store][op] = list.map(String).filter(Boolean);
                });
            });
            return bad ? {error: 'not_object', message: bad} : out;
        }

        function parseUrlText() {
            if (PUSH) {
                var r = parsePush(S.urlText);
                S.urlBad = r.error ? {code: r.error, message: r.message} : null;
                if (!r.error) {
                    S.tags = r.tags;
                    S.orgs = r.orgs;
                }
                return;
            }
            var p = parseUrlParams(S.urlText);
            if (p.error) {
                S.urlBad = {code: p.error, message: p.error === 'invalid_json'
                    ? T('lintInvalidJson', p.detail) : T('lintNotObject')};
                return;
            }
            S.urlBad = null;
            S.urlList = !!p.list;
            S.url = p.list ? {} : p.value;
        }

        function jsonError(text) {
            try { JSON.parse(text); return null; } catch (e) {
                var msg = String(e.message);
                var line = null;
                var col = null;
                var lc = /line (\d+) column (\d+)/.exec(msg);
                if (lc) {
                    line = parseInt(lc[1], 10);
                    col = parseInt(lc[2], 10);
                } else {
                    var pos = /position (\d+)/.exec(msg);
                    var at = pos ? parseInt(pos[1], 10) : text.length;
                    var before = text.slice(0, at).split('\n');
                    line = before.length;
                    col = before[before.length - 1].length + 1;
                }
                return {line: line, col: col};
            }
        }

        /* labels for saved values, from the remote */

        function remember(kind) {
            return function (row) {
                var v = String(row.value);
                var style = row.style || {};
                if (kind === 'org') { S.labels.org[v] = row.label; }
                if (kind === 'tag') { S.labels.tag[v] = {colour: style.colour, name: row.label}; }
                if (kind === 'galaxy') {
                    S.labels.galaxy[v] = {label: row.label, galaxy: style.galaxy || '', icon: style.icon || null};
                }
                if (kind === 'sharinggroup') { S.labels.sharinggroup[v] = row.label; }
            };
        }

        // The remote filters on organisations it does not list to the sync user: say so once, check nothing.
        function hiddenOrgs(message) {
            S.orgsHidden = true;
            if (message) { S.orgsHiddenMsg = message; }
        }
        function orgsHiddenText() { return S.orgsHiddenMsg || T('orgsHiddenPicker'); }

        // Saved by name, not as the rule stores them: a pull reads organisation UUIDs, a push ids.
        function byName(kind, v) {
            if (kind === 'org') { return PUSH ? !/^\d+$/.test(v) && !UUID_RE.test(v) : !UUID_RE.test(v); }
            return PUSH && kind === 'tag' && !/^\d+$/.test(v);
        }

        function resolveLabels() {
            if (!canAsk()) { return Promise.resolve(); }
            var want = {org: [], tag: [], galaxy: [], sharinggroup: []};
            var names = [];
            var add = function (kind, v) {
                v = String(v);
                if (S.asked[kind][v] !== undefined || want[kind].indexOf(v) !== -1) { return; }
                if (byName(kind, v)) {
                    if (!names.some(function (n) { return n[0] === kind && n[1] === v; })) { names.push([kind, v]); }
                    return;
                }
                // The remote's tag list leaves galaxy tags out: nothing to say about them.
                if (kind === 'tag' && v.indexOf('misp-galaxy:') === 0) { S.asked.tag[v] = 'unknown'; return; }
                want[kind].push(v);
            };
            S.orgs.OR.concat(S.orgs.NOT).forEach(function (v) { add('org', v); });
            S.tags.OR.concat(S.tags.NOT).forEach(function (v) { add('tag', v); });
            CAT.filters.forEach(function (f) {
                if (f.store !== 'url_params' || f.kind !== 'list') { return; }
                getVals(S, f).forEach(function (x) { add(f.source, x.value); });
            });
            Object.keys(S.url).forEach(function (k) {
                var v = S.url[k];
                if (!filterOfKey(k) && typeof v === 'string' && v.indexOf('misp-galaxy:') === 0) { add('galaxy', v); }
            });
            if (galaxyOff()) {
                want.galaxy.forEach(function (v) { S.asked.galaxy[v] = 'unknown'; });
                want.galaxy = [];
            }
            var jobs = [];
            Object.keys(want).forEach(function (kind) {
                chunk(want[kind], 40).forEach(function (vals) {
                    var qs = vals.map(function (v) { return '&values[]=' + encodeURIComponent(v); }).join('');
                    jobs.push(call(EP.search + kind + qs).then(function (res) {
                        if (!res.ok || !Array.isArray(res.body)) {
                            vals.forEach(function (v) { S.asked[kind][v] = 'unknown'; });
                            return;
                        }
                        var got = {};
                        res.body.forEach(function (r) {
                            // A remote hiding its organisations cannot confirm them: unchecked, not missing.
                            if (r.unverified) {
                                hiddenOrgs();
                                got[String(r.value)] = 'unverified';
                                return;
                            }
                            remember(kind)(r);
                            got[String(r.value)] = 'found';
                        });
                        vals.forEach(function (v) { S.asked[kind][v] = got[v] || 'missing'; });
                    }));
                });
            });
            // Values typed by name (the remote was away, or the old push boxes): find what the rule should store.
            names.forEach(function (n) {
                var kind = n[0];
                var name = n[1];
                if (kind === 'org' && !PUSH && S.orgsHidden) {
                    S.asked.org[name] = 'unverified';
                    return;
                }
                jobs.push(call(EP.search + kind + '&limit=10&q=' + encodeURIComponent(name)).then(function (res) {
                    if (res.body && res.body.orgs_hidden) {
                        hiddenOrgs(res.body.error);
                        S.asked[kind][name] = 'unverified';
                        return;
                    }
                    if (!res.ok || !Array.isArray(res.body)) { S.asked[kind][name] = 'unknown'; return; }
                    var hit = res.body.filter(function (r) {
                        return String(r.label).toLowerCase() === name.toLowerCase();
                    })[0];
                    if (hit) {
                        remember(kind)(hit);
                        S.asked[kind][name] = {id: String(hit.value), label: hit.label};
                    } else {
                        S.asked[kind][name] = 'missing';
                    }
                }));
            });
            return Promise.all(jobs);
        }

        /* changes */

        function changedKeys(a, b) {
            var keys = {};
            Object.keys(a).concat(Object.keys(b)).forEach(function (k) {
                if (JSON.stringify(a[k]) !== JSON.stringify(b[k])) { keys[k] = true; }
            });
            return keys;
        }

        function commit(next, opts) {
            opts = opts || {};
            // On push the JSON is the rules: a change from the chips would drop the text being fixed.
            if (PUSH && S.urlBad) {
                openJson();
                return;
            }
            var flash = changedKeys(S.url, next.url);
            ['tags', 'orgs'].forEach(function (store) {
                ['OR', 'NOT'].forEach(function (op) {
                    next[store][op].forEach(function (v) {
                        if (S[store][op].indexOf(v) === -1) { flash[store + ':' + v] = true; }
                    });
                });
            });
            var urlChanged = JSON.stringify(S.url) !== JSON.stringify(next.url)
                || JSON.stringify(Object.keys(S.url)) !== JSON.stringify(Object.keys(next.url));
            if (!opts.keepUndo) { S.undo = null; }
            S.tags = next.tags;
            S.orgs = next.orgs;
            if (PUSH) {
                S.urlText = pushText();
                S.urlBad = null;
            } else if (urlChanged || opts.rewrite) {
                S.url = next.url;
                S.urlText = Object.keys(S.url).length ? JSON.stringify(S.url, null, 4) : '';
                S.urlList = false;
                S.urlBad = null;
            }
            S.flash = flash;
            S.refused = null;
            afterChange();
        }

        function afterChange() {
            writeFields();
            relint();
            render();
            resolveLabels().then(function () { relint(); render(); });
            renderPreview();
        }

        /* the conditions in force, as chips */

        function buildUnits() {
            var out = [];
            var byKey = {};
            S.lint.forEach(function (w) {
                if (w.key && w.value === undefined && w.key !== 'tags' && w.key !== 'orgs') {
                    (byKey[w.key] = byKey[w.key] || []).push(w);
                }
            });
            CAT.filters.forEach(function (f) {
                if (f.store === 'tags' || f.store === 'orgs') {
                    var clean = {f: f, chips: [], notes: [], id: f.id};
                    var at = out.length;
                    getVals(S, f).forEach(function (x) {
                        var notes = S.lint.filter(function (w) { return w.key === f.store && w.value === x.value; });
                        var chip = {f: f, value: x.value, exclude: x.exclude, flash: !!S.flash[f.store + ':' + x.value]};
                        if (notes.length) {
                            out.push({f: f, chips: [chip], notes: notes, id: f.id + ':' + x.value, value: x.value});
                        } else {
                            clean.chips.push(chip);
                        }
                    });
                    // One note for the whole rule, not one per organisation.
                    if (f.store === 'orgs' && !PUSH && S.orgsHidden && clean.chips.length) {
                        clean.notes = [{code: 'orgs_hidden', level: 'info', key: null, message: T('orgsHidden')}];
                    }
                    if (clean.chips.length) { out.splice(at, 0, clean); }
                    return;
                }
                if (f.store === 'date') {
                    var keys = keysOf(S.url, f);
                    if (!keys.length) { return; }
                    var from = getOne(S, f, 'datefrom');
                    var until = getOne(S, f, 'dateuntil');
                    var notes = [];
                    keys.forEach(function (k) { notes = notes.concat(byKey[k] || []); });
                    out.push({f: f, keys: keys, notes: notes, id: f.id,
                        chips: [{f: f, whole: true, text: dateText(from, until),
                            flash: keys.some(function (k) { return S.flash[k]; })}]});
                    return;
                }
                keysOf(S.url, f).forEach(function (k) {
                    var v = S.url[k];
                    var chips;
                    if (f.kind === 'time') {
                        chips = [{f: f, key: k, whole: true, text: timeText(v)}];
                    } else if (f.kind === 'bool') {
                        chips = [{f: f, key: k, whole: true, value: String(v)}];
                    } else {
                        var all = isAllOf(f, v);
                        chips = splitVals(f, v).map(function (x) {
                            return {f: f, key: k, value: x.value, exclude: x.exclude, allOf: all};
                        });
                    }
                    chips.forEach(function (c) { c.flash = !!S.flash[k]; });
                    out.push({f: f, key: k, chips: chips, notes: byKey[k] || [], id: k});
                });
            });
            Object.keys(S.url).forEach(function (k) {
                if (filterOfKey(k)) { return; }
                out.push({raw: true, key: k, id: k, notes: byKey[k] || [],
                    chips: [{raw: true, key: k, value: S.url[k], flash: !!S.flash[k]}]});
            });
            out.forEach(function (u) {
                u.level = u.notes.reduce(function (lv, w) {
                    return !lv || LEVEL_RANK[w.level] > LEVEL_RANK[lv] ? w.level : lv;
                }, null);
            });
            return out;
        }

        function rawValueHtml(v) {
            if (typeof v === 'string' && v.indexOf('misp-galaxy:') === 0) { return clusterHtml(v); }
            return '<span class="pib-raw">' + esc(typeof v === 'string' ? v : JSON.stringify(v)) + '</span>';
        }

        function chipHtml(c, ui, ci) {
            var label;
            var op;
            var val;
            var aria;
            if (c.raw) {
                label = '<code class="pib-chip-code">' + esc(c.key) + '</code>';
                op = ':';
                val = rawValueHtml(c.value);
                aria = c.key;
            } else {
                label = esc(c.allOf ? T('allOfLabel', c.f.label) : c.f.label);
                op = c.exclude ? ' ≠' : ':';
                if (c.whole && c.f.kind === 'bool') {
                    val = valueHtml(c.f, c.value);
                } else if (c.whole) {
                    val = '<span class="pib-txt">' + esc(c.text) + '</span>';
                } else {
                    val = valueHtml(c.f, c.value);
                }
                var said = c.whole ? (c.text || valueText(c.f, c.value)) : valueText(c.f, c.value);
                aria = T(c.exclude ? 'chipAriaNot' : 'chipAria', c.f.label, said);
            }
            var editTitle = c.raw ? T('showInJson') : T('editThis', c.f.label);
            var stale = S.urlBad && (PUSH || c.raw || (c.f.store !== 'tags' && c.f.store !== 'orgs'));
            return '<span class="pib-chip' + (c.exclude ? ' is-ex' : '') + (c.raw ? ' is-raw' : '')
                + (stale ? ' is-stale' : '') + (c.flash ? ' is-new' : '') + '" data-u="' + ui + '" data-c="' + ci + '">'
                + '<button type="button" class="pib-chip-main" data-act="edit" title="' + esc(editTitle) + '">'
                + '<span class="pib-chip-k">' + label + '</span><span class="pib-chip-op">' + esc(op) + '</span>'
                + '<span class="pib-chip-v">' + val + '</span></button>'
                + '<button type="button" class="pib-chip-x" data-act="remove" title="' + esc(T('remove')) + '"'
                + ' aria-label="' + esc(T('removeThis', aria)) + '">'
                + '<i class="fas fa-xmark" aria-hidden="true"></i></button></span>';
        }

        function fixOf(u) {
            var codes = u.notes.map(function (w) { return w.code; });
            var first = function (code) { return u.notes.filter(function (w) { return w.code === code; })[0]; };
            if (codes.indexOf('merged_rule') !== -1) {
                var rule = T(canonical(u.key) === 'org' ? 'ruleOrg' : 'ruleTag');
                return {act: 'move', label: T('fixMove', rule), icon: 'fa-arrow-right-to-bracket'};
            }
            var alias = first('alias');
            if (alias) { return {act: 'rename', to: alias.suggest, label: T('fixRename', alias.suggest), icon: 'fa-i-cursor'}; }
            var unknown = first('unknown_key');
            if (unknown && unknown.suggest) {
                return {act: 'rename', to: unknown.suggest, label: T('fixRename', unknown.suggest), icon: 'fa-i-cursor'};
            }
            var byName = first('by_name');
            if (byName) { return {act: 'byid', to: byName.id, label: T('fixUuid'), icon: 'fa-fingerprint'}; }
            if (codes.some(function (c) { return c === 'bad_value' || c === 'bad_time' || c === 'bad_date'; })) {
                return {act: 'edit', label: T('fixEdit'), icon: 'fa-pen'};
            }
            if (codes.some(function (c) { return DROP_CODES.indexOf(c) !== -1; })) {
                return {act: 'drop', label: T('remove'), icon: 'fa-xmark'};
            }
            return null;
        }

        function unitHtml(u, ui) {
            var chips = u.chips.map(function (c, ci) { return chipHtml(c, ui, ci); }).join('');
            var notes = u.notes.map(function (w) {
                return '<p class="pib-note is-' + w.level + '"><i class="fas ' + NOTE_ICON[w.level] + '" aria-hidden="true"></i>'
                    + '<span>' + esc(w.message)
                    + (w.hint && w.code !== 'alias' ? ' <span class="pib-note-hint">' + esc(w.hint) + '</span>' : '')
                    + '</span></p>';
            }).join('');
            var fix = fixOf(u);
            return '<div class="pib-unit is-' + u.level + '" data-u="' + ui + '">'
                + '<div class="pib-unit-chips">' + chips + '</div>'
                + '<div class="pib-unit-notes">' + notes + '</div>'
                + (fix ? '<div class="pib-unit-fix"><button type="button" class="pib-fix" data-act="fix" data-u="' + ui + '">'
                    + '<i class="fas ' + fix.icon + '" aria-hidden="true"></i>' + esc(fix.label) + '</button></div>' : '')
                + '</div>';
        }

        function renderChips() {
            var box = $('.pib-conds');
            if (S.loading) { box.innerHTML = ''; return; }
            var focused = document.activeElement && box.contains(document.activeElement) ? focusKey(document.activeElement) : null;
            UNITS = buildUnits();
            var clean = '';
            var noted = '';
            UNITS.forEach(function (u, ui) {
                if (u.notes.length) {
                    noted += unitHtml(u, ui);
                } else {
                    clean += u.chips.map(function (c, ci) { return chipHtml(c, ui, ci); }).join('');
                }
            });
            var html = '';
            if (S.urlBad) {
                html += '<div class="pib-stale" role="alert"><i class="fas fa-circle-exclamation" aria-hidden="true"></i>'
                    + '<span>' + esc(T('staleJson')) + '</span>'
                    + '<button type="button" class="pib-link" data-act="json-open">' + esc(T('showJson')) + '</button></div>';
            } else if (S.urlList) {
                html += '<div class="pib-stale is-warning" role="status"><i class="fas fa-triangle-exclamation" aria-hidden="true"></i>'
                    + '<span>' + esc(T('lintList')) + '</span>'
                    + '<button type="button" class="pib-link" data-act="json-open">' + esc(T('showJson')) + '</button></div>';
            }
            var clear = '<button type="button" class="pib-clear" data-act="clear">' + esc(T('clearAll')) + '</button>';
            if (!UNITS.length) {
                var none = S.lint.filter(function (w) { return w.code === 'no_rules'; })[0];
                html += '<div class="pib-empty"><i class="fas fa-circle-info" aria-hidden="true"></i><span>'
                    + esc(none ? none.message : '') + '</span>'
                    + (S.undo ? '<button type="button" class="pib-link" data-act="undo"><i class="fas fa-rotate-left"'
                        + ' aria-hidden="true"></i>' + esc(T('undoClear')) + '</button>'
                        : '<span class="pib-empty-hint">' + esc(T('emptyHint')) + '</span>')
                    + '</div>';
            } else {
                if (clean) {
                    html += '<div class="pib-flow' + (S.urlBad ? ' is-stale' : '') + '">' + clean + clear + '</div>';
                }
                if (noted) {
                    html += '<div class="pib-units' + (S.urlBad ? ' is-stale' : '') + '">' + noted
                        + (clean ? '' : clear) + '</div>';
                }
            }
            box.innerHTML = html;
            S.flash = {};
            if (focused) { refocus(box, focused); }
        }

        // Re-rendering replaces the chips: keep focus on the same control.
        function focusKey(el) {
            var chip = el.closest('.pib-chip');
            if (chip) {
                var u = UNITS[+chip.getAttribute('data-u')];
                return {unit: u ? u.id : null, chip: +chip.getAttribute('data-c'), act: el.getAttribute('data-act')};
            }
            return {act: el.getAttribute('data-act')};
        }
        function refocus(box, key) {
            var target = null;
            if (key.unit !== undefined) {
                UNITS.some(function (u, ui) {
                    if (u.id !== key.unit) { return false; }
                    target = box.querySelector('.pib-chip[data-u="' + ui + '"][data-c="' + key.chip + '"] [data-act="' + key.act + '"]');
                    return true;
                });
            } else if (key.act) {
                target = box.querySelector('[data-act="' + key.act + '"]');
            }
            if (target) { target.focus({preventScroll: true}); }
        }

        /* the bar */

        function barLabel(b) {
            if (b.fid) { return BYID[b.fid] ? BYID[b.fid].label : b.fid; }
            return T(b.name === 'time' ? 'time' : 'moreFilters');
        }

        function pickerButton(b) {
            var label = barLabel(b);
            return '<div class="pib-picker" data-picker="' + b.name + '">'
                + '<button type="button" class="pib-btn" aria-haspopup="dialog" aria-expanded="false">'
                + '<i class="' + b.icon + ' pib-btn-ico" aria-hidden="true"></i>'
                + '<span class="pib-btn-label">' + esc(label) + '</span>'
                + '<span class="pib-badge" hidden></span>'
                + '<span class="pib-btn-flag" hidden></span>'
                + '<i class="fas fa-chevron-down pib-caret" aria-hidden="true"></i></button>'
                + '<div class="pib-pop" role="dialog" tabindex="-1" aria-label="' + esc(label) + '" hidden></div></div>';
        }

        function moreFilters() {
            return CAT.filters.filter(function (f) {
                return ['orgs', 'tags', 'galaxy'].indexOf(f.id) === -1 && TIME_IDS.indexOf(f.id) === -1;
            });
        }

        function badgeOf(name, d) {
            if (PICKER_FILTER[name]) { return getVals(d, BYID[PICKER_FILTER[name]]).length; }
            if (name === 'time') { return TIME_IDS.filter(function (id) { return isSet(d, BYID[id]); }).length; }
            return moreFilters().filter(function (f) { return isSet(d, f); }).length;
        }

        function renderBar() {
            BAR.forEach(function (b) {
                var picker = $('.pib-picker[data-picker="' + b.name + '"]');
                if (!picker) { return; }
                var btn = picker.querySelector('.pib-btn');
                var d = OPEN && OPEN.name === b.name ? OPEN.draft : S;
                var n = S.loading ? 0 : badgeOf(b.name, d);
                var badge = btn.querySelector('.pib-badge');
                badge.hidden = !n;
                badge.textContent = n;
                btn.classList.toggle('is-set', n > 0);
                var flag = btn.querySelector('.pib-btn-flag');
                var off = null;
                if (S.loading) { off = T('readingRemote'); }
                if (b.fid === 'galaxy' && galaxyOff()) { off = T('galaxyOff', REMOTE.version); }
                var waits = S.urlBad && (PUSH || b.name === 'galaxy' || b.name === 'time' || b.name === 'more');
                btn.disabled = !!off || !!waits;
                btn.title = off || (waits ? T('fixJsonFirst') : '');
                flag.hidden = !(b.fid === 'galaxy' && galaxyOff());
                flag.textContent = T('since30');
            });
            var jb = $('.pib-json-btn');
            var n = jb.querySelector('.pib-json-n');
            var waiting = S.loading && !S.refused;
            jb.disabled = waiting;
            jb.setAttribute('aria-expanded', String(S.jsonOpen));
            jb.classList.toggle('is-bad', !!S.urlBad);
            n.textContent = waiting ? '' : (S.urlBad ? '!' : (Object.keys(S.url).length || ''));
            n.hidden = waiting || (!S.urlBad && !Object.keys(S.url).length);
            $('.pib-json').hidden = !S.jsonOpen;
        }

        /* the JSON */

        function highlight(text) {
            var re = /(&quot;(?:[^&\\]|\\.|&(?!quot;))*?&quot;)(\s*:)?|(-?\b\d+(?:\.\d+)?\b)|\b(true|false|null)\b/g;
            return esc(text).replace(re, function (m, str, colon, num, lit) {
                if (str) { return '<span class="' + (colon ? 'pib-j-key' : 'pib-j-str') + '">' + str + '</span>' + (colon || ''); }
                if (num) { return '<span class="pib-j-num">' + num + '</span>'; }
                return '<span class="pib-j-lit">' + lit + '</span>';
            });
        }

        // JSON with short lists of plain values kept on one line.
        function pretty(v, ind) {
            ind = ind || '';
            var next = ind + '    ';
            if (Array.isArray(v)) {
                if (!v.length) { return '[]'; }
                var flat = '[' + v.map(function (x) { return JSON.stringify(x); }).join(', ') + ']';
                var plain = v.every(function (x) { return x === null || typeof x !== 'object'; });
                if (plain && flat.length + ind.length <= 60) { return flat; }
                return '[\n' + v.map(function (x) { return next + pretty(x, next); }).join(',\n') + '\n' + ind + ']';
            }
            if (v && typeof v === 'object') {
                var keys = Object.keys(v);
                if (!keys.length) { return '{}'; }
                // {"OR": [...], "NOT": [...]} on one line while it is short.
                var short = keys.every(function (k) {
                    var x = v[k];
                    return x === null || typeof x !== 'object' || (Array.isArray(x) && x.every(function (y) {
                        return y === null || typeof y !== 'object';
                    }));
                });
                var line = '{' + keys.map(function (k) {
                    var x = v[k];
                    return JSON.stringify(k) + ': ' + (Array.isArray(x)
                        ? '[' + x.map(function (y) { return JSON.stringify(y); }).join(', ') + ']' : JSON.stringify(x));
                }).join(', ') + '}';
                if (ind && short && line.length + ind.length <= 72) { return line; }
                return '{\n' + keys.map(function (k) {
                    return next + JSON.stringify(k) + ': ' + pretty(v[k], next);
                }).join(',\n') + '\n' + ind + '}';
            }
            return JSON.stringify(v);
        }

        function rulesKey() { return JSON.stringify(rulesOf(S)) + internal(); }

        // The preview's own request when it answered for these very rules, else the mirror here.
        function received() {
            var pvReq = S.lastReq && S.lastReq.key === rulesKey() ? S.lastReq.req : null;
            return {req: pvReq || request(rulesOf(S), internal()), fromServer: !!pvReq};
        }

        function receivedHtml() {
            if (S.urlBad) {
                return {lines: 1, html: '<span class="pib-j-line"><span class="pib-j-none">'
                    + esc(T('nothingYet')) + '</span></span>'};
            }
            var text = pretty(received().req);
            var lines = text.split('\n');
            // A top-level key's mark carries over the lines of its array.
            var block = null;
            var html = lines.map(function (line) {
                var forced = /^ {4}"(minimal|published|include_event_tags_fingerprint)":/.test(line);
                var key = /^ {4}"(tag|org|type_attribute|type_object)":/.exec(line);
                var mark = null;
                if (key && (key[1] === 'tag' || key[1] === 'org')) {
                    var store = S[key[1] + 's'];
                    mark = store.OR.length || store.NOT.length ? 'rule' : null;
                } else if (key) {
                    mark = 'type';
                }
                var cls = mark || block;
                if (mark && /\[$/.test(line)) { block = mark; } else if (block && /^ {4}\],?$/.test(line)) { block = null; }
                var badge = '';
                if (forced) { badge = '<span class="pib-j-tag">' + esc(T('setByPull')) + '</span>'; }
                if (mark === 'rule') {
                    badge = '<span class="pib-j-tag is-rule">'
                        + esc(T('ruleName', T(key[1] === 'tag' ? 'ruleTag' : 'ruleOrg'))) + '</span>';
                }
                if (mark === 'type') { badge = '<span class="pib-j-tag">' + esc(T('typeIgnored')) + '</span>'; }
                return '<span class="pib-j-line' + (forced ? ' is-forced' : '') + (cls ? ' is-' + cls : '') + '">'
                    + highlight(line) + badge + '</span>';
            }).join('');
            return {lines: lines.length, html: html};
        }

        function gutter(n, bad) {
            var out = '';
            for (var i = 1; i <= n; i++) { out += '<span' + (bad === i ? ' class="is-bad"' : '') + '>' + i + '</span>'; }
            return out;
        }

        function jsonStatus() {
            if (S.urlBad) {
                var at = jsonError(S.urlText);
                return '<div class="pib-jb-status is-bad" role="alert"><i class="fas fa-circle-xmark" aria-hidden="true"></i><span>'
                    + (at && S.urlBad.code === 'invalid_json' ? '<b>' + esc(T('lineCol', at.line, at.col)) + '</b> ' : '')
                    + esc(S.urlBad.message) + '</span></div>';
            }
            if (S.urlList) {
                return '<div class="pib-jb-status is-warn"><i class="fas fa-triangle-exclamation" aria-hidden="true"></i><span>'
                    + esc(T('lintList')) + '</span></div>';
            }
            var n = PUSH ? S.tags.OR.length + S.tags.NOT.length + S.orgs.OR.length + S.orgs.NOT.length
                : Object.keys(S.url).length;
            return '<div class="pib-jb-status is-ok"><i class="fas fa-circle-check" aria-hidden="true"></i><span>'
                + esc(n ? T(n === 1 ? 'validKey' : 'validKeys', n) : T('jsonEmpty')) + '</span></div>';
        }

        function renderJson() {
            var box = $('.pib-json');
            if (!S.jsonOpen || (S.loading && !S.refused)) { return; }
            if (!box.querySelector('.pib-ta')) {
                var example = PUSH ? '{"tags": {"OR": ["1"], "NOT": []}, "orgs": {"OR": [], "NOT": []}}' : '{"timestamp": "30d"}';
                box.innerHTML = '<div class="pib-refused" role="alert" hidden></div>'
                    + '<div class="pib-json-grid' + (PUSH ? ' is-single' : '') + '">'
                    + '<section class="pib-jb"><header class="pib-jb-h"><span class="pib-jb-t">'
                    + TH('savedUrlParams', '<code>url_params</code>') + '</span>'
                    + '<span class="pib-jb-s">' + esc(T('savedUrlParamsHelp')) + '</span></header>'
                    + '<div class="pib-code is-edit"><div class="pib-gutter" aria-hidden="true"></div>'
                    + '<div class="pib-code-area"><div class="pib-errline" hidden></div>'
                    + '<textarea class="pib-ta" spellcheck="false" wrap="off" autocomplete="off" autocapitalize="off"'
                    + ' aria-label="' + esc(T('jsonAria')) + '" placeholder="' + esc(example) + '">'
                    + '</textarea></div></div>'
                    + '<div class="pib-jb-foot"></div></section>'
                    + (PUSH ? '' : '<section class="pib-jb"><header class="pib-jb-h"><span class="pib-jb-t">'
                        + esc(T('receives')) + '</span><span class="pib-jb-s pib-jb-host"></span></header>'
                        + '<div class="pib-code is-read"><div class="pib-gutter" aria-hidden="true"></div>'
                        + '<pre class="pib-pre" tabindex="0" aria-label="' + esc(T('receives')) + '"></pre></div>'
                        + '<div class="pib-jb-foot2"></div></section>')
                    + '</div>';
                var ta = box.querySelector('.pib-ta');
                ta.value = S.urlText;
                ta.addEventListener('input', onJsonInput);
            }
            var ta2 = box.querySelector('.pib-ta');
            if (document.activeElement !== ta2 && ta2.value !== S.urlText) { ta2.value = S.urlText; }
            sizeEditor();
            box.querySelector('.pib-jb-foot').innerHTML = jsonStatus();
            if (!PUSH) {
                var rec = receivedHtml();
                box.querySelector('.pib-jb-host').textContent = T('receivesHelp', server().host);
                box.querySelector('.is-read .pib-gutter').innerHTML = gutter(rec.lines);
                box.querySelector('.pib-pre').innerHTML = rec.html;
                var from = !S.urlBad && received().fromServer;
                box.querySelector('.pib-jb-foot2').innerHTML = '<div class="pib-jb-status">'
                    + '<i class="fas ' + (from ? 'fa-circle-check' : 'fa-circle-info') + '" aria-hidden="true"></i><span>'
                    + TH('mergedNote', '<code>published</code>', '<code>minimal</code>')
                    + (from ? ' ' + esc(T('fromPreview')) : '') + '</span></div>';
            }
            var refused = box.querySelector('.pib-refused');
            refused.hidden = !S.refused;
            var where = S.refused ? jsonError(S.urlText) : null;
            refused.innerHTML = S.refused ? '<i class="fas fa-ban" aria-hidden="true"></i><div><b>'
                + esc(T('notSaved')) + '</b> '
                + esc(where ? T('refusedLine', where.line, cfg.saveLabel || '') : T('refused', cfg.saveLabel || ''))
                + '</div>' : '';
        }

        function sizeEditor() {
            var box = $('.pib-json');
            var ta = box && box.querySelector('.pib-ta');
            if (!ta) { return; }
            var n = Math.max(ta.value.split('\n').length, 3);
            ta.style.height = (n * LINE_H + 16 + 14) + 'px';
            var bad = S.urlBad ? jsonError(ta.value) : null;
            box.querySelector('.is-edit .pib-gutter').innerHTML = gutter(n, bad && bad.line);
            var band = box.querySelector('.pib-errline');
            band.hidden = !bad;
            if (bad) { band.style.top = (8 + (bad.line - 1) * LINE_H) + 'px'; }
            box.querySelector('.is-edit').classList.toggle('is-bad', !!S.urlBad);
        }

        function onJsonInput(e) {
            sizeEditor();
            var text = e.target.value;
            clearTimeout(jsonTimer);
            jsonTimer = setTimeout(function () {
                jsonTimer = null;
                applyJson(text);
            }, 280);
        }

        function applyJson(text) {
            var before = S.url;
            var was = {tags: clone(S.tags), orgs: clone(S.orgs)};
            S.urlText = text.trim() ? text : '';
            parseUrlText();
            if (!S.urlBad) {
                S.flash = changedKeys(before, S.url);
                ['tags', 'orgs'].forEach(function (store) {
                    ['OR', 'NOT'].forEach(function (op) {
                        S[store][op].forEach(function (v) {
                            if (was[store][op].indexOf(v) === -1) { S.flash[store + ':' + v] = true; }
                        });
                    });
                });
                S.refused = null;
            }
            afterChange();
        }

        function flushJson() {
            if (!jsonTimer) { return; }
            clearTimeout(jsonTimer);
            jsonTimer = null;
            var ta = $('.pib-ta');
            if (ta) { applyJson(ta.value); }
        }

        function openJson(selectKey) {
            if (OPEN) { closePicker(true); }
            S.jsonOpen = true;
            render();
            var ta = $('.pib-ta');
            if (selectKey && ta) {
                var at = ta.value.indexOf('"' + selectKey + '"');
                if (at !== -1) {
                    var end = ta.value.indexOf('\n', at);
                    ta.focus();
                    ta.setSelectionRange(at, end === -1 ? ta.value.length : end);
                }
            } else if (ta) {
                ta.focus({preventScroll: true});
            }
        }

        /* the preview */

        // Conditions that make the remote scan every attribute (PullRules::HEAVY).
        function heavyRules() {
            if (PUSH) { return false; }
            return Object.keys(S.url).some(function (k) {
                var v = S.url[k];
                var key = k.toLowerCase().replace(/^search/, '');
                return ['attribute', 'value', 'all'].indexOf(key) !== -1
                    && v !== '' && v !== null && !(Array.isArray(v) && !v.length);
            });
        }

        // Only when asked: each preview costs the remote (or this instance) a count and a page.
        function runPreview() {
            if (!PUSH && !SID) { return; }
            if (!REMOTE.reachable || S.urlBad || S.loading) { renderPreview(); return; }
            var seq = ++pvSeq;
            var rules = rulesOf(S);
            var key = rulesKey();
            var heavy = heavyRules();
            S.pv = {status: 'loading', data: S.pv.data, key: S.pv.key, heavy: heavy};
            renderPreview();
            call(EP.preview, {
                method: 'POST',
                headers: {'Content-Type': 'application/json', 'X-CSRF-Token': csrf()},
                body: JSON.stringify(PUSH ? {push_rules: rules} : {pull_rules: rules, run_heavy: heavy})
            }).then(function (res) {
                if (seq !== pvSeq) { return; }
                if (res.ok && res.body && res.body.request) { S.lastReq = {key: key, req: res.body.request}; }
                if (!res.ok || !res.body) {
                    S.pv = {status: 'error', down: res.status === 502 || res.status === 0, error: errorOf(res)};
                } else if (res.body.count === null || res.body.count === undefined) {
                    S.pv = {status: 'error', error: T('noCountBack')};
                } else {
                    S.pv = {status: 'done', data: res.body, key: key, heavy: heavy};
                }
                renderPreview();
                renderJson();
            });
        }

        function remoteEventUrl(uuid) {
            if (PUSH) { return BASE + '/events/view/' + encodeURIComponent(uuid); }
            var url = server().url;
            return url ? url.replace(/\/+$/, '') + '/events/view/' + encodeURIComponent(uuid) : '#';
        }

        function rowsHtml(sample) {
            return sample.slice(0, 5).map(function (e) {
                var org = e.Orgc && e.Orgc.name ? orgHtml(e.Orgc.name) : '<span class="pib-muted">—</span>';
                return '<tr><td class="pib-pv-info"><a href="' + esc(remoteEventUrl(e.uuid)) + '" target="_blank"'
                    + ' rel="noopener noreferrer" title="' + esc(e.info) + '">'
                    + '<span>' + esc(e.info) + '</span><i class="fas fa-arrow-up-right-from-square" aria-hidden="true"></i></a></td>'
                    + '<td class="pib-pv-org">' + org + '</td>'
                    + '<td class="pib-pv-date">' + esc(e.date || '') + '</td></tr>';
            }).join('');
        }

        function tableHead() {
            return '<thead><tr><th>' + esc(T('colEvent')) + '</th><th>' + esc(T('colOrg')) + '</th><th>'
                + esc(T('colDate')) + '</th></tr></thead>';
        }

        function renderPreview() {
            var box = $('.pib-pv');
            if (!box) { return; }
            var pv = S.pv;
            var info = server();
            var loading = pv.status === 'loading';
            var heavy = heavyRules();
            var data = pv.status === 'done' || loading ? pv.data : null;
            var stale = !!data && pv.key !== rulesKey();
            var crumb = '<div class="pib-pv-top"><span class="pib-crumb">' + esc(PUSH ? T('thisInstance') : info.name)
                + '<i class="fas fa-chevron-right" aria-hidden="true"></i>' + esc(T('crumbEvents')) + '</span>';
            if (loading) {
                crumb += '<span class="pib-pv-busy"><span class="pib-spin" aria-hidden="true"></span>'
                    + esc(T(pv.heavy ? 'scanning' : 'asking')) + '</span>';
            } else if (pv.status === 'done' && !stale) {
                crumb += '<button type="button" class="pib-link" data-act="preview"><i class="fas fa-rotate-right"'
                    + ' aria-hidden="true"></i>' + esc(T('pvRefresh')) + '</button>';
            }
            crumb += '</div>';
            var heavyNote = heavy ? '<p class="pib-pv-heavy"><i class="fas fa-hourglass-half" aria-hidden="true"></i>'
                + esc(T('pvHeavyNote')) + '</p>' : '';
            var askButton = function (label) {
                return '<button type="button" class="pib-run" data-act="preview"' + (loading || S.loading ? ' disabled' : '') + '>'
                    + '<i class="fas fa-play" aria-hidden="true"></i>' + esc(label) + '</button>';
            };
            var count = '';
            var body = '';
            var blocked = (!PUSH && !SID) ? 'unsaved' : (!S.loading && !REMOTE.reachable ? 'down' : (S.urlBad ? 'bad' : null));
            if (blocked === 'unsaved') {
                body = '<div class="pib-pv-none"><i class="fas fa-floppy-disk" aria-hidden="true"></i><span>'
                    + esc(T('pvUnsaved')) + '</span></div>';
            } else if (blocked === 'down') {
                body = '<div class="pib-pv-none is-down"><i class="fas fa-link-slash" aria-hidden="true"></i><div><span>'
                    + esc(T('pvDown')) + '</span><button type="button" class="pib-link pib-retry" data-act="retry">'
                    + '<i class="fas fa-rotate-right" aria-hidden="true"></i>' + esc(T('tryAgain')) + '</button></div></div>';
            } else if (blocked === 'bad') {
                body = '<div class="pib-pv-none is-bad"><i class="fas fa-code" aria-hidden="true"></i><span>'
                    + esc(T('pvBad')) + '</span></div>';
            } else if (data) {
                var total = data.total;
                count = '<div class="pib-pv-count' + (stale ? ' is-stale' : '') + '"><b>' + esc(fmt(data.count)) + '</b> '
                    + esc(total === null || total === undefined ? T('matchingEvents')
                        : T(total === 1 ? 'countOfOne' : 'countOf', fmt(total)))
                    + (data.count === total && total ? '<span class="pib-pv-all">' + esc(T('everyOne')) + '</span>' : '')
                    + '</div>';
                var sample = data.sample || [];
                if (!sample.length) {
                    body = '<div class="pib-pv-none' + (stale ? ' is-stale' : '') + '"><i class="far fa-folder-open" aria-hidden="true"></i><span>'
                        + esc(T(data.count ? 'pvNoSample' : 'pvNone')) + '</span></div>';
                } else {
                    var shown = Math.min(5, sample.length);
                    body = '<table class="pib-pv-table' + (stale || loading ? ' is-busy' : '') + '">' + tableHead()
                        + '<tbody>' + rowsHtml(sample) + '</tbody></table>'
                        + '<div class="pib-pv-foot">' + esc(T(data.count > shown ? 'pvFootMore' : 'pvFoot', shown)) + '</div>';
                }
                if (stale && !loading) {
                    count = '<div class="pib-pv-stale"><i class="fas fa-clock-rotate-left" aria-hidden="true"></i>'
                        + '<span>' + esc(T('pvStale')) + '</span>' + askButton(T('pvRefresh')) + '</div>'
                        + heavyNote + count;
                }
            } else if (pv.status === 'error') {
                body = '<div class="pib-pv-none ' + (pv.down ? 'is-down' : 'is-bad') + '"><i class="fas '
                    + (pv.down ? 'fa-link-slash' : 'fa-triangle-exclamation') + '" aria-hidden="true"></i><div><span>'
                    + esc(T(pv.down ? 'pvDown' : 'pvFailed')) + '</span>'
                    + (pv.error ? '<code class="pib-pv-err">' + esc(pv.error) + '</code>' : '')
                    + '<button type="button" class="pib-link pib-retry" data-act="preview"><i class="fas fa-rotate-right"'
                    + ' aria-hidden="true"></i>' + esc(T('tryAgain')) + '</button></div></div>';
            } else {
                body = '<div class="pib-pv-ask"><i class="fas fa-magnifying-glass-chart" aria-hidden="true"></i><div>'
                    + '<p>' + esc(T('pvAskText')) + '</p>' + askButton(T('pvAskButton')) + heavyNote + '</div></div>';
            }
            box.setAttribute('aria-busy', String(loading));
            box.innerHTML = crumb + count + body;
        }

        /* pickers */

        function pickerEl(name) { return $('.pib-picker[data-picker="' + name + '"]'); }

        function openPicker(name, opts) {
            opts = opts || {};
            if (OPEN && OPEN.name === name && !opts.f) { return; }
            closePicker(true);
            var picker = pickerEl(name);
            var btn = picker.querySelector('.pib-btn');
            if (btn.disabled) { return; }
            var draft = draftOf(S);
            OPEN = {
                name: name, picker: picker, btn: btn, pop: picker.querySelector('.pib-pop'),
                draft: draft, initial: JSON.stringify(draft), view: null, f: null, list: null, time: null,
                focusField: opts.field || null
            };
            scrolledBy = 0;
            btn.setAttribute('aria-expanded', 'true');
            OPEN.pop.hidden = false;
            if (PICKER_FILTER[name]) {
                showList(BYID[PICKER_FILTER[name]], false);
            } else if (name === 'time') {
                showTime();
            } else {
                showMore(opts.f || null);
            }
        }

        function closePicker(apply) {
            if (!OPEN) { return; }
            var o = OPEN;
            OPEN = null;
            if (o.list && o.list.timer) { clearTimeout(o.list.timer); }
            o.pop.hidden = true;
            o.pop.innerHTML = '';
            o.pop.style.left = '';
            o.pop.className = 'pib-pop';
            o.btn.setAttribute('aria-expanded', 'false');
            // The modal scrolled to make room: give it back.
            if (scrolledBy && modal) { modal.scrollTop = Math.max(0, modal.scrollTop - scrolledBy); }
            scrolledBy = 0;
            if (apply && JSON.stringify(o.draft) !== o.initial) {
                commit(o.draft);
            } else {
                renderBar();
            }
        }

        // Under the button, slid left when it would run past the pane.
        function placePop() {
            if (!OPEN) { return; }
            var pop = OPEN.pop;
            pop.style.left = '0px';
            var bounds = root.getBoundingClientRect();
            var r = pop.getBoundingClientRect();
            var over = r.right - (bounds.right - 2);
            if (over > 0) { pop.style.left = (-Math.min(over, r.left - bounds.left)) + 'px'; }
            fitPop();
        }
        function popRoom() {
            var r = OPEN.pop.getBoundingClientRect();
            return Math.min(window.innerHeight - 12 - r.bottom, r.top - 12);
        }
        // Room first by scrolling the modal (the bar stays in view), else above the button when that is roomier.
        function fitPop() {
            if (!OPEN) { return; }
            var pop = OPEN.pop;
            var vh = window.innerHeight;
            pop.classList.remove('is-up');
            var r = pop.getBoundingClientRect();
            var over = r.bottom - (vh - 12);
            if (over > 0 && modal) {
                var btnTop = OPEN.btn.getBoundingClientRect().top;
                var canScroll = modal.scrollHeight - modal.clientHeight - modal.scrollTop;
                var by = Math.min(over, canScroll, Math.max(0, btnTop - 70));
                if (by > 0) {
                    var before = modal.scrollTop;
                    modal.scrollTop += by;
                    scrolledBy += modal.scrollTop - before;
                    over = pop.getBoundingClientRect().bottom - (vh - 12);
                }
            }
            if (over > 0) {
                var b = OPEN.btn.getBoundingClientRect();
                if (b.top - 18 > vh - 18 - b.bottom) { pop.classList.add('is-up'); }
            }
        }

        /* list pickers: organisations, tags, galaxy clusters, sharing groups */

        function newList() {
            return {term: '', status: 'idle', results: [], error: null, code: 0, active: null, seq: 0, timer: null, shown: null};
        }

        function showList(f, inMore) {
            OPEN.view = 'list';
            OPEN.f = f;
            OPEN.list = newList();
            if (!inMore) {
                OPEN.pop.className = 'pib-pop pib-pop-list';
                OPEN.pop.innerHTML = listHtml(f, true);
                placePop();
                renderListBody();
                var input = OPEN.pop.querySelector('.pib-search input');
                if (input) { input.focus(); }
            }
        }

        function canSearch() { return canAsk(); }
        function searchable(f) { return canSearch() && !(f.source === 'org' && !PUSH && S.orgsHidden); }

        function listHtml(f, withHelp) {
            var where = searchable(f) ? T('search_' + f.source, server().host)
                : T(canSearch() ? 'typeOrgHidden' : (SID ? 'typeOffline' : 'typeUnsaved'));
            return '<div class="pib-search"><i class="fas fa-magnifying-glass" aria-hidden="true"></i>'
                + '<input type="search" class="pib-input" autocomplete="off" spellcheck="false" placeholder="' + esc(where) + '"'
                + ' aria-label="' + esc(where) + '" role="combobox" aria-expanded="true" aria-autocomplete="list">'
                + '<span class="pib-search-spin" hidden><span class="pib-spin" aria-hidden="true"></span></span></div>'
                + '<div class="pib-list-sel"></div><div class="pib-list-res"></div>'
                + '<div class="pib-foot"><span class="pib-foot-help">' + (withHelp ? esc(f.help || '') : '') + '</span>'
                + '<span class="pib-keys"><kbd>⏎</kbd> ' + esc(T('kInclude'))
                + (f.exclude ? ' <kbd>⇧⏎</kbd> ' + esc(T('kExclude')) : '') + '</span></div>';
        }

        function stateOf(vals, value) {
            var hit = vals.filter(function (x) { return x.value === value; })[0];
            return hit ? (hit.exclude ? 'exclude' : 'include') : 'none';
        }

        function optRow(f, value, html, state, extra) {
            extra = extra || {};
            var active = OPEN.list && OPEN.list.active === value;
            var text = extra.text || value;
            var ex = f.exclude ? '<button type="button" class="pib-opt-ex" data-ex aria-pressed="' + (state === 'exclude') + '"'
                + ' tabindex="-1" title="' + esc(T(state === 'exclude' ? 'includeInstead' : 'excludeTitle')) + '"'
                + ' aria-label="' + esc(T(state === 'exclude' ? 'includeThis' : 'excludeThis', text)) + '">'
                + '<i class="fas fa-ban" aria-hidden="true"></i></button>' : '';
            return '<li class="pib-opt' + (active ? ' is-active' : '') + (extra.typed ? ' is-typed' : '') + '" role="option" tabindex="-1"'
                + ' data-state="' + state + '" aria-selected="' + (state !== 'none') + '" data-value="' + esc(value) + '"'
                + (extra.typed ? ' data-typed' : '') + '>'
                + '<span class="pib-opt-check" aria-hidden="true"><i class="fas ' + (state === 'exclude' ? 'fa-ban' : 'fa-check')
                + '"></i></span>' + (state === 'exclude' ? '<span class="pib-opt-ne" aria-hidden="true">≠</span>' : '')
                + '<span class="pib-opt-val">' + html + '</span>' + ex + '</li>';
        }

        function rowValueHtml(f, row) {
            var style = row.style || {};
            if (f.source === 'org') { return orgHtml(row.label); }
            if (f.source === 'tag') {
                var name = row.label || row.value;
                if (style.is_galaxy || isClusterTag(name)) { return clusterChip(parseCluster(name)); }
                return tagChip(name, style.colour);
            }
            if (f.source === 'galaxy') {
                return clusterChip({label: row.label, galaxy: style.galaxy || '', icon: style.icon});
            }
            return sgHtml(row.label);
        }

        function typedAllowed(f, term) {
            if (!term) { return false; }
            // A push matches ids (and organisation UUIDs): a typed name would match nothing.
            if (PUSH) { return /^\d+$/.test(term) || (f.source === 'org' && UUID_RE.test(term)); }
            if (f.source === 'galaxy') { return term.indexOf('misp-galaxy:') === 0; }
            if (f.source === 'sharinggroup') { return /^\d+$/.test(term); }
            return true;
        }

        function idleText(f, typed) {
            if (searchable(f)) { return T('statusIdle', MIN_TERM); }
            if (canSearch()) { return orgsHiddenText(); }
            var hint = f.source === 'galaxy' ? T('typeGalaxyHint') : (f.source === 'sharinggroup' ? T('typeSgHint') : '');
            var lead = SID ? T(typed ? 'statusOfflineShort' : 'statusOffline') : T(typed ? 'statusUnsavedShort' : 'statusUnsaved');
            return hint && !typed ? lead + ' ' + hint : lead;
        }

        function drawList() {
            var L = OPEN.list;
            var f = OPEN.f;
            var pop = OPEN.pop;
            var vals = getVals(OPEN.draft, f);
            var sel = pop.querySelector('.pib-list-sel');
            var res = pop.querySelector('.pib-list-res');
            var allOf = allOfIn(OPEN.draft, f);
            sel.innerHTML = vals.length ? '<div class="pib-sec-h">' + esc(T('inRule')) + '<span class="pib-sec-n">' + vals.length + '</span>'
                + (vals.length > 1 ? '<span class="pib-sec-x">' + esc(T(allOf ? 'allOfThese' : 'anyOfThese')) + '</span>' : '') + '</div>'
                + '<ul class="pib-opts" role="listbox" aria-multiselectable="true" aria-label="' + esc(T('inRule')) + '">'
                + vals.map(function (x) {
                    return optRow(f, x.value, valueHtml(f, x.value), x.exclude ? 'exclude' : 'include', {text: valueText(f, x.value)});
                }).join('') + '</ul>' : '';
            var term = L.term.trim();
            var shown = L.results.filter(function (r) { return stateOf(vals, String(r.value)) === 'none'; });
            var lower = term.toLowerCase();
            var exact = L.results.concat(vals.map(function (x) { return {value: x.value, label: valueText(f, x.value)}; }))
                .some(function (r) { return String(r.value).toLowerCase() === lower || String(r.label).toLowerCase() === lower; });
            var typed = typedAllowed(f, term) && !exact
                && (L.status === 'error' || (L.status === 'done' && !shown.length) || !searchable(f));
            var status = '';
            if (L.status === 'idle') {
                status = idleText(f, typed);
            } else if (L.status === 'loading') {
                status = T('statusSearching', server().host);
            } else if (L.status === 'error') {
                status = L.code === 502 || L.code === 0 ? T('statusOfflineShort') : L.error;
            } else if (!L.results.length) {
                status = T('statusNothing', term);
            } else if (!shown.length) {
                status = T('statusAllIn');
            }
            var limit = L.shown === null ? shown.length : Math.min(L.shown, shown.length);
            var more = shown.length - limit;
            var capped = L.status === 'done' && L.results.length >= FETCH_LIMIT;
            var html = '';
            if (shown.length) {
                html += '<div class="pib-sec-h">' + esc(T('onHost', server().host)) + '</div>'
                    + '<ul class="pib-opts" role="listbox" aria-multiselectable="true" aria-label="' + esc(T('onHost', server().host)) + '">'
                    + shown.slice(0, limit).map(function (r) {
                        return optRow(f, String(r.value), rowValueHtml(f, r), 'none', {text: r.label});
                    }).join('') + '</ul>';
                if (more > 0 || capped) {
                    html += '<div class="pib-more-line">' + esc(more > 0 ? T('moreN', more) : T('moreMatch')) + '</div>';
                }
            }
            if (typed) {
                html += '<ul class="pib-opts pib-opts-typed" role="listbox">'
                    + optRow(f, term, '<i class="fas fa-keyboard" aria-hidden="true"></i><span>'
                        + TH('addTyped', '<b>' + esc(term) + '</b>') + '</span>', 'none', {typed: true, text: term})
                    + '</ul>';
            }
            if (status) {
                html += '<div class="pib-status' + (L.status === 'error' ? ' is-bad' : '') + '" role="status">' + esc(status) + '</div>';
            }
            res.innerHTML = html;
            var spin = pop.querySelector('.pib-search-spin');
            if (spin) { spin.hidden = L.status !== 'loading'; }
            renderBar();
        }

        // Fit the viewport: the modal scrolls or the popover flips first, then fewer suggestions show.
        function renderListBody() {
            if (!OPEN || !OPEN.list) { return; }
            var L = OPEN.list;
            drawList();
            fitPop();
            var guard = 0;
            while (popRoom() < 0 && guard++ < 40) {
                var n = $$('.pib-list-res .pib-opts:not(.pib-opts-typed) .pib-opt', OPEN.pop).length;
                if (n <= 2) { break; }
                L.shown = n - 1;
                drawList();
                fitPop();
            }
        }

        function listSearch(term) {
            var L = OPEN.list;
            L.term = term;
            L.active = null;
            L.shown = null;
            clearTimeout(L.timer);
            L.timer = null;
            if (term.trim().length < MIN_TERM || !searchable(OPEN.f)) {
                L.status = 'idle';
                L.results = [];
                renderListBody();
                return;
            }
            L.status = 'loading';
            renderListBody();
            var seq = ++L.seq;
            var state = OPEN;
            var f = OPEN.f;
            L.timer = setTimeout(function () {
                L.timer = null;
                var path = EP.search + f.source + '&q=' + encodeURIComponent(term.trim())
                    + '&limit=' + FETCH_LIMIT;
                call(path).then(function (res) {
                    if (OPEN !== state || seq !== L.seq) { return; }
                    if (res.body && res.body.orgs_hidden) {
                        hiddenOrgs(res.body.error);
                        L.results = [];
                        L.status = 'idle';
                        L.shown = null;
                        var input = OPEN.pop.querySelector('.pib-search input');
                        if (input) { input.placeholder = T('typeOrgHidden'); }
                        renderChips();
                        renderListBody();
                        return;
                    }
                    if (res.ok && Array.isArray(res.body)) {
                        L.results = res.body;
                        L.status = 'done';
                        res.body.forEach(remember(f.source));
                    } else {
                        L.results = [];
                        L.status = 'error';
                        L.code = res.status;
                        L.error = errorOf(res);
                    }
                    L.shown = null;
                    renderListBody();
                });
            }, 220);
        }

        function toggleValue(value, exclude, typed) {
            var f = OPEN.f;
            var vals = getVals(OPEN.draft, f);
            var i = -1;
            vals.forEach(function (x, j) { if (x.value === value) { i = j; } });
            var cur = i === -1 ? 'none' : (vals[i].exclude ? 'exclude' : 'include');
            if (exclude && !f.exclude) { exclude = false; }
            var next = exclude ? (cur === 'exclude' ? 'none' : 'exclude') : (cur === 'none' ? 'include' : 'none');
            if (next === 'none') {
                vals.splice(i, 1);
            } else if (i !== -1) {
                vals[i].exclude = next === 'exclude';
            } else {
                if (f.multi === false) { vals = []; }
                vals.push({value: value, exclude: next === 'exclude'});
            }
            setVals(OPEN.draft, f, vals);
            if (typed && OPEN.list) {
                var input = OPEN.pop.querySelector('.pib-search input, .pib-text-in');
                if (input) { input.value = ''; }
                OPEN.list.term = '';
                OPEN.list.status = 'idle';
                OPEN.list.results = [];
            }
            refreshOpen();
        }

        function listRows() { return $$('.pib-opt', OPEN.pop); }

        function moveActive(delta) {
            var rows = listRows();
            if (!rows.length) { return; }
            var at = -1;
            rows.forEach(function (r, i) { if (r.getAttribute('data-value') === OPEN.list.active) { at = i; } });
            // With a term typed, the first step down lands on what it found, not on the rule's own values.
            var found = OPEN.list.term && OPEN.list.term.trim() ? rows.filter(function (r) {
                return r.closest('.pib-list-res');
            })[0] : null;
            var to = at === -1 ? (delta > 0 ? (found ? rows.indexOf(found) : 0) : rows.length - 1) : at + delta;
            var next = rows[Math.max(0, Math.min(rows.length - 1, to))];
            OPEN.list.active = next.getAttribute('data-value');
            rows.forEach(function (r) { r.classList.toggle('is-active', r === next); });
        }

        /* the time picker */

        function showTime() {
            OPEN.view = 'time';
            var d = OPEN.draft;
            OPEN.time = {};
            TIME_IDS.forEach(function (id) {
                var f = BYID[id];
                if (!f) { return; }
                if (f.kind === 'date') {
                    OPEN.time[id] = {from: getOne(d, f, 'datefrom') || '', until: getOne(d, f, 'dateuntil') || ''};
                } else {
                    OPEN.time[id] = timeField(getOne(d, f));
                }
            });
            OPEN.pop.className = 'pib-pop pib-pop-time';
            renderTime();
            placePop();
            var sel = OPEN.focusField
                ? '[data-field="' + OPEN.focusField + '"] [aria-pressed="true"], [data-field="' + OPEN.focusField + '"] input'
                : '[aria-pressed="true"]:not(:disabled)';
            var focus = OPEN.pop.querySelector(sel);
            if (focus) { focus.focus(); }
        }

        function renderTime() {
            var today = isoDay(REMOTE.now);
            var segs = [{value: 'any', label: T('any'), title: T('anyTitle')}].concat(CAT.timePresets)
                .concat([{value: 'custom', label: T('custom'), title: T('customTitle')}]);
            var html = TIME_IDS.filter(function (id) { return BYID[id]; }).map(function (id) {
                var f = BYID[id];
                var t = OPEN.time[id];
                var off = !supported(f);
                var head = '<div class="pib-tf-h"><span class="pib-tf-l" id="pib-tf-' + id + '">' + esc(f.label) + '</span>'
                    + (off ? '<span class="pib-tf-off"><i class="fas fa-lock" aria-hidden="true"></i>'
                        + esc(T('notReadBy', REMOTE.version)) + '</span>'
                        : '<span class="pib-tf-help">' + esc(f.help || '') + '</span>') + '</div>';
                if (f.kind === 'date') {
                    return '<section class="pib-tf" data-field="' + id + '">' + head
                        + '<div class="pib-range">'
                        + '<label><span>' + esc(T('from')) + '</span><input type="date" class="pib-date" data-date="from"'
                        + ' value="' + esc(t.from) + '" max="' + esc(t.until || '') + '"' + (off ? ' disabled' : '') + '></label>'
                        + '<span class="pib-range-dash" aria-hidden="true">–</span>'
                        + '<label><span>' + esc(T('until')) + '</span><input type="date" class="pib-date" data-date="until"'
                        + ' value="' + esc(t.until) + '" min="' + esc(t.from) + '"' + (off ? ' disabled' : '') + '></label>'
                        + '</div></section>';
                }
                var row = '<section class="pib-tf' + (off ? ' is-off' : '') + '" data-field="' + id + '">' + head
                    + '<div class="pib-seg" role="group" aria-labelledby="pib-tf-' + id + '">'
                    + segs.map(function (p) {
                        var dis = off && !(p.value === 'any' && t.mode !== 'any');
                        return '<button type="button" class="pib-seg-btn" data-preset="' + esc(p.value) + '"'
                            + ' aria-pressed="' + (t.mode === p.value) + '" title="' + esc(p.title) + '"'
                            + (dis ? ' disabled' : '') + '>' + esc(p.label) + '</button>';
                    }).join('') + '</div>';
                if (t.mode === 'custom') {
                    row += '<div class="pib-range">'
                        + '<label><span>' + esc(T('from')) + '</span><input type="date" class="pib-date" data-time="from"'
                        + ' value="' + esc(t.from) + '" max="' + esc(t.to || today) + '"></label>'
                        + '<span class="pib-range-dash" aria-hidden="true">–</span>'
                        + '<label><span>' + esc(T('to')) + '</span><input type="date" class="pib-date" data-time="to"'
                        + ' value="' + esc(t.to) + '" min="' + esc(t.from) + '" max="' + esc(today) + '"></label>'
                        + '</div>';
                }
                return row + '</section>';
            }).join('');
            OPEN.pop.innerHTML = '<div class="pib-time">' + html + '</div>'
                + '<div class="pib-foot"><span class="pib-foot-help">' + esc(T('timeFoot')) + '</span>'
                + '<span class="pib-keys" title="' + esc(T('todayTitle')) + '">' + esc(T('today', today)) + '</span></div>';
        }

        function timeWrite(id) {
            var f = BYID[id];
            var t = OPEN.time[id];
            if (f.kind === 'date') {
                setOne(OPEN.draft, f, t.from || null, 'datefrom');
                setOne(OPEN.draft, f, t.until || null, 'dateuntil');
            } else {
                setOne(OPEN.draft, f, timeValue(t));
            }
            renderBar();
        }

        /* More filters: the rest of the catalogue on the left, the one picked on the right */

        function showMore(f) {
            OPEN.view = 'more';
            OPEN.f = f;
            OPEN.list = null;
            OPEN.pop.className = 'pib-pop pib-pop-more';
            OPEN.pop.innerHTML = '<div class="pib-more"><nav class="pib-more-l" aria-label="' + esc(T('conditions')) + '"></nav>'
                + '<div class="pib-more-r"></div></div>'
                + '<div class="pib-foot"><span class="pib-foot-help">' + esc(T('moreFoot')) + '</span>'
                + '<span class="pib-keys">' + esc(T('appliesOnClose')) + '</span></div>';
            renderMoreList();
            renderEditor();
            placePop();
            var first = f ? (OPEN.pop.querySelector('.pib-more-r input') || OPEN.pop.querySelector('.pib-more-r .pib-opt')
                || OPEN.pop.querySelector('.pib-mi.is-picked'))
                : OPEN.pop.querySelector('.pib-mi:not([disabled])');
            if (first) {
                if (first.classList.contains('pib-opt')) { first.tabIndex = -1; }
                first.focus();
            }
        }

        function summaryOf(d, f) {
            if (f.kind === 'bool') {
                var v = getOne(d, f);
                return v === null ? '' : (optionLabel(f, v) || String(v));
            }
            var vals = getVals(d, f);
            if (!vals.length) { return ''; }
            var text = vals.slice(0, 2).map(function (x) { return (x.exclude ? '≠ ' : '') + valueText(f, x.value); }).join(', ');
            return text + (vals.length > 2 ? ' +' + (vals.length - 2) : '');
        }

        function renderMoreList() {
            var nav = OPEN.pop.querySelector('.pib-more-l');
            var cols = [[], []];
            var size = [0, 0];
            CAT.groups.forEach(function (g) {
                var n = moreFilters().filter(function (f) { return f.group === g.id; }).length;
                if (!n) { return; }
                var c = size[0] <= size[1] ? 0 : 1;
                cols[c].push(g);
                size[c] += n + 1;
            });
            var focusedId = document.activeElement && document.activeElement.classList.contains('pib-mi')
                ? document.activeElement.getAttribute('data-f') : null;
            var group = function (g) {
                var fs = moreFilters().filter(function (f) { return f.group === g.id; });
                return '<div class="pib-more-g" role="group" aria-label="' + esc(g.label) + '"><div class="pib-more-h" aria-hidden="true">'
                    + '<i class="' + esc(g.icon) + '"></i>' + esc(g.label) + '</div>'
                    + fs.map(function (f) {
                        var on = isSet(OPEN.draft, f);
                        var picked = OPEN.f === f;
                        var off = !supported(f);
                        var sum = on ? summaryOf(OPEN.draft, f) : '';
                        return '<button type="button" class="pib-mi' + (on ? ' is-on' : '') + (picked ? ' is-picked' : '') + '"'
                            + ' data-f="' + f.id + '" aria-current="' + (picked ? 'true' : 'false') + '"'
                            + (off ? ' disabled title="' + esc(T('notReadBy', REMOTE.version)) + '"' : '') + '>'
                            + '<span class="pib-mi-check" aria-hidden="true"><i class="fas fa-check"></i></span>'
                            + '<span class="pib-mi-text"><span class="pib-mi-l">' + esc(f.label)
                            + (f.cost === 'heavy' ? '<i class="fas fa-hourglass-half pib-mi-slow" title="' + esc(T('slowTitle')) + '"'
                                + ' aria-label="' + esc(T('slow')) + '"></i>' : '') + '</span>'
                            + (sum ? '<span class="pib-mi-sum">' + esc(sum).replace(/≠/g, '<span class="pib-ne">≠</span>') + '</span>' : '')
                            + '</span><i class="fas fa-chevron-right pib-mi-go" aria-hidden="true"></i></button>';
                    }).join('') + '</div>';
            };
            nav.innerHTML = cols.map(function (gs) { return '<div class="pib-more-col">' + gs.map(group).join('') + '</div>'; }).join('');
            if (focusedId) {
                var again = nav.querySelector('.pib-mi[data-f="' + focusedId + '"]');
                if (again) { again.focus(); }
            }
        }

        function editorFoot(f) {
            var keys = function (pairs) {
                return pairs.map(function (p) { return '<kbd>' + p[0] + '</kbd> ' + esc(T(p[1])); }).join(' · ');
            };
            if (f.kind === 'bool') { return esc(T('boolFoot')); }
            if (f.kind === 'enum') {
                return esc(T('anyOf')) + ' ' + keys([['⏎', 'kInclude']].concat(f.exclude ? [['⇧⏎', 'kExclude']] : []));
            }
            if (f.multi === false) { return esc(T('oneValue')) + ' ' + keys([['⏎', 'kSet']]); }
            return esc(T('anyOf')) + ' ' + keys([['⏎', 'kAdd']].concat(f.exclude ? [['⇧⏎', 'kAddExcluded']] : []));
        }

        function renderEditor() {
            var box = OPEN.pop.querySelector('.pib-more-r');
            var f = OPEN.f;
            if (!f) {
                var used = moreFilters().filter(function (x) { return isSet(OPEN.draft, x); }).length;
                box.innerHTML = '<div class="pib-ed-intro"><i class="fas fa-sliders" aria-hidden="true"></i>'
                    + '<p><b>' + esc(T('pickTitle')) + '</b></p>'
                    + '<p>' + esc(T('pickBody')) + '</p>'
                    + (used ? '<p class="pib-ed-used"><i class="fas fa-check" aria-hidden="true"></i>' + esc(T('usedHere', used)) + '</p>' : '')
                    + '</div>';
                return;
            }
            var head = '<div class="pib-ed-h"><span class="pib-ed-l">' + esc(f.label) + '</span>'
                + (f.cost === 'heavy' ? '<span class="pib-ed-tag"><i class="fas fa-hourglass-half" aria-hidden="true"></i>'
                    + esc(T('slow')) + '</span>' : '') + '</div>'
                + (f.help ? '<p class="pib-ed-help">' + esc(f.help) + '</p>' : '');
            if (f.kind === 'list') {
                OPEN.list = newList();
                box.innerHTML = head + listHtml(f, false);
                renderListBody();
                return;
            }
            OPEN.list = {active: null};
            if (f.kind === 'enum' || f.kind === 'bool') {
                box.innerHTML = head + '<ul class="pib-opts pib-ed-opts" role="listbox" aria-label="' + esc(f.label) + '"></ul>'
                    + '<div class="pib-ed-foot">' + editorFoot(f) + '</div>';
                renderOptions();
                return;
            }
            box.innerHTML = head + '<div class="pib-text"><input type="text" class="pib-input pib-text-in" autocomplete="off"'
                + ' spellcheck="false" placeholder="' + esc(f.placeholder || '') + '" aria-label="' + esc(f.label) + '">'
                + '<button type="button" class="pib-add" data-act="text-add"><i class="fas fa-plus" aria-hidden="true"></i>'
                + esc(T('add')) + '</button></div>'
                + '<ul class="pib-opts pib-ed-opts" role="listbox" aria-label="' + esc(f.label) + '"></ul>'
                + '<div class="pib-ed-foot">' + editorFoot(f) + '</div>';
            renderOptions();
        }

        function renderOptions() {
            var f = OPEN.f;
            var ul = OPEN.pop.querySelector('.pib-ed-opts');
            if (!ul) { return; }
            var d = OPEN.draft;
            if (f.kind === 'enum') {
                var vals = getVals(d, f);
                var extra = vals.filter(function (x) { return !optionLabel(f, x.value); });
                ul.innerHTML = f.options.map(function (o) {
                    return optRow(f, o.value, '<span class="pib-txt">' + esc(o.label) + '</span>', stateOf(vals, o.value), {text: o.label});
                }).join('') + extra.map(function (x) {
                    return optRow(f, x.value, rawText(x.value), x.exclude ? 'exclude' : 'include', {text: x.value});
                }).join('');
            } else if (f.kind === 'bool') {
                var cur = getOne(d, f);
                ul.innerHTML = f.options.map(function (o) {
                    var on = cur !== null && String(cur) === o.value;
                    return optRow({exclude: false}, o.value, '<span class="pib-txt">' + esc(o.label) + '</span>', on ? 'include' : 'none', {text: o.label});
                }).join('');
            } else {
                var tv = getVals(d, f);
                ul.innerHTML = tv.map(function (x) {
                    return optRow(f, x.value, valueHtml(f, x.value), x.exclude ? 'exclude' : 'include', {text: x.value})
                        .replace('</li>', '<button type="button" class="pib-opt-rm" data-rm tabindex="-1" title="' + esc(T('remove')) + '"'
                            + ' aria-label="' + esc(T('removeThis', x.value)) + '"><i class="fas fa-xmark" aria-hidden="true"></i></button></li>');
                }).join('');
                ul.hidden = !tv.length;
            }
            if (OPEN.list && OPEN.list.active) {
                var row = ul.querySelector('.pib-opt[data-value="' + CSS.escape(OPEN.list.active) + '"]');
                if (row) { row.classList.add('is-active'); }
            }
        }

        function refreshOpen() {
            if (!OPEN) { return; }
            if (OPEN.view === 'list') { renderListBody(); return; }
            if (OPEN.view === 'more') {
                renderMoreList();
                if (OPEN.f && OPEN.f.kind === 'list') { renderListBody(); } else { renderOptions(); }
                renderBar();
                fitPop();
            }
        }

        function pickMore(f) {
            OPEN.f = f;
            renderMoreList();
            renderEditor();
            placePop();
            var first = OPEN.pop.querySelector('.pib-more-r input') || OPEN.pop.querySelector('.pib-more-r .pib-opt');
            if (first) {
                if (first.classList.contains('pib-opt')) {
                    OPEN.list.active = first.getAttribute('data-value');
                    first.classList.add('is-active');
                    first.tabIndex = -1;
                }
                first.focus();
            }
        }

        function addText(exclude) {
            var input = OPEN.pop.querySelector('.pib-text-in');
            var f = OPEN.f;
            var parts = input.value.split('|').map(function (s) { return s.trim(); }).filter(Boolean);
            if (!parts.length) { return; }
            var vals = f.multi === false ? [] : getVals(OPEN.draft, f);
            parts.forEach(function (p) {
                if (!vals.some(function (x) { return x.value === p; })) { vals.push({value: p, exclude: !!exclude && f.exclude}); }
            });
            setVals(OPEN.draft, f, vals);
            input.value = '';
            refreshOpen();
            input.focus();
        }

        /* actions on chips */

        function removeChip(u, c) {
            var d = draftOf(S);
            if (c.raw) {
                delete d.url[c.key];
            } else if (c.f.store === 'date') {
                u.keys.forEach(function (k) { delete d.url[k]; });
            } else if (c.whole) {
                delete d.url[c.key];
            } else if (c.f.store === 'tags' || c.f.store === 'orgs') {
                setVals(d, c.f, getVals(d, c.f).filter(function (x) { return x.value !== c.value; }));
            } else {
                var vals = splitVals(c.f, d.url[c.key]).filter(function (x) {
                    return !(x.value === c.value && x.exclude === !!c.exclude);
                });
                if (vals.length) { d.url[c.key] = joinVals(c.f, vals, d.url[c.key]); } else { delete d.url[c.key]; }
            }
            commit(d);
        }

        function editChip(u, c) {
            if (c.raw) { openJson(c.key); return; }
            var f = c.f;
            if (f.id === 'orgs') { openPicker('org'); return; }
            if (f.id === 'tags') { openPicker('tag'); return; }
            if (f.id === 'galaxy') {
                if (supported(f) && !S.urlBad) { openPicker('galaxy'); } else { openJson(u.key); }
                return;
            }
            if (S.urlBad) { openJson(u.key || (u.keys && u.keys[0])); return; }
            if (TIME_IDS.indexOf(f.id) !== -1) { openPicker('time', {field: f.id}); return; }
            openPicker('more', {f: f});
        }

        function fixUnit(u) {
            var fix = fixOf(u);
            if (!fix) { return; }
            var d = draftOf(S);
            if (fix.act === 'move') {
                var store = canonical(u.key) === 'org' ? 'orgs' : 'tags';
                var v = d.url[u.key];
                var list = Array.isArray(v) ? v.map(String) : String(v).split(/[|&]/);
                list.map(function (s) { return s.trim(); }).filter(function (s) { return s && s !== '!'; }).forEach(function (s) {
                    var op = s.charAt(0) === '!' ? 'NOT' : 'OR';
                    var val = op === 'NOT' ? s.slice(1) : s;
                    if (d[store][op].indexOf(val) === -1) { d[store][op].push(val); }
                });
                delete d.url[u.key];
            } else if (fix.act === 'rename') {
                d.url = renameKey(d.url, u.key, fix.to);
            } else if (fix.act === 'byid') {
                ['OR', 'NOT'].forEach(function (op) {
                    d[u.f.store][op] = d[u.f.store][op].map(function (x) { return x === u.value ? fix.to : x; })
                        .filter(function (x, i, all) { return all.indexOf(x) === i; });
                });
            } else if (fix.act === 'edit') {
                editChip(u, u.chips[0]);
                return;
            } else if (fix.act === 'drop') {
                if (u.raw || u.key || u.keys) {
                    (u.keys || [u.key]).forEach(function (k) { delete d.url[k]; });
                } else {
                    setVals(d, u.f, getVals(d, u.f).filter(function (x) { return x.value !== u.value; }));
                }
            }
            commit(d);
            var next = $('.pib-fix') || $('.pib-chip-x') || $('.pib-picker .pib-btn');
            if (next) { next.focus({preventScroll: true}); }
        }

        function clearAll() {
            S.undo = draftOf(S);
            commit({tags: {OR: [], NOT: []}, orgs: {OR: [], NOT: []}, url: {}}, {keepUndo: true});
            var undo = $('[data-act="undo"]');
            if (undo) { undo.focus({preventScroll: true}); }
        }

        /* the handoff from the events index */

        function asList(r) {
            r = isObject(r) ? r : {};
            var list = function (x) { return (Array.isArray(x) ? x : []).map(String).filter(Boolean); };
            return {OR: list(r.OR), NOT: list(r.NOT)};
        }

        function applyImport() {
            if (!SID || PUSH) { return; }
            var raw = null;
            try { raw = window.sessionStorage.getItem(IMPORT_KEY); } catch (e) { return; }
            if (!raw) { return; }
            var imp = null;
            try { imp = JSON.parse(raw); } catch (e) { imp = null; }
            if (imp && String(imp.server_id) !== SID) { return; }
            try { window.sessionStorage.removeItem(IMPORT_KEY); } catch (e) { /* storage refused */ }
            var age = imp ? Date.now() - Number(imp.at) : Infinity;
            if (!imp || !(age >= -60000 && age < IMPORT_TTL)) { return; }
            var rules = isObject(imp.rules) ? imp.rules : {};
            var parsed = parseUrlParams(rules.url_params);
            S.importUndo = draftOf(S);
            S.imported = {
                from: typeof imp.from === 'string' ? imp.from : '',
                dropped: Array.isArray(imp.dropped) ? imp.dropped.filter(isObject) : []
            };
            commit({tags: asList(rules.tags), orgs: asList(rules.orgs), url: parsed.value || {}}, {rewrite: true});
            reveal();
        }

        function undoImport() {
            var back = S.importUndo;
            S.imported = null;
            S.importUndo = null;
            if (back) { commit(back, {rewrite: true}); } else { render(); }
        }

        // Opens Sync rules on Pull rules and brings the builder into view.
        function reveal() {
            var pane = root.closest('.tab-pane');
            var collapse = root.closest('.accordion-collapse');
            if (window.bootstrap) {
                if (collapse && !collapse.classList.contains('show')) {
                    bootstrap.Collapse.getOrCreateInstance(collapse, {toggle: false}).show();
                }
                var tab = pane && document.querySelector('[data-bs-target="#' + pane.id + '"]');
                if (tab && !pane.classList.contains('active')) { bootstrap.Tab.getOrCreateInstance(tab).show(); }
            }
            setTimeout(function () {
                if (!modal || !root.isConnected) { return; }
                var item = root.closest('.accordion-item') || root;
                var top = item.getBoundingClientRect().top - modal.getBoundingClientRect().top;
                modal.scrollTop += top - 12;
            }, 420);
        }

        /* save */

        function beforeSave() {
            if (OPEN) { closePicker(true); }
            flushJson();
            writeFields();
            if (!S.urlBad) { S.refused = null; return true; }
            S.refused = S.urlBad.message;
            S.jsonOpen = true;
            render();
            reveal();
            var ta = $('.pib-ta');
            var at = jsonError(S.urlText);
            if (ta) {
                var pos = 0;
                if (at) {
                    var lines = ta.value.split('\n');
                    for (var i = 0; i < at.line - 1 && i < lines.length; i++) { pos += lines[i].length + 1; }
                    pos += Math.max(0, at.col - 1);
                }
                setTimeout(function () {
                    ta.focus({preventScroll: true});
                    ta.setSelectionRange(pos, pos);
                    var box = $('.pib-json');
                    var r = box.getBoundingClientRect();
                    if (modal && (r.top < 80 || r.bottom > window.innerHeight - 80)) { modal.scrollTop += r.top - 120; }
                }, 450);
            }
            return false;
        }

        /* render */

        function render() {
            renderBar();
            renderHead();
            renderChips();
            renderJson();
        }

        function renderHead() {
            var head = $('.pib-remote');
            var banner = $('.pib-banners');
            var info = server();
            var html = '';
            if (PUSH) {
                head.className = 'pib-remote ' + (REMOTE.reachable ? 'is-ok' : 'is-down');
                head.innerHTML = '<span class="pib-dot" aria-hidden="true"></span><span class="pib-remote-host">'
                    + esc(T('thisInstance')) + '</span>';
                if (!REMOTE.reachable && !S.loading) {
                    html += '<div class="pib-banner is-down"><i class="fas fa-triangle-exclamation" aria-hidden="true"></i><div>'
                        + esc(REMOTE.error || '') + '<button type="button" class="pib-link pib-retry" data-act="retry">'
                        + '<i class="fas fa-rotate-right" aria-hidden="true"></i>' + esc(T('tryAgain')) + '</button></div></div>';
                }
            } else if (S.loading) {
                head.className = 'pib-remote is-wait';
                head.innerHTML = '<span class="pib-spin" aria-hidden="true"></span><span>' + esc(T('reaching', info.host)) + '</span>';
            } else if (!SID) {
                head.className = 'pib-remote is-new';
                head.innerHTML = '<span class="pib-dot" aria-hidden="true"></span><span class="pib-remote-host">'
                    + esc(info.host) + '</span><span class="pib-remote-v">' + esc(T('notSavedYet')) + '</span>';
                html += '<div class="pib-banner is-new"><i class="fas fa-floppy-disk" aria-hidden="true"></i><div>'
                    + '<b>' + esc(REMOTE.error || T('unsavedTitle')) + '</b> ' + esc(T('unsavedBody')) + '</div></div>';
            } else if (!REMOTE.reachable) {
                head.className = 'pib-remote is-down';
                head.innerHTML = '<span class="pib-dot" aria-hidden="true"></span><span class="pib-remote-host">'
                    + esc(info.host) + '</span><span class="pib-remote-v">' + esc(T('unreachable')) + '</span>';
                html += '<div class="pib-banner is-down"><i class="fas fa-link-slash" aria-hidden="true"></i><div>'
                    + '<b>' + esc(T('downTitle')) + '</b> ' + esc(T('downBody'))
                    + (REMOTE.error ? '<code class="pib-banner-err" title="' + esc(REMOTE.error) + '">' + esc(REMOTE.error) + '</code>' : '')
                    + '<button type="button" class="pib-link pib-retry" data-act="retry"><i class="fas fa-rotate-right" aria-hidden="true"></i>'
                    + esc(T('tryAgain')) + '</button></div></div>';
            } else {
                var old = CAT.filters.filter(function (f) { return !supported(f); });
                head.className = 'pib-remote ' + (old.length ? 'is-old' : 'is-ok');
                head.innerHTML = '<span class="pib-dot" aria-hidden="true"></span><span class="pib-remote-host">'
                    + esc(info.host) + '</span><span class="pib-remote-v">' + esc(T('mispVersion', REMOTE.version)) + '</span>';
                if (old.length) {
                    html += '<div class="pib-banner is-old"><i class="fas fa-clock-rotate-left" aria-hidden="true"></i><div>'
                        + TH('oldRemote', '<b>' + esc(T('mispVersion', REMOTE.version)) + '</b>',
                            old.map(function (f) { return '<b>' + esc(f.label) + '</b>'; }).join(esc(T('orJoin'))))
                        + '</div></div>';
                }
            }
            if (S.imported && !S.loading) { html += importHtml(); }
            banner.innerHTML = html;
        }

        function importHtml() {
            var imp = S.imported;
            var from = imp.from && /^(https?:)?\//.test(imp.from)
                ? ' <a class="pib-link" href="' + esc(imp.from) + '" target="_blank" rel="noopener">'
                    + esc(T('importOpenIndex')) + '<i class="fas fa-arrow-up-right-from-square" aria-hidden="true"></i></a>' : '';
            var dropped = imp.dropped.length ? '<p class="pib-import-h">' + esc(T('importDropped')) + '</p><ul class="pib-import-list">'
                + imp.dropped.map(function (x) {
                    var value = x.value === undefined || x.value === null ? '' : (typeof x.value === 'string' ? x.value : JSON.stringify(x.value));
                    var name = x.label ? '<b>' + esc(x.label) + '</b>' : '<code>' + esc(x.key || '') + '</code>';
                    return '<li>' + name + (value ? '<span class="pib-raw">' + esc(value) + '</span>' : '')
                        + (x.reason ? '<span class="pib-import-why">' + esc(x.reason) + '</span>' : '') + '</li>';
                }).join('') + '</ul>' : '';
            return '<div class="pib-banner is-import" role="status"><i class="fas fa-file-import" aria-hidden="true"></i><div>'
                + '<b>' + esc(T('importTitle')) + '</b> ' + esc(T('importBody', cfg.saveLabel || '')) + from
                + dropped + '<div class="pib-import-acts">'
                + '<button type="button" class="pib-fix" data-act="import-undo"><i class="fas fa-rotate-left" aria-hidden="true"></i>'
                + esc(T('importUndo')) + '</button>'
                + '<button type="button" class="pib-link" data-act="import-keep">' + esc(T('importKeep')) + '</button>'
                + '</div></div></div>';
        }

        function shell() {
            return '<div class="pib-head"><p class="pib-lede">' + TH('lede', '<b>' + esc(T('ledeStrong')) + '</b>') + '</p>'
                + '<span class="pib-remote" role="status"></span></div>'
                + '<div class="pib-banners"></div>'
                + '<div class="pib-bar"><div class="pib-bar-row"><div class="pib-pickers" role="group" aria-label="' + esc(T('barAria')) + '">'
                + BAR.filter(function (b) { return !PUSH || PICKER_FILTER[b.name] === 'orgs' || PICKER_FILTER[b.name] === 'tags'; }).map(function (b) { return (b.name === 'more' ? '<span class="pib-bar-sep" aria-hidden="true"></span>' : '') + pickerButton(b); }).join('')
                + '</div><div class="pib-bar-end"><button type="button" class="pib-btn pib-json-btn" aria-expanded="false"'
                + ' aria-controls="' + root.id + '-json" title="' + esc(T('jsonTitle')) + '">'
                + '<i class="fas fa-code pib-btn-ico" aria-hidden="true"></i><span class="pib-btn-label">' + esc(T('json')) + '</span>'
                + '<span class="pib-json-n" hidden></span>'
                + '<i class="fas fa-chevron-down pib-caret" aria-hidden="true"></i></button></div></div>'
                + '<div class="pib-json" id="' + root.id + '-json" hidden></div></div>'
                + '<div class="pib-conds" aria-live="polite"></div>'
                + '<section class="pib-pv" aria-label="' + esc(T('pvAria')) + '" aria-live="polite"></section>';
        }

        /* wiring */

        function wire() {
            root.addEventListener('click', function (e) {
                var t = e.target;
                var pbtn = t.closest('.pib-picker > .pib-btn');
                if (pbtn) {
                    var name = pbtn.parentNode.getAttribute('data-picker');
                    if (OPEN && OPEN.name === name) { closePicker(true); } else { openPicker(name); }
                    return;
                }
                if (t.closest('.pib-json-btn')) {
                    if (OPEN) { closePicker(true); }
                    S.jsonOpen = !S.jsonOpen;
                    render();
                    if (S.jsonOpen) {
                        var ta = $('.pib-ta');
                        if (ta) { ta.focus({preventScroll: true}); }
                    }
                    return;
                }
                if (OPEN && OPEN.picker.contains(t)) { popClick(e); return; }
                var actEl = t.closest('[data-act]');
                if (!actEl) { return; }
                var act = actEl.getAttribute('data-act');
                var chip = actEl.closest('.pib-chip');
                var u = chip ? UNITS[+chip.getAttribute('data-u')]
                    : (actEl.hasAttribute('data-u') ? UNITS[+actEl.getAttribute('data-u')] : null);
                var c = chip && u ? u.chips[+chip.getAttribute('data-c')] : null;
                if (act === 'remove' && c) { removeChip(u, c); focusAfterRemove(chip); return; }
                if (act === 'edit' && c) { editChip(u, c); return; }
                if (act === 'fix' && u) { fixUnit(u); return; }
                if (act === 'clear') { clearAll(); return; }
                if (act === 'undo' && S.undo) { var back = S.undo; S.undo = null; commit(back); return; }
                if (act === 'json-open') { openJson(); return; }
                if (act === 'preview') { runPreview(); return; }
                if (act === 'retry') { loadRemote(); return; }
                if (act === 'import-undo') { undoImport(); return; }
                if (act === 'import-keep') { S.imported = null; S.importUndo = null; render(); }
            });

            root.addEventListener('keydown', function (e) {
                var t = e.target;
                if (e.key === 'Enter' && t.matches('input')) { e.preventDefault(); }
                if (!OPEN || !OPEN.picker.contains(t)) {
                    if ((e.key === 'Backspace' || e.key === 'Delete') && t.matches('.pib-chip-main, .pib-chip-x')) {
                        e.preventDefault();
                        var chip = t.closest('.pib-chip');
                        var u = UNITS[+chip.getAttribute('data-u')];
                        removeChip(u, u.chips[+chip.getAttribute('data-c')]);
                        focusAfterRemove(chip);
                        return;
                    }
                    // Escape in the drawer leaves the editor, not the modal (and the unsaved rules).
                    if (e.key === 'Escape' && t.matches('.pib-ta')) {
                        e.preventDefault();
                        e.stopPropagation();
                        flushJson();
                        var jb = $('.pib-json-btn');
                        if (jb) { jb.focus(); }
                    }
                    return;
                }
                popKey(e);
            });

            root.addEventListener('input', function (e) {
                if (!OPEN || !OPEN.picker.contains(e.target)) { return; }
                var t = e.target;
                if (t.matches('.pib-search input')) { listSearch(t.value); return; }
                if (t.matches('[data-time]')) {
                    var id = t.closest('[data-field]').getAttribute('data-field');
                    var tf = OPEN.time[id];
                    var which = t.getAttribute('data-time');
                    tf[which] = t.value;
                    tf.touched = true;
                    var other = t.closest('.pib-range').querySelector(which === 'from' ? '[data-time="to"]' : '[data-time="from"]');
                    if (which === 'from') { other.min = t.value; } else { other.max = t.value || isoDay(REMOTE.now); }
                    timeWrite(id);
                    return;
                }
                if (t.matches('[data-date]')) {
                    var dd = OPEN.time.date;
                    var side = t.getAttribute('data-date');
                    dd[side] = t.value;
                    var pair = t.closest('.pib-range').querySelector(side === 'from' ? '[data-date="until"]' : '[data-date="from"]');
                    if (side === 'from') { pair.min = t.value; } else { pair.max = t.value; }
                    timeWrite('date');
                }
            });

            root.addEventListener('focusout', function (e) {
                if (!OPEN || !OPEN.picker.contains(e.target)) { return; }
                var next = e.relatedTarget;
                if (next && !OPEN.picker.contains(next)) { closePicker(true); }
            });

            // The remote's name and address show here; an internal server's pull asks for more.
            if (form) {
                form.addEventListener('input', function (e) {
                    if (e.target.matches('[name="data[Server][name]"], [name="data[Server][url]"]')) {
                        renderHead();
                        renderPreview();
                    }
                });
                form.addEventListener('change', function (e) {
                    if (e.target.id === 'ServerInternal') {
                        renderJson();
                        renderPreview();
                    }
                });
                // Type filtering sends its own keys; mispOvermind.js rewrites their fields after the event.
                ['change', 'click'].forEach(function (type) {
                    form.addEventListener(type, function (e) {
                        if (e.target.closest && e.target.closest('#typeFilteringSection_pull')) {
                            setTimeout(function () { renderJson(); renderPreview(); }, 0);
                        }
                    });
                });
            }
        }

        function focusAfterRemove(chip) {
            var ui = chip ? +chip.getAttribute('data-u') : -1;
            var ci = chip ? +chip.getAttribute('data-c') : -1;
            var next = $('.pib-chip[data-u="' + ui + '"][data-c="' + ci + '"] .pib-chip-x')
                || $('.pib-chip[data-u="' + ui + '"][data-c="' + (ci - 1) + '"] .pib-chip-x')
                || $('.pib-chip-x') || $('[data-act="undo"]') || $('.pib-picker .pib-btn');
            if (next) { next.focus({preventScroll: true}); }
        }

        function popClick(e) {
            var t = e.target;
            if (OPEN.view === 'time') {
                var preset = t.closest('[data-preset]');
                if (!preset) { return; }
                var id = preset.closest('[data-field]').getAttribute('data-field');
                var tf = OPEN.time[id];
                var mode = preset.getAttribute('data-preset');
                if (mode === 'custom' && tf.mode !== 'custom' && !tf.from && !tf.to && tf.mode !== 'any') { tf.from = dayOf(tf.mode); }
                tf.mode = mode;
                tf.touched = true;
                timeWrite(id);
                renderTime();
                fitPop();
                var again = OPEN.pop.querySelector('[data-field="' + id + '"] '
                    + (mode === 'custom' ? '[data-time="from"]' : '[data-preset="' + CSS.escape(mode) + '"]'));
                if (again) { again.focus(); }
                return;
            }
            var mi = t.closest('.pib-mi');
            if (mi) { pickMore(BYID[mi.getAttribute('data-f')]); return; }
            if (t.closest('[data-act="text-add"]')) { addText(false); return; }
            var row = t.closest('.pib-opt');
            if (!row) { return; }
            var value = row.getAttribute('data-value');
            if (t.closest('[data-rm]')) {
                setVals(OPEN.draft, OPEN.f, getVals(OPEN.draft, OPEN.f).filter(function (x) { return x.value !== value; }));
                refreshOpen();
                refocusPicker(value);
                return;
            }
            if (OPEN.list) { OPEN.list.active = value; }
            if (OPEN.f.kind === 'bool') {
                var cur = getOne(OPEN.draft, OPEN.f);
                setOne(OPEN.draft, OPEN.f, cur !== null && String(cur) === value ? null : value);
                refreshOpen();
                refocusPicker(value);
                return;
            }
            toggleValue(value, !!t.closest('[data-ex]'), row.hasAttribute('data-typed'));
            refocusPicker(value);
        }

        // Re-rendered rows drop the focus: give it to the picker's input, else back to the row.
        function refocusPicker(value) {
            if (!OPEN) { return; }
            var input = OPEN.pop.querySelector('.pib-search input') || OPEN.pop.querySelector('.pib-text-in');
            var row = OPEN.pop.querySelector('.pib-opt[data-value="' + CSS.escape(value) + '"]');
            (input || row || OPEN.pop).focus();
        }

        function popKey(e) {
            var t = e.target;
            if (e.key === 'Escape') {
                e.preventDefault();
                e.stopPropagation();
                if (OPEN.view === 'more' && OPEN.f && t.closest('.pib-more-r')) {
                    var back = OPEN.pop.querySelector('.pib-mi[data-f="' + OPEN.f.id + '"]');
                    if (back) { back.focus(); }
                    return;
                }
                var btn = OPEN.btn;
                closePicker(true);
                btn.focus();
                return;
            }
            if (OPEN.view === 'time') { return; }
            var mi = t.closest('.pib-mi');
            if (mi) {
                var items = $$('.pib-mi:not([disabled])', OPEN.pop);
                var at = items.indexOf(mi);
                if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
                    e.preventDefault();
                    items[Math.max(0, Math.min(items.length - 1, at + (e.key === 'ArrowDown' ? 1 : -1)))].focus();
                } else if (e.key === 'ArrowRight' || e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    pickMore(BYID[mi.getAttribute('data-f')]);
                }
                return;
            }
            if (OPEN.view === 'more' && e.key === 'ArrowLeft' && !t.matches('input')) {
                e.preventDefault();
                var b2 = OPEN.f && OPEN.pop.querySelector('.pib-mi[data-f="' + OPEN.f.id + '"]');
                if (b2) { b2.focus(); }
                return;
            }
            var L = OPEN.list;
            if (!L) { return; }
            if (t.matches('.pib-text-in') && e.key === 'Enter') {
                e.preventDefault();
                addText(e.shiftKey);
                return;
            }
            var input = t.matches('input') ? t : null;
            if (e.key === 'Backspace' && input && input.value === '') {
                var vals = getVals(OPEN.draft, OPEN.f);
                if (vals.length) {
                    e.preventDefault();
                    vals.pop();
                    setVals(OPEN.draft, OPEN.f, vals);
                    refreshOpen();
                }
                return;
            }
            if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
                e.preventDefault();
                moveActive(e.key === 'ArrowDown' ? 1 : -1);
                return;
            }
            if (e.key === 'Enter' || (e.key === ' ' && !input)) {
                e.preventDefault();
                var rows = listRows();
                var row = L.active !== null ? rows.filter(function (r) { return r.getAttribute('data-value') === L.active; })[0] : null;
                if (!row && input && L.term) {
                    var cands = rows.filter(function (r) { return r.closest('.pib-list-res'); });
                    if (cands.length === 1) { row = cands[0]; }
                }
                if (!row) { return; }
                var value = row.getAttribute('data-value');
                if (OPEN.f.kind === 'bool') {
                    var cur = getOne(OPEN.draft, OPEN.f);
                    setOne(OPEN.draft, OPEN.f, cur !== null && String(cur) === value ? null : value);
                    refreshOpen();
                    return;
                }
                toggleValue(value, e.shiftKey, row.hasAttribute('data-typed'));
            }
        }

        /* mount */

        function loadRemote() {
            var seq = ++catSeq;
            S.loading = true;
            S.pv = {status: 'idle'};
            render();
            renderPreview();
            return call(EP.catalogue).then(function (res) {
                if (seq !== catSeq) { return; }
                if (res.ok && res.body && Array.isArray(res.body.filters)) {
                    indexCatalogue(res.body);
                } else {
                    REMOTE = {reachable: false, version: null, now: Math.floor(Date.now() / 1000), error: errorOf(res)};
                }
                S.asked = {org: {}, tag: {}, galaxy: {}, sharinggroup: {}};
                S.orgsHidden = false;
                S.orgsHiddenMsg = null;
                relint();
                return resolveLabels();
            }).then(function () {
                if (seq !== catSeq) { return; }
                S.loading = false;
                relint();
                render();
                if (!S.importChecked) {
                    S.importChecked = true;
                    applyImport();
                }
                renderPreview();
            });
        }

        function outside(e) {
            if (OPEN && !OPEN.picker.contains(e.target)) { closePicker(true); }
        }
        // Focus that strayed to the modal itself: Escape closes the picker, never the modal.
        function onEscape(e) {
            if (!OPEN || OPEN.picker.contains(e.target)) { return; }
            e.preventDefault();
            e.stopPropagation();
            var btn = OPEN.btn;
            closePicker(true);
            btn.focus();
        }
        function resized() { if (OPEN) { placePop(); } }

        indexCatalogue(clone(cfg.catalogue || {filters: [], groups: [], reserved: {}, timePresets: []}));
        REMOTE = {reachable: PUSH, version: null, now: Math.floor(Date.now() / 1000)};
        root.innerHTML = shell();
        wire();
        readSaved();
        relint();
        loadRemote();

        return {
            root: root,
            form: form,
            beforeSave: beforeSave,
            outside: outside,
            onEscape: onEscape,
            resized: resized,
            busy: function () {
                return busy > 0 || !!jsonTimer || !!(OPEN && OPEN.list && OPEN.list.timer) || S.loading;
            }
        };
    }

    /* ── mounting ─────────────────────────────────────────────────────── */

    function live() {
        instances = instances.filter(function (inst) { return inst.root.isConnected; });
        return instances;
    }

    function mount(root) {
        if (!root || root.__pullRulesBuilder) { return root && root.__pullRulesBuilder; }
        var cfg = {};
        try { cfg = JSON.parse(root.getAttribute('data-config') || '{}'); } catch (e) { cfg = {}; }
        if (!root.id) { root.id = 'pib-' + Math.random().toString(36).slice(2, 9); }
        var inst = Builder(root, cfg);
        root.__pullRulesBuilder = inst;
        live().push(inst);
        return inst;
    }

    // A root mounts once it is on screen: opening Edit Server for its name alone asks the remote nothing.
    function mountAll() {
        Array.prototype.forEach.call(document.querySelectorAll('.pib-root[data-config]'), function (root) {
            if (!root.__pullRulesBuilder && root.getClientRects().length) { mount(root); }
        });
    }

    ['shown.bs.tab', 'shown.bs.collapse', 'shown.bs.modal'].forEach(function (type) {
        document.addEventListener(type, mountAll);
    });

    document.addEventListener('mousedown', function (e) {
        live().forEach(function (inst) { inst.outside(e); });
    }, true);
    document.addEventListener('keydown', function (e) {
        if (e.key === 'Escape') { live().forEach(function (inst) { inst.onEscape(e); }); }
    }, true);
    window.addEventListener('resize', function () {
        live().forEach(function (inst) { inst.resized(); });
    });

    window.PullRulesBuilder = {
        mount: mount,
        mountAll: mountAll,
        lint: lint,
        request: request,
        // false when the sync rules in `form` cannot be saved; the builder shows why.
        beforeSave: function (form) {
            var ok = true;
            Array.prototype.forEach.call(form.querySelectorAll('.pib-root[data-config]'), function (root) {
                if (!root.__pullRulesBuilder) {
                    // Push fields stay as the server rendered them until the builder mounts.
                    if (root.getAttribute('data-mode') === 'push') { return; }
                    var ta = form.querySelector('#' + URL_FIELD);
                    if (!ta || !parseUrlParams(ta.value).error) { return; }
                    mount(root);
                }
                if (!root.__pullRulesBuilder.beforeSave()) { ok = false; }
            });
            return ok;
        },
        busy: function () { return live().some(function (inst) { return inst.busy(); }); }
    };

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', mountAll);
    } else {
        mountAll();
    }
}());
