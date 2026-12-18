/*
 * Client-side tag chips, mirroring TagChipHelper so a tag drawn by JS looks
 * and colours exactly like one drawn by the server. Styles: css/tag-chips.css.
 *
 *   TagChips.chip(tag, opts)        -> HTML string, one chip
 *   TagChips.collection(tags, opts) -> HTML string, grouped like the server
 *   TagChips.cluster(c, opts)       -> HTML string, one galaxy cluster
 *   TagChips.clusters(list, opts)   -> HTML string, grouped by galaxy
 *   TagChips.lists(tags, clusters, opts) -> HTML string, the reference lists
 *                                   a popover opens onto (opts.ownColour)
 *
 * tag is {name, colour, id?, numerical_value?, local?, relationship_type?}.
 * A cluster is {value|name, galaxy, id?, galaxy_id?, hue?, iconClass?,
 * tag_id?, local?, relationship_type?, description?}; hue is
 * GalaxyColour::hue() and is derived here when missing.
 * opts: searchUrl (prefix, '' for no link), display ('full'|'leaf'|'swatch'),
 * inline (a lone tag on one row), group, minGroup, wideAt, cls.
 */
(function (root) {
    'use strict';

    var semantic = null;

    function semanticNamespaces() {
        if (semantic === null) {
            var meta = document.querySelector('meta[name="misp-tag-palettes"]');
            var content = meta ? meta.getAttribute('content') : '';
            semantic = content ? content.split(' ') : [];
        }
        return semantic;
    }

    function esc(s) {
        return String(s === null || s === undefined ? '' : s)
            .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;').replace(/'/g, '&#039;');
    }

    function parse(raw) {
        raw = String(raw || '').trim();
        var value = null;
        var head = raw;
        var eq = raw.indexOf('=');
        if (eq !== -1) {
            head = raw.slice(0, eq);
            value = raw.slice(eq + 1).trim().replace(/^"+|"+$/g, '');
        }
        var segs = head.split(':');
        var namespace = segs.length > 1 ? segs.shift() : null;
        if (namespace === '') {
            namespace = null;
            segs = [head];
        }
        var path = namespace === null ? [] : segs;
        var leaf;
        if (value !== null) {
            leaf = value;
        } else if (path.length) {
            leaf = path[path.length - 1];
        } else {
            leaf = head;
        }
        if (leaf === '') {
            leaf = raw;
        }
        return {
            raw: raw,
            namespace: namespace,
            path: path,
            above: value !== null ? path : path.slice(0, -1),
            value: value,
            leaf: leaf
        };
    }

    // TagChipTool::hue(): the hue the palette generator gives a taxonomy's
    // tags, each non-ASCII character folded to '?'
    function hue(str) {
        var sum = 0;
        Array.from(String(str).toLowerCase()).forEach(function (ch) {
            var cp = ch.codePointAt(0);
            sum += cp < 128 ? cp : 63;
        });
        return Math.round((sum % 100) * 3.6);
    }

    // GalaxyColour::hue(): a 31-multiplier rolling hash over the UTF-8 bytes
    function galaxyHue(name) {
        var bytes = unescape(encodeURIComponent(String(name || '')));
        var h = 0;
        for (var i = 0; i < bytes.length; i++) {
            h = (h * 31 + bytes.charCodeAt(i)) % 2147483648;
        }
        return h % 360;
    }

    function hueSat(hex) {
        var c = String(hex || '').replace(/^#/, '');
        if (c.length === 3) {
            c = c[0] + c[0] + c[1] + c[1] + c[2] + c[2];
        }
        if (!/^[0-9a-fA-F]{6}$/.test(c)) {
            return {h: 0, s: 0};
        }
        var r = parseInt(c.slice(0, 2), 16) / 255;
        var g = parseInt(c.slice(2, 4), 16) / 255;
        var b = parseInt(c.slice(4, 6), 16) / 255;
        var max = Math.max(r, g, b);
        var min = Math.min(r, g, b);
        var d = max - min;
        if (d === 0) {
            return {h: 0, s: 0};
        }
        var l = (max + min) / 2;
        var s = d / (1 - Math.abs(2 * l - 1));
        var h;
        if (max === r) {
            h = ((g - b) / d) % 6;
        } else if (max === g) {
            h = (b - r) / d + 2;
        } else {
            h = (r - g) / d + 4;
        }
        h = Math.round(h * 60);
        return {h: ((h % 360) + 360) % 360, s: Math.round(s * 100)};
    }

    // [hue, saturation, stored colour, worn as a tint (TLP, PAP...)]
    function hueOf(p, colour) {
        var semantic = p.namespace !== null &&
            semanticNamespaces().indexOf(p.namespace.toLowerCase()) !== -1;
        if (isHex(colour)) {
            var declared = hueSat(colour);
            return [declared.h, declared.s < 15 ? '0%' : '62%', String(colour).toLowerCase(), semantic];
        }
        if (p.namespace === null || semantic) {
            return [0, '0%', null, false];
        }
        return [hue(p.namespace), '62%', null, false];
    }

    // TagChipHelper::groupHue(): [style, varied]
    function groupHue(namespace, rows) {
        var first = rows[0].x || {};
        if (first.hue !== undefined) {
            return ['--hg-h:' + first.hue + ';--hg-s:62%', false];
        }
        var varied = semanticNamespaces().indexOf(String(namespace).toLowerCase()) !== -1;
        var base = null;
        var coloured = false;
        for (var i = 0; i < rows.length; i++) {
            var colour = rows[i].tag.colour;
            if (!isHex(colour)) continue;
            coloured = true;
            var c = hueSat(colour);
            if (c.s < 15) continue;
            if (base === null) {
                base = c.h;
                continue;
            }
            var d = Math.abs(c.h - base) % 360;
            if (Math.min(d, 360 - d) > 25) {
                varied = true;
                break;
            }
        }
        if (base === null && coloured) {
            return ['--hg-h:0;--hg-s:0%', varied];
        }
        return ['--hg-h:' + (base === null ? hue(namespace) : base) + ';--hg-s:62%', varied];
    }

    function normalise(tag) {
        if (tag && tag.Tag) {
            var t = Object.assign({}, tag.Tag);
            if (tag.local !== undefined) t.local = tag.local;
            if (tag.relationship_type !== undefined) t.relationship_type = tag.relationship_type;
            return t;
        }
        return tag;
    }

    function numeral(nv, over) {
        return '<span class="hg-n' + (over ? ' is-over' : '') + '" title="Numerical value: ' + esc(nv) + '">' +
            esc(over ? nv + '↑' : nv) + '</span>';
    }

    function iconHtml(x) {
        return x && x.iconClass ? '<i class="hg-icon ' + esc(x.iconClass) + '" aria-hidden="true"></i>' : '';
    }

    // x carries a cluster's own hue, icon, link, title and unit attributes
    function renderChip(tag, p, mode, opts, x) {
        x = x || {};
        var display = opts.display || 'full';
        var isLocal = !!(tag.local && tag.local !== '0');
        var rel = tag.relationship_type ? String(tag.relationship_type) : null;
        var member = mode === 'member';
        // A free-text tag has no ancestry, and a member's namespace is
        // already in the block's header
        var showPath = display === 'full' &&
            (member ? p.above.length > 0 : p.namespace !== null);
        var stacked = display !== 'swatch' && !!(showPath || rel);
        var inline = stacked && !!opts.inline && !member;
        var nvRaw = tag.numerical_value;
        var hasNv = nvRaw !== null && nvRaw !== undefined && nvRaw !== '' && !isNaN(Number(nvRaw)) &&
            display !== 'swatch';
        var nv = hasNv ? Number(nvRaw) : null;
        var over = hasNv && (nv > 100 || nv < 0);
        var hs = x.hue !== undefined ? [x.hue, '62%', null, false] : hueOf(p, tag.colour);

        var classes = ['hg-chip'];
        if (isLocal) classes.push('is-local');
        if (display === 'swatch') {
            classes.push('is-swatch');
        } else if (!stacked) {
            classes.push(member || display !== 'full' ? 'is-tight' : 'is-single');
        } else if (inline) {
            classes.push('is-inline');
        } else if (!member) {
            classes.push('is-stacked');
        }
        if (hasNv) classes.push('has-meter');
        if (hs[2]) {
            classes.push(hs[3] ? 'has-colour' : 'is-own');
            if (hs[1] === '0%') classes.push('is-neutral');
        }

        var inner = '';
        if (display !== 'swatch') {
            if (stacked) {
                var rail = '';
                if (rel) {
                    rail += '<span class="hg-rel" title="Relationship: ' + esc(rel) + '">' + esc(rel) + '</span>';
                }
                if (showPath) {
                    var segs = p.above.slice();
                    var path = member
                        ? esc(segs.shift())
                        : iconHtml(x) + '<b class="hg-ns">' + esc(p.namespace) + '</b>';
                    segs.forEach(function (seg) {
                        path += '<i class="hg-sep">&rsaquo;</i>' + esc(seg);
                    });
                    rail += '<span class="hg-path">' + path + '</span>';
                }
                if (hasNv && !inline) rail += numeral(nv, over);
                inner += '<span class="hg-rail">' + rail + '</span>';
            }
            var tail = '<span class="hg-leaf">' + esc(p.leaf) + '</span>';
            if (hasNv && (!stacked || inline)) tail += numeral(nv, over);
            if (isLocal) {
                tail += '<span class="hg-flag" title="' + (x.galaxy ? 'Local cluster' : 'Local tag') + '">local</span>';
            }
            inner += '<span class="hg-tail">' + tail + '</span>';
            if (hasNv) {
                var fill = over ? 100 : Math.max(0, Math.min(100, Math.round(nv)));
                inner += '<span class="hg-meter' + (over ? ' is-over' : '') + '" aria-hidden="true">' +
                    '<i style="width:' + fill + '%"></i></span>';
            }
        }

        var title = (rel ? rel + ': ' : '') + (x.title || p.raw) + (isLocal ? ' (local)' : '') +
            (x.note ? '\n\n' + x.note : '');
        var attrs = 'class="' + classes.join(' ') + '" style="--hg-h:' + hs[0] + ';--hg-s:' + hs[1] +
            (hs[2] ? ';--hg-c:' + hs[2] : '') + '" title="' + esc(title) + '"' + (display === 'swatch' ? ' aria-label="' + esc(title) + '"' : '');
        var searchUrl = opts.searchUrl === undefined ? '/events/index/searchtag:' : opts.searchUrl;
        var out;
        if (tag.id) {
            attrs += ' data-tag-id="' + parseInt(tag.id, 10) + '"';
        }
        var href = typeof opts.href === 'function' ? opts.href(x.source || tag) : null;
        if (!href && !opts.href && 'href' in x) {
            href = x.href;
        } else if (!href && !opts.href && tag.id && searchUrl) {
            href = (typeof baseurl !== 'undefined' ? baseurl : '') + searchUrl + parseInt(tag.id, 10);
        }
        if (href) {
            out = '<a href="' + esc(href) + '" ' + attrs + '>' + inner + '</a>';
        } else {
            out = '<span ' + attrs + '>' + inner + '</span>';
        }
        var unit = x.unit || 'data-tag-item data-tag-name="' + esc(p.raw.toLowerCase()) + '"';
        return '<span class="hg-unit" ' + unit + '>' + out + '</span>';
    }

    function wrap(body, opts) {
        return '<span class="hinge-tags' + (opts.cls ? ' ' + esc(opts.cls) : '') + '">' + body + '</span>';
    }

    function chip(tag, opts) {
        opts = opts || {};
        tag = normalise(tag);
        if (!tag || !tag.name) return '';
        return wrap(renderChip(tag, parse(tag.name), 'flow', opts), opts);
    }

    function renderRows(rows, opts) {
        var display = opts.display || 'full';
        var grouping = opts.group !== false && display === 'full';
        var minGroup = opts.minGroup || 2;
        var wideAt = opts.wideAt || 8;
        var groups = [];
        var byKey = {};
        rows.forEach(function (row) {
            var p = row.parsed;
            var x = row.x || {};
            var key;
            if (p.namespace === null || !grouping) {
                key = '\0' + groups.length;
            } else if (x.groupKey !== undefined) {
                key = '\u0002' + x.groupKey;
            } else {
                key = '\u0001' + p.namespace.toLowerCase();
            }
            if (!byKey[key]) {
                byKey[key] = {namespace: p.namespace, galaxy: x.galaxy || null, rows: []};
                groups.push(byKey[key]);
            }
            byKey[key].rows.push(row);
        });
        var body = '';
        groups.forEach(function (g) {
            if (grouping && g.namespace !== null && g.rows.length >= minGroup) {
                var first = g.rows[0].x || {};
                var gh = groupHue(g.namespace, g.rows);
                var classes = ['hg-group'];
                if (g.rows.length >= wideAt) classes.push('is-wide');
                if (gh[1]) classes.push('is-varied');
                var head = iconHtml(first);
                if (g.galaxy && g.galaxy.href) {
                    head += '<a class="hg-hns" href="' + esc(g.galaxy.href) + '" title="View galaxy">' +
                        esc(g.namespace) + '</a>';
                } else {
                    head += '<b class="hg-hns">' + esc(g.namespace) + '</b>';
                }
                head += '<span class="hg-count">' + g.rows.length + '</span>';
                var members = '';
                g.rows.forEach(function (row) {
                    members += renderChip(row.tag, row.parsed, 'member', opts, row.x);
                });
                body += '<span class="' + classes.join(' ') + '" style="' + gh[0] +
                    '" title="' + esc(g.namespace) + '"' +
                    (g.galaxy ? ' data-galaxy-group data-galaxy-name="' + esc(g.galaxy.name.toLowerCase()) + '"' : '') +
                    '><span class="hg-head">' + head + '</span><span class="hg-members">' + members +
                    '</span></span>';
            } else {
                g.rows.forEach(function (row) {
                    body += renderChip(row.tag, row.parsed, 'flow', opts, row.x);
                });
            }
        });
        return body ? wrap(body, opts) : '';
    }

    function collection(tags, opts) {
        opts = opts || {};
        var rows = [];
        (tags || []).forEach(function (raw) {
            var tag = normalise(raw);
            if (!tag || !tag.name) return;
            rows.push({tag: tag, parsed: parse(tag.name)});
        });
        return renderRows(rows, opts);
    }

    function clusterRow(c) {
        var value = String((c && (c.value !== undefined ? c.value : c.name)) || '').trim();
        if (!value) return null;
        var galaxy = String(c.galaxy || '').trim();
        var base = typeof baseurl !== 'undefined' ? baseurl : '';
        var id = parseInt(c.id, 10);
        var galaxyId = parseInt(c.galaxy_id, 10);
        var note = String(c.description || '').trim();
        if (note.length > 300) note = note.slice(0, 300).trim() + '…';
        return {
            tag: {
                id: c.tag_id,
                name: value,
                local: c.local,
                relationship_type: c.relationship_type
            },
            parsed: {
                raw: value,
                namespace: galaxy || null,
                path: [],
                above: [],
                value: value,
                leaf: value
            },
            x: {
                source: c,
                hue: c.hue !== undefined && c.hue !== null ? c.hue : galaxyHue(galaxy),
                iconClass: c.iconClass || null,
                href: id ? base + '/galaxy_clusters/view/' + id : null,
                title: galaxy ? galaxy + ' › ' + value : value,
                note: note,
                groupKey: galaxyId || galaxy.toLowerCase(),
                galaxy: {name: galaxy, href: galaxyId ? base + '/galaxies/view/' + galaxyId : null},
                unit: 'data-cluster-item data-cluster-name="' + esc(value.toLowerCase()) +
                    '" data-galaxy-name="' + esc(galaxy.toLowerCase()) + '"' +
                    (id ? ' data-cluster-id="' + id + '"' : '')
            }
        };
    }

    function cluster(c, opts) {
        opts = opts || {};
        var row = clusterRow(c);
        if (!row) return '';
        return wrap(renderChip(row.tag, row.parsed, 'flow', opts, row.x), opts);
    }

    function clusters(list, opts) {
        return renderRows((list || []).map(clusterRow).filter(Boolean), opts || {});
    }

    function isHex(c) {
        return /^#[0-9a-f]{3}(?:[0-9a-f]{3})?$/i.test(String(c || ''));
    }

    function isLocal(v) {
        return !!(v && v !== '0');
    }

    function natural(a, b) {
        return String(a).localeCompare(String(b), undefined, {numeric: true, sensitivity: 'base'});
    }

    function titleOf(row) {
        var x = row.x || {};
        var title = x.title || row.parsed.raw;
        if (row.tag.relationship_type) title = row.tag.relationship_type + ': ' + title;
        if (isLocal(row.tag.local)) title += ' (local)';
        if (x.note) title += '\n\n' + x.note;
        return title;
    }

    function renderCard(group, style) {
        var coded = 0;
        var items = group.rows.map(function (row, i) {
            var p = row.parsed;
            var nv = row.tag.numerical_value;
            var item = {
                i: i,
                row: row,
                name: p.leaf,
                code: '',
                right: nv !== null && nv !== undefined && nv !== '' && !isNaN(Number(nv)) ? String(Number(nv)) : '',
                path: p.above.join(' › ')
            };
            var m = /^(.*\S)\s+-\s+(\S*\d\S*)$/.exec(p.leaf);
            if (m) {
                item.name = m[1];
                item.code = item.right = m[2];
                coded++;
            }
            return item;
        });
        var byId = coded > 1;
        items.sort(function (a, b) {
            if (byId && (a.code === '') !== (b.code === '')) return a.code === '' ? 1 : -1;
            return (byId ? natural(a.code, b.code) : 0) || natural(a.path, b.path) ||
                natural(a.name, b.name) || a.i - b.i;
        });

        var codes = {};
        if (byId) items.forEach(function (item) { if (item.code) codes[item.code] = true; });
        var families = [];
        items.forEach(function (item) {
            var last = families[families.length - 1];
            var dot = item.code.lastIndexOf('.');
            var parent = dot > 0 ? item.code.slice(0, dot) : '';
            if (parent && codes[parent] && last) {
                item.parent = parent;
                last.items.push(item);
            } else if (item.path !== '' && last && last.path === item.path) {
                last.items.push(item);
            } else {
                families.push({path: item.path, items: [item]});
            }
        });

        var rels = {};
        items.forEach(function (item) { rels[String(item.row.tag.relationship_type || '')] = true; });
        var relKeys = Object.keys(rels);
        var sharedRel = relKeys.length === 1 ? relKeys[0] : '';
        var nameWidth = 0;
        var rightWidth = 0;
        var list = '';
        families.forEach(function (family) {
            var headed = family.path !== '' && family.items.length > 1;
            list += '<li class="hg-fam">';
            if (headed) list += '<div class="hg-fam-head">' + esc(family.path) + '</div>';
            family.items.forEach(function (item) {
                var sub = headed || !!item.parent;
                var prefix = !headed && item.path !== '' ? item.path : '';
                nameWidth = Math.max(nameWidth, Array.from(prefix + item.name).length + (prefix ? 1 : 0) + (sub ? 2 : 0));
                rightWidth = Math.max(rightWidth, Array.from(item.right).length);
                var tag = item.row.tag;
                var rel = sharedRel === '' ? String(tag.relationship_type || '') : '';
                var name = (rel ? '<span class="hg-rel">' + esc(rel) + '</span> ' : '') +
                    (prefix ? '<span class="hg-row-path">' + esc(prefix) + '</span> ' : '') + esc(item.name);
                var right = esc(item.right);
                if (item.parent) {
                    right = '<span class="hg-code-up">' + esc(item.parent) + '</span>' + esc(item.right.slice(item.parent.length));
                }
                var tagId = parseInt(tag.id, 10);
                list += '<div class="hg-row' + (sub ? ' is-sub' : '') + '" title="' + esc(titleOf(item.row)) + '"' +
                    (tagId ? ' data-tag-id="' + tagId + '"' : '') +
                    (group.ownColour && isHex(tag.colour) ? ' style="--tc:' + String(tag.colour).toLowerCase() + '"' : '') +
                    '><span class="hg-name">' + name + '</span>' +
                    (isLocal(tag.local) ? '<span class="hg-flag">local</span>' : '') +
                    (item.right === '' ? '' : '<span class="hg-lead"></span><code class="hg-code">' + right + '</code>') +
                    '</div>';
            });
            list += '</li>';
        });

        var count = items.length;
        return '<div class="hinge-tags hg-card' + (group.ownColour ? ' is-own' : '') + '" style="' + style + '">' +
            '<div class="hg-card-head">' + (sharedRel ? '<span class="hg-rel">' + esc(sharedRel) + '</span>' : '') +
            iconHtml(group.rows[0].x) + '<b class="hg-hns">' + esc(group.namespace) + '</b>' +
            '<span class="hg-fold-n">' + count + '</span>' +
            (byId ? '<span class="hg-card-note">by ID</span>' : '') + '</div>' +
            '<ol class="hg-list" data-cols="' + (count > 24 ? 3 : (count > 10 ? 2 : 1)) + '" style="--hg-namew:' +
            Math.min(44, Math.max(12, nameWidth)) + 'ch;--hg-codew:' + rightWidth + 'ch">' + list + '</ol></div>';
    }

    // TagChipHelper::lists(): the reference lists a folded block or a
    // popover opens onto, one per namespace or galaxy, in order of appearance
    function lists(tags, clusterList, opts) {
        opts = opts || {};
        var rows = [];
        (tags || []).forEach(function (raw) {
            var tag = normalise(raw);
            if (!tag || !tag.name || !String(tag.name).trim()) return;
            rows.push({tag: tag, parsed: parse(tag.name)});
        });
        (clusterList || []).forEach(function (c) {
            var row = clusterRow(c);
            if (row) rows.push(row);
        });
        var groups = [];
        var byKey = {};
        rows.forEach(function (row) {
            var x = row.x || {};
            var namespace = row.parsed.namespace;
            var key = x.groupKey !== undefined
                ? '\u0002' + x.groupKey
                : '\u0001' + String(namespace === null ? '' : namespace).toLowerCase();
            if (!byKey[key]) {
                byKey[key] = {namespace: namespace === null ? 'Tags' : namespace, galaxy: x.galaxy || null, rows: []};
                groups.push(byKey[key]);
            }
            byKey[key].rows.push(row);
        });
        return groups.map(function (group) {
            var first = group.rows[0].x || {};
            var style = groupHue(group.namespace, group.rows)[0];
            if (opts.ownColour && first.hue === undefined) {
                group.ownColour = true;
                var colours = {};
                group.rows.forEach(function (row) { colours[String(row.tag.colour).toLowerCase()] = true; });
                var keys = Object.keys(colours);
                if (keys.length === 1 && isHex(keys[0])) style += ';--hg-c:' + keys[0];
            }
            return renderCard(group, style);
        }).join('');
    }

    root.TagChips = {
        chip: chip,
        collection: collection,
        cluster: cluster,
        clusters: clusters,
        lists: lists,
        parse: parse,
        hue: hue,
        galaxyHue: galaxyHue
    };
})(window);

/*
 * A collection's "+N" toggle, and the popover listing a folded block's
 * members. Index rows are re-rendered by AJAX, so both are delegated and the
 * popover is built on first hover or focus. Bootstrap's hover trigger closes
 * as soon as the pointer leaves the strip, so the popover is driven here and
 * held open while the pointer is over it.
 */
(function () {
    'use strict';

    var HIDE_DELAY = 160;

    document.addEventListener('click', function (e) {
        var toggle = e.target.closest ? e.target.closest('.hg-overflow') : null;
        if (!toggle) return;
        e.stopPropagation();
        var root = toggle.closest('.hinge-tags');
        var open = root.classList.toggle('is-open');
        toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
        toggle.textContent = open ? '−' : '+' + toggle.dataset.hidden;
    });

    function tipOf(strip) {
        var id = strip.getAttribute('aria-describedby');
        return id ? document.getElementById(id) : null;
    }

    function setup(strip) {
        if (strip._hgFold) return strip._hgFold;
        var template = strip.parentNode.querySelector('template');
        var state = {open: false, timer: null};
        var popover = new bootstrap.Popover(strip, {
            trigger: 'manual',
            html: true,
            content: template.content.cloneNode(true).firstElementChild,
            placement: 'bottom',
            fallbackPlacements: ['top', 'right', 'left'],
            container: 'body',
            customClass: 'hg-pop',
            offset: [0, 6],
        });
        function cancel() {
            clearTimeout(state.timer);
        }
        state.show = function () {
            cancel();
            if (!state.open) {
                state.open = true;
                popover.show();
            }
        };
        state.hide = function (now) {
            cancel();
            var go = function () {
                state.open = false;
                popover.hide();
            };
            if (now) go(); else state.timer = setTimeout(go, HIDE_DELAY);
        };
        strip.addEventListener('inserted.bs.popover', function () {
            var tip = tipOf(strip);
            if (!tip || tip._hgFold) return;
            tip._hgFold = true;
            tip.addEventListener('mouseenter', cancel);
            tip.addEventListener('mouseleave', function () { state.hide(); });
        });
        strip.addEventListener('shown.bs.popover', function () {
            strip.setAttribute('aria-expanded', 'true');
        });
        strip.addEventListener('hidden.bs.popover', function () {
            strip.setAttribute('aria-expanded', 'false');
        });
        strip.addEventListener('mouseleave', function () { state.hide(); });
        strip.addEventListener('focusout', function (e) {
            var tip = tipOf(strip);
            if (!tip || !tip.contains(e.relatedTarget)) state.hide();
        });
        strip.addEventListener('keydown', function (e) {
            if (e.key === 'Escape' && state.open) {
                e.stopPropagation();
                state.hide(true);
            }
        });
        strip._hgFold = state;
        return state;
    }

    function lazy(e) {
        var strip = e.target && e.target.closest ? e.target.closest('.hg-strip') : null;
        if (strip && typeof bootstrap !== 'undefined') setup(strip).show();
    }
    document.addEventListener('mouseenter', lazy, true);
    document.addEventListener('focusin', lazy);
})();
