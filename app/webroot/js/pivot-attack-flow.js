// Event Pivot Explorer: a directed layout of the visible graph.
(function () {
    'use strict';

    // Only relationships with known direction impose an order. In a graph
    // without sequence data, use the direction of the explicit references.
    var direction = new Map([
        ['followed-by', 1], ['led-to', 1], ['precedes', 1], ['causes', 1],
        ['follows', -1], ['preceded-by', -1], ['caused-by', -1]
    ]);

    // Assign each shared neighbour once, after the main path is fixed.
    function disclose(items, path, mode, expanded) {
        var groups = new Map(), hidden = new Set(), queue = [];
        if (mode === 'all' || path.length < 2) {
            return { groups: groups, hidden: hidden };
        }
        items.forEach(function (item) {
            var data = item.node.getData && item.node.getData();
            if (item.main || (mode === 'compact' && (item.sequence || (data && data.name === 'attack-step')))) {
                queue.push(item);
                item.anchor = item;
            }
        });
        for (var i = 0; i < queue.length; i++) {
            var owner = queue[i];
            owner.adjacent.forEach(function (item) {
                if (item.anchor) return;
                item.anchor = owner.anchor;
                queue.push(item);
                var key = item.anchor.node.id;
                if (!groups.has(key)) groups.set(key, []);
                groups.get(key).push(item);
                if (!expanded.has(key)) hidden.add(item.node.id);
            });
        }
        return { groups: groups, hidden: hidden };
    }

    function arrange(nodes, edges, startId, mode = 'all', expanded = new Set()) {
        var items = new Map();
        nodes.forEach(function (node) {
            var box = node.getBorderBox && node.getBorderBox();
            items.set(node.id, {
                node: node, adjacent: [], next: [], rank: 0, depth: 0, cursor: 0,
                width: Math.max(218, box ? box.halfWidth * 2 : 0),
                height: Math.max(110, box ? box.halfHeight * 2 : 0)
            });
        });
        var ordered = [], references = [];
        edges.forEach(function (edge) {
            var from = items.get(edge.from.id), to = items.get(edge.to.id);
            if (!from || !to || from === to) return;
            from.adjacent.push(to);
            to.adjacent.push(from);
            var data = edge.getData() || {};
            var name = String(data.relationship_type || data.label || '').trim().toLowerCase();
            var sign = direction.get(name);
            // Hints apply only to attachments, never to sequence selection.
            if (['mitigates', 'prevents', 'detects', 'responds-to'].includes(name)) from.control = true;
            if (['mitigated-by', 'prevented-by', 'detected-by', 'responded-to-by'].includes(name)) to.control = true;
            if (['uses', 'exploits', 'supported-by'].includes(name)) to.evidence = true;
            if (['used-by', 'exploited-by', 'supports'].includes(name)) from.evidence = true;
            if (sign) ordered.push(sign > 0 ? [from, to] : [to, from]);
            else if (data.kind === 'object-reference' || data.kind === 'analyst-relationship') {
                references.push([from, to]);
            }
        });
        var links = ordered.length ? ordered : references;
        links.forEach(function (pair) {
            pair[0].next.push(pair[1]);
            pair[0].sequence = pair[1].sequence = true;
            pair[1].incoming = true;
        });

        // Stable depth-first finish order. Ignore back edges for ranking only,
        // keeping loops visible. An explicit start gets first choice of branch.
        var start = items.get(startId);
        var finished = [];
        function visit(root) {
            if (root.seen) return;
            var stack = [root];
            root.seen = true;
            while (stack.length) {
                var current = stack[stack.length - 1];
                var child = current.next[current.cursor];
                if (!child) {
                    finished.push(stack.pop());
                    continue;
                }
                current.cursor++;
                if (!child.seen) {
                    child.seen = true;
                    stack.push(child);
                }
            }
        }
        if (start) visit(start);
        items.forEach(function (item) { if (item.sequence && !item.incoming) visit(item); });
        items.forEach(function (item) { if (item.sequence) visit(item); });
        var longest = start;
        finished.forEach(function (item, index) {
            item.order = index;
            item.next.forEach(function (child) {
                if (child.order < index && child.depth + 1 > item.depth) {
                    item.depth = child.depth + 1;
                    item.continuation = child;
                }
            });
            if (!start && (!longest || item.depth > longest.depth)) longest = item;
        });
        var path = [];
        for (var step = longest; step; step = step.continuation) {
            step.main = true;
            path.push(step);
        }
        finished.reverse().forEach(function (item) {
            item.next.forEach(function (child) {
                if (child.order < item.order && child !== start) {
                    child.rank = Math.max(child.rank, item.rank + 1);
                }
            });
        });

        // Reserve a continuous lane for each branch, starting with the main
        // path. Grow the remaining lanes alternately above and below it.
        var queue = [], occupied = new Map(), columns = [];
        function place(item, lane) {
            item.lane = lane;
            occupied.set(lane, item.rank);
            if (!columns[item.rank]) columns[item.rank] = [];
            columns[item.rank].push(item);
            queue.push(item);
        }
        path.forEach(function (item) { place(item, 0); });
        function branch(item, near) {
            if (item.lane !== undefined) return;
            var lane = near || 1;
            // A fork of a secondary branch must stay on its parent's
            // side, otherwise its connectors cut across the main path.
            while (occupied.get(lane) >= item.rank) {
                if (near) lane += Math.sign(near);
                else lane = lane > 0 ? -lane : 1 - lane;
            }
            while (item && item.lane === undefined) {
                place(item, lane);
                item = item.continuation;
            }
        }
        for (var i = 0; i < queue.length; i++) {
            var parent = queue[i];
            parent.next.forEach(function (child) { branch(child, parent.lane); });
        }
        finished.forEach(function (item) { branch(item, 1); });

        // Keep each chain intact. Exchange entire tracks only if that
        // removes inversions between consecutive columns. Shared forks
        // aren't crossings. Never move a track through the spine.
        var spans = new Map(), lanes = new Set();
        items.forEach(function (a) {
            if (a.lane) lanes.add(a.lane);
            a.next.forEach(function (b) {
                if (b.rank !== a.rank + 1) return;
                if (!spans.has(a.rank)) spans.set(a.rank, []);
                spans.get(a.rank).push([a, b]);
            });
        });
        var order = new Map();
        lanes.forEach(function (lane) { order.set(lane, lane); });
        order.set(0, 0);
        function inversions() {
            var count = 0;
            spans.forEach(function (links) {
                for (var i = 0; i < links.length; i++) {
                    for (var j = 0; j < i; j++) {
                        var a = links[i], b = links[j];
                        if ((order.get(a[0].lane) - order.get(b[0].lane)) *
                            (order.get(a[1].lane) - order.get(b[1].lane)) < 0) count++;
                    }
                }
            });
            return count;
        }
        if (lanes.size <= 24 && links.length < 300) {
            var score = inversions();
            lanes.forEach(function (a) {
                lanes.forEach(function (b) {
                    if (!score || a >= b || a * b < 0) return;
                    var x = order.get(a), y = order.get(b);
                    order.set(a, y);
                    order.set(b, x);
                    var candidate = inversions();
                    if (candidate < score) score = candidate;
                    else { order.set(a, x); order.set(b, y); }
                });
            });
            items.forEach(function (item) {
                if (item.lane) item.lane = order.get(item.lane);
            });
        }

        // Breadth-first attachment keeps multi-hop evidence by its nearest
        // sequence step. Pack disconnected records separately below the flow.
        for (var j = 0; j < queue.length; j++) {
            var owner = queue[j];
            owner.adjacent.forEach(function (item) {
                if (item.lane !== undefined) return;
                item.rank = owner.rank;
                item.support = true;
                var lane = owner.lane;
                if (ordered.length) {
                    var data = item.node.getData && item.node.getData();
                    var template = data && data.name;
                    if (template === 'course-of-action' || item.control) lane = 1;
                    else if (item.evidence || ['vulnerability', 'file', 'network-traffic', 'log'].includes(template)) lane = -1;
                    // Centre shared attachments among the sequence steps they
                    // touch. Ignore other attachments and disconnected nodes.
                    var ranks = item.adjacent.filter(function (n) { return n.sequence; })
                        .map(function (n) { return n.rank; }).sort(function (a, b) { return a - b; });
                    if (ranks.length > 1) {
                        var mid = Math.floor(ranks.length / 2);
                        item.rank = Math.round((ranks[mid] + ranks[ranks.length - 1 - mid]) / 2);
                    }
                }
                place(item, lane);
            });
        }
        var loose = 0;
        var wrap = Math.max(1, Math.ceil(Math.sqrt(items.size - queue.length)));
        items.forEach(function (root) {
            if (root.lane !== undefined) return;
            var group = [root];
            root.queued = true;
            for (var k = 0; k < group.length; k++) {
                var item = group[k];
                item.rank = loose++ % wrap;
                item.support = true;
                place(item, 0);
                item.adjacent.forEach(function (other) {
                    if (other.queued || other.lane !== undefined) return;
                    other.queued = true;
                    group.push(other);
                });
            }
        });

        // Keep column widths stable as groups expand, but reserve vertical
        // space only for visible cards. Spine only packs branches tightly.
        var view = disclose(items, path, mode, expanded);
        // Give each parallel sequence a consistent row even when the
        // neighbouring branch ends or a card expands in just one column.
        var heights = new Map(), centres = new Map();
        if (ordered.length && mode !== 'spine') {
            items.forEach(function (item) {
                if (item.sequence) heights.set(item.lane, Math.max(heights.get(item.lane) || 0, item.height));
            });
            [-1, 1].forEach(function (side) {
                var offset = (heights.get(0) || 0) / 2 + 52;
                for (var lane = side; heights.has(lane); lane += side) {
                    centres.set(lane, side * (offset + heights.get(lane) / 2));
                    offset += heights.get(lane) + 52;
                }
            });
        }
        var x = 0;
        columns.forEach(function (column) {
            var width = column.reduce(function (max, item) { return Math.max(max, item.width); }, 0);
            var above = 0, below = 0;
            column.sort(function (a, b) {
                return Number(!!a.support) - Number(!!b.support) || Math.abs(a.lane) - Math.abs(b.lane);
            });
            column.forEach(function (item) {
                if (view.hidden.has(item.node.id)) return;
                item.x = x + width / 2;
                if (item.main) {
                    item.y = 0;
                    above = below = item.height / 2 + 52;
                } else if (item.sequence && centres.has(item.lane)) {
                    item.y = centres.get(item.lane);
                    if (item.lane < 0) above = -item.y + item.height / 2 + 52;
                    else below = item.y + item.height / 2 + 52;
                } else if (item.lane < 0 || (!item.lane && above < below)) {
                    item.y = -above - item.height / 2;
                    above += item.height + 52;
                } else {
                    item.y = below + item.height / 2;
                    below += item.height + 52;
                }
            });
            x += width + 100;
        });
        view.hidden.forEach(function (id) {
            var item = items.get(id);
            item.x = item.anchor.x;
            item.y = item.anchor.y;
        });
        return { items: items, path: path, groups: view.groups, hidden: view.hidden };
    }

    if (typeof module !== 'undefined' && module.exports) module.exports = arrange;
    else window.MispAttackFlow = install;

    // Keep the layout independent of routing. Test centre lines against
    // padded boxes, then clip the chosen route to the actual node borders.
    function routes(nodes, edges, drawer) {
        var boxes = nodes.map(function (n) {
            var b = n.getBorderBox() || {};
            return { n: n, x: n.x, y: n.y, w: b.halfWidth || 24, h: b.halfHeight || 24 };
        });
        var lookup = new Map(boxes.map(function (b) { return [b.n.id, b]; }));
        var result = new Map(), used = [], ports = new Map();
        function blocked(a, b, source, target) {
            return boxes.some(function (box) {
                if (box === source || box === target) return false;
                var low = 0, high = 1;
                function clip(start, delta, radius) {
                    if (!delta) return Math.abs(start) <= radius;
                    var u = (-radius - start) / delta, v = (radius - start) / delta;
                    low = Math.max(low, Math.min(u, v));
                    high = Math.min(high, Math.max(u, v));
                    return low <= high;
                }
                return clip(a[0] - box.x, b[0] - a[0], box.w + 12)
                    && clip(a[1] - box.y, b[1] - a[1], box.h + 12);
            });
        }
        function tracks(b, axis) {
            var values = [], size = axis === 'x' ? b.w : b.h;
            [24, 36, 48, 60, 72].forEach(function (gap) {
                values.push(b[axis] - size - gap, b[axis] + size + gap);
            });
            return values;
        }
        // Reserve straight links first, then route long forks before short ones.
        function priority(edge) {
            var a = lookup.get(edge.from.id), b = lookup.get(edge.to.id);
            if (!a || !b) return 0;
            if (a.y === b.y || a.x === b.x) return 1e6;
            return (relationshipRole(edge) === 'branch' ? 1e5 : 0) + Math.abs(a.y - b.y);
        }
        edges.slice().sort(function (a, b) { return priority(b) - priority(a); }).forEach(function (edge) {
            var s = lookup.get(edge.from.id), t = lookup.get(edge.to.id);
            if (!s || !t || s === t) return;
            var a = [s.x, s.y], b = [t.x, t.y];
            var fork = s.x !== t.x && s.y !== t.y && relationshipRole(edge) === 'branch';
            if (!fork && !blocked(a, b, s, t)) {
                if (s.x === t.x || s.y === t.y) {
                    var axis = s.y === t.y ? 0 : 1;
                    var pad = axis ? s.h : s.w;
                    used.push([axis, a[1-axis], Math.min(a[axis], b[axis])+pad, Math.max(a[axis], b[axis])-pad]);
                }
                return;
            }
            var best, cost = Infinity;
            function consider(points) {
                var score = points.length * 34, segments = [], label, longest = -Infinity;
                for (var i = 1; i < points.length; i++) {
                    var p = points[i - 1], q = points[i], last = i === points.length - 1;
                    var dx = q[0] - p[0], dy = q[1] - p[1], len = Math.abs(dx || dy);
                    if (len < 16 || blocked(p, q, i === 1 ? s : null, last ? t : null)) return;
                    var u = dx / len, v = dy / len;
                    if (i === 1 || last) {
                        var reach = drawer.borderReach(i === 1 ? s.n : t.n, i === 1 ? u : -u, i === 1 ? v : -v, last ? 8 : 4);
                        if (len - reach < 10) return;
                        if (last) q = points[i] = [q[0] - reach*u, q[1] - reach*v];
                        else p = points[0] = [p[0] + reach*u, p[1] + reach*v];
                        len -= reach;
                    }
                    score += len;
                    if (score >= cost) return;
                    var axis = dx ? 0 : 1;
                    var seg = [axis, p[1-axis], Math.min(p[axis], q[axis]), Math.max(p[axis], q[axis])];
                    used.forEach(function (other) {
                        if (other[0] !== axis && other[1] > seg[2] && other[1] < seg[3]
                            && seg[1] > other[2] && seg[1] < other[3]) score += 300;
                        if (other[0] === axis && Math.abs(other[1] - seg[1]) < 9
                            && Math.min(other[3], seg[3]) > Math.max(other[2], seg[2])) score += 160;
                    });
                    segments.push(seg);
                    var space = len + (dx && len > 90 ? 80 : 0);
                    if (space > longest) {
                        longest = space;
                        label = [(p[0]+q[0])/2, (p[1]+q[1])/2];
                    }
                }
                if (score < cost) {
                    cost = score;
                    best = { points: points, segments: segments, label: label };
                }
            }
            // Outer forks run on the far side of the port bank. Inner
            // forks peel off earlier, without crossing the outer tracks.
            if (fork && s.w >= 70) {
                var bank = [s.n.id, 'fork', Math.sign(t.y-s.y), Math.sign(t.x-s.x)].join(':');
                var slot = ports.get(bank) || 0;
                var shift = Math.sign(t.x-s.x) * Math.min(slot * 14, s.w-16);
                ports.set(bank, slot+1);
                consider([[s.x+shift,s.y], [s.x+shift,t.y], b]);
            }
            var sx = tracks(s, 'x'), tx = tracks(t, 'x');
            var sy = tracks(s, 'y'), ty = tracks(t, 'y');
            sx.concat(tx).forEach(function (x) { consider([a, [x,s.y], [x,t.y], b]); });
            sy.concat(ty).forEach(function (y) { consider([a, [s.x,y], [t.x,y], b]); });
            if (!best || s.x !== t.x && s.y !== t.y) {
                sx.forEach(function (x) {
                    ty.forEach(function (y) { consider([a, [x,s.y], [x,y], [t.x,y], b]); });
                });
                sy.forEach(function (y) {
                    tx.forEach(function (x) { consider([a, [s.x,y], [x,y], [x,t.y], b]); });
                });
            }
            if (!best) return;
            used.push.apply(used, best.segments);
            var pts = best.points, path;
            // Leave the centre of each side free for direct arrows.
            function offsetPort(box, end, near, far) {
                if (box.w < 70 || box.h < 36) return;
                var axis = end[0] === near[0] ? 0 : 1;
                var sign = Math.sign(far[axis] - near[axis]);
                var key = [box.n.id, axis, Math.sign(end[1-axis] - box[axis ? 'x' : 'y']), sign].join(':');
                var count = ports.get(key) || 0;
                var shift = Math.min(22 + count * 12, (axis ? box.h : box.w) - 14);
                if (Math.abs(far[axis] - near[axis]) < shift + 18) return;
                ports.set(key, count + 1);
                end[axis] += shift * sign;
                near[axis] += shift * sign;
            }
            if (pts.length > 3) offsetPort(s, pts[0], pts[1], pts[2]);
            if (pts.length > 3) offsetPort(t, pts[pts.length-1], pts[pts.length-2], pts[pts.length-3]);
            path = 'M' + pts[0];
            // Centre vertical labels in a gap between rows.
            var x = best.label[0], y = best.label[1];
            for (var k = 1; k < pts.length - 2; k++) {
                var start = pts[k], finish = pts[k+1];
                if (start[0] !== x || finish[0] !== x) continue;
                for (var delta = 0; delta < 120; delta += 6) {
                    var slot = [y - delta, y + delta].find(function (candidate) {
                        return candidate > Math.min(start[1], finish[1]) + 14
                            && candidate < Math.max(start[1], finish[1]) - 14
                            && !boxes.some(function (box) {
                                return Math.abs(box.x - x) < box.w + 54 && Math.abs(box.y - candidate) < box.h + 12;
                            });
                    });
                    if (slot !== undefined) { best.label[1] = slot; break; }
                }
            }
            for (var i = 1; i < pts.length - 1; i++) {
                var corner = pts[i];
                function inset(p) {
                    return corner.map(function (value, j) { return value + 7 * Math.sign(p[j] - value); });
                }
                path += ' L' + inset(pts[i-1]) + ' Q' + corner + ' ' + inset(pts[i+1]);
            }
            result.set(edge.id, { path: path + ' L' + pts[pts.length-1], label: best.label });
        });
        return result;
    }

    function relationshipRole(edge) {
        var data = edge.getData() || {};
        return roleFor(data.relationship_type || data.label || '');
    }
    function roleFor(label) {
        var name = String(label).trim().toLowerCase();
        if (direction.has(name)) return 'branch';
        if (['detects', 'detected-by'].includes(name)) return 'detection';
        if (['mitigates', 'mitigated-by', 'prevents', 'prevented-by', 'responds-to', 'responded-to-by'].includes(name)) return 'response';
        if (['exploits', 'exploited-by', 'uses', 'used-by'].includes(name)) return 'use';
        return 'support';
    }

    // Work in graph coordinates so gaps and labels follow pan and zoom.
    // Only straight runs participate. Leave Bézier bends and loops intact.
    function straightRuns(path) {
        var runs = [], last;
        (path.match(/[MLQAC][^MLQAC]*/g) || []).forEach(function (command) {
            var numbers = command.match(/-?(?:\d+\.?\d*|\.\d+)(?:e[-+]?\d+)?/gi);
            if (!numbers || numbers.length < 2) return;
            var x = Number(numbers[numbers.length - 2]), y = Number(numbers[numbers.length - 1]);
            if (last && command[0] === 'L') {
                var dx = x - last.x, dy = y - last.y, length = Math.hypot(dx, dy);
                if (length) runs.push({ x: last.x, y: last.y, dx: dx, dy: dy, length: length });
            }
            last = { x: x, y: y };
        });
        return runs;
    }

    function crossing(a, b) {
        var det = a.dx * b.dy - a.dy * b.dx;
        if (!det) return;
        var x = b.x - a.x, y = b.y - a.y;
        var t = (x * b.dy - y * b.dx) / det;
        var u = (x * a.dy - y * a.dx) / det;
        // Never cut back an arrowhead or imply a gap at a shared end.
        if (Math.min(t, 1-t) * a.length < 9 || Math.min(u, 1-u) * b.length < 5) return;
        return { x: a.x + t * a.dx, y: a.y + t * a.dy };
    }

    function svgChild(parent, tag, attrs) {
        var child = document.createElementNS('http://www.w3.org/2000/svg', tag);
        Object.keys(attrs).forEach(function (key) { child.setAttribute(key, attrs[key]); });
        parent.appendChild(child);
        return child;
    }

    function clearBridges(root) {
        root.querySelectorAll('.pe-flow-mask').forEach(function (el) { el.remove(); });
        root.querySelectorAll('[data-flow-gap]').forEach(function (el) {
            el.removeAttribute('mask');
            el.removeAttribute('data-flow-gap');
        });
    }

    function decorateFlow(root, nodes, edges) {
        clearBridges(root);
        var lines = [], obstacles = [], gaps = [], occupied = [];
        nodes.forEach(function (node) {
            var box = node.getBorderBox() || {};
            obstacles.push({ x: node.x, y: node.y, w: box.halfWidth || 24, h: box.halfHeight || 24 });
        });
        edges.forEach(function (edge) {
            var group = edge.getGraphElement(), path = group && group.querySelector('path');
            if (!path) return;
            var runs = straightRuns(path.getAttribute('d') || '');
            if (!runs.length) return;
            var role = group.dataset.flowRole;
            lines.push({ group: group, path: path, runs: runs, label: group.querySelector('g.label-container'),
                priority: role === 'spine' ? 2 : role === 'branch' ? 1 : 0 });
        });
        lines.sort(function (a, b) { return b.priority - a.priority; });
        lines.forEach(function (line, index) {
            var mask;
            for (var j = 0; j < index; j++) {
                var over = lines[j];
                line.runs.forEach(function (a) {
                    over.runs.forEach(function (b) {
                        var point = crossing(a, b);
                        if (!point) return;
                        if (!mask) {
                            var defs = line.path.ownerSVGElement.querySelector('defs');
                            var id = line.group.id + '-flow-gap';
                            var box = line.path.getBBox();
                            var bounds = { x: box.x - 18, y: box.y - 18, width: box.width + 36, height: box.height + 36 };
                            mask = svgChild(defs, 'mask', Object.assign({ id: id, class: 'pe-flow-mask', maskUnits: 'userSpaceOnUse' }, bounds));
                            svgChild(mask, 'rect', Object.assign({ fill: 'white' }, bounds));
                            line.path.setAttribute('mask', 'url(#' + id + ')');
                            line.path.setAttribute('data-flow-gap', '');
                        }
                        svgChild(mask, 'circle', { cx: point.x, cy: point.y, r: 5, fill: 'black' });
                        gaps.push({ x: point.x, y: point.y, w: 5, h: 5 });
                    });
                });
            }
        });

        // Allocate scarce slots first. Try centred positions before shifting
        // along a run, penalising any label that would hide another line.
        var labels = lines.filter(function (line) { return line.label && line.label.querySelector('rect'); });
        labels.forEach(function (line) {
            var rect = line.label.querySelector('rect');
            var w = Number(rect.getAttribute('width')) / 2, h = Number(rect.getAttribute('height')) / 2;
            line.slots = [];
            function overlaps(box, x, y) {
                return Math.abs(box.x - x) < box.w + w + 3 && Math.abs(box.y - y) < box.h + h + 3;
            }
            line.runs.forEach(function (run) {
                var count = Math.ceil(run.length / 10);
                for (var i = -count + 1; i < count; i++) {
                    var t = .5 + i / (2 * count);
                    var x = run.x + run.dx*t, y = run.y + run.dy*t;
                    if (obstacles.some(function (box) { return overlaps(box, x, y); })) continue;
                    var score = Math.abs(i) * 5 - Math.min(run.length, 250) / 8;
                    if (gaps.some(function (box) { return overlaps(box, x, y); })) score += 1000;
                    lines.forEach(function (other) {
                        if (other === line) return;
                        if (other.runs.some(function (r) {
                            // Separating axes of a rectangle and a segment.
                            return Math.abs(x-r.x-r.dx/2) < w+2+Math.abs(r.dx)/2 &&
                                Math.abs(y-r.y-r.dy/2) < h+2+Math.abs(r.dy)/2 &&
                                Math.abs((x-r.x)*r.dy-(y-r.y)*r.dx) < (w+2)*Math.abs(r.dy)+(h+2)*Math.abs(r.dx);
                        })) score += 500;
                    });
                    line.slots.push({ x: x, y: y, w: w, h: h, score: score });
                }
            });
            line.slots.sort(function (a, b) { return a.score - b.score; });
            line.free = function (slot) {
                return !occupied.some(function (box) { return overlaps(box, slot.x, slot.y); });
            };
        });
        labels.sort(function (a, b) { return a.slots.length - b.slots.length; });
        labels.forEach(function (line) {
            var slot = line.slots.find(line.free);
            if (!slot) return;
            occupied.push(slot);
            line.label.setAttribute('transform', 'translate(' + slot.x + ',' + slot.y + ')');
        });
    }

    // A drawn line can represent several original references, including
    // members of a closed Simplify group. Keep one preview per neighbour.
    function neighbours(node, edges) {
        var links = new Map();
        edges.forEach(function (edge) {
            var outgoing = edge.from.id === node.id;
            if (!outgoing && edge.to.id !== node.id) return;
            var other = outgoing ? edge.to : edge.from;
            if (other.id === node.id) return;
            if (!links.has(other.id)) links.set(other.id, { node: other, incoming: [], outgoing: [] });
            var data = edge.getData() || {};
            var entry = links.get(other.id);
            (outgoing ? entry.outgoing : entry.incoming).push(data.relationship_type || data.label || data.kind || 'related-to');
        });
        return Array.from(links.values());
    }
    arrange.neighbours = neighbours;

    function showCluster(canvas, node, links, edges, renderCard, onClose) {
        var expanded = new Set(), sides = [], focus, wires;
        function add(parent, tag, name, text) {
            var el = document.createElement(tag);
            el.className = 'pe-cluster-' + name;
            if (text) el.textContent = text;
            parent.appendChild(el);
            return el;
        }
        var layer = add(canvas, 'div', 'layer');
        var cluster = add(layer, 'section', 'cards');
        layer.setAttribute('role', 'dialog');
        layer.setAttribute('aria-label', 'Connected cards');
        var close = add(layer, 'button', 'close', 'Close ×');
        close.type = 'button';
        function dismiss() {
            resize.disconnect();
            cancelAnimationFrame(frame);
            layer.remove();
            onClose();
            document.removeEventListener('keydown', escape, true);
        }
        function escape(event) {
            if (event.key === 'Escape') {
                event.stopPropagation();
                dismiss();
            }
        }
        document.addEventListener('keydown', escape, true);
        layer.addEventListener('keydown', function (event) {
            if (event.key === 'Enter' && event.target.matches('button')) {
                event.preventDefault();
                event.target.click();
            }
            event.stopPropagation();
        });
        layer.addEventListener('click', function (event) {
            if (event.target === close || !event.target.closest('.misp-pivot-card, .pe-cluster-link')) dismiss();
        });
        // Both directions to the same object stay together on one card.
        function side(entriesForNode, incoming) {
            var entries = entriesForNode.filter(function (entry) { return !!entry.incoming.length === incoming; });
            if (!entries.length) return;
            var column = add(cluster, 'section', 'side');
            if (incoming) column.classList.add('pe-cluster-incoming');
            add(column, 'strong', 'heading', (incoming ? 'Incoming' : 'Outgoing') + ' · ' + entries.length);
            var list = add(column, 'div', 'list');
            var cards = [];
            sides.push({ list: list, cards: cards, incoming: incoming });
            entries.forEach(function (entry) {
                var group = add(list, 'div', 'entry');
                cards.push(group);
                group.dataset.linkRole = roleFor(entry.incoming[0] || entry.outgoing[0]);
                if (entry.incoming.length && entry.outgoing.length) group.classList.add('pe-cluster-both');
                var labelsRow = add(group, 'button', 'labels');
                labelsRow.type = 'button';
                group.addEventListener('click', function (event) {
                    event.stopPropagation();
                    show(entry.node, neighbours(entry.node, edges), group.getBoundingClientRect());
                });
                function labels(names, right) {
                    names.forEach(function (name) {
                        add(labelsRow, 'span', 'link', right ? name : '← ' + name);
                    });
                }
                labels(entry.incoming, true);
                labels(entry.outgoing, !incoming);
                var preview = renderCard(entry.node, expanded);
                labelsRow.setAttribute('aria-label', 'Show connections for ' + (preview.querySelector('.pe-card-label') || preview).textContent);
                group.appendChild(preview);
            });
        }
        function show(selected, connections, origin) {
            resize.disconnect();
            cluster.replaceChildren();
            layer.scrollTop = 0;
            sides = [];
            side(connections, true);
            focus = add(cluster, 'section', 'focus');
            add(focus, 'strong', 'heading', 'Selected card');
            focus.appendChild(renderCard(selected, expanded));
            side(connections, false);
            wires = svgChild(cluster, 'svg', { class: 'pe-cluster-wires', 'aria-hidden': 'true' });
            resize.observe(layer);
            resize.observe(focus);
            sides.forEach(function (side) {
                side.list.addEventListener('scroll', schedule);
                side.cards.forEach(function (card) { resize.observe(card); });
            });
            fit();
            close.focus({ preventScroll: true });
            if (!matchMedia('(prefers-reduced-motion: reduce)').matches) flyIn(origin);
        }

        // Animate copies outside the scrolling lists so the flights aren't clipped
        // and the connectors can measure the final card positions immediately.
        function flyIn(origin) {
            var bounds = cluster.getBoundingClientRect();
            var centre = focus.getBoundingClientRect();
            function flight(el, from, to, delay, scale) {
                var dx = from.left + from.width / 2 - to.left - to.width / 2;
                var dy = from.top + from.height / 2 - to.top - to.height / 2;
                return el.animate([
                    { transform: 'translate(' + dx + 'px,' + dy + 'px) scale(' + scale + ')', opacity: scale },
                    { transform: 'none', opacity: 1 }
                ], { duration: 300, delay: delay, easing: 'cubic-bezier(.2,.75,.3,1)', fill: 'backwards' });
            }
            if (origin) flight(focus.lastElementChild, origin, focus.lastElementChild.getBoundingClientRect(), 0, .85);
            var start = origin ? 160 : 0;
            sides.forEach(function (side) {
                var list = side.list.getBoundingClientRect();
                side.cards.forEach(function (card, index) {
                    var box = card.getBoundingClientRect();
                    var delay = start + Math.min(index, 8) * 14;
                    if (box.top >= list.bottom || box.bottom <= list.top) return;
                    card.animate([{ opacity: 0 }, { opacity: 0 }], delay + 300);
                    if (box.bottom > list.bottom) return;
                    var copy = card.cloneNode(true);
                    copy.inert = true;
                    copy.style.cssText = 'position:absolute;pointer-events:none;width:' + box.width +
                        'px;left:' + (box.left - bounds.left) + 'px;top:' + (box.top - bounds.top) + 'px';
                    cluster.appendChild(copy);
                    flight(copy, centre, box, delay, .35).onfinish = function () { copy.remove(); };
                });
            });
            wires.animate([{ opacity: 0 }, { opacity: 1 }], { duration: 180, delay: start + 230, fill: 'backwards' });
        }

        // Route in the gaps above and alongside the cards, independently
        // of the graph's pan and zoom. All coordinates are in overlay pixels.
        var frame;
        function schedule() {
            if (!frame) frame = requestAnimationFrame(connect);
        }
        function connect() {
            frame = null;
            wires.replaceChildren();
            var bounds = wires.getBoundingClientRect();
            if (!bounds.width) return;
            var centre = focus.getBoundingClientRect();
            var mid = centre.top + centre.height / 2 - bounds.top + 10;
            sides.forEach(function (side) {
                var list = side.list.getBoundingClientRect();
                var sign = side.incoming ? -1 : 1;
                var start = (side.incoming ? centre.left : centre.right) - bounds.left + sign * 3;
                var rail = start + sign * 16;

                var top = mid, bottom = mid;
                function arrow(x, y, dir, colour) {
                    svgChild(wires, 'path', { d: 'M' + x + ',' + y + 'l' + (-dir * 9) + ',-5v10Z', fill: colour });
                }
                side.cards.forEach(function (card) {
                    var box = card.getBoundingClientRect();
                    if (box.bottom <= list.top || box.top >= list.bottom) return;
                    var preview = card.querySelector('.misp-pivot-card').getBoundingClientRect();
                    var visibleTop = Math.max(preview.top, list.top);
                    var visibleBottom = Math.min(preview.bottom, list.bottom);
                    if (visibleBottom - visibleTop < 12) return;
                    var y = (visibleTop + visibleBottom) / 2 - bounds.top;
                    var x = (side.incoming ? box.right : box.left) - bounds.left;
                    var near = Math.abs(x - rail) < 60;
                    var row = near ? y : Math.max(box.top + 3, list.top - 3) - bounds.top;
                    var path = 'M' + rail + ',' + row;
                    if (!near) path += 'H' + (x - sign * 13) + 'V' + y;
                    var colour = getComputedStyle(card).getPropertyValue('--pe-link');
                    svgChild(wires, 'path', { d: path + 'H' + x, fill: 'none', stroke: colour, 'stroke-width': 2 });
                    if (side.incoming) arrow(x + 12, y, 1, colour);
                    if (!side.incoming || card.classList.contains('pe-cluster-both')) arrow(x, y, sign, colour);
                    top = Math.min(top, row);
                    bottom = Math.max(bottom, row);
                });
                svgChild(wires, 'path', { d: 'M' + rail + ',' + top + 'V' + bottom + 'M' + rail + ',' + mid + 'H' + start,
                    fill: 'none', stroke: '#75ccdf', 'stroke-width': 2 });
                if (side.incoming) arrow(start, mid, 1, '#75ccdf');
            });
        }
        // Give each side one column, then allocate spare columns to the
        // longest list until the available rows can fit all its cards.
        function fit() {
            var spare = Math.floor((layer.clientWidth - 250 - 34 * sides.length) / 210) - sides.length;
            sides.forEach(function (side) { side.columns = 1; });
            while (spare-- > 0) {
                var longest = sides.reduce(function (a, b) {
                    return a.cards.length / a.columns >= b.cards.length / b.columns ? a : b;
                });
                if (longest.cards.length <= longest.columns * 2) break;
                longest.columns++;
            }
            sides.forEach(function (side) { side.list.style.setProperty('--columns', side.columns); });
            schedule();
        }
        var resize = new ResizeObserver(fit);
        show(node, links);
        return dismiss;
    }

    function install(graph, selectedNodes, renderCard) {
        var root = graph.UIManager.getRootContainer();
        var layouts = root.querySelector('.pvt-physicsflyout-layouts');
        if (!layouts) return;
        var panel = layouts.parentElement;
        var simulation = graph.simulation;
        var active = false, resume = false, startId, plan, frame;
        // Pivotick also refreshes individual labels on zoom. Apply the same
        // geometry to the visible stroke and hit area after each refresh.
        var drawer = graph.renderer.edgeDrawer;
        var original = drawer && drawer.updatePositions;
        var signature, paths, decorationFrame;
        function position(selection) {
            original.call(drawer, selection);
            if (!active || !plan) return;
            var nodes = graph.getCanvasNodes().filter(function (n) { return !plan.hidden.has(n.id); });
            var edges = graph.getDrawnEdges().filter(visibleEdge);
            var key = nodes.map(function (n) {
                var box = n.getBorderBox() || {};
                return [n.id, n.x, n.y, box.halfWidth, box.halfHeight].join(',');
            }).join('|');
            if (signature !== key) {
                paths = routes(nodes, edges, drawer);
                signature = key;
                selection = graph.renderer.edgeSelection || selection;
            }
            selection.each(function (edge) {
                var route = paths.get(edge.id);
                if (!route) return;
                this.querySelectorAll('path').forEach(function (el) { el.setAttribute('d', route.path); });
                var label = this.querySelector('g.label-container');
                if (label) label.setAttribute('transform', 'translate(' + route.label + ')');
            });
            // Coalesce partial label refreshes and wait for SVG text measurement.
            cancelAnimationFrame(decorationFrame);
            decorationFrame = requestAnimationFrame(function () {
                if (active) decorateFlow(root, nodes, edges);
            });
        }
        // Delegate across SVG paths, labels and the HTML inside each card.
        // Keep Pivotick's selection, drag and context menu behaviour intact.
        var hovered, highlighted = [];
        function clearFocus() {
            hovered = null;
            root.classList.remove('pe-flow-tracing');
            highlighted.forEach(function (el) { el.classList.remove('pe-flow-related'); });
            highlighted = [];
        }
        function highlight(el) {
            if (!el || el.classList.contains('pe-flow-related')) return;
            el.classList.add('pe-flow-related');
            highlighted.push(el);
        }
        function trace(target) {
            if (!active || !plan) return;
            var el = target && target.closest && target.closest('.pvt-node, .pvt-edge-group');
            // Hover temporarily overrides the selected card. Resolve selection
            // again after Pivotick redraws the canvas or opens its sidebar.
            if (!el) {
                var selected = selectedNodes();
                var item = selected.length === 1 && plan.items.get(selected[0].id);
                if (item && !plan.hidden.has(item.node.id)) el = item.node.getGraphElement();
            }
            if (el === hovered) return;
            clearFocus();
            if (!el || !root.contains(el)) return;
            hovered = el;
            graph.getDrawnEdges().forEach(function (edge) {
                if (!visibleEdge(edge)) return;
                var link = edge.getGraphElement();
                var from = edge.from.getGraphElement(), to = edge.to.getGraphElement();
                if (el !== link && el !== from && el !== to) return;
                highlight(link);
                highlight(from);
                highlight(to);
            });
            if (highlighted.length) root.classList.add('pe-flow-tracing');
        }
        root.addEventListener('pointerover', function (event) {
            if (!event.buttons && event.pointerType !== 'touch') trace(event.target);
        });
        root.addEventListener('pointerout', function (event) {
            if (hovered && !event.buttons) trace(event.relatedTarget);
        });
        root.addEventListener('pointerdown', clearFocus, true);
        var dismissCluster;
        root.addEventListener('click', function (event) {
            if (!active) return;
            requestAnimationFrame(function () { trace(null); });
            var target = event.target.closest('.pvt-node');
            if (!target || event.target.closest('.pe-flow-count, .pe-card-extend') ||
                event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
            var node = graph.getCanvasNodes().find(function (n) { return n.getGraphElement() === target; });
            if (!node || node.isGroup) return;
            var edges = graph.getMutableEdges().filter(function (edge) {
                return graph.getDrawnLine(edge);
            });
            var links = neighbours(node, edges);
            if (!links.length) return;
            if (dismissCluster) dismissCluster();
            dismissCluster = showCluster(target.closest('.pvt-canvas'), node, links, edges, renderCard, function () {
                dismissCluster = null;
            });
        }, true);
        root.addEventListener('pointerleave', function () { trace(null); });
        var controls = document.createElement('div');
        controls.className = 'pe-flow-controls';
        controls.hidden = true;
        layouts.after(controls);
        // FLIP only the SVG presentation. The renderer retains final
        // coordinates for routing, picking and subsequent pointer drags.
        function animateLayout(previous) {
            if (!previous || window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
            var changed = false;
            function visibleBefore(id) {
                return !previous.hidden.has(id) && previous.items.get(id);
            }
            plan.items.forEach(function (item, id) {
                if (plan.hidden.has(id)) return;
                var el = item.node.getGraphElement();
                if (!el) return;
                var prior = visibleBefore(id);
                // Folded cards already have the coordinates of their anchor.
                var from = previous.items.get(id) || item.adjacent.map(function (n) {
                    return visibleBefore(n.node.id);
                }).find(Boolean);
                if (!prior) {
                    var source = graph.simplify.getOpenGroupNodes().find(function (group) {
                        return visibleBefore(group.id) && group.info.members.some(function (member) { return member.id === id; });
                    });
                    if (source) from = visibleBefore(source.id);
                }
                if (!from) from = item;
                var dx = from.x - item.x, dy = from.y - item.y;
                if (prior && !dx && !dy && prior.height === item.height) return;
                changed = true;
                var anim = svgChild(el, 'animateTransform', { attributeName: 'transform', type: 'translate',
                    additive: 'sum', from: dx + ' ' + dy, to: '0 0', dur: '320ms', begin: 'indefinite',
                    calcMode: 'spline', keyTimes: '0;1', keySplines: '.2 .75 .25 1' });
                anim.addEventListener('endEvent', function () { anim.remove(); }, { once: true });
                anim.beginElement();
                if (!prior) el.animate([{ opacity: 0 }, { opacity: 1 }], 290);
                if (prior && item.height > prior.height) {
                    var inset = 50 * (1 - prior.height / item.height);
                    el.animate([{ clipPath: 'inset(' + inset + '% 0) fill-box' }, { clipPath: 'inset(0) fill-box' }], 260);
                }
            });
            if (changed) root.querySelectorAll('.pvt-edge-group:not(.pe-flow-folded)').forEach(function (el) {
                el.animate([{ opacity: .12 }, { opacity: 1 }], 330);
            });
        }
        var expanded = new Map();
        // Restore only Simplify groups opened by a count in this layout.
        function collapse(id) {
            expanded.get(id).forEach(function (group) { graph.simplify.close(group); });
            expanded.delete(id);
        }
        function collapseAll() {
            for (var id of expanded.keys()) collapse(id);
        }
        var detail = document.createElement('select');
        detail.className = 'pe-flow-detail';
        detail.setAttribute('aria-label', 'Attack Path detail');
        [['compact', 'Compact'], ['spine', 'Spine only'], ['all', 'Show all cards']].forEach(function (pair) {
            detail.add(new Option(pair[1], pair[0]));
        });
        detail.addEventListener('change', function () {
            collapseAll();
            draw();
        });
        controls.appendChild(detail);
        function visibleEdge(edge) {
            return !plan.hidden.has(edge.from.id) && !plan.hidden.has(edge.to.id);
        }
        function clearGroups() {
            root.querySelectorAll('.pe-flow-count').forEach(function (el) { el.remove(); });
            root.querySelectorAll('.pe-flow-folded').forEach(function (el) { el.classList.remove('pe-flow-folded'); });
        }
        function bindToggle(button, toggle) {
            function change(event) {
                event.stopPropagation();
                event.preventDefault();
                var replacement = toggle();
                if (event.type === 'keydown' && replacement) replacement.focus();
            }
            ['mousedown', 'pointerdown', 'touchstart', 'dblclick'].forEach(function (name) {
                button.addEventListener(name, function (event) { event.stopPropagation(); });
            });
            button.addEventListener('click', change);
            button.addEventListener('keydown', function (event) {
                if (event.key === 'Enter' || event.key === ' ') change(event);
            });
        }
        function badge(item, members) {
            var el = item.node.getGraphElement();
            if (!el) return;
            var id = item.node.id, open = expanded.has(id), box = item.node.getBorderBox();
            var count = members.reduce(function (sum, child) {
                var node = child.node;
                return sum + (node.isGroup && node.info ? node.info.members.length : 1);
            }, 0);
            var label = (open ? 'Hide' : 'Show') + ' related cards (' + count + ')';
            var g = svgChild(el, 'g', { class: 'pe-flow-count', role: 'button', tabindex: '0',
                'aria-label': label, 'aria-expanded': String(open),
                transform: 'translate(' + ((box ? box.halfWidth : 108) - 84) + ',' + ((box ? box.halfHeight : 55) - 24) + ')' });
            svgChild(g, 'title', {}).textContent = label;
            svgChild(g, 'rect', { width: 78, height: 21, rx: 8 });
            svgChild(g, 'text', { x: 39, y: 14, 'text-anchor': 'middle' }).textContent =
                open ? '− Hide' : '+ ' + count + ' more';
            bindToggle(g, function () {
                if (open) collapse(id);
                else {
                    var groups = members.filter(function (child) { return child.node.isGroup; })
                        .map(function (child) { return child.node.id; });
                    expanded.set(id, groups);
                    groups.forEach(function (group) { graph.simplify.open(group); });
                }
                draw();
                return el.querySelector('.pe-flow-count');
            });
        }
        function zoomDetail() {
            if (active) root.classList.toggle('pe-flow-zoomed-out', graph.renderer.getZoomTransform().k < .8);
        }
        var zoomWatch = new MutationObserver(zoomDetail);


        function button(container, label, action) {
            var el = document.createElement('button');
            el.type = 'button';
            el.className = 'pvt-physicsflyout-layout';
            el.textContent = label;
            el.addEventListener('click', action);
            container.appendChild(el);
            return el;
        }
        var trigger = button(layouts, 'Attack Path', function () {
            if (!active) {
                resume = simulation.isEnabled();
                simulation.disable();
                active = true;
                if (original) drawer.updatePositions = position;
                var zoom = graph.renderer.getZoomGroup();
                zoomWatch.observe(zoom, { attributes: true, attributeFilter: ['transform'] });
                panel.classList.add('pe-flow-active');
                layouts.querySelectorAll('[data-layout]').forEach(function (el) {
                    el.classList.remove('active');
                    el.setAttribute('aria-pressed', 'false');
                });
                trigger.classList.add('active');
                trigger.setAttribute('aria-pressed', 'true');
                controls.hidden = false;
                simulation.getSimulation().force('mispFlow', watch);
                sizes.observe(root, { subtree: true, attributes: true, attributeFilter: ['height'] });
            }
            startId = undefined;
            draw();
            focus(false);
        });
        trigger.insertAdjacentHTML('afterbegin',
            '<span class="pvt-flyout-icon" aria-hidden="true">' +
            '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">' +
            '<circle cx="4" cy="18" r="2"/><circle cx="12" cy="12" r="2"/>' +
            '<path d="M6 18h3a3 3 0 0 0 3-3v-1m0-4V9a3 3 0 0 1 3-3h7m-4-4 4 4-4 4"/>' +
            '</svg></span>');
        trigger.style.gridColumn = '1 / -1';
        trigger.setAttribute('aria-pressed', 'false');
        trigger.title = 'Follow directed relationships from left to right';
        button(controls, 'Go to start', function () { focus(false); });
        button(controls, 'Fit main path', function () { focus(true); });
        button(controls, 'Fit all', function () {
            graph.renderer.fitAndCenter();
        });
        var fromSelection = button(controls, 'Start from selection', function () {
            var selected = selectedNodes();
            if (selected.length !== 1 || !plan.items.has(selected[0].id)) {
                hint.textContent = 'Select one visible node to start a path.';
                return;
            }
            startId = selected[0].id;
            draw();
            focus(false);
        });
        fromSelection.style.gridColumn = '1 / -1';
        var hint = document.createElement('div');
        hint.setAttribute('role', 'status');
        controls.appendChild(hint);

        // D3 calls initialize whenever Pivotick replaces the visible nodes.
        // Wait until it has also refreshed the links, preserving the viewport.
        function watch() {}
        watch.initialize = function () {
            cancelAnimationFrame(frame);
            frame = requestAnimationFrame(draw);
        };
        function draw() {
            if (!active) return;
            cancelAnimationFrame(frame);
            clearFocus();
            signature = null;
            clearGroups();
            var previous = plan;
            plan = arrange(graph.getCanvasNodes(), graph.getDrawnEdges(), startId, detail.value, expanded);
            plan.items.forEach(function (item) {
                var node = item.node;
                node.x = item.x;
                node.y = item.y;
                node.vx = node.vy = 0;
                var element = node.getGraphElement();
                if (element) {
                    element.classList.toggle('pe-flow-folded', plan.hidden.has(node.id));
                    element.classList.toggle('pe-flow-main', !!item.main);
                }
            });
            graph.getDrawnEdges().forEach(function (edge) {
                var el = edge.getGraphElement();
                var a = plan.items.get(edge.from.id), b = plan.items.get(edge.to.id);
                if (!el) return;
                el.classList.toggle('pe-flow-folded', !visibleEdge(edge));
                var spine = !!(a && b && a.main && b.main && Math.abs(a.rank - b.rank) === 1);
                el.classList.toggle('pe-flow-spine', spine);
                el.dataset.flowRole = spine ? 'spine' : relationshipRole(edge);
            });
            graph.nextTick();
            zoomDetail();
            animateLayout(previous);
            trace(null);
            plan.groups.forEach(function (members, key) {
                badge(plan.items.get(key), members);
            });
            if (plan.path.length < 2) hint.textContent = 'No directed path found. Showing grouped records.';
            else hint.textContent = plan.hidden.size ? plan.hidden.size + ' grouped · Click a count to expand' : '';
        }
        function focus(fit) {
            var first = plan.path[0] || plan.items.values().next().value;
            if (!first) return;
            var bounds = graph.renderer.getVisibleBounds();
            if (!bounds) return;
            var width = bounds.width * graph.renderer.getZoomTransform().k;
            var last = plan.path[plan.path.length - 1] || first;
            var left = first.x - first.width / 2;
            var span = last.x + last.width / 2 - left;
            var panelRight = panel.getBoundingClientRect().right - root.getBoundingClientRect().left;
            var inset = Math.min(Math.max(112, panelRight + 16), width * .4);
            var available = width - inset - Math.min(210, width * 0.2);
            var scale = fit ? Math.min(1, available / span) : 1;
            graph.renderer.setViewport({
                x: left + (width / 2 - inset) / scale,
                y: first.y, scale: scale
            });
        }
        layouts.addEventListener('click', function (event) {
            if (!active || !event.target.closest('[data-layout]')) return;
            clearFocus();
            active = false;
            if (dismissCluster) dismissCluster();
            zoomWatch.disconnect();
            root.classList.remove('pe-flow-zoomed-out');
            clearGroups();
            plan = null;
            collapseAll();
            cancelAnimationFrame(decorationFrame);
            clearBridges(root);
            if (original) {
                drawer.updatePositions = original;
                if (graph.renderer.edgeSelection) original.call(drawer, graph.renderer.edgeSelection);
            }
            sizes.disconnect();
            simulation.getSimulation().force('mispFlow', null);
            if (resume) simulation.enable();
            controls.hidden = true;
            panel.classList.remove('pe-flow-active');
            trigger.classList.remove('active');
            trigger.setAttribute('aria-pressed', 'false');
            root.querySelectorAll('[data-flow-role]').forEach(function (el) {
                el.classList.remove('pe-flow-spine');
                delete el.dataset.flowRole;
            });
            root.querySelectorAll('.pe-flow-main').forEach(function (el) { el.classList.remove('pe-flow-main'); });
        }, true);
        // Card content is measured asynchronously, after the click and
        // sometimes after the first frame. React to the final SVG box.
        var sizes = new MutationObserver(function (changes) {
            if (changes.some(function (change) { return change.target.matches('.node-content'); })) {
                watch.initialize();
            }
        });

        return {
            // Withdrawing the layout while it is on goes back to the force one.
            offer: function (on) {
                if (!on && active) layouts.querySelector('[data-layout="force"]').click();
                trigger.hidden = !on;
            }
        };
    }
}());
