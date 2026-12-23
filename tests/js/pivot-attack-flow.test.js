'use strict';

const assert = require('node:assert/strict');
const arrange = require('../../app/webroot/js/pivot-attack-flow.js');

const nodes = Array.from('abcdefgh', id => ({ id }));
function link(from, to, relationship_type) {
    return {
        from: { id: from }, to: { id: to },
        getData: () => ({ kind: 'object-reference', relationship_type })
    };
}
const links = [
    link('a', 'b', 'followed-by'), link('c', 'b', 'preceded-by'),
    link('c', 'd', 'led-to'), link('b', 'e', 'led-to'),
    link('f', 'e', 'mitigates'), link('g', 'f', 'related-to')
];
const plan = arrange(nodes, links);
const ids = result => result.path.map(item => item.node.id).join('');
assert.equal(ids(plan), 'abcd');
assert.equal(ids(arrange(nodes, links, 'e')), 'e');
assert.equal(ids(arrange(nodes, links, 'b')), 'bcd');
assert.equal(ids(arrange(nodes, [link('a', 'b', 'references')])), 'ab');
assert.equal(ids(arrange([], [])), '');
assert.equal(plan.items.get('g').x, plan.items.get('e').x);
assert.equal(plan.items.get('e').x, plan.items.get('c').x);
assert.notEqual(plan.items.get('e').y, 0);
assert.ok(plan.path.every((step, i) => step.y === 0 && (!i || step.x > plan.path[i - 1].x)));

const cycle = links.concat(link('d', 'a', 'led-to'));
for (const edges of [links, cycle, [], [link('a', 'a', 'led-to')]]) {
    const result = arrange(nodes, edges);
    assert.equal(result.items.size, nodes.length);
    for (const a of result.items.values()) {
        for (const b of result.items.values()) {
            if (a === b) continue;
            assert.ok(Math.abs(a.x - b.x) >= (a.width + b.width) / 2 ||
                      Math.abs(a.y - b.y) >= (a.height + b.height) / 2);
        }
    }
}

const typed = nodes.map(n => ({ ...n, getData: () => ({ name: n.id === 'h' ? 'course-of-action' : 'custom' }) }));
const lanes = arrange(typed, [
    link('a', 'b', 'precedes'), link('b', 'c', 'led-to'), link('c', 'd', 'led-to'),
    link('a', 'e', 'detected-by'), link('e', 'c', 'mitigates'),
    link('b', 'f', 'exploits'), link('g', 'b', 'detects'), link('b', 'h', 'related-to')
]);
assert.equal(ids(lanes), 'abcd');
assert.equal(lanes.items.get('e').x, lanes.items.get('b').x);
for (const id of 'egh') assert.ok(lanes.items.get(id).y > 0);
assert.ok(lanes.items.get('f').y < 0);
assert.equal(ids(arrange(typed, [link('h', 'a', 'mitigates'), link('a', 'b', 'uses')])), 'hab');

// A single toggle reveals the full group, including deeper descendants.
const crowded = [link('a', 'b', 'led-to'), link('b', 'c', 'related-to'),
    ...Array.from('defg', id => link('c', id, 'related-to'))];
function compact(mode, open) {
    const layout = arrange(nodes, crowded, undefined, mode, new Set(open ? ['b'] : []));
    assert.equal(ids(layout), 'ab');
    assert.ok(!layout.hidden.has('h')); // disconnected
    return layout;
}
assert.equal(compact('compact', 0).hidden.size, 5);
assert.equal(compact('compact', 1).hidden.size, 0);

assert.equal(compact('all', 0).hidden.size, 0);
assert.equal(arrange(nodes, [], undefined, 'compact').hidden.size, 0);
assert.equal(arrange(nodes, links, undefined, 'spine').hidden.size, 3);
assert.equal(compact('spine', 0).hidden.size, 5);
assert.equal(compact('spine', 1).hidden.size, 0);
assert.equal(compact('compact', 0).groups.get('b').length, 5);

// Folding other branches keeps the spine fixed and the visible cards apart.
for (const mode of ['compact', 'spine', 'all']) {
    for (const expanded of [new Set(), new Set(['b', 'e'])]) {
        const view = arrange(nodes, cycle, undefined, mode, expanded);
        assert.deepEqual(view.path.map(step => [step.x, step.y]), plan.path.map(step => [step.x, step.y]));
        for (const item of view.items.values()) {
            if (view.hidden.has(item.node.id)) {
                assert.equal(item.x, item.anchor.x);
                assert.equal(item.y, item.anchor.y);
                continue;
            }
            for (const other of view.items.values()) {
                if (item === other || view.hidden.has(other.node.id) || item.x !== other.x) continue;
                assert.ok(Math.abs(item.y - other.y) >= (item.height + other.height) / 2);
            }
        }
    }
}

// The overlay keeps both directions and parallel labels, but never pulls
// in a neighbour's neighbours or duplicates the selected card.
const nearby = arrange.neighbours(nodes[0], [
    link('a', 'b', 'uses'), link('a', 'b', 'targets'), link('b', 'a', 'supports'),
    link('c', 'a', 'mitigates'), link('b', 'd', 'uses'), link('a', 'a', 'references')
]);
assert.deepEqual(nearby.map(entry => [entry.node.id, entry.incoming, entry.outgoing]), [
    ['b', ['supports'], ['uses', 'targets']], ['c', ['mitigates'], []]
]);
assert.deepEqual(arrange.neighbours(nodes[7], links), []);
