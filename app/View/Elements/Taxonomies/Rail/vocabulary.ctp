<?php
/*
 * The body of the taxonomy's Vocabulary card (TaxonomyRailCards::vocabulary())
 * on the shared Composition frame (rail-cards.css, .cmp-*): its tags by
 * whether they exist on this instance (one vertical bar), its values per
 * predicate or its scores (a column chart), then every predicate, the ones
 * past the first few folded. The predicate rows are taxonomy-view.css (.txv-*).
 *
 *   $card['data']  ['namespace', 'total', 'states', 'twoLevel', 'exclusive',
 *                   'scores', 'predicates']
 */
App::uses('GalaxyColour', 'Tools');
App::uses('TagChipTool', 'Tools');

$data = $card['data'];
$total = (int)$data['total'];
$states = $data['states'];
$predicates = $data['predicates'];
$palette = GalaxyColour::paletteFromHue(TagChipTool::hue((string)$data['namespace']));
$chartLimit = 5;
$scoreLimit = 6;
$rowLimit = 6;
$hex = function ($colour) {
    return preg_match('/^#[0-9a-f]{3}(?:[0-9a-f]{3})?$/i', (string)$colour) ? $colour : null;
};
// Machine names break after their separators rather than inside a word
$breakable = function ($text) {
    return preg_replace('/([:_\/-])/', '$1<wbr>', h($text));
};
$sameWords = function ($a, $b) {
    $norm = function ($s) {
        return mb_strtolower(trim(preg_replace('/[\s_-]+/', ' ', (string)$s)));
    };
    return $norm($a) === $norm($b);
};
$plural = function ($n, $one, $many) {
    return __n($one, $many, $n, number_format($n));
};

// The chart: values per predicate, or the scores of a one-level taxonomy
$chart = null;
if ($data['twoLevel']) {
    $items = array_values(array_filter($predicates, function ($p) {
        return $p['state'] === null && $p['count'] > 0;
    }));
    usort($items, function ($a, $b) {
        return $b['count'] <=> $a['count'];
    });
    $max = empty($items) ? 0 : $items[0]['count'];
    $columns = [];
    foreach (array_slice($items, 0, $chartLimit) as $p) {
        $here = $p['created'] + $p['hidden'];
        $columns[] = [
            'label' => $p['label'],
            'top' => number_format($p['count']),
            'p' => $max ? max(2, (int)round($p['count'] / $max * 100)) : 0,
            'f' => $p['count'] ? (int)round($here / $p['count'] * 100) : 0,
            'title' => __('%s: %s, %s created on this instance', $p['label'], $plural($p['count'], '%s value', '%s values'), number_format($here)),
        ];
    }
    $chart = [
        'title' => __('Values per predicate'),
        'columns' => $columns,
        'split' => true,
        'others' => array_column(array_slice($items, $chartLimit), 'label'),
        'othersLabel' => 'and %s other predicate',
        'othersLabels' => 'and %s other predicates',
    ];
} else {
    $items = array_values(array_filter($predicates, function ($p) {
        return $p['score'] !== null;
    }));
    if (!empty($items)) {
        $max = max(array_map('abs', array_column($items, 'score')));
        $columns = [];
        foreach (array_slice($items, 0, $scoreLimit) as $p) {
            $columns[] = [
                'label' => $p['value'],
                'top' => (string)$p['score'],
                'p' => $max ? max(2, (int)round(abs($p['score']) / $max * 100)) : 2,
                'colour' => $hex($p['colour']),
                'title' => __('%s: scored %s', $p['value'], $p['score']),
            ];
        }
        $chart = [
            'title' => __('Their numerical values'),
            'columns' => $columns,
            'split' => false,
            'others' => array_column(array_slice($items, $scoreLimit), 'value'),
            'othersLabel' => 'and %s other tag',
            'othersLabels' => 'and %s other tags',
        ];
    }
}

// The rules its tags follow
$rules = [];
if ($data['exclusive'] === 'taxonomy') {
    $rules[] = ['fas fa-lock', __('One tag at a time'), __('Only one of its tags per element')];
} elseif ($data['exclusive'] > 0) {
    $rules[] = [
        'fas fa-code-fork',
        $plural($data['exclusive'], 'Exclusive in %s predicate', 'Exclusive in %s predicates'),
        __('One value at a time under these predicates'),
    ];
} else {
    $rules[] = ['fas fa-layer-group', __('Tags combine freely'), __('Several of its tags can be combined')];
}
if ($data['scores'] !== null) {
    [$low, $high] = $data['scores'];
    $rules[] = [
        'fas fa-gauge',
        $low == $high ? __('Scored %s', $low) : __('Scored %s to %s', $low, $high),
        __('Its tags carry a numerical value'),
    ];
}

$segments = [
    'created' => ['is-accent', __('Created'), __n('%s tag created on this instance', '%s tags created on this instance', $states['created'], number_format($states['created']))],
    'hidden' => ['is-warn', __('Hidden'), __n('%s tag created but hidden', '%s tags created but hidden', $states['hidden'], number_format($states['hidden']))],
    'missing' => ['is-muted', __('Not created'), __n('%s tag not created on this instance', '%s tags not created on this instance', $states['missing'], number_format($states['missing']))],
];
$stateLabels = [
    'created' => ['fas fa-check', __('Created')],
    'hidden' => ['fas fa-eye-slash', __('Hidden')],
    'missing' => ['fas fa-plus', __('Not created')],
];
$folding = count($predicates) > $rowLimit + 1;
?>
<div class="cmp-wrap txv" style="--cmp-accent:<?= h($palette['solidBg']) ?>;--txv-tint-bg:<?= h($palette['tintBg']) ?>;--txv-tint-fg:<?= h($palette['tintIcon']) ?>;">
    <div class="cmp<?= $chart === null ? ' is-two' : '' ?>">
        <div class="cmp-origin">
            <div class="cmp-obar" role="img" aria-label="<?= h(__('%s created, %s hidden, %s not created', number_format($states['created']), number_format($states['hidden']), number_format($states['missing']))) ?>">
                <?php foreach ($segments as $key => [$class, , $title]): ?>
                    <?php if ($states[$key]): ?>
                        <span class="<?= $class ?>" style="flex-grow: <?= (int)$states[$key] ?>;" title="<?= h($title) ?>"></span>
                    <?php endif; ?>
                <?php endforeach; ?>
            </div>
            <div class="cmp-otext">
                <div class="cmp-lede">
                    <span class="cmp-num"><?= h(number_format($total)) ?></span>
                    <span class="cmp-num-label"><?= h(__n('tag', 'tags', $total)) ?></span>
                </div>
                <div>
                    <div class="cmp-legend">
                        <?php foreach ($segments as $key => [$class, $label, $title]): ?>
                            <span class="<?= $states[$key] ? '' : 'is-zero' ?>" title="<?= h($title) ?>"><i class="cmp-dot <?= $class ?>" aria-hidden="true"></i><?= h($label) ?> <b><?= h(number_format($states[$key])) ?></b></span>
                        <?php endforeach; ?>
                    </div>
                    <ul class="txv-rules">
                        <?php foreach ($rules as [$icon, $text, $title]): ?>
                            <li title="<?= h($title) ?>"><i class="<?= h($icon) ?>" aria-hidden="true"></i><?= h($text) ?></li>
                        <?php endforeach; ?>
                    </ul>
                </div>
            </div>
        </div>

        <?php if ($chart !== null): ?>
            <?php $n = max(4, count($chart['columns'])); ?>
            <section class="cmp-sec cmp-fill">
                <h4 class="cmp-h"><?= h($chart['title']) ?></h4>
                <div class="cmp-chart" style="--n: <?= $n ?>;">
                    <?php foreach ($chart['columns'] as $column): ?>
                        <div class="cmp-col" title="<?= h($column['title']) ?>">
                            <span class="cmp-cpct"><?= h($column['top']) ?></span>
                            <?php if ($chart['split']): ?>
                                <span class="cmp-cbar is-split" style="--p: <?= $column['p'] ?>; --f: <?= $column['f'] ?>;"><i></i></span>
                            <?php else: ?>
                                <span class="cmp-cbar<?= empty($column['colour']) ? '' : ' txv-cbar-own' ?>" style="--p: <?= $column['p'] ?>;<?= empty($column['colour']) ? '' : ' --sw: ' . h($column['colour']) . ';' ?>"></span>
                            <?php endif; ?>
                        </div>
                    <?php endforeach; ?>
                </div>
                <div class="cmp-clabels" style="--n: <?= $n ?>;">
                    <?php foreach ($chart['columns'] as $column): ?>
                        <span title="<?= h($column['label']) ?>"><?= $breakable($column['label']) ?></span>
                    <?php endforeach; ?>
                </div>
                <?php if ($chart['split']): ?>
                    <div class="cmp-ckey">
                        <span><i class="cmp-dot is-accent" aria-hidden="true"></i><?= __('Created here') ?></span>
                        <span><i class="cmp-dot txv-dot-defined" aria-hidden="true"></i><?= __('Defined only') ?></span>
                    </div>
                <?php endif; ?>
                <?php if (!empty($chart['others'])): ?>
                    <div class="cmp-more" title="<?= h(implode(', ', $chart['others'])) ?>"><?= h($plural(count($chart['others']), $chart['othersLabel'], $chart['othersLabels'])) ?></div>
                <?php endif; ?>
            </section>
        <?php endif; ?>

        <section class="cmp-sec cmp-side">
            <h4 class="cmp-h"><?= __('Predicates') ?> <span class="cmp-h-count">· <?= h(number_format(count($predicates))) ?></span></h4>
            <ul class="txv-preds">
                <?php foreach ($predicates as $i => $p): ?>
                    <?php
                    $colour = $hex($p['colour']);
                    $oneLevel = $p['state'] !== null;
                    $sub = $oneLevel
                        ? ($sameWords($p['label'], $p['value']) ? $p['description'] : $p['label'])
                        : implode(', ', $p['values']) . ($p['count'] > count($p['values']) ? ', …' : '');
                    $code = !$oneLevel && $p['label'] !== $p['value'];
                    $title = $p['label'] . ($p['description'] !== '' && $p['description'] !== $p['label'] ? "\n" . $p['description'] : '');
                    ?>
                    <li class="txv-pred<?= $folding && $i >= $rowLimit ? ' is-folded' : '' ?>" title="<?= h($title) ?>">
                        <?php if ($colour !== null): ?>
                            <span class="txv-ptile is-colour" style="--sw: <?= h($colour) ?>;" aria-hidden="true"></span>
                        <?php else: ?>
                            <span class="txv-ptile" aria-hidden="true"><i class="fas fa-<?= $oneLevel ? 'tag' : 'tags' ?>"></i></span>
                        <?php endif; ?>
                        <div class="txv-pmain">
                            <div class="txv-pname">
                                <span><?= h($oneLevel ? $p['value'] : $p['label']) ?></span>
                                <?php if ($p['exclusive']): ?>
                                    <span class="txv-excl" title="<?= h(__('One value at a time under this predicate')) ?>"><i class="fas fa-code-fork" aria-hidden="true"></i><?= __('one at a time') ?></span>
                                <?php endif; ?>
                            </div>
                            <div class="txv-psub">
                                <?php if ($code): ?>
                                    <code><?= h($p['value']) ?></code><?= $sub !== '' ? ' · ' : '' ?>
                                <?php endif; ?>
                                <?= h($sub) ?>
                            </div>
                        </div>
                        <div class="txv-pend">
                            <?php if ($oneLevel): ?>
                                <?php [$icon, $label] = $stateLabels[$p['state']]; ?>
                                <?php if ($p['score'] !== null): ?>
                                    <span class="txv-score" title="<?= h(__('Its numerical value')) ?>"><i class="fas fa-gauge" aria-hidden="true"></i><?= h($p['score']) ?></span>
                                <?php endif; ?>
                                <span class="txv-state is-<?= h($p['state']) ?>"><i class="<?= $icon ?>" aria-hidden="true"></i><?= h($label) ?></span>
                            <?php else: ?>
                                <?php $here = $p['created'] + $p['hidden']; ?>
                                <span class="txv-pcount"><?= h(number_format($p['count'])) ?><small><?= h(__n('value', 'values', $p['count'])) ?></small></span>
                                <span class="txv-pmeter" title="<?= h(__('%s of %s created on this instance', number_format($here), number_format($p['count']))) ?>"><i style="width: <?= $p['count'] ? round($here / $p['count'] * 100, 1) : 0 ?>%;"></i></span>
                            <?php endif; ?>
                        </div>
                    </li>
                <?php endforeach; ?>
            </ul>
            <?php if ($folding): ?>
                <details class="txv-fold">
                    <summary>
                        <span class="txv-fold-closed"><?= h($plural(count($predicates) - $rowLimit, 'Show %s more predicate', 'Show %s more predicates')) ?></span>
                        <span class="txv-fold-open"><?= __('Show fewer') ?></span>
                        <i class="fas fa-chevron-down" aria-hidden="true"></i>
                    </summary>
                </details>
            <?php endif; ?>
        </section>
    </div>
</div>
