<?php
/*
 * The body of the template's Composition card
 * (ObjectTemplateRailCards::composition()) on the shared Composition frame
 * (rail-cards.css, .cmp-*): its attributes by what an object needs of them
 * (one vertical bar), their types (a column chart), then each attribute, the
 * ones an object needs first and those past the first few folded. The rows
 * are object-template-view.css (.otc-*).
 *
 *   $card['data']  ['total', 'need', 'types', 'multiple', 'noCorrelation',
 *                   'elements']
 */
$data = $card['data'];
$total = (int)$data['total'];
$need = $data['need'];
$types = $data['types'];
$elements = $data['elements'];
$typeLimit = 4;
$rowLimit = 6;
$plural = function ($n, $one, $many) {
    return __n($one, $many, $n, number_format($n));
};

$shownTypes = array_slice($types, 0, $typeLimit, true);
$typeMax = empty($types) ? 0 : max($types);
$chartColumns = max(4, count($shownTypes));
$otherTypes = array_keys(array_slice($types, $typeLimit, null, true));

$rules = [];
if ($data['multiple']) {
    $rules[] = ['fas fa-clone', __('%s repeatable', number_format($data['multiple'])), __('Can appear more than once on one object')];
}
if ($data['noCorrelation']) {
    $rules[] = ['fas fa-link-slash', __('%s never correlated', number_format($data['noCorrelation'])), __('Not correlated with other attributes')];
}

$segments = [
    'required' => ['is-accent', __('Required'), $plural($need['required'], '%s attribute every object has', '%s attributes every object has')],
    'oneof' => ['is-warn', __('At least one of'), $plural($need['oneof'], 'An object has at least one of these %s attribute', 'An object has at least one of these %s attributes')],
    'optional' => ['is-muted', __('Optional'), $plural($need['optional'], '%s optional attribute', '%s optional attributes')],
];
$needLabels = [
    'required' => __('Required'),
    'oneof' => __('One of'),
];
$folding = count($elements) > $rowLimit + 1;
?>
<div class="cmp-wrap otc">
    <div class="cmp">
        <div class="cmp-origin">
            <div class="cmp-obar" role="img" aria-label="<?= h(__('%s required, %s at least one of, %s optional', number_format($need['required']), number_format($need['oneof']), number_format($need['optional']))) ?>">
                <?php foreach ($segments as $key => [$class, , $title]): ?>
                    <?php if ($need[$key]): ?>
                        <span class="<?= $class ?>" style="flex-grow: <?= (int)$need[$key] ?>;" title="<?= h($title) ?>"></span>
                    <?php endif; ?>
                <?php endforeach; ?>
            </div>
            <div class="cmp-otext">
                <div class="cmp-lede">
                    <span class="cmp-num"><?= h(number_format($total)) ?></span>
                    <span class="cmp-num-label"><?= h(__n('attribute', 'attributes', $total)) ?></span>
                </div>
                <div>
                    <div class="cmp-legend">
                        <?php foreach ($segments as $key => [$class, $label, $title]): ?>
                            <span class="<?= $need[$key] ? '' : 'is-zero' ?>" title="<?= h($title) ?>"><i class="cmp-dot <?= $class ?>" aria-hidden="true"></i><?= h($label) ?> <b><?= h(number_format($need[$key])) ?></b></span>
                        <?php endforeach; ?>
                    </div>
                    <?php if (!empty($rules)): ?>
                        <ul class="cmp-rules">
                            <?php foreach ($rules as [$icon, $text, $title]): ?>
                                <li title="<?= h($title) ?>"><i class="<?= h($icon) ?>" aria-hidden="true"></i><?= h($text) ?></li>
                            <?php endforeach; ?>
                        </ul>
                    <?php endif; ?>
                </div>
            </div>
        </div>

        <section class="cmp-sec cmp-fill">
            <h4 class="cmp-h"><?= __('Attribute types') ?> <span class="cmp-h-count">· <?= h(number_format(count($types))) ?></span></h4>
            <div class="cmp-chart" style="--n: <?= $chartColumns ?>;">
                <?php foreach ($shownTypes as $type => $count): ?>
                    <div class="cmp-col" title="<?= h(__n('%s attribute of type %s', '%s attributes of type %s', $count, number_format($count), $type)) ?>">
                        <span class="cmp-cpct"><?= h(number_format($count)) ?></span>
                        <span class="cmp-cbar" style="--p: <?= $typeMax ? max(2, (int)round($count / $typeMax * 100)) : 0 ?>;"></span>
                    </div>
                <?php endforeach; ?>
            </div>
            <div class="cmp-clabels" style="--n: <?= $chartColumns ?>;">
                <?php foreach ($shownTypes as $type => $count): ?>
                    <span title="<?= h($type) ?>"><?= preg_replace('/([:_\/-])/', '$1<wbr>', h($type)) ?></span>
                <?php endforeach; ?>
            </div>
            <?php if (!empty($otherTypes)): ?>
                <div class="cmp-more" title="<?= h(implode(', ', $otherTypes)) ?>"><?= h($plural(count($otherTypes), 'and %s other type', 'and %s other types')) ?></div>
            <?php endif; ?>
        </section>

        <section class="cmp-sec cmp-side">
            <h4 class="cmp-h"><?= __('Attributes') ?> <span class="cmp-h-count">· <?= h(number_format($total)) ?></span></h4>
            <ul class="otc-rows">
                <?php foreach ($elements as $i => $e): ?>
                    <li class="otc-row<?= $folding && $i >= $rowLimit ? ' rcard-row-folded' : '' ?>" title="<?= h($e['relation'] . ($e['description'] !== '' ? "\n" . $e['description'] : '')) ?>">
                        <span class="otc-mark is-<?= h($e['need']) ?>" aria-hidden="true"></span>
                        <div class="otc-main">
                            <div class="otc-name"><?= h($e['relation']) ?></div>
                            <div class="otc-sub"><code><?= h($e['type']) ?></code><?= $e['description'] !== '' ? ' · ' . h($e['description']) : '' ?></div>
                        </div>
                        <div class="otc-end">
                            <?php if ($e['multiple']): ?>
                                <i class="fas fa-clone" title="<?= h(__('Repeatable')) ?>" aria-label="<?= h(__('Repeatable')) ?>"></i>
                            <?php endif; ?>
                            <?php if ($e['noCorrelation']): ?>
                                <i class="fas fa-link-slash" title="<?= h(__('Never correlated')) ?>" aria-label="<?= h(__('Never correlated')) ?>"></i>
                            <?php endif; ?>
                            <?php if (isset($needLabels[$e['need']])): ?>
                                <span class="otc-need is-<?= h($e['need']) ?>"><?= h($needLabels[$e['need']]) ?></span>
                            <?php endif; ?>
                        </div>
                    </li>
                <?php endforeach; ?>
            </ul>
            <?php if ($folding): ?>
                <details class="rcard-fold otc-fold">
                    <summary class="rcard-more">
                        <span class="rcard-fold-closed"><?= h($plural(count($elements) - $rowLimit, 'Show %s more attribute', 'Show %s more attributes')) ?></span>
                        <span class="rcard-fold-open"><?= __('Show fewer') ?></span>
                        <i class="fas fa-chevron-down" aria-hidden="true"></i>
                    </summary>
                </details>
            <?php endif; ?>
        </section>
    </div>
</div>
