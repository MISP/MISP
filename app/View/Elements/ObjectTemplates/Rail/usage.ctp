<?php
/*
 * The body of the template's Most used rail card
 * (ObjectTemplateRailCards::usage()): the shared ranking of its attributes
 * filled on the most objects, then those objects by template version.
 *
 *   $card['data']  ['attributes', 'inUse', 'objects', 'sampled', 'events',
 *                   'rows', 'versions', 'last']
 */
$rc = $this->RailCard;
$data = $card['data'];
$attributes = (int)$data['attributes'];
$objects = (int)$data['objects'];
$sampled = (int)$data['sampled'];
$rows = [];
foreach ($data['rows'] as $row) {
    $rows[] = [
        'label' => $row['relation'],
        'title' => $row['relation'] . ($row['description'] !== '' ? "\n" . $row['description'] : ''),
        'count' => $row['count'],
        'countTitle' => __('Filled on %s of %s objects', number_format($row['count']), number_format($sampled)),
        'code' => $row['type'] !== $row['relation'] ? $row['type'] : null,
    ];
}
echo $this->element('genericElementsBS5/Rail/ranking', [
    'inUse' => $data['inUse'],
    'total' => $attributes,
    'figure' => __n('of %s attribute is filled on an object', 'of %s attributes are filled on an object', $attributes, number_format($attributes)),
    'scope' => $sampled < $objects
        ? __('on the latest %s of %s objects you can see', number_format($sampled), number_format($objects))
        : __n('on %s object you can see', 'on %s objects you can see', $objects, number_format($objects)),
    'colours' => [
        'bg' => 'color-mix(in srgb, var(--ot-ink) 14%, transparent)',
        'fg' => 'var(--ot-ink)',
        'solid' => 'var(--ot-ink)',
        'solidText' => 'var(--bs-body-bg)',
    ],
    'rows' => $rows,
    'all' => $data['inUse'] > count($rows)
        ? ['label' => __('%s more attributes in use', number_format($data['inUse'] - count($rows))), 'href' => '#tab-elements']
        : null,
]);

$versions = array_values(array_filter($data['versions'], function ($part) {
    return $part['count'] > 0;
}));
$paints = $rc->paints($versions);
?>
<section class="otu-versions">
    <h4 class="cmp-h"><?= __('By template version') ?></h4>
    <?= $rc->stack($versions, 'rcard-stack-sm', $paints) ?>
    <ul class="rcard-legend">
        <?php foreach ($versions as $i => $part): ?>
            <li class="rcard-legend-row">
                <?= $rc->swatch($paints[$i]) ?>
                <span class="rcard-legend-label" title="<?= h($part['label']) ?>"><?= h($part['label']) ?></span>
                <span class="rcard-legend-count"><?= $rc->num($part['count']) ?></span>
                <span class="rcard-legend-pct<?= $part['tone'] === 'warn' ? ' rcard-tx-warn' : '' ?>"><?= h($rc->pct($part['count'] / $objects)) ?></span>
            </li>
        <?php endforeach; ?>
    </ul>
    <div class="otu-reach">
        <span><?= h(__n('%s object', '%s objects', $objects, number_format($objects))) ?> · <?= h(__n('in %s event', 'in %s events', $data['events'], number_format($data['events']))) ?></span>
        <?php if (!empty($data['last'])): ?>
            <span title="<?= h(gmdate('Y-m-d H:i', $data['last']['ts']) . ' UTC') ?>"><?= h($data['last']['label']) ?> <b><?= h($data['last']['ago']) ?></b></span>
        <?php endif; ?>
    </div>
</section>
