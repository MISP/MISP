<?php
/*
 * The body of the sharing group's "What travels through it" rail card
 * (SharingGroupRailCards::inventory()): its events first, with the latest
 * one and a bar per month, then a tile per other kind of record. Styled by
 * sharing-group-view.css (.sgt-*).
 *
 *   $card['data']  ['events', 'series', 'last', 'kinds']
 */
$data = $card['data'];
$series = $data['series'];
$max = empty($series) ? 0 : max(array_column($series, 'count'));
$last = $data['last'];
$lastIndex = count($series) - 1;
$tones = [
    'attributes' => 'is-attribute',
    'objects' => 'is-object',
    'reports' => 'is-report',
    'clusters' => 'is-galaxy',
];
?>
<div class="sgt">
    <div class="sgt-lede">
        <div class="sgt-figure">
            <span class="sgt-num"><?= h(number_format($data['events'])) ?></span>
            <span class="sgt-num-label"><?= h(__n('event shared to the group', 'events shared to the group', $data['events'])) ?></span>
        </div>
        <?php if (!empty($last)): ?>
            <div class="sgt-last">
                <?php if (!empty($last['org']['name'])): ?>
                    <?= __(
                        'Last one %s, by %s',
                        '<span title="' . h(date('Y-m-d', $last['ts'])) . '">' . h($last['ago']) . '</span>',
                        '<a href="' . h($baseurl . '/organisations/view/' . (int)$last['org']['id']) . '">' . h($last['org']['name']) . '</a>'
                    ) ?>
                <?php else: ?>
                    <?= h(__('Last one %s', $last['ago'])) ?>
                <?php endif; ?>
            </div>
        <?php endif; ?>
    </div>

    <?php if (!empty($series)): ?>
        <div class="sgt-months">
            <div class="sgt-bars" style="grid-template-columns: repeat(<?= count($series) ?>, minmax(0, 1fr));">
                <?php foreach ($series as $i => $point): ?>
                    <?php
                    $label = date('M Y', strtotime($point['start']));
                    $title = __n('%s: %s event', '%s: %s events', $point['count'], $label, number_format($point['count']));
                    ?>
                    <span class="sgt-bar<?= $point['count'] ? '' : ' is-zero' ?><?= $i === $lastIndex ? ' is-current' : '' ?>"
                          style="height: <?= $point['count'] ? max(6, round($point['count'] / $max * 100)) : 0 ?>%;"
                          title="<?= h($title) ?>" aria-label="<?= h($title) ?>"></span>
                <?php endforeach; ?>
            </div>
            <div class="sgt-axis" style="grid-template-columns: repeat(<?= count($series) ?>, minmax(0, 1fr));">
                <?php foreach ($series as $i => $point): ?>
                    <span class="<?= $i === $lastIndex ? 'is-current' : '' ?>"><?= $i % 3 === 0 || $i === $lastIndex ? h(date('M', strtotime($point['start']))) : '' ?></span>
                <?php endforeach; ?>
            </div>
            <div class="sgt-caption"><?= __('Events per month, last 12 months · hover a bar for its count') ?></div>
        </div>
    <?php endif; ?>

    <div class="sgt-kinds">
        <?php foreach ($data['kinds'] as $kind): ?>
            <div class="sgt-kind <?= h($tones[$kind['key']] ?? '') ?><?= $kind['count'] ? '' : ' is-none' ?>">
                <span class="sgt-kind-ico"><i class="<?= h($kind['icon']) ?>" aria-hidden="true"></i></span>
                <span class="sgt-kind-text">
                    <b><?= h(number_format($kind['count'])) ?></b>
                    <span><?= h(mb_strtolower($kind['label'])) ?></span>
                </span>
            </div>
        <?php endforeach; ?>
    </div>
</div>
