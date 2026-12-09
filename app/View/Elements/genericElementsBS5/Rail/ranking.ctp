<?php
/*
 * The body of a Most used card: how many of a library's items are in use
 * (a figure and a coverage bar), then the most used, ranked, a bar behind
 * each name as long as its count. Drawn by Galaxies/Rail/usage and
 * Taxonomies/Rail/usage; styles in rail-cards.css (.rnk-*).
 *
 *   $inUse      int    items in use
 *   $total      int    items there are
 *   $figure     string what follows the figure ("of 1,060 clusters tag an event")
 *   $scope      string under the bar, on the right ("on 114 events you can see")
 *   $colours    ['bg', 'fg', 'solid', 'solidText'] (GalaxyColour::paletteFromHue())
 *   $rows       [['label', 'href'|null, 'title', 'count', 'countHref', 'countTitle',
 *                 'swatch' => colour|null, 'code' => string|null, 'last' => timestamp|null]]
 *   $all        ['label', 'href']|null
 */
App::uses('EventCardTool', 'Tools/EventOverview');

$inUse = (int)$inUse;
$total = (int)$total;
$rows = $rows ?? [];
$max = empty($rows) ? 0 : max(array_column($rows, 'count'));
$coverage = $total ? $inUse / $total * 100 : 0;
$now = time();
$hex = function ($colour) {
    return preg_match('/^#[0-9a-f]{3}(?:[0-9a-f]{3})?$/i', (string)$colour) ? $colour : null;
};
?>
<div class="rnk" style="--rnk-bg:<?= h($colours['bg']) ?>;--rnk-fg:<?= h($colours['fg']) ?>;--rnk-solid:<?= h($colours['solid']) ?>;--rnk-solid-text:<?= h($colours['solidText']) ?>;">
    <div class="rnk-lede">
        <div class="rnk-figure">
            <span class="rnk-num"><?= h(number_format($inUse)) ?></span>
            <span class="rnk-num-label"><?= h($figure) ?></span>
        </div>
        <div class="rnk-cov" role="img" aria-label="<?= h(__('%s%% in use', round($coverage))) ?>">
            <i style="width: <?= $inUse ? max(1, round($coverage, 1)) : 0 ?>%;"></i>
        </div>
        <div class="rnk-sub">
            <span><b><?= $coverage > 0 && $coverage < 1 ? '&lt;1' : h(round($coverage)) ?>%</b> <?= __('in use') ?></span>
            <span><?= h($scope) ?></span>
        </div>
    </div>

    <ol class="rnk-list">
        <?php foreach ($rows as $i => $row): ?>
            <?php
            $width = $max ? max(3, round($row['count'] / $max * 100)) : 0;
            $swatch = $hex($row['swatch'] ?? null);
            $last = $row['last'] ?? null;
            ?>
            <li class="rnk-row<?= $i < 3 ? ' is-top' : '' ?>">
                <span class="rnk-r" aria-hidden="true"><?= $i + 1 ?></span>
                <div class="rnk-main">
                    <div class="rnk-line">
                        <span class="rnk-bar" style="width: <?= $width ?>%;" aria-hidden="true"></span>
                        <?php if ($swatch !== null): ?>
                            <span class="rnk-sw" style="background: <?= h($swatch) ?>;" aria-hidden="true"></span>
                        <?php endif; ?>
                        <?php if (!empty($row['href'])): ?>
                            <a class="rnk-name" href="<?= h($row['href']) ?>" title="<?= h($row['title'] ?? $row['label']) ?>"><?= h($row['label']) ?></a>
                        <?php else: ?>
                            <span class="rnk-name" title="<?= h($row['title'] ?? $row['label']) ?>"><?= h($row['label']) ?></span>
                        <?php endif; ?>
                        <a class="rnk-n" href="<?= h($row['countHref']) ?>" title="<?= h($row['countTitle']) ?>"><?= h(number_format($row['count'])) ?></a>
                    </div>
                    <div class="rnk-meta">
                        <?php if (($row['code'] ?? '') !== ''): ?>
                            <span class="rnk-id" title="<?= h($row['code']) ?>"><?= h($row['code']) ?></span>
                        <?php endif; ?>
                        <?php if ($last): ?>
                            <span title="<?= h(__('Its latest event is dated %s', date('Y-m-d', $last))) ?>"><i class="fa-regular fa-calendar" aria-hidden="true"></i><?= h(EventCardTool::ago($last, $now)) ?></span>
                        <?php endif; ?>
                    </div>
                </div>
            </li>
        <?php endforeach; ?>
    </ol>
    <?php if (!empty($all)): ?>
        <a class="rnk-all" href="<?= h($all['href']) ?>" data-hide-on-own-tab><?= h($all['label']) ?> <i class="fas fa-chevron-right" aria-hidden="true"></i></a>
    <?php endif; ?>
</div>
