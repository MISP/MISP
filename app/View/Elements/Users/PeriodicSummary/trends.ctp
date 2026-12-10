<?php
/**
 * The body of a trend card: one namespace's tags across the summary's
 * periods, each cell the share of the period's events carrying the tag,
 * shaded by it; the last column draws the shares as a line and says how
 * the latest period moved against the one before.
 *
 * @var array $card RailCard::element(), its data:
 *   rows     PeriodicSummaryTool::trends()['namespaces'][ns]
 *   periods  PeriodicSummaryTool::trends()['periods']
 *   tagRows  name => Tag row, for the chips
 *   tagHref  callable(string $name): string, the events carrying a tag
 *   fold     rows shown before the rest fold
 */
$data = $card['data'];
$rows = $data['rows'];
$periods = $data['periods'];
$fold = (int)($data['fold'] ?? 12);
$last = count($periods) - 1;
$days = $last >= 0 ? max(1, (int)round(($periods[$last]['end'] - $periods[$last]['start']) / 86400)) : 1;
$dateFormat = $days <= 1 ? 'M j, H:i' : 'M j';
$max = 0;
foreach ($rows as $row) {
    foreach ($row['cells'] as $cell) {
        $max = max($max, $cell['share']);
    }
}
$percent = function ($share) {
    if ($share <= 0) {
        return '0%';
    }
    return $share < 0.01 ? '<1%' : round($share * 100) . '%';
};
$sparkline = function (array $cells) {
    $width = 64;
    $height = 18;
    $top = max(array_column($cells, 'share')) ?: 1;
    $step = count($cells) > 1 ? $width / (count($cells) - 1) : 0;
    $points = [];
    foreach (array_values($cells) as $i => $cell) {
        $points[] = round($i * $step, 1) . ',' . round($height - 2 - ($cell['share'] / $top) * ($height - 4), 1);
    }
    $end = explode(',', end($points));
    return sprintf(
        '<svg class="ps-spark" viewBox="0 0 %1$d %2$d" width="%1$d" height="%2$d" aria-hidden="true"><polyline points="%3$s"/><circle cx="%4$s" cy="%5$s" r="2.2"/></svg>',
        $width,
        $height,
        implode(' ', $points),
        $end[0],
        $end[1]
    );
};
$foldId = 'ps-trend-' . substr(md5($card['id']), 0, 8);
?>
<div class="table-responsive ps-table-wrap">
    <table class="table ix-table ps-trend mb-0<?= count($rows) > $fold ? ' is-folded' : '' ?>" id="<?= h($foldId) ?>">
        <thead>
            <tr>
                <th><?= __('Tag') ?></th>
                <?php foreach ($periods as $i => $period): ?>
                    <th class="ps-trend-period<?= $i === $last ? ' is-current' : '' ?>">
                        <span class="ps-trend-range"><?= h(date($dateFormat, $period['start'])) ?> – <?= h($i === $last ? __('now') : date($dateFormat, $period['end'])) ?></span>
                        <span class="ps-trend-events"><?= h(__n('%s event', '%s events', $period['events'], number_format($period['events']))) ?></span>
                    </th>
                <?php endforeach; ?>
                <th class="ps-trend-move"><?= __('Trend') ?></th>
            </tr>
        </thead>
        <tbody>
            <?php foreach ($rows as $r => $row): ?>
                <?php
                $tag = $data['tagRows'][$row['tag']] ?? ['name' => $row['tag'], 'colour' => null];
                $latest = $row['cells'][$last] ?? null;
                $change = $latest['change'] ?? null;
                $tone = $change === null || $change === 0 ? 'flat' : ($change > 0 ? 'up' : 'down');
                $tagHref = $data['tagHref'];
                ?>
                <tr class="<?= $r >= $fold ? 'ps-fold' : '' ?>">
                    <td class="ps-trend-tag">
                        <?= $this->TagChip->chip(['Tag' => $tag], [
                            'display' => 'leaf',
                            'href' => function ($source) use ($tagHref) {
                                return $tagHref($source['Tag']['name'] ?? $source['name'] ?? '');
                            },
                        ]) ?>
                    </td>
                    <?php foreach ($row['cells'] as $i => $cell): ?>
                        <?php $heat = $max > 0 ? round($cell['share'] / $max * 46) : 0; ?>
                        <td class="ps-trend-cell<?= $i === $last ? ' is-current' : '' ?><?= $cell['count'] ? '' : ' is-none' ?>"
                            style="--ps-heat: <?= (int)$heat ?>%;"
                            title="<?= h(__n('%s of %s event', '%s of %s events', $periods[$i]['events'], $cell['count'], number_format($periods[$i]['events']))) ?>">
                            <span class="ps-trend-share"><?= h($percent($cell['share'])) ?></span>
                            <span class="ps-trend-count"><?= h(number_format($cell['count'])) ?></span>
                        </td>
                    <?php endforeach; ?>
                    <td class="ps-trend-move">
                        <span class="ps-move is-<?= $tone ?>">
                            <?= count($row['cells']) > 1 ? $sparkline($row['cells']) : '' ?>
                            <?php if ($change === null || $change === 0): ?>
                                <span class="ps-move-n" title="<?= h(__('As many events as the period before')) ?>"><i class="fas fa-arrow-right" aria-hidden="true"></i> 0</span>
                            <?php else: ?>
                                <span class="ps-move-n" title="<?= h($change > 0
                                    ? __n('%s event more than the period before', '%s events more than the period before', $change, $change)
                                    : __n('%s event fewer than the period before', '%s events fewer than the period before', -$change, -$change)) ?>">
                                    <i class="fas fa-arrow-<?= $change > 0 ? 'trend-up' : 'trend-down' ?>" aria-hidden="true"></i>
                                    <?= $change > 0 ? '+' : '−' ?><?= h(number_format(abs($change))) ?>
                                </span>
                            <?php endif; ?>
                        </span>
                    </td>
                </tr>
            <?php endforeach; ?>
        </tbody>
    </table>
</div>
<?php if (count($rows) > $fold): ?>
    <button type="button" class="btn btn-link btn-sm ps-unfold"
            onclick="document.getElementById(<?= h(json_encode($foldId)) ?>).classList.remove('is-folded'); this.remove();">
        <?= h(__n('Show %s more tag', 'Show %s more tags', count($rows) - $fold, number_format(count($rows) - $fold))) ?>
        <i class="fas fa-chevron-down" aria-hidden="true"></i>
    </button>
<?php endif; ?>
