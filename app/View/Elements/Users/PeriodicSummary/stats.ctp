<?php
/**
 * The summary's figures, on the events index's stat band (index-filters.css):
 * a figure with a tab of its own opens it.
 *
 * @var array $digest PeriodicSummaryTool::digest()
 * @var bool $withCorrelations
 * @var int $correlationCount
 */
$cards = [
    ['label' => __('Published events'), 'figure' => $digest['event_number'], 'tab' => 'events'],
    ['label' => __('Creator orgs'), 'figure' => $digest['creator_orgs']],
    ['label' => __('Attributes'), 'figure' => $digest['attribute_number']],
    ['label' => __('Objects'), 'figure' => $digest['object_number']],
    ['label' => __('Event reports'), 'figure' => $digest['event_report_number']],
    ['label' => __('Proposals'), 'figure' => $digest['proposal_number']],
    ['label' => __('Tags'), 'figure' => $digest['unique_tag_number']],
];
if ($withCorrelations) {
    $cards[] = ['label' => __('New correlations'), 'figure' => $correlationCount, 'tab' => 'correlations'];
}
?>
<div class="ifp-stats ps-stats" role="group" aria-label="<?= h(__('Figures for this period')) ?>">
    <?php foreach ($cards as $card): ?>
        <?php
        $body = '<span class="ifp-stat-label">' . h($card['label'])
            . (empty($card['tab']) ? '' : '<i class="fas fa-arrow-right ifp-stat-act" aria-hidden="true"></i>')
            . '</span><span class="ifp-stat-fig">' . h(number_format((int)$card['figure'])) . '</span>';
        ?>
        <?php if (!empty($card['tab'])): ?>
            <a class="ifp-stat" href="#tab-<?= h($card['tab']) ?>"><?= $body ?></a>
        <?php else: ?>
            <div class="ifp-stat"><?= $body ?></div>
        <?php endif; ?>
    <?php endforeach; ?>
</div>
