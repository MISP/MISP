<?php
/**
 * The summary of a period no event of matches: the period, and the two ways
 * to get a summary out of it — a longer period, or looser settings.
 *
 * @var string $period
 * @var int $periodDays
 * @var int $since
 * @var bool $filtered the settings narrow the events down
 */
$longer = $periodDays < 31
    ? ['label' => __('Last 31 days'), 'href' => $baseurl . '/users/viewPeriodicSummary/monthly']
    : ['label' => __n('Last %s day', 'Last %s days', $periodDays * 2, $periodDays * 2), 'href' => $baseurl . '/users/viewPeriodicSummary/custom/lastdays:' . ($periodDays * 2)];
?>
<div class="card shadow-sm mb-3 ps-empty">
    <div class="card-body text-center py-5">
        <span class="ps-empty-tile" aria-hidden="true"><i class="fas fa-envelope-open"></i></span>
        <h2 class="ps-empty-title"><?= __('Nothing to summarise') ?></h2>
        <p class="ps-empty-text">
            <?= h($filtered
                ? __('No event published since %s matches your summary settings.', date('M j, Y H:i', $since))
                : __('No event you can see was published since %s.', date('M j, Y H:i', $since))) ?>
        </p>
        <div class="d-flex justify-content-center flex-wrap gap-2">
            <a class="btn btn-outline-dark" href="<?= h($longer['href']) ?>"><i class="fas fa-calendar-plus me-1"></i><?= h($longer['label']) ?></a>
            <button type="button" class="btn btn-primary" onclick="openModal(<?= h(json_encode($baseurl . '/users/notificationSettings')) ?>, 'xl');">
                <i class="fas fa-sliders me-1"></i><?= __('Change the settings') ?>
            </button>
        </div>
    </div>
</div>
