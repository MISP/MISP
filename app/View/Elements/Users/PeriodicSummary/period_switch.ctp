<?php
/**
 * The summary's period, in the page header: the three digest periods, or a
 * number of days of one's own.
 *
 * @var string $period
 * @var int $periodDays
 */
$periods = ['daily' => __('Daily'), 'weekly' => __('Weekly'), 'monthly' => __('Monthly')];
$custom = $period === 'custom';
?>
<div class="ps-period" role="group" aria-label="<?= h(__('Summary period')) ?>">
    <div class="btn-group">
        <?php foreach ($periods as $key => $label): ?>
            <a class="btn <?= $period === $key ? 'btn-dark' : 'btn-outline-dark' ?>"
               href="<?= h($baseurl . '/users/viewPeriodicSummary/' . $key) ?>"<?= $period === $key ? ' aria-current="page"' : '' ?>><?= h($label) ?></a>
        <?php endforeach; ?>
    </div>
    <form class="input-group ps-period-custom<?= $custom ? ' is-current' : '' ?>"
          action="<?= h($baseurl . '/users/viewPeriodicSummary/custom') ?>"
          onsubmit="event.preventDefault(); var days = parseInt(this.elements.days.value, 10); if (days > 0) { window.location.href = this.action + '/lastdays:' + days; }">
        <span class="input-group-text"><?= __('Last') ?></span>
        <input type="number" name="days" class="form-control" min="1" step="1" required
               value="<?= $custom ? (int)$periodDays : '' ?>" placeholder="<?= h(__('N')) ?>"
               aria-label="<?= h(__('Number of days')) ?>">
        <button type="submit" class="btn <?= $custom ? 'btn-dark' : 'btn-outline-dark' ?>"><?= __('days') ?></button>
    </form>
</div>
