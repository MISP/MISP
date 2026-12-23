<?php
/**
 * The Review tab's counts and current page of records.
 *
 * Expects: $totals, $results, $kind, $status, $types, $badge
 */
$statuses = ['pending' => __('Pending'), 'reviewed' => __('Reviewed'), 'all' => __('All')];
$kinds = ['' => __('All records')] + $types;
?>
<table class="table table-sm align-middle text-center small mb-0">
    <thead>
        <tr>
            <th scope="col" class="text-start ps-3"><?= __('Record type') ?></th>
            <?php foreach ($statuses as $title): ?>
                <th scope="col"><?= h($title) ?></th>
            <?php endforeach; ?>
        </tr>
    </thead>
    <tbody>
        <?php foreach ($kinds as $key => $name): ?>
            <?php if ($key !== '' && $key !== $kind && empty($totals[$key]['all'])) { continue; } ?>
            <tr>
                <th scope="row" class="text-start ps-3"><?= h($name) ?></th>
                <?php foreach ($statuses as $state => $title): ?>
                    <?php $count = $totals[$key][$state] ?? 0; $active = $key === $kind && $state === $status; ?>
                    <td>
                        <button type="button" class="btn btn-sm btn-outline-primary w-100 py-0<?= $active ? ' active' : '' ?>"
                                data-review-kind="<?= h($key) ?>" data-review-status="<?= h($state) ?>"
                                aria-pressed="<?= $active ? 'true' : 'false' ?>"
                                aria-label="<?= h($name . ' · ' . $title . ' ' . $count) ?>"
                                <?= !$count && !$active ? 'disabled' : '' ?>><?= (int)$count ?></button>
                    </td>
                <?php endforeach; ?>
            </tr>
        <?php endforeach; ?>
    </tbody>
</table>
<div class="d-flex gap-2 align-items-center p-3 py-2 border-bottom">
    <span class="small text-body-secondary me-auto" role="status"><?= __('Matching records') ?> <strong><?= (int)$results['total'] ?></strong></span>
    <button type="button" class="btn btn-sm btn-outline-secondary" data-review-page="<?= $results['page'] - 1 ?>"
            aria-label="<?= __('Previous page') ?>" <?= $results['page'] <= 1 ? 'disabled' : '' ?>>
        <i class="fas fa-chevron-left" aria-hidden="true"></i>
    </button>
    <span class="small"><?= $results['pages'] ? (int)$results['page'] : 0 ?> / <?= (int)$results['pages'] ?></span>
    <button type="button" class="btn btn-sm btn-outline-secondary" data-review-page="<?= $results['page'] + 1 ?>"
            aria-label="<?= __('Next page') ?>" <?= $results['page'] >= $results['pages'] ? 'disabled' : '' ?>>
        <i class="fas fa-chevron-right" aria-hidden="true"></i>
    </button>
</div>
<div class="list-group list-group-flush">
    <?php foreach ($results['rows'] as $row): ?>
        <button type="button" class="list-group-item list-group-item-action small text-break"
                data-review-record="<?= h($row['uuid']) ?>">
            <span class="d-flex justify-content-between gap-2">
                <strong><?= h($types[$row['kind']]) ?><?= $row['kind'] === 'Attribute' ? ' · ' . h($row['data']['type']) : '' ?></strong>
                <?= $badge($row) ?>
            </span>
            <span dir="auto"><?= h($row['label']) ?></span>
        </button>
    <?php endforeach; ?>
</div>
<?php if (!$results['rows']): ?>
    <p class="p-3 mb-0 text-body-secondary"><?= __('No matches. Choose another count or clear the filters.') ?></p>
<?php endif; ?>
