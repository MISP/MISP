<?php
$counts = ['' => count($targets), 'pending' => 0, 'reviewed' => 0];
$filters = [
    'kind' => [__('Record type'), []],
    'attribute' => [__('Attribute type'), []],
    'object' => [__('Object type'), []],
];
foreach ($targets as $target) {
    $counts[$target['reviewed'] ? 'reviewed' : 'pending']++;
    $filters['kind'][1][$target['type']] = $types[$target['type']];
    foreach (['attribute', 'object'] as $name) {
        if (isset($target[$name . 'Type'])) {
            $value = $target[$name . 'Type'];
            $filters[$name][1][$value] = $value;
        }
    }
}
?>
<nav class="border rounded overflow-hidden" aria-labelledby="queue-title" id="review-queue"
     style="scroll-margin-top: calc(var(--ov-navbar-height, 58px) + .75rem)">
    <div class="p-3 border-bottom">
        <div class="d-flex align-items-center justify-content-between mb-2">
            <h2 class="h5 mb-0" id="queue-title" tabindex="-1"><?= __('Review queue') ?></h2>
            <button type="button" class="btn btn-link btn-sm p-0" id="queue-clear"><?= __('Clear filters') ?></button>
        </div>
        <form id="queue-filters" autocomplete="off">
            <div class="btn-group w-100 mb-2" role="group" aria-label="<?= __('Review status') ?>">
                <?php foreach (['' => __('All'), 'pending' => __('Pending'), 'reviewed' => __('Reviewed')] as $value => $title): ?>
                    <input type="radio" class="btn-check" name="status" id="queue-<?= $value ?: 'all' ?>"
                           value="<?= $value ?>"<?= $value === '' ? ' checked' : '' ?>>
                    <label class="btn btn-sm btn-outline-primary" for="queue-<?= $value ?: 'all' ?>">
                        <?= h($title) ?> <strong><?= $counts[$value] ?></strong>
                    </label>
                <?php endforeach; ?>
            </div>
            <input type="search" class="form-control form-control-sm mb-2" name="q"
                   placeholder="<?= __('Search queue labels') ?>" aria-label="<?= __('Search queue labels') ?>">
            <div class="row g-2">
                <?php foreach ($filters as $name => [$title, $choices]): ?>
                    <?php asort($choices, SORT_NATURAL | SORT_FLAG_CASE); ?>
                    <div class="col-<?= $name === 'kind' ? '12' : '6' ?>">
                        <label class="small fw-semibold" for="queue-<?= $name ?>"><?= h($title) ?></label>
                        <select class="form-select form-select-sm" id="queue-<?= $name ?>" name="<?= $name ?>">
                            <option value=""><?= __('All') ?></option>
                            <?php foreach ($choices as $value => $choice): ?>
                                <option value="<?= h($value) ?>"><?= h($choice) ?></option>
                            <?php endforeach; ?>
                        </select>
                    </div>
                <?php endforeach; ?>
            </div>
        </form>
        <div class="small text-body-secondary mt-2" role="status">
            <?= __('Matching records') ?> <strong id="queue-count"><?= count($targets) ?></strong>
        </div>
    </div>
    <div class="list-group list-group-flush overflow-auto" id="queue-items" style="max-height: max(18rem, 100vh - 29rem)">
        <?php foreach ($targets as $uuid => $target): ?>
            <a href="<?= h($url . rawurlencode($uuid)) ?>" data-review-link
               class="list-group-item list-group-item-action small text-break<?= $uuid === $selected ? ' bg-primary-subtle border-start border-3 border-primary' : '' ?>"
               <?= $uuid === $selected ? 'aria-current="page"' : '' ?>
               data-kind="<?= h($target['type']) ?>" data-attribute="<?= h($target['attributeType'] ?? '') ?>"
               data-object="<?= h($target['objectType'] ?? '') ?>" data-status="<?= $target['reviewed'] ? 'reviewed' : 'pending' ?>">
                <span class="d-flex justify-content-between gap-2">
                    <strong><?= h($types[$target['type']]) ?><?= isset($target['attributeType']) ? ' · ' . h($target['attributeType']) : '' ?></strong>
                    <?= $badge($target) ?>
                </span>
                <span dir="auto"><?= h(mb_strimwidth($target['label'], 0, 120, '…')) ?></span>
            </a>
        <?php endforeach; ?>
    </div>
    <p class="p-3 mb-0 text-body-secondary" id="queue-empty" hidden><?= __('No matches. Change or clear the filters.') ?></p>
</nav>
