<?php
// The browser pages short labels locally. No full records, tags or discussion
// text beyond the label of a visible direct Note belong in the search index.
$rows = [];
$kinds = ['' => __('All records')];
$filters = ['attribute' => __('Attribute type'), 'object' => __('Object type')];
$choices = ['attribute' => [], 'object' => []];
foreach ($targets as $uuid => $target) {
    $kind = $target['type'];
    $kinds[$kind] = $types[$kind];
    $row = [
        'uuid' => $uuid,
        'kind' => $kind,
        'label' => mb_strimwidth($target['label'], 0, 120, '…'),
        'status' => $target['reviewed'] ? 'reviewed' : 'pending',
    ];
    foreach ($filters as $key => $title) {
        if (isset($target[$key . 'Type'])) {
            $value = $target[$key . 'Type'];
            $choices[$key][$value] = $value;
            $row[$key] = $value;
        }
    }
    $rows[] = $row;
}
$statuses = ['pending' => __('Pending'), 'reviewed' => __('Reviewed'), '' => __('All')];
?>
<nav class="border rounded overflow-hidden" aria-labelledby="queue-title" id="review-queue"
     style="scroll-margin-top: calc(var(--ov-navbar-height, 58px) + 4rem)">
    <div class="p-3 pb-2 border-bottom">
        <div class="d-flex align-items-center justify-content-between mb-2">
            <h2 class="h5 mb-0" id="queue-title" tabindex="-1"><?= __('Review queue') ?></h2>
            <button type="button" class="btn btn-link btn-sm p-0" id="queue-clear"><?= __('Clear filters') ?></button>
        </div>
        <table class="table table-sm align-middle text-center small mb-2">
            <thead>
                <tr>
                    <th scope="col" class="text-start"><?= __('Record type') ?></th>
                    <?php foreach ($statuses as $title): ?>
                        <th scope="col"><?= h($title) ?></th>
                    <?php endforeach; ?>
                </tr>
            </thead>
            <tbody>
                <?php foreach ($kinds as $kind => $name): ?>
                    <tr>
                        <th scope="row" class="text-start"><?= h($name) ?></th>
                        <?php foreach ($statuses as $status => $title): ?>
                            <td>
                                <button type="button" class="btn btn-sm btn-outline-primary w-100 py-0"
                                        data-kind="<?= h($kind) ?>" data-status="<?= $status ?>"
                                        data-label="<?= h($name . ' · ' . $title) ?>" aria-controls="queue-items"></button>
                            </td>
                        <?php endforeach; ?>
                    </tr>
                <?php endforeach; ?>
            </tbody>
        </table>
        <form id="queue-filters" autocomplete="off">
            <input type="search" class="form-control form-control-sm" name="q"
                   placeholder="<?= __('Search queue labels') ?>" aria-label="<?= __('Search queue labels') ?>">
            <div class="row g-2">
                <?php foreach ($filters as $key => $title): ?>
                    <?php asort($choices[$key], SORT_NATURAL | SORT_FLAG_CASE); ?>
                    <div class="col-6">
                        <label class="small fw-semibold" for="queue-<?= $key ?>"><?= h($title) ?></label>
                        <select class="form-select form-select-sm" id="queue-<?= $key ?>" name="<?= $key ?>">
                            <option value=""><?= __('All') ?></option>
                            <?php foreach ($choices[$key] as $choice): ?>
                                <option value="<?= h($choice) ?>"><?= h($choice) ?></option>
                            <?php endforeach; ?>
                        </select>
                    </div>
                <?php endforeach; ?>
            </div>
        </form>
        <div class="d-flex gap-2 align-items-center mt-2">
            <span class="small text-body-secondary me-auto" role="status"><?= __('Matching records') ?> <strong id="queue-count"></strong></span>
            <button type="button" class="btn btn-sm btn-outline-secondary" id="queue-prev" aria-label="<?= __('Previous page') ?>">
                <i class="fas fa-chevron-left" aria-hidden="true"></i>
            </button>
            <span class="small" id="queue-page"></span>
            <button type="button" class="btn btn-sm btn-outline-secondary" id="queue-more" aria-label="<?= __('Next page') ?>">
                <i class="fas fa-chevron-right" aria-hidden="true"></i>
            </button>
        </div>
    </div>
    <div class="list-group list-group-flush" id="queue-items" data-url="<?= h($url) ?>" data-current="<?= h($selected) ?>"></div>
    <template id="queue-row">
        <a data-review-link class="list-group-item list-group-item-action small text-break">
            <span class="d-flex justify-content-between gap-2">
                <strong></strong>
                <?= $badge(['reviewed' => false]) ?>
                <?= $badge(['reviewed' => true]) ?>
            </span>
            <span dir="auto"></span>
        </a>
    </template>
    <p class="p-3 mb-0 text-body-secondary" id="queue-empty" hidden><?= __('No matches. Choose another count or clear the filters.') ?></p>
    <script type="application/json" id="queue-data"><?= json_encode(['kinds' => $kinds, 'rows' => $rows], JSON_HEX_TAG | JSON_INVALID_UTF8_SUBSTITUTE) ?></script>
</nav>
