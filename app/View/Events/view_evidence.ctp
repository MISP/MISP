<?php
$preview = $previewUserId !== null;
$types = [
    'Event' => __('Event'), 'EventReport' => __('Event Report'), 'Object' => __('Object'),
    'Attribute' => __('Attribute'), 'Note' => __('Note'),
];
$badge = function ($record) {
    list($color, $text) = $record['reviewed']
        ? ['success', __('Reviewed')]
        : ($record['changed'] ? ['info', __('Changed')] : ['warning', __('Pending')]);
    return '<span class="badge rounded-pill bg-' . $color . '-subtle text-' . $color . '-emphasis align-self-start">' . $text . '</span>';
};
$canReview = !$preview && $this->Acl->canAccess('reviews', 'add');
$canAdd = !$preview && $this->Acl->canAccess('analystData', 'add');

$queueHtml = $part === 'record' ? '' : $this->element('Events/View/evidence_results', compact('totals', 'results', 'kind', 'status', 'types', 'badge'));
$recordHtml = $part === 'queue' ? '' : $this->element('Events/View/evidence_record', compact('review', 'types', 'badge', 'preview', 'canReview', 'canAdd'));
if ($part === 'queue' || $part === 'record') {
    echo $queueHtml . $recordHtml;
    return;
}
$url = $baseurl . '/events/viewEvidence/' . (int)$eventId . ($preview ? '/viewAs:' . (int)$previewUserId : '');
$filters = ['type' => __('Attribute type'), 'object' => __('Object type')];
$scroll = 'scroll-margin-top: calc(var(--ov-navbar-height, 58px) + 4rem)';
?>
<div class="text-break" id="evidence-review" data-review-url="<?= h($url) ?>">
    <p class="small text-body-secondary mb-2">
        <?php if ($preview): ?>
            <strong><?= __('Read-only preview for user %s', (int)$previewUserId) ?></strong>
        <?php endif; ?>
        <?= __('Your organisation\'s review state, kept on this instance only. Reviewing an object covers its attributes.') ?>
    </p>
    <div class="row g-3">
        <div class="col-lg-5 col-xl-4">
            <nav class="border rounded overflow-hidden" aria-labelledby="queue-title" id="review-queue" style="<?= $scroll ?>">
                <form class="p-3" id="queue-filters" autocomplete="off">
                    <div class="d-flex align-items-center justify-content-between mb-2">
                        <h2 class="h5 mb-0" id="queue-title" tabindex="-1"><?= __('Review queue') ?></h2>
                        <button type="reset" class="btn btn-link btn-sm p-0"><?= __('Clear filters') ?></button>
                    </div>
                    <input type="search" class="form-control form-control-sm mb-2" name="q"
                           placeholder="<?= __('Search records') ?>" aria-label="<?= __('Search records') ?>">
                    <div class="row g-2">
                        <?php foreach ($filters as $key => $title): ?>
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
                <div id="queue-results"><?= $queueHtml ?></div>
            </nav>
        </div>
        <div class="col-lg-7 col-xl-8">
            <section class="border rounded p-3" id="review-detail" aria-labelledby="review-title" style="<?= $scroll ?>"><?= $recordHtml ?></section>
        </div>
    </div>
    <?= in_array(date('md'), ['1223', '1224', '1225', '1226'], true) ? $this->element('Events/View/evidence_footer') : '' ?>
</div>
