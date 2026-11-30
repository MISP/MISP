<?php
/*
 * The Assessment card of a record's main column, as the event view draws it:
 * what analysts make of the record, counted in the head, filtered, the thread
 * under it and a prompt for the first entry. Styled by event-overview.css,
 * filtered by event-overview.js: a page drawing it loads both.
 *
 * Params:
 *   $objectType    : the record's type (Event, Collection, …)
 *   $objectUuid    : the record's uuid
 *   $prompt        : the empty state's sentence, about this kind of record
 *   $chips         : HTML chips above the thread (optional)
 *   $counts        : ['notes' => [], 'opinions' => [], 'relationships' => []],
 *                    what the head counts; read from the thread when omitted
 *   $class         : extra classes on the card
 */
App::uses('ClassRegistry', 'Utility');

$objectType = $objectType ?? '';
$objectUuid = $objectUuid ?? '';
if ($objectType === '' || $objectUuid === '') {
    return;
}
$chips = $chips ?? [];
$analystData = null;
if (!isset($counts)) {
    $analystData = ClassRegistry::init('Note')->fetchThreadForObject($me, $objectType, $objectUuid);
    $counts = [
        'notes' => $analystData['Note'] ?? [],
        'opinions' => $analystData['Opinion'] ?? [],
        'relationships' => $analystData['Relationship'] ?? [],
    ];
}
$notes = $counts['notes'] ?? [];
$opinions = $counts['opinions'] ?? [];
$relationships = $counts['relationships'] ?? [];
$canAdd = !empty($me['Role']['perm_analyst_data']);
$addUrl = function ($type) use ($baseurl, $objectType, $objectUuid) {
    return $baseurl . '/analystData/add/' . $type . '/' . rawurlencode($objectUuid) . '/' . $objectType;
};
$scores = array_filter(array_map(function ($opinion) {
    return isset($opinion['opinion']) ? (int)$opinion['opinion'] : null;
}, $opinions), 'is_int');

$facts = [];
if (!empty($opinions)) {
    $facts[] = '<span class="eo-fact"><i class="misp-icon misp-icon-analyst-opinion misp-simple"></i>'
        . h(__n('%s opinion', '%s opinions', count($opinions), count($opinions)))
        . (empty($scores) ? '' : ' <span class="eo-muted">' . h(__('avg. %s/100', (int)round(array_sum($scores) / count($scores)))) . '</span>')
        . '</span>';
}
if (!empty($notes)) {
    $facts[] = '<span class="eo-fact"><i class="misp-icon misp-icon-analyst-note misp-simple"></i>'
        . h(__n('%s note', '%s notes', count($notes), count($notes))) . '</span>';
}
if (!empty($relationships)) {
    $facts[] = '<span class="eo-fact"><i class="fas fa-diagram-project"></i>'
        . h(__n('%s relationship', '%s relationships', count($relationships), count($relationships))) . '</span>';
}
$threadParams = [
    'objectType' => $objectType,
    'objectUuid' => $objectUuid,
    'peek' => true,
    'showEmpty' => false,
];
if ($analystData !== null) {
    $threadParams['analystData'] = $analystData;
}
$thread = $this->element('AnalystData/thread', $threadParams);
$hasThread = trim($thread) !== '';
// One Add menu: in the header once there is analyst data, in the prompt before.
$addMenu = function ($buttonClass) use ($addUrl) {
    ob_start();
?>
    <div class="dropdown flex-shrink-0">
        <button type="button" class="btn btn-sm <?= $buttonClass ?> dropdown-toggle d-inline-flex align-items-center gap-1" data-bs-toggle="dropdown" aria-expanded="false" title="<?= h(__('Add analyst data')) ?>">
            <i class="fas fa-plus"></i><span class="eo-btn-label"><?= __('Add') ?></span>
        </button>
        <ul class="dropdown-menu dropdown-menu-end">
            <li>
                <button type="button" class="dropdown-item d-flex align-items-center gap-2" onclick="openModal('<?= h($addUrl('Note')) ?>')">
                    <i class="misp-icon misp-icon-analyst-note misp-simple"></i><?= __('Note') ?>
                </button>
            </li>
            <li>
                <button type="button" class="dropdown-item d-flex align-items-center gap-2" onclick="openModal('<?= h($addUrl('Opinion')) ?>')">
                    <i class="misp-icon misp-icon-analyst-opinion misp-simple"></i><?= __('Opinion') ?>
                </button>
            </li>
            <li>
                <button type="button" class="dropdown-item d-flex align-items-center gap-2" onclick="openModal('<?= h($addUrl('Relationship')) ?>')">
                    <i class="fas fa-diagram-project"></i><?= __('Relationship') ?>
                </button>
            </li>
        </ul>
    </div>
<?php
    return ob_get_clean();
};
?>
<div class="card shadow-sm eo-card eo-assessment w-100<?= empty($class) ? '' : ' ' . h($class) ?>" id="analyst-data-card">
    <div class="eo-card-head">
        <div class="misp-icon-tile eo-tile" style="--tile:var(--bs-analystData);--tile-bg:color-mix(in srgb, var(--bs-analystData) 12%, transparent);">
            <i class="fas fa-scale-balanced"></i>
        </div>
        <div class="min-w-0 me-auto">
            <div class="eo-card-title"><?= __('Assessment') ?></div>
            <?php if (!empty($facts)): ?>
                <div class="eo-card-sub eo-assessment-facts"><?= implode('', $facts) ?></div>
            <?php endif; ?>
        </div>
        <?php if ($hasThread || !empty($chips)): ?>
            <div class="input-group input-group-sm eo-filter">
                <span class="input-group-text border-end-0"><i class="fas fa-search text-muted small"></i></span>
                <input type="search" class="form-control border-start-0 ps-0" data-eo-assessment-filter
                       placeholder="<?= h(__('Filter notes, opinions…')) ?>" aria-label="<?= h(__('Filter analyst data')) ?>" autocomplete="off">
            </div>
        <?php endif; ?>
        <?php if ($canAdd && $hasThread): ?>
            <?= $addMenu('btn-outline-analystData') ?>
        <?php endif; ?>
    </div>

    <?php if (!empty($chips)): ?>
        <div class="eo-assessment-chips"><?= implode("\n", $chips) ?></div>
    <?php endif; ?>

    <?php if ($hasThread): ?>
        <div class="eo-assessment-thread" data-collapse-tall="350" data-collapse-peek="[data-collapse-peek-label]"><?= $thread ?></div>
    <?php endif; ?>
    <?php if ($hasThread || !empty($chips)): ?>
        <div class="eo-empty d-none" data-eo-assessment-none><?= __('No analyst data matches.') ?></div>
    <?php endif; ?>
    <?php if (!$hasThread && $canAdd): ?>
        <div class="eo-prompt" style="--eo-prompt:var(--bs-analystData);">
            <div class="eo-prompt-text">
                <div class="eo-prompt-title"><?= __('No assessment yet') ?></div>
                <p><?= h($prompt ?? '') ?></p>
            </div>
            <?= $addMenu('btn-analystData') ?>
        </div>
    <?php elseif (!$hasThread): ?>
        <?= $this->element('AnalystData/empty', ['class' => 'flex-grow-1']) ?>
    <?php endif; ?>
</div>
