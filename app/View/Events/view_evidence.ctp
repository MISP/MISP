<?php
App::uses('DistributionLevel', 'Tools');

$targets = $review['targets'];
$selected = $review['selected'];
$current = $targets[$selected];
$preview = $previewUserId !== null;
$canAdd = !$preview && $this->Acl->canAccess('analystData', 'add');
$root = $baseurl . '/events/viewEvidence/' . (int)$eventId
    . ($preview ? '/viewAs:' . (int)$previewUserId : '');
$includeLinked = !$preview && $review['includeLinked'];
$url = $root . ($includeLinked ? '/linked:1' : '') . '/target:';
$types = [
    'Note' => __('Note'), 'Event' => __('Event'), 'EventReport' => __('Event Report'),
    'Object' => __('Object'), 'Attribute' => __('Attribute'), 'Collection' => __('Collection'),
    'GalaxyCluster' => __('Galaxy Cluster'), 'Opinion' => __('Opinion'), 'Relationship' => __('Relationship'),
];
$label = function ($target) use ($types) {
    return $types[$target['type']] . ' · ' . mb_strimwidth($target['label'], 0, 120, '…');
};
$focus = function ($uuid, $text) use ($url) {
    return sprintf(
        '<button type="button" class="btn btn-link btn-sm p-0 text-break text-start" data-adr-open="%s">%s</button>',
        h($url . rawurlencode($uuid)), h($text)
    );
};
$renderTarget = function ($type, $uuid) use ($review, $targets, $focus, $label, $baseurl, $includeLinked) {
    if (isset($targets[$uuid])) {
        return $focus($uuid, $label($targets[$uuid]));
    }
    $target = $review['linked'][$type][$uuid] ?? null;
    if (!$includeLinked || !$target) {
        return '';
    }
    $paths = [
        'Event' => '/events/view/', 'Attribute' => '/attributes/view/', 'Object' => '/objects/view/',
        'EventReport' => '/event_reports/view/', 'Collection' => '/collections/view/',
        'GalaxyCluster' => '/galaxy_clusters/view/', 'Note' => '/analystData/view/Note/',
        'Opinion' => '/analystData/view/Opinion/', 'Relationship' => '/analystData/view/Relationship/',
    ];
    return sprintf('<a class="text-break" href="%s">%s</a>', h($baseurl . $paths[$type] . $target['id']), h($label($target)));
};
$headings = [
    'support' => __('Supporting material'), 'contrary' => __('Contrary material'), 'context' => __('Cited context'),
    'earlier' => __('Earlier versions'), 'later' => __('Later versions'),
];
echo $this->element('genericElementsBS5/Forms/modal_header', [
    'accent' => 'analystData',
    'eyebrow' => __('Analyst Data · Event %s', (int)$eventId),
    'title' => __('Review evidence'),
    'titleIcon' => 'fas fa-list-check',
    'description' => $preview
        ? __('Read-only preview for user %s', (int)$previewUserId)
        : __('Select a record or a note to review its discussion and follow its relationships.'),
    'close' => true,
]);
?>
<div class="px-3 py-2 text-break">
    <div class="d-flex flex-wrap gap-2 align-items-end mb-3">
        <div class="flex-grow-1 min-w-0">
            <label for="evidence-target" class="form-label"><?= __('Record or note') ?></label>
            <select id="evidence-target" class="form-select tom-select"
                    data-placeholder="<?= h(__('Search records and notes')) ?>"
                    onchange="openModalChained(this.value)">
                <?php foreach ($targets as $uuid => $target): ?>
                    <option value="<?= h($url . rawurlencode($uuid)) ?>"<?= $selected === $uuid ? ' selected' : '' ?>><?= h($label($target)) ?></option>
                <?php endforeach; ?>
            </select>
        </div>
        <?php if ($canAdd): ?>
            <?= $this->element('AnalystData/add_controls', [
                'objectType' => $current['type'], 'objectUuid' => $selected, 'showView' => false,
            ]) ?>
        <?php endif; ?>
    </div>
    <?php if (in_array($current['type'], ['Attribute', 'EventReport'], true)): ?>
        <div class="adr-card border-start border-3 ps-3 mb-3">
            <?php if (isset($current['object'])): ?>
                <?= $focus($current['object'], $label($targets[$current['object']])) ?>
            <?php endif; ?>
            <p class="adr-text" dir="auto"><?= h($current['detail'] ?? $current['label']) ?></p>
            <?php if (!empty($current['tags'])): ?>
                <div class="small text-body-secondary"><?= $current['type'] === 'Attribute' ? __('Tags on this attribute') : __('Tags on this report') ?></div>
                <ul class="small mb-0">
                    <?php foreach ($current['tags'] as $tag): ?>
                        <li><?= h($tag['name']) ?><?= $tag['local'] ? ' ' . __('(local)') : '' ?></li>
                    <?php endforeach; ?>
                </ul>
            <?php endif; ?>
        </div>
    <?php elseif (!empty($current['attributes'])): ?>
        <details class="adr-card mb-3">
            <summary><?= __('Attributes in this object') ?></summary>
            <ul class="mb-0">
                <?php foreach ($current['attributes'] as $uuid): ?>
                    <li><?= $focus($uuid, $label($targets[$uuid])) ?></li>
                <?php endforeach; ?>
            </ul>
        </details>
    <?php elseif (isset($current['parent'])): ?>
        <div class="adr-card border-start border-3 ps-3 mb-3">
            <div class="small text-body-secondary">
                <?= __('Note on') ?> <?= $focus($current['parent'], $label($targets[$current['parent']])) ?>
            </div>
            <p class="adr-text" dir="auto"><?= h($current['label']) ?></p>
            <div class="small text-body-secondary">
                <?= h(implode(' · ', array_filter([
                    $current['authors'], $current['modified'],
                    DistributionLevel::get($current['distribution'])['label'],
                ]))) ?>
            </div>
        </div>
    <?php endif; ?>
    <div class="adr-card">
        <?php if (!$preview): ?>
            <button type="button" class="btn btn-link btn-sm p-0 mb-2"
                    data-adr-open="<?= h($root . ($includeLinked ? '' : '/linked:1') . '/target:' . rawurlencode($selected)) ?>">
                <?= $includeLinked ? __('Show only this event') : __('Include other visible relationship targets') ?>
            </button>
        <?php endif; ?>
        <?php if ($review['summary']): ?>
            <dl class="small mb-3">
                <?php foreach ($headings as $group => $heading): ?>
                    <?php if (!empty($review['summary'][$group])): ?>
                        <dt><?= h($heading) ?></dt>
                        <?php foreach ($review['summary'][$group] as $type => $rows): ?>
                            <?php foreach (array_keys($rows) as $uuid): ?>
                                <dd class="mb-1"><?= $renderTarget($type, $uuid) ?></dd>
                            <?php endforeach; ?>
                        <?php endforeach; ?>
                    <?php endif; ?>
                <?php endforeach; ?>
            </dl>
        <?php endif; ?>
    </div>
    <?php if (!array_filter($review['thread'])): ?>
        <p class="small text-body-secondary my-3"><?= __('No notes, opinions or relationships are visible in this view.') ?></p>
    <?php else: ?>
        <?= $this->element('AnalystData/thread', [
            'objectType' => $current['type'],
            'objectUuid' => $selected,
            'analystData' => $review['thread'],
            'threadReadOnly' => !$canAdd,
            'renderThreadTarget' => $renderTarget,
            'entryContext' => function ($type, $item, $nested) use ($targets, $focus) {
                if (!$nested && $type === 'Note' && isset($targets[$item['uuid']])) {
                    return $focus($item['uuid'], __('Review this note'));
                }
                return '';
            },
        ]) ?>
    <?php endif; ?>
    <p class="small text-body-secondary mt-3 mb-1">
        <?= $includeLinked ? __('Other visible targets open in their own views.') : __('Only relationships between visible records and direct notes in this event are shown.') ?>
        <?php if ($current['type'] === 'Note'): ?>
            <?= __('Agreement and link counts do not establish independent corroboration. After transfer, verify the links and the subject of each opinion.') ?>
        <?php endif; ?>
    </p>
</div>
