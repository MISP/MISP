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
        '<a class="text-break" data-review-link href="%s">%s</a>',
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
$badge = function ($target) {
    return $target['reviewed']
        ? '<span class="badge rounded-pill bg-success-subtle text-success-emphasis align-self-start">' . __('Reviewed') . '</span>'
        : '<span class="badge rounded-pill bg-warning-subtle text-warning-emphasis align-self-start">' . __('Pending') . '</span>';
};
$this->set('headerTitle', __('Review evidence'));
$this->set('headerDescription', $targets[$review['eventUuid']]['label']);
?>
<div class="container-fluid py-2 text-break" id="evidence-review">
    <div class="d-flex flex-wrap gap-3 align-items-center mb-3">
        <a href="<?= h($baseurl . '/events/view/' . (int)$eventId . ($preview ? '/viewAs:' . (int)$previewUserId : '')) ?>">
            <i class="fas fa-arrow-left me-1" aria-hidden="true"></i><?= __('Event %s', (int)$eventId) ?>
        </a>
        <?php if ($preview): ?>
            <strong><?= __('Read-only preview for user %s', (int)$previewUserId) ?></strong>
        <?php endif; ?>
        <span class="small text-body-secondary"><?= __('Reviewed means a visible note, opinion or outgoing relationship within this event. It does not imply approval.') ?></span>
    </div>
    <div class="row g-3">
        <div class="col-lg-5 col-xl-4">
            <?= $this->element('Events/View/evidence_queue', compact('targets', 'selected', 'url', 'types', 'badge')) ?>
        </div>
        <div class="col-lg-7 col-xl-8">
            <section class="border rounded p-3" id="review-detail" aria-labelledby="review-title"
                     style="scroll-margin-top: calc(var(--ov-navbar-height, 58px) + .75rem)">
                <div class="d-flex flex-wrap align-items-center gap-2 mb-3">
                    <h2 class="h5 mb-0" id="review-title"><?= h($types[$current['type']]) ?><?= isset($current['attributeType']) ? ' · ' . h($current['attributeType']) : '' ?></h2>
                    <?= $badge($current) ?>
                    <button class="btn btn-sm btn-link ms-auto" type="button" id="queue-next" hidden>
                        <?= __('Next pending') ?> <i class="fas fa-arrow-right" aria-hidden="true"></i>
                    </button>
                    <button type="button" class="btn btn-sm btn-link d-lg-none" id="queue-back"><?= __('Back to queue') ?></button>
                </div>
                <p id="queue-outside" class="small text-body-secondary" hidden><?= __('The open record is outside the current filters.') ?></p>
                <?php if (in_array($current['type'], ['Event', 'Object'], true)): ?>
                    <p class="fw-semibold" dir="auto"><?= h($current['label']) ?></p>
                <?php endif; ?>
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
                <?php if ($canAdd): ?>
                    <?= $this->element('AnalystData/add_controls', [
                        'objectType' => $current['type'], 'objectUuid' => $selected, 'mode' => 'buttons', 'showView' => false,
                    ]) ?>
                <?php endif; ?>
                <hr>
                <h3 class="h6"><?= __('Analyst data') ?></h3>
                <div class="adr-card">
                    <?php if (!$preview): ?>
                        <a class="d-inline-block mb-2" data-review-link
                           href="<?= h($root . ($includeLinked ? '' : '/linked:1') . '/target:' . rawurlencode($selected)) ?>">
                            <?= $includeLinked ? __('Show only this event') : __('Include other visible relationship targets') ?>
                        </a>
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
            </section>
        </div>
    </div>
</div>
<?= $this->element('genericElements/assetLoader', ['js' => ['event-evidence']]) ?>
