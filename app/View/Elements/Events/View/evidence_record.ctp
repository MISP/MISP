<?php
/**
 * The record open in the Review tab.
 *
 * Expects: $review, $types, $badge, $preview, $canReview, $canAdd
 */
App::uses('DistributionLevel', 'Tools');

$record = $review['record'];
$data = $record['data'];
$type = $record['kind'];
$open = function ($uuid, $text) {
    return '<button type="button" class="btn btn-link btn-sm p-0 text-start text-break align-baseline" data-review-record="'
        . h($uuid) . '">' . h($text) . '</button>';
};
// A record of this event opens here, any other in its own view. That view
// runs as the signed-in user, so a preview names the record without a link.
$renderTarget = function ($targetType, $address) use ($review, $types, $open, $baseurl, $preview) {
    $target = $review['described'][$address] ?? null;
    if (!$target) {
        return '';
    }
    $label = ($types[$targetType] ?? $targetType) . ' · ' . $target['label'];
    if (isset($review['inEvent'][$address])) {
        return $open($address, $label);
    }
    $paths = [
        'Event' => '/events/view/', 'Attribute' => '/attributes/view/', 'Object' => '/objects/view/',
        'EventReport' => '/event_reports/view/', 'Collection' => '/collections/view/',
        'GalaxyCluster' => '/galaxy_clusters/view/', 'Note' => '/analystData/view/Note/',
        'Opinion' => '/analystData/view/Opinion/', 'Relationship' => '/analystData/view/Relationship/',
    ];
    if ($preview || !isset($paths[$targetType], $target['record']['id'])) {
        return '<span class="text-break">' . h($label) . '</span>';
    }
    return sprintf('<a class="text-break" href="%s">%s</a>', h($baseurl . $paths[$targetType] . (int)$target['record']['id']), h($label));
};
$headings = [
    'support' => __('Supporting material'), 'contrary' => __('Contrary material'), 'context' => __('Cited context'),
    'earlier' => __('Earlier versions'), 'later' => __('Later versions'),
];
?>
<div data-review-current="<?= h($record['uuid']) ?>" data-review-type="<?= h($type) ?>">
    <div class="d-flex flex-wrap align-items-center gap-2 mb-2">
        <h2 class="h5 mb-0" id="review-title" tabindex="-1"><?= h($types[$type]) ?><?= $type === 'Attribute' ? ' · ' . h($data['type']) : '' ?></h2>
        <?= $badge($record) ?>
        <span class="ms-auto d-flex flex-wrap gap-2">
            <?php if ($canReview): ?>
                <?php if (!$record['reviewed']): ?>
                    <button type="button" class="btn btn-sm btn-primary" data-review-mark="add">
                        <i class="fas fa-check me-1" aria-hidden="true"></i><?= __('Mark as reviewed') ?>
                    </button>
                <?php elseif (!$record['viaObject']): ?>
                    <button type="button" class="btn btn-sm btn-outline-secondary" data-review-mark="delete"><?= __('Mark as pending') ?></button>
                <?php endif; ?>
            <?php endif; ?>
            <button type="button" class="btn btn-sm btn-link" data-review-next>
                <?= __('Next pending') ?> <i class="fas fa-arrow-right" aria-hidden="true"></i>
            </button>
            <button type="button" class="btn btn-sm btn-link d-lg-none" data-review-back><?= __('Back to queue') ?></button>
        </span>
    </div>
    <?php if ($record['reviewedAt'] !== null): ?>
        <p class="small text-body-secondary mb-2">
            <?php
            $by = $review['reviewer'] ?: __('a former user');
            $on = date('Y-m-d H:i', $record['reviewedAt']);
            if ($record['changed']) {
                echo h(__('Changed since %s reviewed it on %s.', $by, $on));
            } elseif ($record['viaObject']) {
                echo h(__('Reviewed with its object by %s on %s.', $by, $on));
            } else {
                echo h(__('Reviewed by %s on %s.', $by, $on));
            }
            ?>
        </p>
    <?php endif; ?>

    <div class="adr-card border-start border-3 ps-3 mb-3">
        <?php if (isset($record['parent'])): ?>
            <div><?= $open($record['parent']['uuid'], $types['Object'] . ' · ' . $record['parent']['name'] . ' #' . $record['parent']['id']) ?></div>
        <?php elseif ($type === 'Note' && ($parent = $renderTarget($data['object_type'], $data['object_uuid'])) !== ''): ?>
            <div class="small text-body-secondary"><?= __('Note on') ?> <?= $parent ?></div>
        <?php endif; ?>
        <p class="adr-text mb-1" dir="auto"><?php
            if ($type === 'Object') {
                echo h($data['name'] . ' #' . $record['id']);
            } elseif ($type === 'Attribute') {
                echo h((isset($record['parent']) ? $data['object_relation'] . ' · ' : '') . $data['value']);
            } else {
                echo h($data[['Event' => 'info', 'EventReport' => 'name', 'Note' => 'note'][$type]]);
            }
        ?></p>
        <?php if (!empty($data['comment'])): ?>
            <p class="small text-body-secondary mb-1" dir="auto"><?= h($data['comment']) ?></p>
        <?php endif; ?>
        <?php if ($type === 'EventReport' && !$preview): ?>
            <a class="small" href="<?= h($baseurl . '/event_reports/view/' . $record['id']) ?>"><?= __('Read the report') ?></a>
        <?php elseif ($type === 'Note'): ?>
            <div class="small text-body-secondary">
                <?= h(implode(' · ', array_filter([
                    $data['authors'], $data['modified'], DistributionLevel::get($data['distribution'])['label'],
                ]))) ?>
            </div>
        <?php endif; ?>
        <?php if ($review['tags']): ?>
            <div class="small text-body-secondary mt-2"><?= $type === 'Attribute' ? __('Tags on this attribute') : __('Tags on this report') ?></div>
            <ul class="small mb-0">
                <?php foreach ($review['tags'] as $tag): ?>
                    <li><?= h($tag['Tag']['name']) ?><?= !empty($tag['local']) ? ' ' . __('(local)') : '' ?></li>
                <?php endforeach; ?>
            </ul>
        <?php endif; ?>
        <?php if ($review['fields']): ?>
            <table class="table table-sm small mb-0 mt-2" aria-label="<?= __('Attributes in this object') ?>">
                <?php foreach ($review['fields'] as $field): ?>
                    <tr>
                        <th scope="row" class="text-nowrap"><?= h($field['data']['object_relation']) ?></th>
                        <td class="w-100"><?= $open($field['uuid'], mb_strimwidth($field['data']['value'], 0, 160, '…')) ?></td>
                        <td><?= $badge($field) ?></td>
                    </tr>
                <?php endforeach; ?>
            </table>
            <?php if (count($review['fields']) >= EventReviewQueue::MAX_FIELDS): ?>
                <p class="small text-body-secondary mb-0"><?= __('Only the first %s attributes are listed.', EventReviewQueue::MAX_FIELDS) ?></p>
            <?php endif; ?>
        <?php endif; ?>
    </div>

    <h3 class="h6"><?= __('Analyst data') ?></h3>
    <?php if ($canAdd): ?>
        <?= $this->element('AnalystData/add_controls', [
            'objectType' => $type, 'objectUuid' => $record['uuid'], 'mode' => 'buttons', 'showView' => false,
        ]) ?>
    <?php endif; ?>
    <?php if ($review['summary']): ?>
        <dl class="adr-card small my-3">
            <?php foreach ($headings as $group => $heading): ?>
                <?php if (!empty($review['summary'][$group])): ?>
                    <dt><?= h($heading) ?></dt>
                    <?php foreach ($review['summary'][$group] as $address => $targetType): ?>
                        <dd class="mb-1"><?= $renderTarget($targetType, $address) ?></dd>
                    <?php endforeach; ?>
                <?php endif; ?>
            <?php endforeach; ?>
        </dl>
    <?php endif; ?>
    <?php if (!array_filter($review['thread'])): ?>
        <p class="small text-body-secondary my-3"><?= __('No notes, opinions or relationships on this record.') ?></p>
    <?php else: ?>
        <?= $this->element('AnalystData/thread', [
            'objectType' => $type,
            'objectUuid' => $record['uuid'],
            'analystData' => $review['thread'],
            'threadReadOnly' => !$canAdd,
            'renderThreadTarget' => $renderTarget,
            'entryContext' => function ($entryType, $item, $nested) use ($open) {
                return !$nested && $entryType === 'Note' ? $open($item['uuid'], __('Review this note')) : '';
            },
        ]) ?>
    <?php endif; ?>
</div>
