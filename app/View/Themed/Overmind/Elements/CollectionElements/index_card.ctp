<?php
/*
 * One member in the card view of a collection's Elements tab, wired in
 * through `card_element` (see genericElementsBS5/IndexTable/index_card).
 * Built on the events index's card (events-index-cards.css): the kind's
 * icon gives way to the selection box, the menu shows on hover, then the
 * record drawn by its kind with why it is here (Fields/collection_member),
 * and when and by whom it was added.
 */
$id = (int)($row['id'] ?? 0);
if ($id === 0) {
    return;
}
$kinds = [
    'Event' => ['misp-icon misp-icon-event misp-simple', 'event', __('Event')],
    'Attribute' => ['misp-icon misp-icon-attribute misp-simple', 'attribute', __('Attribute')],
    'Object' => ['misp-icon misp-icon-object misp-simple', 'object', __('Object')],
    'StandaloneObject' => ['misp-icon misp-icon-object misp-simple', 'object', __('Standalone object')],
    'GalaxyCluster' => ['misp-icon misp-icon-galaxy misp-simple', 'galaxy', __('Galaxy cluster')],
    'AttributeValue' => ['misp-icon misp-icon-value-intelligence misp-simple', 'valueIntelligence', __('Value')],
];
$type = (string)($row['element_type'] ?? '');
list($icon, $colour, $label) = $kinds[$type] ?? ['fas fa-cube', 'secondary', $type];
$created = strtotime((string)($row['created'] ?? '')) ?: 0;
$adder = $row['_adder'] ?? null;
?>
<article class="dk-card cmk-card" data-kind="<?= h($type) ?>" style="--cmk-c: var(--bs-<?= h($colour) ?>)">
    <div class="dk-kick">
        <span class="dk-lead">
            <i class="<?= h($icon) ?>" aria-hidden="true"></i>
            <?php if (!empty($sections['selector'])): ?>
                <span class="dk-sel"><?= implode('', $sections['selector']) ?></span>
            <?php endif; ?>
        </span>
        <span class="dk-id">#<?= $id ?></span>
        <span class="cmk-kind"><?= h($label) ?></span>
        <?php if (!empty($sections['extra'])): ?>
            <div class="dk-menu"><?= implode('', $sections['extra']) ?></div>
        <?php endif; ?>
    </div>

    <div class="cmk-head">
        <?= $this->element('genericElementsBS5/IndexTable/Fields/collection_member', ['row' => $row, 'field' => []]) ?>
    </div>

    <div class="dk-meta">
        <?php if ($created): ?>
            <span title="<?= h(__('Added %s', date('Y-m-d H:i:s', $created))) ?>"><i class="fa-regular fa-calendar"></i><?= h(__('Added %s', date('j M Y', $created))) ?></span>
        <?php endif; ?>
        <?php if (!empty($adder)): ?>
            <span class="dk-ext"><span title="<?= h(__('Added by %s', $adder)) ?>"><i class="fas fa-user-plus"></i><?= h($adder) ?></span></span>
        <?php endif; ?>
    </div>
</article>
