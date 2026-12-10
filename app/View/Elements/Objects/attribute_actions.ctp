<?php
/**
 * The 3-dots action menu of one object attribute.
 *
 * Shared by the two renderings of the object index — the accordion's attribute
 * table and the card view — so the two can never end up offering a different
 * set of actions, or differing on which of them an ACL closes.
 *
 * The `obj-attr-actions` class is load-bearing: the script at the bottom of
 * Elements/Objects/index.ctp re-instantiates these toggles with Popper's fixed
 * strategy, so the menu escapes the .table-responsive scroll box that would
 * otherwise clip it against the next object's card.
 *
 * Parameters:
 *   attr               array  the attribute
 *   canEdit            bool   may modify the object's event
 *   enrichmentEnabled  bool   Plugin.Enrichment_services_enable
 *   cortexEnabled      bool   Plugin.Cortex_services_enable
 *
 * Read from the view: $baseurl, $me, $extensionEvents.
 */
App::uses('ValueUrlTool', 'Tools/ValueIntelligence');

$attrId = (int)$attr['id'];
$attrDeleted = !empty($attr['deleted']);
$attrValue = (string)($attr['value'] ?? '');
// An event the user may not modify is enriched into their organisation's
// extension of it, so adding is enough; Extended view names its events.
$mayEnrich = !empty($canEdit) || !empty($me['Role']['perm_add']);
$merged = array_keys($extensionEvents ?? []);
$enrichSuffix = count($merged) > 1 ? '/extendedIds:' . implode(',', array_map('intval', $merged)) : '';
?>
<div class="dropdown">
    <button
        class="btn btn-sm p-1 row-menu-toggle obj-attr-actions"
        type="button"
        data-bs-toggle="dropdown"
        aria-expanded="false"
        title="<?= h(__('Attribute actions')) ?>">
        <i class="fa-solid fa-ellipsis-vertical fs-5"></i>
    </button>
    <ul class="dropdown-menu dropdown-menu-end shadow-sm">
        <?php if ($attrValue !== ''): ?>
        <li>
            <a class="dropdown-item justify-content-start"
               href="<?= h($baseurl . '/values/view/' . ValueUrlTool::address($attrValue)) ?>">
                <i class="misp-icon misp-icon-value-intelligence misp-simple me-2"></i>
                <?= __('Open value intelligence') ?>
            </a>
        </li>
        <?php endif; ?>
        <li>
            <a class="dropdown-item justify-content-start"
               href="#"
               onclick="event.preventDefault(); copyValueToClipboard('<?= h($attr['uuid'] ?? '') ?>', '<?= h(__('UUID copied to clipboard')) ?>');">
                <i class="fas fa-copy me-2"></i>
                <?= __('Copy UUID') ?>
            </a>
        </li>
        <?php if (!$attrDeleted && $this->Acl->canAccess('collectionElements', 'addItems')): ?>
        <li><hr class="dropdown-divider"></li>
        <?= $this->element('intel_graph_entries', [
            'items' => [['type' => 'Attribute', 'uuid' => $attr['uuid'] ?? '', 'label' => $attr['value'] ?? '']],
            'itemClass' => 'dropdown-item justify-content-start',
            'iconClass' => 'me-2',
            'wrap' => true,
        ]) ?>
        <?php endif; ?>
        <?php if ($canEdit): ?>
        <li><hr class="dropdown-divider"></li>
        <?php if ($attrDeleted): ?>
        <li>
            <a class="dropdown-item text-success justify-content-start"
               href="<?= $baseurl ?>/attributes/restore/<?= $attrId ?>"
               onclick="event.preventDefault(); openModal('<?= $baseurl ?>/attributes/restore/<?= $attrId ?>', 'md');">
                <i class="fas fa-rotate-left me-2"></i>
                <?= __('Restore') ?>
            </a>
        </li>
        <?php else: ?>
        <li>
            <a class="dropdown-item justify-content-start"
               href="<?= $baseurl ?>/attributes/edit/<?= $attrId ?>"
               onclick="event.preventDefault(); openModal('<?= $baseurl ?>/attributes/edit/<?= $attrId ?>');">
                <i class="fas fa-pen-to-square me-2"></i>
                <?= __('Edit') ?>
            </a>
        </li>
        <?php endif; ?>
        <?php
            // A soft-deleted attribute can only go for good.
            $deleteUrl = $baseurl . '/attributes/delete/' . $attrId . ($attrDeleted ? '/1' : '');
        ?>
        <li>
            <a class="dropdown-item text-danger justify-content-start"
               href="<?= $deleteUrl ?>"
               onclick="event.preventDefault(); openModal('<?= $deleteUrl ?>', 'md');">
                <i class="fas fa-trash me-2"></i>
                <?= $attrDeleted ? __('Delete permanently') : __('Delete') ?>
            </a>
        </li>
        <?php endif; ?>
        <?php if ($mayEnrich && !empty($enrichmentEnabled) && !$attrDeleted): ?>
        <li><hr class="dropdown-divider"></li>
        <li>
            <a class="dropdown-item justify-content-start"
               href="#"
               onclick="event.preventDefault(); openModal('<?= $baseurl ?>/events/queryEnrichment/<?= $attrId ?>/0/Enrichment/Attribute<?= h($enrichSuffix) ?>');">
                <i class="fas fa-wand-magic-sparkles text-enrichment me-2"></i>
                <?= __('Enrich') ?>
            </a>
        </li>
        <?php endif; ?>
        <?php if ($canEdit && !empty($cortexEnabled) && !$attrDeleted): ?>
        <li><hr class="dropdown-divider"></li>
        <li>
            <a class="dropdown-item justify-content-start"
               href="#"
               onclick="event.preventDefault(); openModal('<?= $baseurl ?>/events/queryEnrichment/<?= $attrId ?>/0/Cortex/Attribute');">
                <i class="fas fa-eye me-2"></i>
                <?= __('Enrich (Cortex)') ?>
            </a>
        </li>
        <?php endif; ?>
        <?php if (!empty($me['Role']['perm_add']) && !$attrDeleted): ?>
        <li><hr class="dropdown-divider"></li>
        <li>
            <a class="dropdown-item justify-content-start"
               href="#"
               onclick="event.preventDefault(); openModal('<?= $baseurl ?>/shadow_attributes/edit/<?= $attrId ?>');">
                <i class="fas fa-comment-dots me-2"></i>
                <?= __('Propose change') ?>
            </a>
        </li>
        <?php endif; ?>
        <?= $this->element('AnalystData/add_controls', [
            'objectType' => 'Attribute',
            'objectUuid' => $attr['uuid'] ?? '',
            'mode' => 'menu_items',
            'showView' => $showView ?? true,
        ]) ?>
    </ul>
</div>
