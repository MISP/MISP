<?php
/*
 * The Marking section of the ownership card, also served on its own by
 * events/viewEventMarkings so the card can swap it in after a tag save.
 *
 *   $markings    array   as ownership_card.ctp documents it
 *   $labelClass  string  the card's section label classes
 *   $labelStyle  string  the card's section label style
 */
$labelClass = $labelClass ?? 'text-body-secondary text-uppercase fw-bold';
$labelStyle = $labelStyle ?? 'font-size:.7rem;';
?>
<div style="display:contents;" data-ownership-markings>
    <div class="vr d-none d-md-block flex-shrink-0 opacity-100" style="background-color:var(--bs-border-color);"></div>
    <hr class="d-md-none my-0">

    <div style="flex:0 1 auto;">
        <div class="<?= $labelClass ?> mb-1" style="<?= $labelStyle ?>"><?= __('Marking') ?></div>
        <div class="d-flex flex-wrap align-items-center gap-1">
            <?php foreach ($markings['present'] ?? [] as $item): ?>
                <?= $this->TagChip->chip($item['tag'], [
                    'searchUrl' => '',
                    'inline' => true,
                ]) ?>
                <?php if (!empty($item['tag']['event_id'])): ?>
                    <?= $this->element('Events/View/extension_origin', [
                        'event_id' => $item['tag']['event_id'],
                        'compact' => true,
                        'only_foreign' => true,
                    ]) ?>
                <?php endif; ?>
            <?php endforeach; ?>
            <?php foreach ($markings['absent'] ?? [] as $missing): ?>
                <?php if (!empty($markings['editUrl'])): ?>
                    <button type="button"
                            class="ownership-marking-add d-inline-flex align-items-center gap-1 small px-2 py-0 border rounded bg-transparent text-body-secondary"
                            style="--bs-border-style:dashed;"
                            title="<?= h(__('Pinned by your analyst profile, not on this record. Click to add one.')) ?>"
                            data-marking-add="<?= h($missing['key']) ?>"
                            data-marking-edit-url="<?= h($markings['editUrl']) ?>">
                        <i class="fas fa-thumbtack fa-xs"></i><?= h($missing['key']) ?>
                    </button>
                <?php else: ?>
                    <span class="d-inline-flex align-items-center gap-1 small px-2 border rounded text-body-secondary"
                          style="--bs-border-style:dashed;"
                          title="<?= h(__('Pinned by your analyst profile, not on this record')) ?>">
                        <i class="fas fa-thumbtack fa-xs"></i><?= h($missing['key']) ?>
                    </span>
                <?php endif; ?>
            <?php endforeach; ?>
            <?php if (empty($markings['present']) && empty($markings['absent'])): ?>
                <span class="text-body-secondary small"><?= __('None') ?></span>
            <?php endif; ?>
        </div>
    </div>
</div>
