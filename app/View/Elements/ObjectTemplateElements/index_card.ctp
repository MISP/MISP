<?php
/*
 * One attribute of an object template in the card view of its Elements tab,
 * wired in through `card_element` (see genericElementsBS5/IndexTable/index_card).
 * Built on the index card (index-cards.css) and its shared parts; its own
 * parts are .ote-* in object-template-view.css. Both come from the
 * TemplateElement helper, which the table shares. It has no page of its own:
 * the title is not a link.
 */
$te = $this->TemplateElement;
$relation = (string)($row['object_relation'] ?? '');
if ($relation === '') {
    return;
}
$description = trim((string)($row['description'] ?? ''));
?>
<article class="dk-card is-entry ote-card is-<?= h($row['requirement']) ?>">
    <div class="dk-kick">
        <span class="dk-lead"><i class="misp-icon misp-icon-attribute misp-simple" aria-hidden="true"></i></span>
        <span class="dk-id" title="<?= h(__('Its place in the object form')) ?>">#<?= (int)$row['position'] ?></span>
        <?= $te->need($row, true) ?>
        <span class="ote-kick-end"><?= $te->type($row) ?></span>
    </div>
    <h3 class="dk-title is-line"><span title="<?= h($relation) ?>"><?= h($relation) ?></span></h3>
    <p class="dk-desc" title="<?= h($description) ?>">
        <?= $description === '' ? '<span class="dk-none">' . h(__('No description')) . '</span>' : h($description) ?>
    </p>
    <div class="dk-rows">
        <div class="dk-rl"><i class="fas fa-folder"></i><?= h(__('Category')) ?></div>
        <div class="dk-ctx"><?= $te->categories($row) ?></div>
        <div class="dk-rl"><i class="fas fa-list"></i><?= h(__('Values')) ?></div>
        <div class="dk-ctx"><?= $te->values($row) ?></div>
    </div>
    <div class="dk-foot">
        <?= $te->repeatable($row, true) ?>
        <?= $te->correlation($row, true) ?>
        <?php if ((int)($row['ui-priority'] ?? 0) > 0): ?>
            <span class="ote-foot-end" title="<?= h(__('UI priority: the object form offers the highest first')) ?>"><i class="fas fa-arrow-up-wide-short" aria-hidden="true"></i><?= h(__('Priority %s', (int)$row['ui-priority'])) ?></span>
        <?php endif; ?>
    </div>
</article>
