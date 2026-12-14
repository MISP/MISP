<?php
/*
 * One correlation exclusion in the card view of its index, wired in through
 * `card_element` (see genericElementsBS5/IndexTable/index_card). Built on the
 * events index's card (events-index-cards.css); its own parts are .cxk-* in
 * correlation-exclusions-index.css and come from the
 * CorrelationExclusionProfile helper, which the table shares.
 */
$x = $row['CorrelationExclusion'] ?? [];
if (empty($x['id'])) {
    return;
}
$cp = $this->CorrelationExclusionProfile;
$id = (int)$x['id'];
$comment = trim((string)($x['comment'] ?? ''));
?>
<article class="dk-card cxk-card" data-correlation-exclusion-id="<?= $id ?>">
    <div class="dk-kick">
        <span class="dk-lead">
            <i class="fas fa-filter" aria-hidden="true"></i>
            <?php if (!empty($sections['selector'])): ?>
                <span class="dk-sel"><?= implode('', $sections['selector']) ?></span>
            <?php endif; ?>
        </span>
        <span class="dk-id">#<?= $id ?></span>
        <?= $cp->matching($x) ?>
        <?php if (!empty($sections['extra'])): ?>
            <div class="dk-menu"><?= implode('', $sections['extra']) ?></div>
        <?php endif; ?>
    </div>

    <div class="cxk-box"><?= $cp->valueCode($x) ?></div>
    <p class="cxk-comment" title="<?= h($comment) ?>">
        <?= $comment === '' ? '<span class="dk-none">' . h(__('No comment')) . '</span>' : h($comment) ?>
    </p>
</article>
