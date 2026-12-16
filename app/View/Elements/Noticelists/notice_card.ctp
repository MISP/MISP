<?php
/*
 * One rule of a noticelist in the card view of its Notices tab, wired in
 * through `card_element` (see genericElementsBS5/IndexTable/index_card).
 * Built on the index card (index-cards.css); its own parts are .nlr-* in
 * noticelist-view.css, drawn by the NoticelistProfile helper, which the
 * table shares. It has no page of its own: there is no title link.
 *
 *   $row  a row of NoticelistsController::notices()
 */
$np = $this->NoticelistProfile;
if (empty($row['position'])) {
    return;
}
?>
<article class="dk-card is-entry nlr-card<?= $row['shown'] ? '' : ' is-never' ?>">
    <div class="dk-kick">
        <span class="dk-lead"><i class="fas fa-bullhorn" aria-hidden="true"></i></span>
        <span class="dk-id"><?= h(__('Notice %s', (int)$row['position'])) ?></span>
        <?= $np->ruleIssue($row) ?>
        <span class="nlr-kick-end"><?= $np->ruleFields($row) ?></span>
    </div>
    <div class="nlr-when">
        <span class="nlr-when-label"><?= h(__n('When it is', 'When it is one of', count($row['values']))) ?></span>
        <?= $np->ruleValues($row) ?>
    </div>
    <?= $np->ruleMessage($row, 'nlr-notice') ?>
    <div class="dk-foot nlr-foot">
        <i class="fas fa-tags nlr-foot-icon" aria-hidden="true" title="<?= h(__('Suggested tags')) ?>"></i>
        <?= $np->ruleTags($row) ?>
    </div>
</article>
