<?php
/*
 * One entry of a warninglist in the card view of its Entries tab, wired in
 * through `card_element` (see genericElementsBS5/IndexTable/index_card).
 * Built on the index card (index-cards.css); its own parts are .wle-* in
 * warninglist-view.css, drawn by the WarninglistProfile helper, which the
 * table shares. It has no page of its own: the title is not a link.
 *
 *   $row       a row of Warninglists/ajax/entries
 *   $comments  whether an entry on the page has a comment
 */
App::uses('WarninglistValueKind', 'Tools');

$wp = $this->WarninglistProfile;
$value = (string)($row['value'] ?? '');
if ($value === '') {
    return;
}
$kind = (string)$row['kind'];
$comment = (string)$row['comment'];
?>
<article class="dk-card is-entry wle-card">
    <div class="dk-kick">
        <span class="dk-lead"><i class="<?= h(WarninglistValueKind::icon($kind)) ?>" aria-hidden="true"></i></span>
        <span class="wle-kick-kind"><?= h(WarninglistValueKind::label($kind)) ?></span>
        <span class="wle-kick-end">
            <?= $wp->entryDetail($value, $kind) ?>
            <button type="button" class="wle-copy" data-value="<?= h($value) ?>" onclick="copyValueToClipboard(this.dataset.value)" title="<?= h(__('Copy the value')) ?>" aria-label="<?= h(__('Copy the value')) ?>"><i class="far fa-copy" aria-hidden="true"></i></button>
        </span>
    </div>
    <h3 class="wle-title" title="<?= h($value) ?>"><?= h($value) ?></h3>
    <?php if (!empty($comments)): ?>
        <p class="dk-desc wle-note" title="<?= h($comment) ?>">
            <?= $comment === '' ? '<span class="dk-none">' . h(__('No comment')) . '</span>' : h($comment) ?>
        </p>
    <?php endif; ?>
</article>
