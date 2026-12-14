<?php
/*
 * One import regexp in the card view of its index, wired in through
 * `card_element` (see genericElementsBS5/IndexTable/index_card). Built on the
 * events index's card (events-index-cards.css); its own parts are .rxk-* in
 * regexp-index.css and come from the RegexpProfile helper, which the table
 * shares.
 *
 * $regexpDuplicates comes from RegexpController's index actions.
 */
$r = $row['Regexp'] ?? [];
if (empty($r['id'])) {
    return;
}
$rp = $this->RegexpProfile;
$id = (int)$r['id'];
$blocks = $rp->blocks($r);
$issues = $rp->issues($r, ($regexpDuplicates ?? [])[$id] ?? null);
$label = function ($icon, $text) {
    return '<dt class="dk-rl"><i class="' . $icon . '" aria-hidden="true"></i>' . h($text) . '</dt>';
};
?>
<article class="dk-card rxk-card<?= $blocks ? ' is-block' : '' ?><?= $issues === '' ? '' : ' is-flawed' ?>" data-regexp-id="<?= $id ?>">
    <div class="dk-kick">
        <span class="dk-lead">
            <i class="fas fa-filter" aria-hidden="true"></i>
            <?php if (!empty($sections['selector'])): ?>
                <span class="dk-sel"><?= implode('', $sections['selector']) ?></span>
            <?php endif; ?>
        </span>
        <span class="dk-id">#<?= $id ?></span>
        <?= $rp->action($r) ?>
        <?= $issues ?>
        <?php if (!empty($sections['extra'])): ?>
            <div class="dk-menu"><?= implode('', $sections['extra']) ?></div>
        <?php endif; ?>
    </div>

    <div class="rxk-expr"><?= $rp->pattern($r) ?></div>

    <dl class="dk-rows rxk-rows">
        <?= $label($blocks ? 'fas fa-ban' : 'fas fa-arrow-right', $blocks ? __('Result') : __('Becomes')) ?>
        <dd class="dk-ctx"><?= $rp->replacement($r) ?></dd>
        <?= $label('misp-icon misp-icon-attribute misp-simple', __('Applies to')) ?>
        <dd class="dk-ctx"><?= $rp->scope($r) ?></dd>
    </dl>
</article>
