<?php
/*
 * One correlation rule in the card view of its index, wired in through
 * `card_element` (see genericElementsBS5/IndexTable/index_card). Built on
 * the index card (index-cards.css); its own parts are .crk-* in
 * correlation-rules-index.css, drawn with the table by the
 * CorrelationRuleProfile helper. A rule has no page of its own: the title
 * is not a link.
 *
 *   $orgs  id => Organisation (id, uuid, name) the page's rules select
 */
$rule = $row['CorrelationRule'] ?? [];
if (empty($rule['id'])) {
    return;
}
$cp = $this->CorrelationRuleProfile;
$id = (int)$rule['id'];
$orgs = $orgs ?? [];
$lane = $cp->lane($rule, $orgs, 'dk-ctx', 'dd');
[$typeIcon] = $cp->typeInfo($rule['selector_type'] ?? '');
?>
<article class="dk-card is-entry crk-card" data-correlation-rule-id="<?= $id ?>"
         data-dk-root="1" data-dk-label="<?= h(__('Selectors of %s', $rule['name'] ?? '')) ?>">
    <div class="dk-kick">
        <span class="dk-lead">
            <i class="fas fa-comment-nodes" aria-hidden="true"></i>
            <?php if (!empty($sections['selector'])): ?>
                <span class="dk-sel"><?= implode('', $sections['selector']) ?></span>
            <?php endif; ?>
        </span>
        <span class="dk-id">#<?= $id ?></span>
        <?php if (!empty($sections['extra'])): ?>
            <div class="dk-menu"><?= implode('', $sections['extra']) ?></div>
        <?php endif; ?>
    </div>
    <h3 class="dk-title is-line crk-title">
        <span title="<?= h($rule['name'] ?? '') ?>"><?= $cp->typeIcon($rule) ?><?= h($rule['name'] ?? '') ?></span>
    </h3>
    <div class="crk-comment"><?= $cp->comment($rule, __('No comment')) ?></div>
    <dl class="dk-rows crk-rows">
        <dt class="dk-rl"><i class="fas fa-crosshairs" aria-hidden="true"></i><?= h(__('Selectors')) ?></dt>
        <?= $lane === '' ? '<dd class="dk-ctx"><span class="dk-none">' . h(__('None')) . '</span></dd>' : $lane ?>
    </dl>
    <div class="dk-foot">
        <span class="crk-count"><i class="<?= h($typeIcon) ?>" aria-hidden="true"></i><?= h($cp->count($rule)) ?></span>
        <span class="dk-xtra"><?= $cp->when($rule) ?></span>
    </div>
    <?= $cp->popover($rule, $orgs) ?>
</article>
