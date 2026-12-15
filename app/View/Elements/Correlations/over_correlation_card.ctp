<?php
/*
 * One over-correlating value in the card view of its index, wired in
 * through `card_element` (see genericElementsBS5/IndexTable/index_card).
 * Built on the index card (index-cards.css); its own parts are .ocv-* in
 * over-correlations-index.css, drawn with the table by the
 * OverCorrelationProfile helper.
 *
 *   $correlationLimit  the correlation limit
 */
$value = $row['OverCorrelatingValue'] ?? [];
if (!isset($value['value'])) {
    return;
}
$op = $this->OverCorrelationProfile;
?>
<article class="dk-card is-entry ocv-card">
    <div class="dk-kick">
        <span class="dk-lead">
            <i class="fas fa-hexagon-nodes-bolt" aria-hidden="true"></i>
            <?php if (!empty($sections['selector'])): ?>
                <span class="dk-sel"><?= implode('', $sections['selector']) ?></span>
            <?php endif; ?>
        </span>
        <?= $op->status($value, (int)($correlationLimit ?? 0)) ?>
        <?php if (!empty($sections['extra'])): ?>
            <div class="dk-menu"><?= implode('', $sections['extra']) ?></div>
        <?php endif; ?>
    </div>
    <div class="ocv-box"><?= $op->valueLink($value, $baseurl) ?></div>
    <div class="dk-foot"><?= $op->occurrenceCount($value) ?></div>
</article>
