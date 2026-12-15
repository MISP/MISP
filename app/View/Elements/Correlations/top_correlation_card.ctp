<?php
/*
 * One top correlation in the card view of its index, wired in through
 * `card_element` (see genericElementsBS5/IndexTable/index_card). Built on
 * the index card (index-cards.css) and the correlation value parts
 * (correlation-values.css), drawn with the table by the
 * TopCorrelationProfile and CorrelationValue helpers.
 *
 *   $topCount        the first value's count, the bars' full length
 *   $onDemandEngine  whether the counts are of attributes
 */
$entry = $row['Correlation'] ?? [];
if (!isset($entry['value'])) {
    return;
}
$tp = $this->TopCorrelationProfile;
$onDemand = !empty($onDemandEngine);
?>
<article class="dk-card is-entry crv-card">
    <div class="dk-kick">
        <span class="dk-lead">
            <i class="fas fa-ranking-star" aria-hidden="true"></i>
            <?php if (!empty($sections['selector'])): ?>
                <span class="dk-sel"><?= implode('', $sections['selector']) ?></span>
            <?php endif; ?>
        </span>
        <?php if (!empty($entry['rank'])): ?>
            <span class="dk-id" title="<?= h(__('Ranked %s', number_format($entry['rank']))) ?>">#<?= (int)$entry['rank'] ?></span>
        <?php endif; ?>
        <?= $tp->status($entry) ?>
        <?php if (!empty($sections['extra'])): ?>
            <div class="dk-menu"><?= implode('', $sections['extra']) ?></div>
        <?php endif; ?>
    </div>
    <div class="crv-box"><?= $this->CorrelationValue->valueLink($entry['value'], $baseurl) ?></div>
    <div class="dk-foot"><?= $tp->cardCount($entry, $onDemand) ?><?= $tp->bar($entry, (int)($topCount ?? 0)) ?></div>
</article>
