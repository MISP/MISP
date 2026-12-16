<?php
/*
 * One galaxy cluster relationship in the card view of its index, wired in
 * through `card_element` (see genericElementsBS5/IndexTable/index_card).
 * Built on the index card (index-cards.css); its own parts are .gcrl-* in
 * galaxy-cluster-relations-index.css, drawn with the table by the
 * GalaxyClusterRelationProfile helper.
 */
App::uses('EventCardTool', 'Tools/EventOverview');

$relation = $row['GalaxyClusterRelation'] ?? [];
if (empty($relation['id'])) {
    return;
}
$gp = $this->GalaxyClusterRelationProfile;
$tags = $gp->tags($row);
$tagCount = count($row['GalaxyClusterRelationTag'] ?? []);
?>
<article class="dk-card is-entry gcrl-card">
    <div class="dk-kick">
        <span class="dk-lead">
            <i class="fas fa-diagram-project" aria-hidden="true"></i>
            <?php if (!empty($sections['selector'])): ?>
                <span class="dk-sel"><?= implode('', $sections['selector']) ?></span>
            <?php endif; ?>
        </span>
        <span class="dk-id">#<?= (int)$relation['id'] ?></span>
        <?php if (!empty($sections['extra'])): ?>
            <div class="dk-menu"><?= implode('', $sections['extra']) ?></div>
        <?php endif; ?>
    </div>

    <div class="gcrl-flow">
        <div class="gcrl-end"><?= $gp->cluster($row['SourceCluster'] ?? []) ?></div>
        <div class="gcrl-link"><?= $gp->type($row) ?></div>
        <div class="gcrl-end"><?= $gp->target($row) ?></div>
    </div>

    <dl class="dk-rows gcrl-rows">
        <dt class="dk-rl"><i class="fas fa-tags" aria-hidden="true"></i><?= __('Tags') ?><?= $tagCount > 1 ? ' <small>' . $tagCount . '</small>' : '' ?></dt>
        <dd class="dk-ctx gcrl-tags"><?= $tags === '' ? '<span class="dk-none">' . h(__('No tag')) . '</span>' : $tags ?></dd>
    </dl>

    <div class="dk-foot">
        <?= $gp->origin($row) ?>
        <?= $this->EventIndex->distribution(EventCardTool::distribution(
            (int)($relation['distribution'] ?? 0),
            $row['SharingGroup'] ?? null
        )) ?>
    </div>
</article>
