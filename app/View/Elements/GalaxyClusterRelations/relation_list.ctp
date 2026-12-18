<?php
/*
 * The galaxy cluster relationships a modal acts on, one row each, drawn as
 * their index draws them (GalaxyClusterRelationProfile helper), the ones the
 * user may not delete muted. Rendered as the $bodyHtml of
 * Modals/confirmation_form, laid out as CorrelationRules/rule_list.
 *
 *   $relations  GalaxyClusterRelation rows with their clusters, each
 *               flagged _canDelete
 *   $accent     the section label's accent
 *   $limit      rows shown before the list scrolls (default 5)
 */
$gp = $this->GalaxyClusterRelationProfile;
$relations = array_values($relations ?? []);
$limit = $limit ?? 5;
?>
<div class="dk-index">
    <?= $this->element('genericElementsBS5/Forms/section_label', [
        'accent' => $accent ?? 'primary',
        'label' => __n('Relationship', 'Relationships', count($relations)),
        'badge' => (string)count($relations),
        'class' => 'mb-2',
    ]) ?>
    <div class="border rounded-2 overflow-hidden">
        <div<?= count($relations) > $limit ? ' style="max-height:17rem; overflow-y:auto;"' : '' ?>>
            <?php foreach ($relations as $i => $row): $allowed = !empty($row['GalaxyClusterRelation']['_canDelete']); ?>
                <div class="gcrl-mrow px-3 py-2<?= $i ? ' border-top' : '' ?><?= $allowed ? '' : ' is-skipped' ?>">
                    <span class="gcrl-mrow-id">#<?= (int)$row['GalaxyClusterRelation']['id'] ?></span>
                    <span class="gcrl-mrow-flow">
                        <?= $gp->cluster($row['SourceCluster'] ?? [], false) ?>
                        <?= $gp->type($row) ?>
                        <?= $gp->target($row, false) ?>
                    </span>
                    <?php if (!$allowed): ?>
                        <span class="dk-status gcrl-mrow-skip" title="<?= h(__('Only the organisation that created its source cluster may delete it')) ?>"><i class="fas fa-lock" aria-hidden="true"></i><?= __('Not yours') ?></span>
                    <?php endif; ?>
                </div>
            <?php endforeach; ?>
        </div>
    </div>
</div>
