<?php
$canEdit = ($me['org_id'] == $cluster['GalaxyCluster']['org_id']) || !empty($me['Role']['perm_site_admin']);

$fields = [
    [
        'name' => __('Direction'),
        'data_path' => 'isInbound',
        'element' => 'custom',
        'function' => function ($row) {
            $inbound = !empty($row['isInbound']);
            return $inbound
                ? '<span class="badge bg-info-subtle text-info-emphasis"><i class="fas fa-arrow-left-long me-1"></i>' . __('Inbound') . '</span>'
                : '<span class="badge bg-primary-subtle text-primary-emphasis"><i class="fas fa-arrow-right-long me-1"></i>' . __('Outbound') . '</span>';
        },
    ],
    [
        'name' => __('Relationship'),
        'data_path' => 'referenced_galaxy_cluster_type',
        'element' => 'relationship_type',
    ],
    [
        'name' => __('Target (galaxy :: cluster)'),
        'data_path' => 'GalaxyCluster',
        'element' => 'custom',
        'function' => function ($row) {
            $t = $row['GalaxyCluster'] ?? null;
            if (empty($t) || empty($t['id'])) {
                return '<span class="text-muted">-</span>';
            }
            return $this->TagChip->cluster([
                'id' => $t['id'],
                'value' => $t['value'] ?? '',
                'galaxy' => $t['Galaxy']['name'] ?? ($t['Galaxy']['type'] ?? ''),
                'galaxy_id' => $t['Galaxy']['id'] ?? null,
                'icon' => $t['Galaxy']['icon'] ?? null,
                'description' => $t['description'] ?? null,
            ]);
        },
    ],
    [
        'name' => __('Tags'),
        'data_path' => 'Tag',
        'element' => 'custom',
        'function' => function ($row) {
            $tags = $row['Tag'] ?? [];
            if (empty($tags)) {
                return '<span class="text-muted">-</span>';
            }
            // Normalise a single tag to a list.
            if (isset($tags['name'])) {
                $tags = [$tags];
            }
            $out = '<div class="d-flex flex-wrap align-items-center">';
            foreach ($tags as $tag) {
                if (empty($tag['name'])) {
                    continue;
                }
                // Fall back to a deterministic colour if none is provided.
                if (empty($tag['colour'])) {
                    $tag['colour'] = '#' . substr(md5($tag['name']), 0, 6);
                }
                $out .= $this->element('genericElementsBS5/Badges/tag', [
                    'tag' => $tag,
                    'local' => !empty($tag['local']),
                    'hiddenClass' => '',
                ]);
            }
            return $out . '</div>';
        },
    ],
    [
        'name' => __('Distribution'),
        'data_path' => 'distribution',
        'element' => 'distribution',
    ],
    [
        'name' => __('Actions'),
        'element' => 'row_actions',
        'data_path' => 'id',
        'actions' => [
            [
                'type' => 'modal',
                'label' => __('Edit'),
                'icon' => 'pen-to-square',
                'url' => $baseurl . '/galaxy_cluster_relations/edit/%id%',
                // Default relations cannot be edited (the controller rejects them).
                'requirement' => function ($row) use ($canEdit) {
                    return $canEdit && empty($row['default']);
                },
            ],
            [
                'type' => 'modal',
                'label' => __('Delete'),
                'icon' => 'trash',
                'class' => 'text-danger',
                'url' => $baseurl . '/galaxy_cluster_relations/delete/%id%',
                'requirement' => $canEdit,
            ],
        ],
    ],
];

$canAddRelation = $this->Acl->canAccess('galaxyClusterRelations', 'add')
    && (!empty($me['Role']['perm_site_admin'])
        || (!empty($me['Role']['perm_galaxy_editor']) && $me['org_id'] == $cluster['GalaxyCluster']['orgc_id']));

/*
 * The cluster's relations, both ways, as the General tab's Relations card:
 * the index under a head that counts them by direction and filters on it.
 * Past the first few rows the rest unfolds in place (galaxy-cluster-view.js).
 */
$fold = 10;
$outCount = count(array_filter($relations, function ($relation) {
    return empty($relation['isInbound']);
}));
$inCount = count($relations) - $outCount;
$total = $outCount + $inCount;
$palette = $this->GalaxyColour->palette($cluster['GalaxyCluster']['Galaxy']['name'] ?? '');
$index = 0;
$rowClass = function ($row) use (&$index, $fold) {
    return 'gcr-row ' . (empty($row['isInbound']) ? 'gcr-out' : 'gcr-in') . ($index++ >= $fold ? ' is-folded' : '');
};
$summary = [__n('%s outbound', '%s outbound', $outCount, number_format($outCount))];
$summary[] = __n('%s inbound', '%s inbound', $inCount, number_format($inCount));
?>
<section class="card shadow-sm mb-3 gcr-card" data-cluster-relations data-gcr-fold="<?= (int)$fold ?>">
    <div class="gcr-head p-3 border-bottom">
        <div class="gcr-tile rounded-2" style="background:<?= h($palette['tintBg']) ?>;color:<?= h($palette['tintIcon']) ?>;">
            <i class="fas fa-diagram-project" aria-hidden="true"></i>
        </div>
        <div class="gcr-title">
            <div class="fw-bold lh-1"><?= __('Relations') ?></div>
            <div class="small text-body-secondary mt-1">
                <?= h(__n('%s relation', '%s relations', $total, number_format($total))) ?>
                <?php if ($total > 0): ?>
                    &middot; <?= h(implode(' · ', $summary)) ?>
                <?php endif; ?>
            </div>
        </div>
        <?php if ($outCount > 0 && $inCount > 0): ?>
            <div class="gcr-dirs" role="group" aria-label="<?= h(__('Direction')) ?>">
                <button type="button" class="gcr-dir is-on" data-gcr-dir="" aria-pressed="true">
                    <?= __('All') ?><span class="gcr-dir-n"><?= h(number_format($total)) ?></span>
                </button>
                <button type="button" class="gcr-dir" data-gcr-dir="out" aria-pressed="false" title="<?= h(__('Relations this cluster holds towards others')) ?>">
                    <i class="fas fa-arrow-right-long" aria-hidden="true"></i><?= __('Outbound') ?><span class="gcr-dir-n"><?= h(number_format($outCount)) ?></span>
                </button>
                <button type="button" class="gcr-dir" data-gcr-dir="in" aria-pressed="false" title="<?= h(__('Relations other clusters hold towards this one')) ?>">
                    <i class="fas fa-arrow-left-long" aria-hidden="true"></i><?= __('Inbound') ?><span class="gcr-dir-n"><?= h(number_format($inCount)) ?></span>
                </button>
            </div>
        <?php endif; ?>
        <?php if ($canAddRelation): ?>
            <button type="button" class="btn btn-sm btn-outline-primary gcr-add"
                    onclick="openModal(<?= h(json_encode($baseurl . '/galaxy_cluster_relations/add/' . (int)$cluster['GalaxyCluster']['id'])) ?>)">
                <i class="fas fa-plus me-1" aria-hidden="true"></i><?= __('Add relationship') ?>
            </button>
        <?php endif; ?>
    </div>
    <?php if ($total === 0): ?>
        <div class="gcr-empty">
            <i class="fas fa-diagram-project" aria-hidden="true"></i>
            <span><?= __('This cluster is not related to any other cluster.') ?></span>
        </div>
    <?php else: ?>
        <div class="gcr-body">
            <?= $this->element('genericElementsBS5/IndexTable/index_table', [
                'scaffold_data' => [
                    'data' => [
                        'data' => $relations,
                        'fields' => $fields,
                        'primary_id_path' => 'id',
                        'table_class' => 'gcr-table',
                        'row_class_callable' => $rowClass,
                    ],
                ],
            ]) ?>
        </div>
        <?php if ($total > $fold): ?>
            <div class="gcr-foot">
                <button type="button" class="gcr-more" data-gcr-more
                        data-more="<?= h(__('Show the %s other relations')) ?>" data-less="<?= h(__('Show fewer')) ?>">
                    <span data-gcr-more-label><?= h(__('Show the %s other relations', number_format($total - $fold))) ?></span>
                    <i class="fas fa-chevron-down" aria-hidden="true"></i>
                </button>
            </div>
        <?php endif; ?>
    <?php endif; ?>
</section>
