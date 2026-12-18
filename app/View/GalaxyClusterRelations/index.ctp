<?php
$gp = $this->GalaxyClusterRelationProfile;
$panelCounts = $panelCounts ?? [];
$panelFilters = $panelFilters ?? [];

$this->set('headerTitle', __('Galaxy Cluster Relationships'));
$this->set('headerDescription', __('All relationships between galaxy clusters: the galaxy library\'s and your community\'s.'));
$headerActions = [];
if ($this->Acl->canAccess('galaxy_cluster_blocklists', 'index')) {
    $headerActions[] = [
        'type' => 'navigate',
        'label' => __('List Cluster Blocklists'),
        'icon' => 'ban',
        'url' => $baseurl . '/galaxy_cluster_blocklists/index'
    ];
}
if ($this->Acl->canAccess('galaxy_cluster_relations', 'add')) {
    $headerActions[] = [
        'type' => 'modal',
        'label' => __('Add relationship'),
        'icon' => 'plus',
        'url' => $baseurl . '/galaxy_cluster_relations/add'
    ];
}
$this->set('headerActions', $headerActions);
$this->set('headerBreadcrumb', array(
    array('label' => __('Galaxy Cluster Relationships'),
            'url' => array('action' => 'index')),
        __('Index'),
    ));

$showCreatorOrg = $isSiteAdmin || Configure::read('MISP.showorg') || (Configure::read('MISP.showorgalternate') && Configure::read('MISP.showorg'));
// As GalaxyCluster::fetchIfAuthorized() rules on editing the source cluster
$mayEditSource = function (array $row) use ($me) {
    return !empty($me['Role']['perm_site_admin'])
        || (!empty($me['Role']['perm_galaxy_editor'])
            && (int)$me['org_id'] === (int)($row['SourceCluster']['orgc_id'] ?? 0));
};

$fields = [
    [
        'element' => 'checkbox',
        'data_path' => 'GalaxyClusterRelation.id',
        'card_section' => 'selector',
    ],
    [
        'name' => __('ID'),
        'sort' => 'GalaxyClusterRelation.id',
        'data_path' => 'GalaxyClusterRelation.id',
        'element' => 'id',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Source'),
        'sort' => 'SourceCluster.tag_name',
        'element' => 'custom',
        'function' => function (array $row) use ($gp) {
            return $gp->cluster($row['SourceCluster'] ?? []);
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('Relationship'),
        'sort' => 'GalaxyClusterRelation.referenced_galaxy_cluster_type',
        'element' => 'custom',
        'function' => function (array $row) use ($gp) {
            return $gp->type($row);
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('Target'),
        'sort' => 'TargetCluster.tag_name',
        'element' => 'custom',
        'function' => function (array $row) use ($gp) {
            return $gp->target($row);
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('Tags'),
        'element' => 'custom',
        'function' => function (array $row) use ($gp) {
            $tags = $gp->tags($row);
            return $tags === '' ? '<span class="text-muted">-</span>' : $tags;
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('Creator'),
        'sort' => 'GalaxyClusterRelation.default',
        'element' => 'custom',
        'function' => function (array $row) use ($gp) {
            return $gp->origin($row);
        },
        'display_in' => ['table'],
        'requirement' => $showCreatorOrg,
    ],
    [
        'name' => __('Distribution'),
        'sort' => 'GalaxyClusterRelation.distribution',
        'data_path' => 'GalaxyClusterRelation.distribution',
        'element' => 'distribution',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Actions'),
        'element' => 'row_actions',
        'data_path' => 'GalaxyClusterRelation.id',
        'card_section' => 'extra',
        'actions' => [
            [
                'type' => 'navigate',
                'label' => __('Open the source cluster'),
                'icon' => 'arrow-up-right-from-square',
                'url' => function (array $row) use ($baseurl) {
                    return $baseurl . '/galaxy_clusters/view/' . (int)($row['SourceCluster']['id'] ?? 0) . '#cluster-relations';
                },
                'requirement' => function (array $row) {
                    return !empty($row['SourceCluster']['id']);
                },
            ],
            [
                'type' => 'modal',
                'label' => __('Edit'),
                'icon' => 'pen-to-square',
                'url' => $baseurl . '/galaxy_cluster_relations/edit/%id%',
                'requirement' => function (array $row) use ($mayEditSource) {
                    return empty($row['GalaxyClusterRelation']['default']) && $mayEditSource($row);
                },
            ],
            [
                'type' => 'modal',
                'label' => __('Delete'),
                'icon' => 'trash',
                'class' => 'text-danger',
                'url' => $baseurl . '/galaxy_cluster_relations/delete/%id%',
                'requirement' => $mayEditSource,
            ],
        ],
    ],
];

echo $this->element('genericElements/assetLoader', [
    'css' => ['index-cards', 'galaxy-cluster-relations-index'],
    'js' => ['events-index-cards'],
]);
echo '<div class="dk-index gcrl-index">';
echo $this->element('genericElementsBS5/IndexTable/scaffold', [
    'scaffold_data' => [
        'data' => [
            'data' => $data,
            'primary_id_path' => 'GalaxyClusterRelation.id',
            'row_dblclick_url' => function (array $row) use ($baseurl) {
                return empty($row['SourceCluster']['id'])
                    ? null
                    : $baseurl . '/galaxy_clusters/view/' . (int)$row['SourceCluster']['id'] . '#cluster-relations';
            },
            'card_element' => 'GalaxyClusterRelations/index_card',
            'cards_per_row' => 3,
            'filter_bar' => [
                'delete' => $this->Acl->canAccess('galaxy_cluster_relations', 'deleteSelection') ? '/deleteSelection' : null,
                'children' => [
                    [
                        'type' => 'search',
                        'button' => __('Search'),
                        'placeholder' => __('Search by cluster, tag or relationship type'),
                        'name' => 'searchall',
                        'mode' => 'legacy',
                    ],
                    [
                        'type' => 'more_filters',
                        'label' => __('More filters'),
                        'children' => array_values(array_filter([
                            $gp->contextList($panelCounts['context'] ?? [], $panelFilters['context'] ?? null),
                            $gp->typeList($panelCounts['type'] ?? [], $panelFilters['type'] ?? null),
                        ])),
                    ],
                ],
            ],
            'fields' => $fields,
        ],
    ],
    'item_url' => '/galaxy_cluster_relations',
]);
echo '</div>';
