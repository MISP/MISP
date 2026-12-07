<?php
$decodedArgs = json_decode($passedArgs, true) ?: [];
$searchall = $decodedArgs['searchall'] ?? '';

// Only used when rendered as a standalone page (ignored in the ajax fragment).
$this->set('headerTitle', __('Galaxy clusters'));

// Default clusters have no meaningful "published" state.
foreach ($list as $i => $cluster) {
    if (!empty($cluster['GalaxyCluster']['default'])) {
        $list[$i]['GalaxyCluster']['published'] = null;
    }
    // Relations to and from clusters the user can see (GalaxyCluster::indexCardFacts())
    $facts = ($clusterFacts ?? [])[(int)$cluster['GalaxyCluster']['id']] ?? null;
    if ($facts !== null) {
        $list[$i]['GalaxyCluster']['relation_out_count'] = $facts['out_count'];
        $list[$i]['GalaxyCluster']['relation_in_count'] = $facts['in_count'];
    }
}

// Pagination links must carry the current context / search so in-tab reloads land on the right slice.
$paginatorUrl = [$galaxy_id];
if (!empty($context) && $context !== 'all') {
    $paginatorUrl['context'] = $context;
}
if (!empty($searchall)) {
    $paginatorUrl['searchall'] = $searchall;
}
$paginatorUrl += $metaParams ?? [];
$paginatorUrl += $panelFilters ?? [];
$this->Paginator->options(['url' => $paginatorUrl]);

$clustersUrl = $baseurl . '/galaxy_clusters/index/' . h($galaxy_id);
$myClustersUrl = $clustersUrl . '/context:' . ($context === 'orgc' ? 'all' : 'orgc');
foreach (array_diff_key($paginatorUrl, [0 => true, 'context' => true]) as $name => $value) {
    $myClustersUrl .= '/' . $name . ':' . rawurlencode($value);
}

App::uses('DistributionLevel', 'Tools');

$groupCluster = __('Cluster');
$groupRelations = __('Relations');
$groupUse = __('Use');
$groupContent = __('What its clusters fill in');

$metaPickers = [];
foreach (($metaFacets ?? []) as $key => $facet) {
    $metaPickers[] = [
        'type' => 'dropdown',
        'label' => $facet['label'],
        'name' => GalaxyElementFacets::PARAM_PREFIX . $key,
        'options' => array_combine($facet['values'], $facet['values']),
        'separator' => GalaxyElementFacets::SEPARATOR,
        'exclude' => true,
        'group' => $groupContent,
    ];
}

/*
 * The Filters panel's lists (GalaxyClusterIndexFilters): each value with the
 * clusters it keeps beside the other filters. A list shows when it tells two
 * values apart, or when it is set.
 */
$panelFilters = $panelFilters ?? [];
$facetCounts = $panelFacets['counts'] ?? [];
$facetLabels = $panelFacets['labels'] ?? ['orgc' => [], 'relatedgalaxy' => []];
$facetList = function ($name, $label, $icon, $group, array $labels, array $html = []) use ($facetCounts, $panelFilters) {
    $counts = [];
    foreach ($facetCounts[$name] ?? [] as $value => $n) {
        $counts[(string)$value] = (int)$n;
    }
    // Facets with a known set of values read in that order, not by count
    if (in_array($name, ['origin', 'published', 'distribution', 'relations', 'usage'], true)) {
        $counts = array_replace(array_intersect_key(array_flip(array_keys($labels)), $counts), $counts);
    }
    $set = $panelFilters[$name] ?? null;
    if (count($counts) < 2 && $set === null) {
        return null;
    }
    $options = ['' => __('Any')];
    foreach (array_keys($counts) as $value) {
        $options[$value] = $labels[$value] ?? $value;
    }
    if ($set !== null && !isset($options[$set])) {
        $options[$set] = $labels[$set] ?? $set;
    }
    return [
        'type' => 'dropdown',
        'display' => 'list',
        'name' => $name,
        'label' => $label,
        'icon' => $icon,
        'options' => $options,
        'counts' => $counts,
        'html' => $html,
        'fold' => 6,
        'group' => $group,
    ];
};
$line = function ($icon, $text, $class = '') {
    return '<i class="fa-fw ' . h($icon) . ($class ? ' ' . h($class) : '') . '" aria-hidden="true"></i><span>' . h($text) . '</span>';
};

$orgLabels = $orgHtml = [];
foreach ($facetLabels['orgc'] as $orgId => $name) {
    $orgLabels[(string)$orgId] = $name;
    $orgHtml[(string)$orgId] = $this->EventIndex->orgTile(['id' => $orgId, 'name' => $name], 16) . '<span>' . h($name) . '</span>';
}
$distributionLabels = $distributionHtml = [];
foreach ([0, 1, 2, 3, 4] as $level) {
    $meta = DistributionLevel::get($level);
    $distributionLabels[(string)$level] = $meta['label'];
    $distributionHtml[(string)$level] = '<i class="fa-fw ' . h($meta['icon']) . '" style="color:' . h(DistributionLevel::themed($meta, 'fg')) . '" aria-hidden="true"></i><span>' . h($meta['label']) . '</span>';
}
$kindLabels = $kindHtml = [];
foreach (array_keys($facetCounts['relationtype'] ?? []) as $kind) {
    $kindLabels[(string)$kind] = (string)$kind;
    $kindHtml[(string)$kind] = '<span class="ifp-lv-code">' . h($kind) . '</span>';
}
$galaxyLabels = $galaxyHtml = [];
foreach ($facetLabels['relatedgalaxy'] as $targetId => $target) {
    $isSelf = (int)$targetId === (int)$galaxy_id;
    $palette = $this->GalaxyColour->palette($target['name'] ?? '');
    $glyph = !empty($target['icon']) ? $this->FontAwesome->getClass($target['icon']) : 'fas fa-shapes';
    $galaxyLabels[(string)$targetId] = $isSelf ? __('Its own clusters') : $target['name'];
    $galaxyHtml[(string)$targetId] = sprintf(
        '<span class="gci-gtile" style="--gt-bg:%s;--gt-fg:%s"><i class="%s" aria-hidden="true"></i></span><span>%s</span>',
        h($palette['tintBg']),
        h($palette['tintIcon']),
        h($glyph),
        h($galaxyLabels[(string)$targetId])
    );
}

$panelLists = array_values(array_filter([
    $facetList('origin', __('Origin'), 'fas fa-box', $groupCluster, [
        'library' => __('Galaxy library'),
        'local' => __('Made here'),
    ], [
        'library' => $line('fas fa-box', __('Shipped with the galaxy library'), 'text-galaxy'),
        'local' => $line('fas fa-pen-ruler', __('Made on this instance')),
    ]),
    $facetList('published', __('Published'), 'fas fa-upload', $groupCluster, [
        '1' => __('Published'),
        '0' => __('Unpublished'),
    ], [
        '1' => $line('fas fa-circle-check', __('Published')),
        '0' => $line('fas fa-floppy-disk', __('Unpublished'), 'text-warning-emphasis'),
    ]),
    $facetList('orgc', __('Creator org'), 'misp-icon misp-icon-organisation misp-simple', $groupCluster, $orgLabels, $orgHtml),
    $facetList('distribution', __('Distribution'), 'fas fa-share-nodes', $groupCluster, $distributionLabels, $distributionHtml),
    $facetList('relations', __('Relations'), 'fas fa-diagram-project', $groupRelations, [
        'out' => __('Points to other clusters'),
        'in' => __('Pointed to by other clusters'),
        'none' => __('No relation'),
    ], [
        'out' => $line('fas fa-arrow-right', __('Points to other clusters')),
        'in' => $line('fas fa-arrow-left', __('Pointed to by other clusters')),
        'none' => '<span class="text-body-secondary fst-italic">' . h(__('No relation')) . '</span>',
    ]),
    $facetList('relationtype', __('Relation kind'), 'fas fa-link', $groupRelations, $kindLabels, $kindHtml),
    $facetList('relatedgalaxy', __('Points to galaxy'), 'misp-icon misp-icon-galaxy misp-simple', $groupRelations, $galaxyLabels, $galaxyHtml),
    $facetList('usage', __('Events'), 'misp-icon misp-icon-event misp-simple', $groupUse, [
        'events' => __('On events'),
        'none' => __('On no event'),
    ], [
        'events' => $line('misp-icon misp-icon-event misp-simple', __('On events you can see'), 'text-event'),
        'none' => '<span class="text-body-secondary fst-italic">' . h(__('On no event you can see')) . '</span>',
    ]),
]));

$showOwnerOrg = $isSiteAdmin || (Configure::read('MISP.showorgalternate') && Configure::read('MISP.showorg'));
$showCreatorOrg = $isSiteAdmin || Configure::read('MISP.showorg') || (Configure::read('MISP.showorgalternate') && Configure::read('MISP.showorg'));

$fields = [
    [
        'element' => 'checkbox',
        'data_path' => 'GalaxyCluster.id',
        'enable_path' => 'GalaxyCluster.enabled',
        'graph_item' => function ($row) {
            if (!empty($row['GalaxyCluster']['deleted'])) {
                return null;
            }
            return ['type' => 'GalaxyCluster', 'uuid' => $row['GalaxyCluster']['uuid'], 'label' => $row['GalaxyCluster']['value']];
        },
        'card_section' => 'selector',
    ],
    [
        'element' => 'cluster_state',
        'header_html' => '<span class="te-hicon"><i class="fas fa-upload"></i></span>',
        'header_title' => __('Publish state'),
        'class' => 'gci-c-state',
        'header_class' => 'gci-c-state',
        'display_in' => ['table'],
    ],
    [
        'name' => __('ID'),
        'sort' => 'GalaxyCluster.id',
        'data_path' => 'GalaxyCluster.id',
        'element' => 'id',
        'url' => $baseurl . '/galaxy_clusters/view/%id%',
        'card_section' => 'top',
        'display_in' => ['card'],
    ],
    [
        'name' => __('Distribution'),
        'data_path' => 'GalaxyCluster.distribution',
        'element' => 'distribution',
        'card_section' => 'top',
        'display_in' => ['card']
    ],
    [
        'name' => __('Name'),
        'sort' => 'GalaxyCluster.value',
        'data_path' => 'GalaxyCluster',
        'element' => 'cluster_value',
        'badges' => false,
        'card_section' => 'title',
        'display_in' => ['table', 'card']
    ],
    [
        'name' => __('Published'),
        'data_path' => 'GalaxyCluster.published',
        'element' => 'published',
        'card_section' => 'top',
        'display_in' => ['card']
    ],
    [
        'name' => __('Synonyms'),
        'data_path' => 'GalaxyCluster.synonyms',
        'element' => 'synonyms',
        'card_section' => 'tag',
        'display_in' => ['table', 'card'],
    ],
    [
        'name' => __('Owner Org'),
        'data_path' => 'Org',
        'element' => 'organisation',
        'card_section' => 'meta',
        'display_in' => ['card'],
        'requirement' => $showOwnerOrg,
    ],
    [
        'name' => __('Creator org'),
        'sort' => 'Orgc.name',
        'data_path' => 'Orgc',
        'element' => 'organisation',
        'card_section' => 'meta',
        'display_in' => ['table', 'card'],
        'requirement' => $showCreatorOrg,
    ],
    [
        'name' => __('Default'),
        'data_path' => 'GalaxyCluster.default',
        'element' => 'default',
        'card_section' => 'top',
        'display_in' => ['table', 'card'],
    ],
    [
        // How many times this cluster's tag is used on events and attributes.
        'name' => __('#Relations'),
        'data_path' => 'GalaxyCluster',
        'element' => 'cluster_relations',
        'card_section' => 'meta',
        'display_in' => ['card'],
    ],
    [
        'element' => 'cluster_count',
        'count' => 'events',
        'header_html' => '<span class="te-hicon"><i class="misp-icon misp-icon-event misp-simple text-event"></i></span>',
        'header_title' => __('Events carrying the cluster'),
        'class' => 'te-num',
        'header_class' => 'te-num',
        'display_in' => ['table'],
    ],
    [
        'element' => 'cluster_count',
        'count' => 'attributes',
        'header_html' => '<span class="te-hicon"><i class="misp-icon misp-icon-attribute misp-simple text-attribute"></i></span>',
        'header_title' => __('Attributes carrying the cluster'),
        'class' => 'te-num',
        'header_class' => 'te-num',
        'display_in' => ['table'],
    ],
    [
        'element' => 'cluster_count',
        'count' => 'relations',
        'header_html' => '<span class="te-hicon"><i class="fas fa-diagram-project text-galaxy"></i></span>',
        'header_title' => __('Relations to and from other clusters'),
        'class' => 'te-num',
        'header_class' => 'te-num',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Distribution'),
        'sort' => 'GalaxyCluster.distribution',
        'data_path' => 'GalaxyCluster.distribution',
        'sharing_group_path' => 'SharingGroup.name',
        'element' => 'distribution',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Actions'),
        'element' => 'row_actions',
        'data_path' => 'GalaxyCluster.id',
        'card_section' => 'extra',
        'actions' => [
            [
                'type' => 'navigate',
                'label' => __('View'),
                'icon' => 'eye',
                'url' => $baseurl . '/galaxy_clusters/view/%id%',
            ],
            [
                'type' => 'navigate',
                'label' => __('View correlation graph'),
                'icon' => 'share-nodes',
                'url' => $baseurl . '/galaxies/viewGraph/%id%',
            ],
            [
                'type' => 'modal',
                'label' => __('Edit'),
                'icon' => 'pen-to-square',
                'url' => $baseurl . '/galaxy_clusters/edit/%id%',
                'requirement' => function ($row) use ($me) {
                    return empty($row['GalaxyCluster']['default'])
                        && (!empty($me['Role']['perm_site_admin'])
                            || ($me['org_id'] == $row['GalaxyCluster']['org_id'] && !empty($me['Role']['perm_galaxy_editor'])));
                },
            ],
            [
                'type' => 'modal',
                'label' => __('Fork'),
                'icon' => 'code-branch',
                'url' => $baseurl . '/galaxy_clusters/add/%galaxy_id%/forkUuid:%uuid%',
                'url_params_data_paths' => [
                    'galaxy_id' => 'GalaxyCluster.galaxy_id',
                    'uuid' => 'GalaxyCluster.uuid',
                ],
                'requirement' => function ($row) use ($me) {
                    return !empty($me['Role']['perm_galaxy_editor']);
                },
            ],
            [
                'type' => 'modal',
                'label' => __('Contribute to misp-galaxy'),
                'icon' => 'handshake',
                'url' => $baseurl . '/galaxy_clusters/export_for_misp_galaxy/%id%',
                'requirement' => function ($row) {
                    return empty($row['GalaxyCluster']['default']);
                },
            ],
            [
                'type' => 'divider',
            ],
            [
                'type' => 'modal',
                'label' => __('Publish'),
                'icon' => 'upload',
                'url' => $baseurl . '/galaxy_clusters/publish/%id%',
                'size' => 'md',
                'requirement' => function ($row) use ($me) {
                    return empty($row['GalaxyCluster']['published'])
                        && (!empty($me['Role']['perm_site_admin'])
                            || ($me['org_id'] == $row['GalaxyCluster']['orgc_id'] && !empty($me['Role']['perm_galaxy_editor']) && !empty($me['Role']['perm_publish'])));
                },
            ],
            [
                'type' => 'modal',
                'label' => __('Restore'),
                'icon' => 'trash-arrow-up text-success',
                'url' => $baseurl . '/galaxy_clusters/restore/%id%',
                'size' => 'md',
                'requirement' => function ($row) use ($me) {
                    return !empty($row['GalaxyCluster']['deleted'])
                        && (!empty($me['Role']['perm_site_admin']) || $me['org_id'] == $row['GalaxyCluster']['orgc_id']);
                },
            ],
            [
                'type' => 'modal',
                'label' => __('Delete'),
                'icon' => 'trash',
                'class' => 'text-danger',
                'url' => $baseurl . '/galaxy_clusters/delete/%id%',
                'size' => 'md',
                'requirement' => function ($row) use ($me) {
                    return !empty($me['Role']['perm_site_admin'])
                        || ($me['org_id'] == $row['GalaxyCluster']['org_id'] && !empty($me['Role']['perm_galaxy_editor']));
                },
            ],
        ],
    ],
];
?>

<?php
echo $this->element('genericElements/assetLoader', [
    'css' => ['events-index-table', 'events-index-cards', 'galaxies-index', 'galaxy-clusters-index'],
    'js' => ['events-index-cards'],
]);
// The events index's cards and grid (events-index-cards.css) hang off .dk-index
echo '<div class="dk-index gci-index">';
echo $this->element('genericElementsBS5/IndexTable/scaffold', [
    'scaffold_data' => [
        'data' => [
            'data' => $list,
            'cards_per_row' => 1,
            'card_element' => 'GalaxyClusters/index_card',
            'filter_bar' => [
                'base_url' => $clustersUrl,
                'pull' => 'right',
                'children' => [
                    [
                        'type' => 'search',
                        'button' => __('Search'),
                        'placeholder' => __('Search value, description, synonym or UUID'),
                        'name' => 'searchall',
                        'mode' => 'legacy',
                    ],
                    [
                        'type' => 'button',
                        'label' => __('My Clusters'),
                        'icon' => 'fas fa-user',
                        'class' => 'btn ' . ($context === 'orgc' ? 'btn-primary' : 'btn-outline-primary'),
                        'url' => $myClustersUrl,
                        'pressed' => $context === 'orgc',
                    ],
                    [
                        'type' => 'button',
                        'label' => __('Deleted'),
                        'count' => (int)($deletedCount ?? 0),
                        'pressed' => $context === 'deleted',
                        'icon' => 'fas fa-trash',
                        'class' => 'btn ' . ($context === 'deleted' ? 'btn-danger' : 'btn-outline-danger'),
                        'url' => $baseurl . '/galaxy_clusters/index/' . $galaxy_id . '/context:' . ($context === 'deleted' ? 'all' : 'deleted'),
                    ],
                    [
                        'type' => 'more_filters',
                        'label' => __('More filters'),
                        'children' => array_merge($panelLists, $metaPickers),
                    ],
                ],
                // The context has no control of its own any more: My Clusters and
                // Deleted set it, older links may carry the others.
                'chips' => [
                    'labels' => ['context' => __('Context')],
                    'values' => [
                        'context' => [
                            'default' => __('Galaxy library'),
                            'custom' => __('Made here'),
                            'orgc' => __('Created by my organisation'),
                            'org' => __('Owned by my organisation'),
                            'deleted' => __('Deleted'),
                        ],
                    ],
                ],
                // Mass delete (soft/hard) via deleteSelection. delete_url is absolute because item_url carries the galaxy id.
                'delete' => ($isSiteAdmin || !empty($me['Role']['perm_galaxy_editor'])) ? '/deleteSelection' : null,
                'delete_url' => '/galaxy_clusters/deleteSelection',
                'mass_graph' => $this->Acl->canAccess('collectionElements', 'addItems'),
            ],
            'fields' => $fields,
            'primary_id_path' => 'GalaxyCluster.id',
            'row_dblclick_url' => $baseurl . '/galaxy_clusters/view/%id%',
        ],
    ],
    'item_url' => '/galaxy_clusters/index/' . $galaxy_id,
]);
echo '</div>';
?>
