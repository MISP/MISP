<?php
$this->set('headerIdentity', $cluster['GalaxyCluster']);
$data = $cluster['GalaxyCluster'];

$this->set('headerTitle', $data['value']);
$galaxyName = $data['Galaxy']['name'] ?? $data['Galaxy']['type'] ?? '';
$palette = $this->GalaxyColour->palette($galaxyName);
$this->set('headerTitleHtml', sprintf(
    '<span class="d-inline-flex align-items-center justify-content-center flex-shrink-0 align-self-center rounded-3 shadow-sm me-3"'
    . ' style="width:1.4em;height:1.4em;background:%s;color:%s;"><i class="%s" style="font-size:.6em;"></i></span>'
    . '<span class="d-flex flex-column justify-content-center min-w-0"><span>%s</span>'
    . '<a class="fw-normal text-body-secondary text-decoration-none mt-1" style="font-size:.4em;" href="%s" title="%s">'
    . '<i class="fas fa-shapes me-1 opacity-50"></i>%s</a></span>',
    h($palette['tintBg']),
    h($palette['tintIcon']),
    h(!empty($data['Galaxy']['icon']) ? $this->FontAwesome->getClass($data['Galaxy']['icon']) : 'fas fa-diagram-project'),
    h($data['value'] ?? ''),
    h($baseurl . '/galaxies/view/' . ($data['Galaxy']['id'] ?? $data['galaxy_id'] ?? '')),
    h(__('Galaxy')),
    h($galaxyName)
));

$elementCount = isset($data['GalaxyElement']) ? count($data['GalaxyElement']) : 0;
$railCards = $railCards ?? [];

$canEdit = empty($data['default']) && (!empty($isSiteAdmin)
    || (!empty($me['Role']['perm_galaxy_editor']) && $data['org_id'] == $me['org_id']));
$this->set('canEditElements', $canEdit);
if ($canEdit) {
    $this->set('headerActions', [
        [
            'type' => 'modal',
            'label' => __('Edit elements'),
            'icon' => 'list-ul',
            'url' => $baseurl . '/galaxy_elements/edit/' . (int)$data['id'],
            'size' => 'lg',
        ],
    ]);
}

// The Assessment card is drawn as on the event view.
echo $this->element('genericElements/assetLoader', [
    'css' => array_merge(['event-overview', 'galaxy-cluster-view'], $canEdit ? ['galaxy-element-editor'] : []),
    'js' => array_merge(['event-overview', 'galaxy-cluster-view'], $canEdit ? ['galaxy-element-editor'] : []),
]);

if (!empty($matrixReach)) {
    echo $this->element('genericElements/assetLoader', [
        'css' => ['misp-matrix'],
        'js' => ['misp-matrix'],
    ]);
}

echo $this->element('genericElementsBS5/Layout/view_layout', [
    'data' => $data,
    'ownership' => [
        'orgc' => $data['Orgc'] ?? [],
        'org' => $data['Org'] ?? [],
        'distribution' => $data['distribution'] ?? null,
        'sharingGroup' => $data['SharingGroup'] ?? [],
    ],
    'tabs' => array_values(array_filter([
        [
            'id' => 'general',
            'title' => __('General'),
            'icon' => 'fas fa-info-circle',
            'left' => [
                'GalaxyClusters/View/galaxy_clusters_general',
                [
                    'ajax' => $baseurl . '/galaxy_clusters/viewRelations/' . (int)$data['id'],
                    'id' => 'cluster-relations',
                    'placeholder' => [
                        'element' => 'genericElementsBS5/Layout/ajax_card_skeleton',
                        'params' => ['cards' => [
                            ['title' => __('Relations'), 'icon' => 'fas fa-diagram-project', 'lines' => 4],
                        ]],
                    ],
                ],
                'GalaxyClusters/View/galaxy_clusters_elements_card',
                'GalaxyClusters/View/galaxy_clusters_analyst_data',
            ],
            'right' => array_merge([
                'GalaxyClusters/View/galaxy_clusters_actions',
                'GalaxyClusters/View/galaxy_clusters_investigations',
            ], $this->RailCard->rail($railCards, ['cluster-activity'], 'general')),
        ],
        [
            'id' => 'json',
            'title' => __('JSON'),
            'icon' => 'fas fa-code',
            'count' => $elementCount,
            'left' => [
                'GalaxyClusters/View/galaxy_clusters_json',
            ],
        ],
        empty($matrixReach) ? null : [
            'id' => 'matrix',
            'title' => __('Matrix'),
            'icon' => 'fas fa-table-cells',
            'left' => [
                [
                    'ajax' => $baseurl . '/galaxy_clusters/viewMatrix/' . h($data['id']),
                ],
            ],
        ],
        [
            'id' => 'pivot-explorer',
            'title' => __('Pivot Explorer'),
            'icon' => 'fas fa-circle-nodes',
            'left' => [
                'GalaxyClusters/View/galaxy_cluster_pivot_explorer',
            ],
        ],
    ])),
]);
