<?php
$collection = $data['Collection'];

App::uses('CollectionType', 'Tools');

$titleHtml = h($collection['name'] ?? __('Collection'));
if (!empty($collection['type'])) {
    $typeLabel = CollectionType::label($collection['type']);
    $titleHtml = sprintf(
        '<span class="badge d-inline-flex align-items-center align-self-center py-1 me-2"'
        . ' style="background:rgba(var(--bs-primary-rgb),.12);color:var(--bs-primary);'
        . 'border:1px solid rgba(var(--bs-primary-rgb),.25);font-size:.55em;"'
        . ' data-bs-toggle="tooltip" title="%s" aria-label="%s"><i class="%s"></i></span>',
        h($typeLabel),
        h($typeLabel),
        h(CollectionType::icon($collection['type']))
    ) . $titleHtml;
}
$this->set('headerTitleHtml', $titleHtml);
$headerActions = [];
if (!empty($isSiteAdmin) || !empty($mayModify)) {
    $headerActions[] = [
        'type' => 'modal',
        'tab' => 'elements',
        'label' => __('Add element'),
        'icon' => 'plus',
        'url' => $baseurl . '/CollectionElements/add/' . (int)$collection['id'],
    ];
}
$this->set('headerActions', $headerActions);
$this->set('headerCountText', '');

$this->set('headerIdentity', $collection);
$this->set('headerTimestamps', $collection);

// The Inventory and Assessment cards are drawn as on the event view
echo $this->element('genericElements/assetLoader', [
    'css' => ['event-overview', 'collection-view'],
    'js' => ['event-overview'],
]);

echo $this->element('genericElementsBS5/Layout/view_layout', [
    'data' => $data,
    'ownership' => [
        'orgc' => $collection['Orgc'] ?? [],
        'org' => $collection['Org'] ?? [],
        'user' => $collection['User'] ?? [],
        'distribution' => $collection['distribution'] ?? null,
        'sharingGroup' => $collection['SharingGroup'] ?? [],
    ],
    'tabs' => [
        [
            'id' => 'general',
            'title' => __('General'),
            'icon' => 'fas fa-info-circle',
            'left' => [
                'Collections/View/collection_general',
                'Collections/View/collection_inventory_card',
                'Collections/View/collection_analyst_data',
            ],
            'right' => [
                'Collections/View/collection_actions',
                'Collections/View/collection_graphs',
            ],
        ],
        [
            'id' => 'elements',
            'title' => __('Elements'),
            'icon' => 'fas fa-file',
            'left' => [
                ['ajax' => $baseurl . '/collectionElements/index/' . (int)$collection['id']],
            ],
        ],
        [
            'id' => 'pivot-explorer',
            'title' => __('Pivot Explorer'),
            'icon' => 'fas fa-circle-nodes',
            'left' => [
                'Collections/View/collection_pivot_explorer',
            ],
        ],
    ]
]);
?>
