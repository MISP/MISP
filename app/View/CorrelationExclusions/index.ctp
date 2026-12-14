<?php
// Title of the index displayed in the header section, leaving it empty will fallback to controller name
$headerTitle = __('');

// Description displayed under the title in the header section, leave empty if not needed
$headerDescription = __('');

// Actions displayed as buttons in the header section, leave empty if not needed
$headerActions = [];

if ($this->Acl->canAccess('correlation_exclusions', 'clean')) {
    $headerActions[] = [
        'type' => 'action',
        'label' => __('Clean up correlations'),
        'icon' => 'sync',
        'url' => $baseurl . '/correlation_exclusions/clean'
    ];
}

if ($this->Acl->canAccess('correlation_exclusions', 'add')) {
    $headerActions[] = [
        'type' => 'modal',
        'label' => __('Add correlation exclusion entry'),
        'icon' => 'plus',
        'url' => $baseurl . '/correlation_exclusions/add'
    ];
}

$this->set('headerTitle', __('Correlation Exclusions'));
$this->set('headerDescription', $headerDescription);
$this->set('headerActions', $headerActions);
$this->set('headerBreadcrumb', array(
    array('label' => __('Correlation Exclusions'),
            'url' => array('action' => 'index')),
        __('Index'),
    ));

$cp = $this->CorrelationExclusionProfile;

$fields = [
    [
        'element' => 'checkbox',
        'data_path' => 'CorrelationExclusion.id',
        'card_section' => 'selector',
    ],
    [
        'name' => __('ID'),
        'sort' => 'CorrelationExclusion.id',
        'data_path' => 'CorrelationExclusion.id',
        'element' => 'id',
        'url' => '#',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Value'),
        'sort' => 'CorrelationExclusion.value',
        'element' => 'custom',
        'function' => function (array $row) use ($cp) {
            return $cp->identity($row['CorrelationExclusion']);
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('Matching'),
        'element' => 'custom',
        'function' => function (array $row) use ($cp) {
            return $cp->matching($row['CorrelationExclusion']);
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('Actions'),
        'element' => 'row_actions',
        'data_path' => 'CorrelationExclusion.id',
        'card_section' => 'extra',
        'actions' => [
            [
                'type' => 'modal',
                'label' => __('Edit'),
                'icon' => 'pen-to-square',
                'url' => $baseurl . '/correlation_exclusions/edit/%id%',
                'requirement' => 'check_site_admin'
            ],
            [
                'type' => 'modal',
                'label' => __('Delete'),
                'icon' => 'trash',
                'url' => $baseurl . '/correlation_exclusions/deleteSelection/%id%',
                'class' => 'text-danger',
                'requirement' => 'check_site_admin'
            ]
        ]
    ]
];

echo $this->element('genericElements/assetLoader', [
    'css' => ['events-index-cards', 'correlation-exclusions-index'],
]);
// The events index's cards and grid (events-index-cards.css) hang off .dk-index
echo '<div class="dk-index cxk-index">';
echo $this->element('genericElementsBS5/IndexTable/scaffold', [
    'scaffold_data' => [
        'data' => [
            'data' => $data,
            'cards_per_row' => 1,
            'card_element' => 'CorrelationExclusions/index_card',
            'filter_bar' => [
                'pull' => 'right',
                'children' => [
                    [
                        'type' => 'search',
                        'button' => 'Search',
                        'placeholder' => __('Search by value or comment'),
                        'name'        => 'value',
                        'mode'        => 'quickFilter',
                    ],
                ],
                'delete' => '/deleteSelection'
            ],
            'fields' => $fields,
        ]
    ],
    'item_url' => '/correlation_exclusions'
]);
echo '</div>';
