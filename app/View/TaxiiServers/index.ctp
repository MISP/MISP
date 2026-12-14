<?php
// Title of the index displayed in the header section, leaving it empty will fallback to controller name
$headerTitle = __('Linked TAXII Servers');

// Description displayed under the title in the header section, leave empty if not needed
$headerDescription = __('You can connect your MISP to one or several TAXII servers to push data to using a set of filters.');

// Actions displayed as buttons in the header section, leave empty if not needed
$headerActions = [];
if ($this->Acl->canAccess('taxiiServers', 'add')) {
    $headerActions[] = [
        'type' => 'modal',
        'label' => __('Add TaxiiServers'),
        'icon' => 'plus',
        'url' => $baseurl . '/taxiiServers/add'
    ];
}

$this->set('headerTitle', $headerTitle);
$this->set('headerDescription', $headerDescription);
$this->set('headerActions', $headerActions);



$tp = $this->TaxiiServerProfile;
$owners = $taxiiOwners ?? [];

$fields = [
    [
        'element' => 'checkbox',
        'data_path' => 'TaxiiServer.id',
        'card_section' => 'selector',
    ],
    [
        'name' => __('ID'),
        'sort' => 'TaxiiServer.id',
        'data_path' => 'TaxiiServer.id',
        'element' => 'id',
        'url' => $baseurl . '/taxiiServers/view/%id%',
        'display_in' => ['table']
    ],
    [
        'name' => __('Name'),
        'sort' => 'TaxiiServer.name',
        'data_path' => 'TaxiiServer.name, TaxiiServer.description',
        'element' => 'name_description',
        'link_to_view' => true,
        'class' => 'txk-c-name',
        'display_in' => ['table']
    ],
    [
        'name' => __('Pushes to'),
        'header_title' => __('Its API root, and the collection events land in'),
        'sort' => 'TaxiiServer.api_root',
        'element' => 'custom',
        'function' => function (array $row) use ($tp) {
            return '<span class="txk-dest">' . $tp->endpoint($row['TaxiiServer']) . $tp->collection($row['TaxiiServer']) . '</span>';
        },
        'class' => 'txk-c-dest',
        'display_in' => ['table']
    ],
    [
        'name' => __('Owner'),
        'sort' => 'TaxiiServer.owner',
        'element' => 'custom',
        'function' => function (array $row) use ($tp, $owners) {
            return $tp->owner($row['TaxiiServer'], $owners);
        },
        'display_in' => ['table']
    ],
    [
        'name' => __('Filter'),
        'header_title' => __('The restSearch filter that picks the events pushed'),
        'element' => 'custom',
        'function' => function (array $row) use ($tp) {
            return '<span class="txk-filters">' . $tp->filters($row['TaxiiServer']) . '</span>';
        },
        'class' => 'txk-c-filters',
        'display_in' => ['table']
    ],
    [
        'name' => __('Auth'),
        'sort' => 'TaxiiServer.auth_type',
        'element' => 'custom',
        'function' => function (array $row) use ($tp) {
            return $tp->auth($row['TaxiiServer'], true);
        },
        'display_in' => ['table']
    ],
    [
        'name' => __('Skip proxy'),
        'header_title' => __('Reached directly, ignoring the configured proxy'),
        'sort' => 'TaxiiServer.skip_proxy',
        'data_path' => 'TaxiiServer.skip_proxy',
        'element' => 'proxy',
        'class' => 'txk-c-flag',
        'header_class' => 'txk-c-flag',
        'display_in' => ['table']
    ],
    [
        'name' => __('Enabled'),
        'sort' => 'TaxiiServer.enabled',
        'data_path' => 'TaxiiServer.enabled',
        'element' => 'enabled',
        'class' => 'txk-c-flag',
        'header_class' => 'txk-c-flag',
        'display_in' => ['table']
    ],
    [
        'name' => __('Actions'),
        'element' => 'row_actions',
        'data_path' => 'TaxiiServer.id',
        'card_section' => 'extra',
        'actions' => [
            [
                'type' => 'navigate',
                'label' => __('View'),
                'icon' => 'eye',
                'url' => $baseurl . '/taxiiServers/view/%id%',
            ],
            [
                'type' => 'modal',
                'label' => __('Edit'),
                'icon' => 'pen-to-square',
                'url' => $baseurl . '/taxiiServers/edit/%id%',
                'requirement' => $isSiteAdmin
            ],
            [
                'type' => 'modal',
                'label' => __('Delete'),
                'icon' => 'trash',
                'url' => $baseurl . '/taxiiServers/deleteSelection/%id%',
                'class' => 'text-danger',
                'requirement' => $isSiteAdmin
            ],
            [
                'type' => 'divider',
                'url' => '#',
                'requirement' => function (array $row) use ($isSiteAdmin) {
                    return $isSiteAdmin && !empty($row['TaxiiServer']['enabled']);
                }
            ],
            [
                'type' => 'modal',
                'label' => __('Push all filtered data to TAXII server'),
                'icon' => 'arrow-circle-up',
                'url' => $baseurl . '/taxiiServers/push/%id%',
                'requirement' => function (array $row) use ($isSiteAdmin) {
                    return $isSiteAdmin && !empty($row['TaxiiServer']['enabled']);
                }
            ]
        ]
    ]
];

echo $this->element('genericElements/assetLoader', [
    'css' => ['events-index-cards', 'taxii-servers-index'],
]);
// The events index's cards and grid (events-index-cards.css) hang off .dk-index
echo '<div class="dk-index txk-index">';
echo $this->element('genericElementsBS5/IndexTable/scaffold', [
    'scaffold_data' => [
        'data' => [
            'data' => $data,
            'card_element' => 'TaxiiServers/index_card',
            'card_params' => ['taxiiOwners' => $owners],
            'cards_per_row' => 1,
            'filter_bar' => [
                'pull' => 'right',
                'children' => [
                    [
                        'type' => 'search',
                        'button' => 'Search',
                        'placeholder' => __('Search by name'),
                        'name'        => '',
                        'mode'        => 'quickFilter',
                    ],
                ],
                'delete' => '/deleteSelection',
            ],
            'fields' => $fields,
            'primary_id_path' => 'TaxiiServer.id',
            'row_dblclick_url' => $baseurl . '/taxiiServers/view/%id%',
        ]
    ],
    'item_url' => '/taxiiServers'
]);
echo '</div>';
