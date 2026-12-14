<?php
// Title of the index displayed in the header section, leaving it empty will fallback to controller name
$headerTitle = __('SightingDB Configuration');

// Description displayed under the title in the header section, leave empty if not needed
$headerDescription = __('SightingDB is an alternate database that MISP interconnects with to track indicator sightings. Manage your remote connections and synchronization settings below.');

// Actions displayed as buttons in the header section, leave empty if not needed
$headerActions = [];
if ($this->Acl->canAccess('sightingdb', 'add')) {
    $headerActions[] = [
        'type' => 'modal',
        'label' => __('Add SightingDB'),
        'icon' => 'plus',
        'url' => $baseurl . '/sightingdb/add'
    ];
}

$this->set('headerTitle', $headerTitle);
$this->set('headerDescription', $headerDescription);
$this->set('headerActions', $headerActions);


$sp = $this->SightingdbProfile;
$owners = $sightingdbOwners ?? [];

$fields = [
    [
        'element' => 'checkbox',
        'data_path' => 'Sightingdb.id',
        'card_section' => 'selector',
    ],
    [
        'name' => __('ID'),
        'sort' => 'Sightingdb.id',
        'data_path' => 'Sightingdb.id',
        'element' => 'id',
        'display_in' => ['table']
    ],
    [
        'name' => __('Name'),
        'sort' => 'Sightingdb.name',
        'data_path' => 'Sightingdb.name, Sightingdb.description',
        'element' => 'name_description',
        'class' => 'sdk-c-name',
        'display_in' => ['table']
    ],
    [
        'name' => __('Endpoint'),
        'header_title' => __('Its host and port, and the namespace values are looked up in'),
        'sort' => 'Sightingdb.host',
        'element' => 'custom',
        'function' => function (array $row) use ($sp) {
            return '<span class="sdk-dest">' . $sp->endpoint($row['Sightingdb']) . $sp->namespaceName($row['Sightingdb']) . '</span>';
        },
        'class' => 'sdk-c-dest',
        'display_in' => ['table']
    ],
    [
        'name' => __('Owner'),
        'sort' => 'Sightingdb.owner',
        'element' => 'custom',
        'function' => function (array $row) use ($sp, $owners) {
            return $sp->owner($row['Sightingdb'], $owners);
        },
        'display_in' => ['table']
    ],
    [
        'name' => __('Open to'),
        'header_title' => __('The organisations whose users see its sightings'),
        'element' => 'custom',
        'function' => function (array $row) use ($sp) {
            return $sp->audience($row['Sightingdb']);
        },
        'display_in' => ['table']
    ],
    [
        'name' => __('Enabled'),
        'sort' => 'Sightingdb.enabled',
        'data_path' => 'Sightingdb.enabled',
        'element' => 'enabled',
        'class' => 'sdk-c-flag',
        'header_class' => 'sdk-c-flag',
        'display_in' => ['table']
    ],
    [
        'name' => __('Skip proxy'),
        'header_title' => __('Reached directly, ignoring the configured proxy'),
        'sort' => 'Sightingdb.skip_proxy',
        'data_path' => 'Sightingdb.skip_proxy',
        'element' => 'proxy',
        'class' => 'sdk-c-flag',
        'header_class' => 'sdk-c-flag',
        'display_in' => ['table']
    ],
    [
        'name' => __('TLS'),
        'header_title' => __('Whether its certificate is verified'),
        'sort' => 'Sightingdb.ssl_skip_verification',
        'element' => 'custom',
        'function' => function (array $row) use ($sp) {
            return $sp->tlsGlyph($row['Sightingdb']);
        },
        'class' => 'sdk-c-flag',
        'header_class' => 'sdk-c-flag',
        'display_in' => ['table']
    ],
    [
        'name' => __('Test & look up'),
        'element' => 'custom',
        'function' => function (array $row) use ($sp, $baseurl) {
            return $sp->probe($row, $baseurl, true);
        },
        'class' => 'sdk-c-probe',
        'display_in' => ['table']
    ],
    [
        'name' => __('Actions'),
        'element' => 'row_actions',
        'data_path' => 'Sightingdb.id',
        'card_section' => 'extra',
        'actions' => [
            [
                'type' => 'modal',
                'label' => __('Edit'),
                'icon' => 'pen-to-square',
                'url' => $baseurl . '/sightingdb/edit/%id%',
                'requirement' => $isSiteAdmin
            ],
            [
                'type' => 'modal',
                'label' => __('Delete'),
                'icon' => 'trash',
                'url' => $baseurl . '/sightingdb/deleteSelection/%id%',
                'class' => 'text-danger',
                'requirement' => $isSiteAdmin
            ],
        ]
    ],
];

echo $this->element('genericElements/assetLoader', [
    'css' => ['events-index-cards', 'sightingdb-index'],
]);
// The events index's cards and grid (events-index-cards.css) hang off .dk-index
echo '<div class="dk-index sdk-index">';
echo $this->element('genericElementsBS5/IndexTable/scaffold', [
    'scaffold_data' => [
        'data' => [
            'data' => $data,
            'card_element' => 'Sightingdb/index_card',
            'card_params' => ['sightingdbOwners' => $owners],
            'cards_per_row' => 1,
            'filter_bar' => [
                'pull' => 'right',
                'children' => [
                    [
                        'type' => 'search',
                        'button' => 'Search',
                        'placeholder' => __('Search by name, owner or host'),
                        'name'        => '',
                        'mode'        => 'quickFilter',
                    ],
                ],
                'delete' => '/deleteSelection',
                'active' => 1,
            ],
            'fields' => $fields,
        ]
    ],
    'item_url' => '/sightingdb'
]);
echo '</div>';