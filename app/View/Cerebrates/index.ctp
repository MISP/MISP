<?php
// Title of the index displayed in the header section, leaving it empty will fallback to controller name
$headerTitle = __('Linked Cerebrates');

// Description displayed under the title in the header section, leave empty if not needed
$headerDescription = __('You can connect your MISP to one or several Cerebrate instances to act as lookup directories for organisation and sharing group information.');

// Actions displayed as buttons in the header section, leave empty if not needed
$headerActions = [];
if ($this->Acl->canAccess('cerebrates', 'add')) {
    $headerActions[] = [
        'type' => 'modal',
        'label' => __('Add Cerebrate'),
        'icon' => 'plus',
        'url' => $baseurl . '/cerebrates/add'
    ];
}

$this->set('headerTitle', $headerTitle);
$this->set('headerDescription', $headerDescription);
$this->set('headerActions', $headerActions);

$cp = $this->CerebrateProfile;

$fields = [
    [
        'element' => 'checkbox',
        'data_path' => 'Cerebrate.id',
        'card_section' => 'selector',
    ],
    [
        'name' => __('ID'),
        'sort' => 'Cerebrate.id',
        'data_path' => 'Cerebrate.id',
        'element' => 'id',
        'url' => $baseurl . '/cerebrates/view/%id%',
        'display_in' => ['table']
    ],
    [
        'name' => __('Name'),
        'sort' => 'Cerebrate.name',
        'data_path' => 'Cerebrate.name, Cerebrate.description',
        'element' => 'name_description',
        'link_to_view' => true,
        'class' => 'cbk-c-name',
        'display_in' => ['table']
    ],
    [
        'name' => __('URL'),
        'sort' => 'Cerebrate.url',
        'element' => 'custom',
        'function' => function (array $row) use ($cp) {
            return $cp->endpoint($row['Cerebrate']);
        },
        'class' => 'cbk-c-url',
        'display_in' => ['table']
    ],
    [
        'name' => __('Owner'),
        'sort' => 'Organisation',
        'data_path' => 'Organisation',
        'element' => 'organisation',
        'display_in' => ['table']
    ],
    [
        'name' => __('Pull orgs'),
        'header_title' => __('Fetch the organisations this Cerebrate knows'),
        'sort' => 'Cerebrate.pull_orgs',
        'data_path' => 'Cerebrate.pull_orgs',
        'element' => 'pull',
        'class' => 'cbk-c-flag',
        'header_class' => 'cbk-c-flag',
        'display_in' => ['table']
    ],
    [
        'name' => __('Pull SGs'),
        'header_title' => __('Fetch the sharing groups it publishes'),
        'sort' => 'Cerebrate.pull_sharing_groups',
        'data_path' => 'Cerebrate.pull_sharing_groups',
        'element' => 'pull',
        'class' => 'cbk-c-flag',
        'header_class' => 'cbk-c-flag',
        'display_in' => ['table']
    ],
    [
        'name' => __('Skip proxy'),
        'header_title' => __('Reached directly, ignoring the configured proxy'),
        'sort' => 'Cerebrate.skip_proxy',
        'data_path' => 'Cerebrate.skip_proxy',
        'element' => 'proxy',
        'class' => 'cbk-c-flag',
        'header_class' => 'cbk-c-flag',
        'display_in' => ['table']
    ],
    [
        'name' => __('Auth key'),
        'element' => 'custom',
        'function' => function (array $row) use ($cp) {
            return $cp->keyGlyph($row['Cerebrate']);
        },
        'class' => 'cbk-c-flag',
        'header_class' => 'cbk-c-flag',
        'display_in' => ['table']
    ],
    [
        'name' => __('Actions'),
        'element' => 'row_actions',
        'data_path' => 'Cerebrate.id',
        'card_section' => 'extra',
        'actions' => [
            [
                'type' => 'navigate',
                'label' => __('View'),
                'icon' => 'eye',
                'url' => $baseurl . '/cerebrates/view/%id%',
            ],
            [
                'type' => 'modal',
                'label' => __('Edit'),
                'icon' => 'pen-to-square',
                'url' => $baseurl . '/cerebrates/edit/%id%',
                'requirement' => $isSiteAdmin
            ],
            [
                'type' => 'modal',
                'label' => __('Delete'),
                'icon' => 'trash',
                'url' => $baseurl . '/cerebrates/deleteSelection/%id%',
                'class' => 'text-danger',
                'requirement' => $isSiteAdmin
            ],
            [
                'type' => 'divider',
                'url' => '#',
                'requirement' => $isSiteAdmin
            ],
            [
                'type' => 'modal',
                'label' => __('Pull all organisations'),
                'icon' => 'fas fa-arrow-circle-down text-event',
                'url' => $baseurl . '/cerebrates/pull_orgs/%id%',
                'requirement' => $isSiteAdmin
            ],
            [
                'type' => 'modal',
                'label' => __('Pull all sharing groups'),
                'icon' => 'fas fa-arrow-circle-down text-galaxy',
                'url' => $baseurl . '/cerebrates/pull_sgs/%id%',
                'requirement' => $isSiteAdmin
            ]
        ]
    ]
];

echo $this->element('genericElements/assetLoader', [
    'css' => ['events-index-cards', 'cerebrates-index'],
]);
// The events index's cards and grid (events-index-cards.css) hang off .dk-index
echo '<div class="dk-index cbk-index">';
echo $this->element('genericElementsBS5/IndexTable/scaffold', [
    'scaffold_data' => [
        'data' => [
            'data' => $data,
            'card_element' => 'Cerebrates/index_card',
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
            'primary_id_path' => 'Cerebrate.id',
            'row_dblclick_url' => $baseurl . '/cerebrates/view/%id%',
        ]
    ],
    'item_url' => '/cerebrates'
]);
echo '</div>';