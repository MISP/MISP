<?php
// Title of the index displayed in the header section, leaving it empty will fallback to controller name
$headerTitle = __('');

// Description displayed under the title in the header section, leave empty if not needed
$headerDescription = __('');

// Actions displayed as buttons in the header section, leave empty if not needed
$headerActions = [];
if ($this->Acl->canAccess('object_relationships', 'add')) {
    $headerActions[] = [
        'type' => 'modal',
        'label' => __('Add Object Relationship'),
        'icon' => 'plus',
        'url' => $baseurl . '/object_relationships/add'
    ];
}

$this->set('headerTitle', __('Object Relationships'));
$this->set('headerDescription', $headerDescription);
$this->set('headerActions', $headerActions);
$this->set('headerBreadcrumb', array(
    array('label' => __('Object Relationships'),
            'url' => array('action' => 'index')),
        __('Index'),
    ));

$fields = [
    [
        'element' => 'checkbox',
        'data_path' => 'id',
        'highlight_path' => 'highlighted',
        'card_section' => 'selector',
    ],
    [
        'name' => __('ID'),
        'sort' => 'id',
        'data_path' => 'id',
        'element' => 'id',
        'url' => '#',
        'card_section' => 'top',
        'display_in' => ['table', 'card']
    ],
    [
        'name' => __('Name'),
        'sort' => 'name',
        'data_path' => 'name, description',
        'element' => 'name_description',
        'card_section' => 'title',
        'display_in' => ['table', 'card']
    ],
    [
        'name' => __('Version'),
        'data_path' => 'version',
        'element' => 'version',
        'card_section' => 'top',
        'display_in' => ['table', 'card']
    ],
    [
        'name' => __('Highlighted'),
        'sort' => 'highlighted',
        'data_path' => 'highlighted',
        'element' => 'highlighted',
        'card_section' => 'top',
        'display_in' => ['table', 'card']
    ],
    [
        'name' => __('Formats'),
        'data_path' => 'format',
        'element' => 'format_list',
        'card_section' => 'tag',
        'display_in' => ['table', 'card']
    ],
    [
        'name' => __('Usage'),
        'sort' => 'usage_all',
        'data_path' => 'usage',
        'element' => 'relationship_usage',
        'card_section' => 'meta',
        'display_in' => ['table', 'card']
    ],
    [
        'name' => __('Actions'),
        'element' => 'row_actions',
        'data_path' => 'id',
        'highlight_path' => 'highlighted',
        'card_section' => 'extra',
        'actions' => [
            [
                'type' => 'modal',
                'label' => __('Edit'),
                'icon' => 'pen-to-square',
                'url' => $baseurl . '/object_relationships/edit/%id%',
                'requirement' => $isSiteAdmin
            ],
            [
                'type' => 'modal',
                'label' => __('Delete'),
                'icon' => 'trash',
                'url' => $baseurl . '/object_relationships/deleteSelection/%id%',
                'class' => 'text-danger',
                'requirement' => $isSiteAdmin
            ],
            [
                'type' => 'divider',
                'url' => '#',
                'requirement' => $isSiteAdmin
            ],
            [
                'type' => 'toggle',
                'label_on' => __('Remove Highlight'),
                'label_off' => __('Highlight'),
                'icon_on' => 'fas fa-down-long text-accent',
                'icon_off' => 'fas fa-highlighter text-accent',
                'url' => '/object_relationships/%action%/%name%',
                'url_params_data_paths' => ['name' => 'name'],
                'state_path' => 'highlighted',
                'action_on' => 'toggleHighlighted',
                'action_off' => 'toggleHighlighted',
                'requirement' => $isSiteAdmin
            ]
        ]
    ]
];

echo $this->element('genericElementsBS5/IndexTable/scaffold', [
    'scaffold_data' => [
        'data' => [
            'data' => $data,
            'cards_per_row' => 4,
            'filter_bar' => [
                'pull' => 'right',
                'children' => [
                    [
                        'type' => 'search',
                        'button' => 'Search',
                        'placeholder' => 'Search by relationship name',
                        'name'        => 'name',
                        'mode'        => 'quickFilter',
                    ],
                    [
                        'type' => 'more_filters',
                        'label' => __('More filters'),
                        'children' => [
                            [
                                'type' => 'dropdown',
                                'label' => __('Highlighted'),
                                'name' => 'highlighted',
                                'options' => [
                                    '' => '',
                                    '1' => __('Yes'),
                                    '0' => __('No')
                                ]
                            ],
                        ]
                    ]
                ],
                'delete' => '/deleteSelection',
                'highlight' => 1,
            ],
            'fields' => $fields,
        ]
    ],
    'item_url' => '/object_relationships'
]);
?>