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

$rp = $this->ObjectRelationshipProfile;
$library = $relationshipLibrary ?? ['version' => null, 'names' => []];
$usageColumn = function ($kind, $title) use ($rp) {
    return [
        'header_html' => $rp->usageHeader($kind),
        'header_title' => $title,
        'sort' => 'usage_' . $kind,
        'element' => 'custom',
        'function' => function (array $row) use ($rp, $kind) {
            return $rp->usageCount($row, $kind);
        },
        'class' => 'ork-num',
        'header_class' => 'ork-num',
        'display_in' => ['table'],
    ];
};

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
        'display_in' => ['table'],
    ],
    [
        'name' => __('Name'),
        'sort' => 'name',
        'element' => 'custom',
        'function' => function (array $row) use ($rp, $library) {
            return $rp->identity($row, $library);
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('Version'),
        'sort' => 'version',
        'element' => 'custom',
        'function' => function (array $row) use ($rp, $library) {
            return '<span class="ork-meta">' . $rp->origin($row, $library) . '</span>';
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('Highlighted'),
        'sort' => 'highlighted',
        'element' => 'custom',
        'function' => function (array $row) use ($rp) {
            $pill = $rp->highlighted($row);
            return $pill === '' ? '<span class="text-muted">&mdash;</span>' : $pill;
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('Formats'),
        'element' => 'custom',
        'function' => function (array $row) use ($rp) {
            $formats = $rp->formats($row);
            return $formats === '' ? '<span class="text-muted">&mdash;</span>' : $formats;
        },
        'display_in' => ['table'],
    ],
    $usageColumn('object_reference', __('Object references')),
    $usageColumn('tag_relationship', __('Tag relationships')),
    $usageColumn('analyst_relationship', __('Analyst relationships')),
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

echo $this->element('genericElements/assetLoader', [
    'css' => ['events-index-cards', 'object-relationships-index'],
    'js' => ['events-index-cards'],
]);
// The events index's cards and grid (events-index-cards.css) hang off .dk-index
echo '<div class="dk-index ork-index">';
echo $this->element('genericElementsBS5/IndexTable/scaffold', [
    'scaffold_data' => [
        'data' => [
            'data' => $data,
            'cards_per_row' => 1,
            'card_element' => 'ObjectRelationships/index_card',
            'card_params' => ['relationshipLibrary' => $library],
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
echo '</div>';
?>