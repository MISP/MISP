<?php
// Title of the index displayed in the header section, leaving it empty will fallback to controller name
$headerTitle = __('');

// Description displayed under the title in the header section, leave empty if not needed
$headerDescription = __('');

// Actions displayed as buttons in the header section, leave empty if not needed
$headerActions = [];
if ($this->Acl->canAccess('warninglists', 'checkValue')) {
    $headerActions[] = [
        'type' => 'navigate',
        'label' => __('Search in Warninglists'),
        'icon' => 'magnifying-glass',
        'url' => $baseurl . '/warninglists/checkValue'
    ];
}
if ($this->Acl->canAccess('warninglists', 'update')) {
    $headerActions[] = [
        'type' => 'action',
        'label' => __('Update Warninglists'),
        'icon' => 'sync',
        'url' => $baseurl . '/warninglists/update'
    ];
}

if ($this->Acl->canAccess('warninglists', 'add')) {
    $headerActions[] = [
        'type' => 'modal',
        'label' => __('Add Warninglist'),
        'icon' => 'plus',
        'url' => $baseurl . '/warninglists/add'
    ];
}
$this->set('headerTitle', $headerTitle);
$this->set('headerDescription', $headerDescription);
$this->set('headerActions', $headerActions);



/**
 * ==============================================================
 * Definition of fields displayed in the scaffold
 * ==============================================================
 *
 * Possible fields for each entry:
 *
 * - name           : Label displayed in the table
 * - sort           : Database field used for sorting
 * - data_path      : Path to the data in the $warninglists array
 * - element        : Template used for rendering
 * - url            : Associated link (supports %id%)
 * - card_section   : Display section in card mode
 * - display_in     : ['table', 'card']
 * - mode           : Specific option for certain elements (ex: timestamp)
 * - actions        : Available actions (for element = selector)
 *
 * Fields specific to actions:
 *
 * - type           : link | ajax | toggle | divider
 * - label          : Displayed text
 * - label_on/off   : Text for toggle
 * - icon           : FontAwesome icon
 * - icon_on/off    : Toggle icon
 * - url            : URL (supports %id% and %action%)
 * - class          : CSS class
 * - requirement    : Permission check function
 * - enable_path     : Path to the enable value (toggle)
 */

$wp = $this->WarninglistProfile;
$searched = !empty($matchValues);
$viewUrl = function (array $row) use ($baseurl) {
    return $baseurl . '/warninglists/view/' . (int)$row['Warninglist']['id'];
};

$fields = [
    [
        'element' => 'checkbox',
        'data_path' => 'Warninglist.id',
        'enable_path' => 'Warninglist.enabled',
        'card_section' => 'selector',
    ],
    [
        'name' => __('ID'),
        'sort' => 'Warninglist.id',
        'data_path' => 'Warninglist.id',
        'element' => 'id',
        'url' => $baseurl . '/warninglists/view/%id%',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Name'),
        'sort' => 'Warninglist.name',
        'element' => 'custom',
        'function' => function (array $row) use ($wp, $viewUrl) {
            return $wp->identity($row['Warninglist'], $viewUrl($row));
        },
        'display_in' => ['table'],
    ],
];
if ($searched) {
    $fields[] = [
        'name' => __('Matched'),
        'element' => 'custom',
        'function' => function (array $row) use ($wp, $matchValues) {
            $hits = $wp->matches($row['Warninglist']['value_matches'] ?? [], count($matchValues) > 1);
            return $hits === '' ? '<span class="text-muted">&mdash;</span>' : $hits;
        },
        'display_in' => ['table'],
    ];
}
$fields = array_merge($fields, [
    [
        'name' => __('Category'),
        'sort' => 'Warninglist.category',
        'element' => 'custom',
        'function' => function (array $row) use ($wp) {
            return $wp->category($row['Warninglist']);
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('Matching'),
        'sort' => 'Warninglist.type',
        'element' => 'custom',
        'function' => function (array $row) use ($wp) {
            return $wp->matching($row['Warninglist']);
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('Checks'),
        'element' => 'custom',
        'function' => function (array $row) use ($wp) {
            $w = $row['Warninglist'];
            $lane = $wp->typesLane($w);
            if ($lane === '') {
                return '<span class="text-muted">&mdash;</span>';
            }
            return sprintf(
                '<div class="wlk-types" data-dk-root="1" data-dk-label="%s">%s%s</div>',
                h(__('Attribute types of %s', $w['name'])),
                $lane,
                $wp->typesPopover($w)
            );
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('Version'),
        'sort' => 'Warninglist.version',
        'data_path' => 'Warninglist.version',
        'element' => 'version',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Enabled'),
        'sort' => 'Warninglist.enabled',
        'element' => 'custom',
        'function' => function (array $row) use ($wp) {
            return $wp->state($row['Warninglist']);
        },
        'display_in' => ['table'],
    ],
    [
        // Not sortable: it would count the entries of every list
        'header_html' => '<span class="wlk-hicon"><i class="fas fa-list"></i></span>',
        'header_title' => __('Entries'),
        'element' => 'custom',
        'function' => function (array $row) use ($wp, $viewUrl) {
            return $wp->entryCount($row['Warninglist'], $viewUrl($row) . '#tab-entries');
        },
        'class' => 'wlk-num',
        'header_class' => 'wlk-num',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Actions'),
        'element' => 'row_actions',
        'data_path' => 'Warninglist.id',
        'enable_path' => 'Warninglist.enabled',
        'card_section' => 'extra',
        'actions' => [
            [
                'type' => 'navigate',
                'label' => __('View'),
                'icon' => 'eye',
                'url' => $baseurl . '/warninglists/view/%id%'
            ],
            [
                'type' => 'modal',
                'label' => __('Edit'),
                'icon' => 'pen-to-square',
                'url' => $baseurl . '/warninglists/edit/%id%',
                'requirement' => function ($row) use ($me) {
                    return $me['Role']['perm_warninglist'] && !$row['Warninglist']['default'];
                }
            ],
            [
                'type' => 'modal',
                'label' => __('Delete'),
                'icon' => 'trash',
                'url' => $baseurl . '/warninglists/deleteSelection/%id%',
                'class' => 'text-danger',
                'requirement' => $me['Role']['perm_warninglist']
            ],
            [
                'type' => 'divider',
                'url' => '#',
                'requirement' => $me['Role']['perm_warninglist']
            ],
            [
                'type' => 'toggle',
                'label_on' => __('Disable'),
                'label_off' => __('Enable'),
                'icon_on' => 'stop',
                'icon_off' => 'play',
                'url' => $baseurl . '/warninglists/toggleEnable/%id%',
                'state_path' => 'Warninglist.enabled',
                'action_on' => 'toggleEnable',
                'action_off' => 'toggleEnable',
                'requirement' => $me['Role']['perm_warninglist']
            ]
        ]
    ]
]);

echo $this->element('genericElements/assetLoader', [
    'css' => ['events-index-cards', 'warninglists-index'],
    'js' => ['events-index-cards'],
]);
// The events index's cards and grid (events-index-cards.css) hang off .dk-index;
// .dk-lanes has events-index-cards.js fit the table's attribute type lanes
echo '<div class="dk-index dk-lanes wlk-index' . ($searched ? ' wlk-searched' : '') . '">';
echo $this->element('genericElementsBS5/IndexTable/scaffold', [
    'scaffold_data' => [
        'data' => [
            'data' => $warninglists,
            'cards_per_row' => 1,
            'card_element' => 'Warninglists/index_card',
            'card_params' => [
                'warninglistFacts' => $warninglistFacts ?? [],
                'matchValues' => $matchValues ?? [],
            ],
            'filter_bar' => [
                'pull' => 'right',
                'children' => [
                    [
                        'type' => 'search',
                        'button' => 'Search',
                        'placeholder' => 'Search by warninglist name',
                        'name'        => 'value',
                        'mode'        => 'legacy',
                    ],
                    [
                        'type' => 'value_match',
                        'name' => 'matchValue',
                        'label' => __('Search a value'),
                        'chip_label' => __('Value match'),
                        'icon' => 'fas fa-crosshairs',
                        'placeholder' => __('8.8.8.8, example.com || example.eu'),
                        'hint' => __('Searches the entries of the enabled warninglists. Several values: a||b'),
                    ],
                    [
                        'type' => 'more_filters',
                        'label' => __('More filters'),
                        'children' => [
                            [
                                'type' => 'dropdown',
                                'label' => __('Category'),
                                'name' => 'category',
                                'separator' => '||',
                                'options' => $categoryOptions
                            ],
                            [
                                'type' => 'dropdown',
                                'label' => __('Type'),
                                'name' => 'type',
                                'separator' => '||',
                                'options' => $typeOptions
                            ],
                            [
                                'type' => 'dropdown',
                                'label' => __('Default'),
                                'name' => 'default',
                                'options' => [
                                    '' => '',
                                    '1' => 'Default',
                                    '0' => 'Not default'
                                ]
                            ],
                            [
                                'type' => 'dropdown',
                                'label' => __('Enabled'),
                                'name' => 'enabled',
                                'options' => [
                                    '' => '',
                                    '1' => 'Enabled',
                                    '0' => 'Not enabled'
                                ]
                            ]
                        ]
                    ]
                ],
                'enable' => 1,
                'delete' => '/deleteSelection'
            ],
            'fields' => $fields,
            'primary_id_path' => 'Warninglist.id',
            'row_dblclick_url' => $baseurl . '/warninglists/view/%id%',
        ]
    ],
    'item_url' => '/warninglists'
]);
echo '</div>';