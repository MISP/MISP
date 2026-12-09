<?php
// Title of the index displayed in the header section, leaving it empty will fallback to controller name
$headerTitle = __('');

// Description displayed under the title in the header section, leave empty if not needed
$headerDescription = __('');

// Actions displayed as buttons in the header section, leave empty if not needed
$headerActions = [];
if ($this->Acl->canAccess('taxonomies', 'add')) {
    $headerActions[] = [
        'type' => 'action',
        'label' => __('Update Taxonomies'),
        'icon' => 'sync',
        'url' => $baseurl . '/taxonomies/update'
    ];
}

$this->set('headerTitle', $headerTitle);
$this->set('headerDescription', $headerDescription);
$this->set('headerActions', $headerActions);

/*
 * The Filters panel's lists (TaxonomyIndexFilters): each value with the
 * taxonomies it keeps beside the other filters.
 */
App::uses('TaxonomyIndexFilters', 'Tools');
$panelCounts = $panelCounts ?? [];
$panelFilters = $panelFilters ?? [];
$line = function ($icon, $text, $class = '') {
    return '<i class="fa-fw ' . h($icon) . ($class ? ' ' . h($class) : '') . '" aria-hidden="true"></i><span>' . h($text) . '</span>';
};
$none = function ($text) {
    return '<span class="text-body-secondary fst-italic">' . h($text) . '</span>';
};
$panelList = function ($name, $label, $icon, $group, array $labels, array $html) use ($panelCounts, $panelFilters) {
    return TaxonomyIndexFilters::panelList(
        $panelCounts[$name] ?? [],
        $panelFilters[$name] ?? null,
        compact('name', 'label', 'icon', 'group', 'labels', 'html') + ['always' => true]
    );
};
$groupInstance = __('On this instance');
$groupTags = __('Tags');
$panelLists = array_values(array_filter([
    $panelList('enabled', __('Enabled'), 'fas fa-power-off', $groupInstance, [
        '1' => __('Enabled'),
        '0' => __('Disabled'),
    ], [
        '1' => $line('fas fa-check-circle', __('Enabled'), 'text-success'),
        '0' => $line('fas fa-times-circle', __('Disabled'), 'text-danger'),
    ]),
    $panelList('required', __('Required'), 'fas fa-asterisk', $groupInstance, [
        '1' => __('Required'),
        '0' => __('Not required'),
    ], [
        '1' => $line('fas fa-asterisk', __('Required on events')),
        '0' => $none(__('Not required')),
    ]),
    $panelList('highlighted', __('Highlighted'), 'fas fa-highlighter', $groupInstance, [
        '1' => __('Highlighted'),
        '0' => __('Not highlighted'),
    ], [
        '1' => $line('fas fa-highlighter', __('Highlighted on events')),
        '0' => $none(__('Not highlighted')),
    ]),
    $panelList('tags', __('Active tags'), 'fas fa-tags', $groupTags, [
        'all' => __('Every tag exists'),
        'some' => __('Some tags exist'),
        'none' => __('No tag exists'),
    ], [
        'all' => $line('fas fa-circle-check', __('Every tag exists'), 'text-success'),
        'some' => $line('fas fa-circle-half-stroke', __('Some tags exist'), 'text-primary'),
        'none' => $none(__('No tag exists yet')),
    ]),
    $panelList('exclusive', __('Mutually exclusive'), 'fas fa-code-fork', $groupTags, [
        'taxonomy' => __('The whole taxonomy'),
        'predicates' => __('Within some predicates'),
        'none' => __('No'),
    ], [
        'taxonomy' => $line('fas fa-lock', __('One tag of the whole taxonomy')),
        'predicates' => $line('fas fa-code-fork', __('One tag per exclusive predicate')),
        'none' => $none(__('Tags combine freely')),
    ]),
]));

// The card view draws its own card (Taxonomies/index_card).
$fields = [
    [
        'element' => 'checkbox',
        'data_path' => 'Taxonomy.id',
        'enable_path' => 'Taxonomy.enabled',
        'require_path' => 'Taxonomy.required',
        'highlight_path' => 'Taxonomy.highlighted',
        'card_section' => 'selector',
    ],
    [
        'name' => __('ID'),
        'sort' => 'Taxonomy.id',
        'data_path' => 'Taxonomy.id',
        'element' => 'id',
        'url' => $baseurl . '/taxonomies/view/%id%',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Namespace'),
        'sort' => 'Taxonomy.namespace',
        'data_path' => 'Taxonomy.namespace, Taxonomy.description',
        'element' => 'taxonomy_name',
        'link_to_view' => true,
        'display_in' => ['table'],
    ],
    [
        'name' => __('Provided by'),
        'element' => 'taxonomy_source',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Version'),
        'data_path' => 'Taxonomy.version',
        'element' => 'version',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Enabled'),
        'sort' => 'Taxonomy.enabled',
        'data_path' => 'Taxonomy.enabled',
        'element' => 'enabled',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Required'),
        'sort' => 'Taxonomy.required',
        'data_path' => 'Taxonomy.required',
        'element' => 'required',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Highlighted'),
        'sort' => 'Taxonomy.highlighted',
        'data_path' => 'Taxonomy.highlighted',
        'element' => 'highlighted',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Active Tags'),
        'element' => 'taxonomy_active_tags',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Actions'),
        'element' => 'row_actions',
        'data_path' => 'Taxonomy.id',
        'enable_path' => 'Taxonomy.enabled',
        'require_path' => 'Taxonomy.required',
        'highlight_path' => 'Taxonomy.highlighted',
        'card_section' => 'extra',
        'actions' => [
            [
                'type' => 'navigate',
                'label' => __('View'),
                'icon' => 'eye',
                'url' => $baseurl . '/taxonomies/view/%id%'
            ],
            [
                'type' => 'divider',
                'url' => '#',
                'requirement' => $isSiteAdmin
            ],
            [
                'type' => 'toggle',
                'label_on' => __('Disable'),
                'label_off' => __('Enable'),
                'icon_on' => 'stop',
                'icon_off' => 'play',
                'url' => '/taxonomies/%action%/%id%',
                'state_path' => 'Taxonomy.enabled',
                'action_on' => 'toggleEnable',
                'action_off' => 'toggleEnable',
                'requirement' => $isSiteAdmin
            ],
            [
                'type' => 'toggle',
                'label_on' => __('Optional'),
                'label_off' => __('Require'),
                'icon_on' => 'question',
                'icon_off' => 'asterisk',
                'url' => '/taxonomies/%action%/%id%',
                'state_path' => 'Taxonomy.required',
                'action_on' => 'toggleRequired',
                'action_off' => 'toggleRequired',
                'requirement' => $isSiteAdmin
            ],
            [
                'type' => 'toggle',
                'label_on' => __('Remove Highlight'),
                'label_off' => __('Highlight'),
                'icon_on' => 'down-long',
                'icon_off' => 'highlighter',
                'url' => '/taxonomies/%action%/%id%',
                'state_path' => 'Taxonomy.highlighted',
                'action_on' => 'toggleHighlighted',
                'action_off' => 'toggleHighlighted',
                'requirement' => $isSiteAdmin
            ]
        ]
    ],
];

echo $this->element('genericElements/assetLoader', [
    'css' => ['events-index-cards', 'taxonomies-index'],
    'js' => ['events-index-cards'],
]);
// The events index's cards and grid (events-index-cards.css) hang off .dk-index
echo '<div class="dk-index txk-index">';
echo $this->element('genericElementsBS5/IndexTable/scaffold', [
    'scaffold_data' => [
        'data' => [
            'data' => $data,
            'cards_per_row' => 1,
            'card_element' => 'Taxonomies/index_card',
            'filter_bar' => [
                'pull' => 'right',
                'children' => [
                    [
                        'type' => 'search',
                        'button' => 'Search',
                        'placeholder' => 'Search by taxonomies name',
                        'name'        => 'value',
                        'mode'        => 'legacy',
                    ],
                    [
                        'type' => 'more_filters',
                        'label' => __('More filters'),
                        'children' => $panelLists,
                    ],
                ],
                'delete' => '/deleteSelection',
                'enable' => 1,
                'require' => 1,
                'highlight' => 1,
            ],
            'fields' => $fields,
            'primary_id_path' => 'Taxonomy.id',
            'row_dblclick_url' => $baseurl . '/taxonomies/view/%id%',
        ]
    ],
    'item_url' => '/taxonomies'
]);
echo '</div>';
