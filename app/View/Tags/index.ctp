<?php
/*
 * The tags index (Overmind): a table, or cards (Tags/index_card), with the
 * Filters panel of TagIndexFilters. A tag has no page of its own: its counts
 * open the events and attributes carrying it.
 */
App::uses('TagIndexFilters', 'Tools');

$headerActions = [];
if ($this->Acl->canAccess('tags', 'add')) {
    $headerActions[] = [
        'type' => 'modal',
        'label' => __('Add Tag'),
        'url' => $baseurl . '/tags/add',
        'icon' => 'plus'
    ];
}
$this->set('headerTitle', $headerTitle);
$this->set('headerDescription', $headerDescription);
$this->set('headerActions', $headerActions);

// The counts the table and the cards read, as a cluster's or a taxonomy entry's
foreach ($data as $k => $row) {
    $data[$k]['usage'] = [
        'event_count' => $row['Tag']['count'] ?? null,
        'attribute_count' => $row['Tag']['attribute_count'] ?? null,
        'tag_id' => (int)$row['Tag']['id'],
    ];
}

/*
 * The Filters panel's lists: each value with the tags it keeps beside the
 * other filters.
 */
$panelCounts = $panelCounts ?? [];
$panelFilters = $panelFilters ?? [];
$line = function ($icon, $text, $class = '') {
    return '<i class="fa-fw ' . h($icon) . ($class ? ' ' . h($class) : '') . '" aria-hidden="true"></i><span>' . h($text) . '</span>';
};
$none = function ($text) {
    return '<span class="text-body-secondary fst-italic">' . h($text) . '</span>';
};
$panelList = function ($name, $label, $icon, $group, array $labels, array $html) use ($panelCounts, $panelFilters) {
    if (!array_key_exists($name, $panelCounts)) {
        return null;
    }
    $always = true;
    return TagIndexFilters::panelList(
        $panelCounts[$name],
        $panelFilters[$name] ?? null,
        compact('name', 'label', 'icon', 'group', 'labels', 'html', 'always')
    );
};
$panelLists = array_values(array_filter([
    $panelList('kind', __('Kind'), 'fas fa-tag', __('Tag'), [
        'taxonomy' => __('Taxonomy'),
        'galaxy' => __('Galaxy cluster'),
        'namespace' => __('Other namespace'),
        'free' => __('Free text'),
    ], [
        'taxonomy' => $line('misp-icon misp-icon-taxonomy misp-simple', __('Taxonomy'), 'text-tag'),
        'galaxy' => $line('misp-icon misp-icon-galaxy misp-simple', __('Galaxy cluster'), 'text-galaxy'),
        'namespace' => $line('fas fa-tags', __('Other namespace'), 'text-body-secondary'),
        'free' => $line('fas fa-font', __('Free text'), 'text-body-secondary'),
    ]),
    $panelList('favouritesOnly', __('Favourite'), 'fas fa-star', __('Tag'), [
        '1' => __('My favourites'),
        '0' => __('Not my favourites'),
    ], [
        '1' => $line('fas fa-star', __('My favourites'), 'text-warning'),
        '0' => $none(__('Not my favourites')),
    ]),
    $panelList('visibility', __('Pickers'), 'fas fa-eye', __('On this instance'), [
        'visible' => __('Offered'),
        'hidden' => __('Hidden'),
    ], [
        'visible' => $line('fas fa-eye', __('Offered')),
        'hidden' => $line('fas fa-eye-slash', __('Hidden'), 'text-warning'),
    ]),
    $panelList('scope', __('Scope'), 'fas fa-globe', __('On this instance'), [
        'global' => __('Global'),
        'local' => __('Local only'),
    ], [
        'global' => $line('fas fa-globe', __('Global')),
        'local' => $line('fas fa-user-lock', __('Local only'), 'text-primary'),
    ]),
    $panelList('export', __('Export'), 'fas fa-share-nodes', __('On this instance'), [
        'yes' => __('Exportable'),
        'no' => __('Not exportable'),
    ], [
        'yes' => $line('fas fa-share-nodes', __('Exportable')),
        'no' => $none(__('Not exportable')),
    ]),
    $panelList('restriction', __('Taggable by'), 'fas fa-user-shield', __('On this instance'), [
        'none' => __('Anyone'),
        'org' => __('One organisation'),
        'user' => __('One user'),
    ], [
        'none' => $line('fas fa-users', __('Anyone')),
        'org' => $line('misp-icon misp-icon-organisation misp-simple', __('One organisation')),
        'user' => $line('fas fa-user', __('One user')),
    ]),
    $panelList('usage', __('Used on'), 'fas fa-diagram-project', __('Usage'), [
        'events' => __('Events'),
        'attributes' => __('Attributes'),
        'unused' => __('Not used'),
    ], [
        'events' => $line('misp-icon misp-icon-event misp-simple', __('Events'), 'text-event'),
        'attributes' => $line('misp-icon misp-icon-attribute misp-simple', __('Attributes'), 'text-attribute'),
        'unused' => $none(__('Not used')),
    ]),
]));

// A double-click on a tag's chip renames it (js/tag-rename.js)
$renameUrl = $this->Acl->canAccess('tags', 'rename') ? $baseurl . '/tags/rename/%id%' : null;

// The card view draws its own card (Tags/index_card).
$fields = [
    [
        'element' => 'checkbox',
        'data_path' => 'Tag.id',
        'card_section' => 'selector',
    ],
    [
        'name' => __('ID'),
        'sort' => 'Tag.id',
        'data_path' => 'Tag.id',
        'element' => 'id',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Name'),
        'sort' => 'Tag.name',
        'data_path' => 'Tag',
        'element' => 'tag_name',
        'rename' => $renameUrl,
        'display_in' => ['table'],
    ],
    [
        'name' => __('Local only'),
        'sort' => 'Tag.local_only',
        'data_path' => 'Tag.local_only',
        'element' => 'local',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Hidden'),
        'sort' => 'Tag.hide_tag',
        'data_path' => 'Tag.hide_tag',
        'element' => 'hide',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Exportable'),
        'sort' => 'Tag.exportable',
        'data_path' => 'Tag.exportable',
        'element' => 'exportable',
        'display_in' => ['table'],
    ],
    [
        'element' => 'usage_count',
        'count' => 'events',
        'data_path' => 'usage',
        'header_html' => '<span class="te-hicon"><i class="misp-icon misp-icon-event misp-simple text-event"></i></span>',
        'header_title' => __('Events carrying the tag'),
        'class' => 'te-num',
        'header_class' => 'te-num',
        'display_in' => ['table'],
    ],
    [
        'element' => 'usage_count',
        'count' => 'attributes',
        'data_path' => 'usage',
        'header_html' => '<span class="te-hicon"><i class="misp-icon misp-icon-attribute misp-simple text-attribute"></i></span>',
        'header_title' => __('Attributes carrying the tag'),
        'class' => 'te-num',
        'header_class' => 'te-num',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Restrictions'),
        'data_path' => '',
        'element' => 'tag_restriction',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Actions'),
        'element' => 'row_actions',
        'data_path' => 'Tag.id',
        'card_section' => 'extra',
        'class' => 'tgk-c-actions',
        'header_class' => 'tgk-c-actions',
        'actions' => [
            [
                'type' => 'navigate',
                'label' => __('View graph'),
                'icon' => 'eye',
                'url' => $baseurl . '/tags/viewGraph/%id%'
            ],
            [
                'type' => 'modal',
                'label' => __('Edit'),
                'icon' => 'pen-to-square',
                'url' => $baseurl . '/tags/edit/%id%',
                'requirement' => 'check_edit_rights'
            ],
            [
                'type' => 'modal',
                'label' => __('Delete'),
                'icon' => 'trash',
                'url' => $baseurl . '/tags/deleteSelection/%id%',
                'class' => 'text-danger',
                'requirement' => 'check_edit_rights'
            ]
        ]
    ]
];

echo $this->element('genericElements/assetLoader', [
    'css' => ['events-index-table', 'index-cards', 'taxonomy-tags', 'tags-index'],
    'js' => ['events-index-cards', 'tag-rename'],
]);
// The events index's cards and grid (index-cards.css) hang off .dk-index
echo '<div class="dk-index tgk-index">';
echo $this->element('genericElementsBS5/IndexTable/scaffold', [
    'scaffold_data' => [
        'data' => [
            'data' => $data,
            'cards_per_row' => 4,
            'card_element' => 'Tags/index_card',
            'card_params' => ['tagFacts' => $tagFacts ?? [], 'renameUrl' => $renameUrl],
            'empty_message' => __('No tag matches these filters.'),
            'filter_bar' => [
                'pull' => 'right',
                'children' => [
                    [
                        'type' => 'search',
                        'button' => __('Search'),
                        'placeholder' => __('Search by tag name'),
                        'name' => 'searchall',
                        'mode' => 'legacy',
                    ],
                    [
                        'type' => 'more_filters',
                        'label' => __('More filters'),
                        'children' => $panelLists,
                    ],
                ],
                'delete' => '/deleteSelection'
            ],
            'fields' => $fields,
            'primary_id_path' => 'Tag.id',
        ]
    ],
    'item_url' => '/tags'
]);
echo '</div>';
