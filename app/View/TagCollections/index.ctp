<?php
// Title of the index displayed in the header section, leaving it empty will fallback to controller name
$headerTitle = __('');

// Description displayed under the title in the header section, leave empty if not needed
$headerDescription = __('');

// Actions displayed as buttons in the header section, leave empty if not needed
$headerActions = [];
$headerActions[] = [
    'type' => 'navigate',
    'label' => __('Export all Tag Collections'),
    'icon' => 'file-export',
    'url' => $baseurl . '/tag_collections/index.json',
    'download' => 'tag_collections_all.json',
];
if ($this->Acl->canAccess('tagCollections', 'import')) {
    $headerActions[] = [
        'type' => 'modal',
        'label' => __('Import Tag Collections'),
        'icon' => 'file-import',
        'url' => $baseurl . '/tag_collections/import',
    ];
}
if ($this->Acl->canAccess('tagCollections', 'add')) {
    $headerActions[] = [
        'type' => 'modal',
        'label' => __('Add Tag Collections'),
        'url' => $baseurl . '/tagCollections/addWithTags',
        'icon' => 'plus',
        'primary' => true,
    ];
}

$this->set('headerTitle', __('Tag Collections'));
$this->set('headerDescription', $headerDescription);
$this->set('headerActions', $headerActions);
$this->set('headerBreadcrumb', array(
    array('label' => __('Tag Collections'),
     'url' => array('action' => 'index')),
    __('Index'),
));

/*
 * The table is the events index's (events-index-table.css and .js): what a
 * collection holds reads in its lanes — attribution, behaviour,
 * classification — and its markings, as on an event. The cards are
 * Elements/TagCollections/index_card. The Filters panel is
 * TagCollectionIndexFilters, worked out in TagCollectionsController.
 */
App::uses('TagCollectionIndexFilters', 'Tools');
App::uses('IndexFilterState', 'Tools');
$ei = $this->EventIndex;
$filterState = new IndexFilterState($baseurl . '/tag_collections/index', $this->request->params['named'] ?? []);

$panelCounts = $panelCounts ?? [];
$panelFilters = $panelFilters ?? [];
$line = function ($iconHtml, $text) {
    return $iconHtml . '<span>' . h($text) . '</span>';
};
$icon = function ($class) {
    return '<i class="fa-fw ' . h($class) . '" aria-hidden="true"></i>';
};
$panelList = function ($name, $label, $iconClass, $group, array $labels, array $html, $always = false) use ($panelCounts, $panelFilters) {
    return TagCollectionIndexFilters::panelList(
        $panelCounts[$name] ?? [],
        $panelFilters[$name] ?? null,
        ['name' => $name, 'label' => $label, 'icon' => $iconClass, 'group' => $group, 'labels' => $labels, 'html' => $html, 'always' => $always]
    );
};

$holdsLabels = [
    'attribution' => $ei->laneLabel('attribution'),
    'behaviour' => $ei->laneLabel('behaviour'),
    'classification' => $ei->laneLabel('classification'),
    'markings' => __('Markings'),
    'empty' => __('Nothing'),
];
$holdsHtml = [
    'attribution' => $line($ei->laneIcon('attribution'), $holdsLabels['attribution']),
    'behaviour' => $line($ei->laneIcon('behaviour'), $holdsLabels['behaviour']),
    'classification' => $line($ei->laneIcon('classification'), $holdsLabels['classification']),
    'markings' => $line($icon('fas fa-traffic-light'), $holdsLabels['markings']),
    'empty' => '<span class="text-body-secondary fst-italic">' . h($holdsLabels['empty']) . '</span>',
];
$taxonomyLabels = [];
foreach (array_keys($panelCounts['taxonomy'] ?? []) as $namespace) {
    $taxonomyLabels[(string)$namespace] = (string)$namespace;
}
$galaxyLabels = $galaxyHtml = [];
foreach (array_keys($panelCounts['galaxy'] ?? []) as $type) {
    $galaxyLabels[(string)$type] = $panelGalaxies[$type] ?? (string)$type;
    $galaxyHtml[(string)$type] = $line($icon('misp-icon misp-icon-galaxy misp-simple text-galaxy'), $galaxyLabels[(string)$type]);
}
$orgLabels = $orgHtml = [];
foreach (array_keys($panelCounts['org'] ?? []) as $orgId) {
    $org = ($panelOrgs ?? [])[(int)$orgId] ?? ['name' => __('Organisation #%s', $orgId)];
    $orgLabels[(string)$orgId] = $org['name'];
    $orgHtml[(string)$orgId] = '<span class="tck-pf-org">' . $ei->orgTile($org, 16) . '<span>' . h($org['name']) . '</span></span>';
}

$panelLists = array_values(array_filter([
    $panelList('holds', __('Holds'), 'fas fa-layer-group', __('Contents'), $holdsLabels, $holdsHtml, true),
    $panelList('taxonomy', __('Taxonomy'), 'misp-icon misp-icon-taxonomy misp-simple', __('Contents'), $taxonomyLabels, []),
    $panelList('galaxy', __('Galaxy'), 'misp-icon misp-icon-galaxy misp-simple', __('Contents'), $galaxyLabels, $galaxyHtml),
    $panelList('shared', __('Shared with'), 'fas fa-share-nodes', __('Sharing'), [
        'all' => __('Every organisation'),
        'org' => __('Its organisation only'),
    ], [
        'all' => $line($icon('fas fa-globe'), __('Every organisation')),
        'org' => $line($icon('fas fa-building'), __('Its organisation only')),
    ], true),
    $panelList('org', __('Creator org'), 'misp-icon misp-icon-organisation misp-simple', __('Sharing'), $orgLabels, $orgHtml),
    $panelList('mine', __('Created by'), 'fas fa-user', __('Sharing'), [
        '1' => __('Me'),
        '0' => __('Someone else'),
    ], [
        '1' => $line($icon('fas fa-user'), __('Me')),
        '0' => '<span class="text-body-secondary fst-italic">' . h(__('Someone else')) . '</span>',
    ]),
]));

// The events index's columns (Elements/Events/index.ctp): te-c-<key> sizes them
$col = function ($key, array $field, $class = '') {
    $class = trim('te-c-' . $key . ' ' . $class);
    return $field + [
        'class' => $class,
        'header_class' => $class,
        'display_in' => ['table'],
    ];
};
$lane = function ($key, $lane, $title = null) use ($col, $ei) {
    return $col($key, [
        'element' => 'event_lane',
        'lane' => $lane,
        'header_html' => '<span class="te-lanecap"' . ($title ? ' title="' . h($title) . '"' : '') . '>'
            . $ei->laneIcon($lane) . '<span>' . h($ei->laneLabel($lane)) . '</span></span>',
    ], 'te-lane');
};

$fields = [
    [
        'element' => 'checkbox',
        'data_path' => 'TagCollection.id',
        'card_section' => 'selector',
        'class' => 'te-c-sel',
        'header_class' => 'te-c-sel',
    ],
    $col('id', [
        'name' => __('ID'),
        'sort' => 'TagCollection.id',
        'data_path' => 'TagCollection.id',
        'element' => 'id',
    ]),
    $col('title', [
        'name' => __('Name'),
        'sort' => 'TagCollection.name',
        'element' => 'tag_collection_name',
    ]),
    $col('orgc', [
        'header_html' => '<span class="te-long">' . h(__('Creator org')) . '</span><span class="te-short">' . h(__('Creator')) . '</span>',
        'sort' => 'Organisation.name',
        'data_path' => 'Organisation',
        'element' => 'organisation',
    ]),
    $col('mk', [
        'name' => __('Markings'),
        'header_title' => __('Markings your analyst profile pins'),
        'element' => 'event_markings',
        'marking_filter' => $filterState,
    ]),
    $lane('attrib', 'attribution'),
    $lane('behav', 'behaviour', __('ATT&CK techniques, then mitigations')),
    $lane('classif', 'classification', __('Other clusters, then tags')),
    $col('dist', [
        'element' => 'tag_collection_shared',
        'sort' => 'TagCollection.all_orgs',
        'header_html' => '<span class="te-hicon"><i class="fas fa-share-nodes"></i></span>',
        'header_title' => __('Shared with'),
    ]),
    [
        'element' => 'row_actions',
        'data_path' => 'TagCollection.id',
        'card_section' => 'extra',
        'display_in' => ['table', 'card'],
        'class' => 'te-c-act',
        'header_class' => 'te-c-act',
        'actions' => [
            [
                'type' => 'navigate',
                'label' => __('Download configuration'),
                'icon' => 'cloud-arrow-down',
                'url' => $baseurl . '/tagCollections/view/%id%.json',
                'download' => true
            ],
            [
                'type' => 'modal',
                'label' => __('Edit'),
                'icon' => 'pen-to-square',
                'url' => $baseurl . '/tagCollections/editWithTags/%id%',
                'requirement' => $me['Role']['perm_tag_editor']
            ],
            [
                'type' => 'modal',
                'label' => __('Delete'),
                'icon' => 'trash',
                'url' => $baseurl . '/tagCollections/deleteSelection/%id%',
                'class' => 'text-danger',
                'requirement' => $me['Role']['perm_tag_editor']
            ]
        ]
    ]
];

echo $this->element('genericElements/assetLoader', [
    'css' => ['events-index-cards', 'events-index-table', 'tag-collections-index'],
    'js' => ['events-index-cards', 'events-index-table'],
]);
printf(
    '<style class="te-colstyle"></style><div class="dk-index te-index tck-index" data-te="%s">',
    h(json_encode([
        'hidden' => [],
        'saved' => null,
        'defaults' => [],
        'graded' => false,
        'widthsKey' => 'misp.tagCollectionIndex.columnWidths',
    ]))
);
echo $this->element('genericElementsBS5/IndexTable/scaffold', [
    'scaffold_data' => [
        'data' => [
            'data' => $list,
            'cards_per_row' => 1,
            'card_element' => 'TagCollections/index_card',
            'card_params' => ['markingFilter' => $filterState],
            'empty_message' => __('No tag collection matches these filters.'),
            'filter_bar' => [
                'pull' => 'right',
                'children' => [
                    [
                        'type' => 'search',
                        'button' => __('Search'),
                        'placeholder' => __('Search by tag collection name'),
                        'name' => 'quickFilter',
                        'mode' => 'quickFilter',
                    ],
                    [
                        'type' => 'more_filters',
                        'label' => __('More filters'),
                        'children' => $panelLists,
                    ],
                ],
                'chips' => [
                    'labels' => ['marking' => __('Marking')],
                    'values' => ['marking' => [$ei, 'markingChip']],
                ],
                'delete' => '/deleteSelection'
            ],
            'fields' => $fields,
            'primary_id_path' => 'TagCollection.id',
            'table_class' => 'te-table',
            'row_class_callable' => function ($row) {
                return 'te-row';
            },
            // The lanes' popover opens from the row
            'row_data_callable' => function ($row) {
                return ['dk-root' => '1'];
            },
        ]
    ],
    'item_url' => '/tagCollections'
]);
echo '</div>';
