<?php
/*
 * A taxonomy's Tags tab (TaxonomiesController::taxonomy_tags()): its tags as
 * an index, table or cards (Taxonomies/tag_card), with the Filters panel of
 * TaxonomyTagFilters. Each entry carries its parts (Taxonomy::describeEntries()),
 * the events and attributes carrying it and its latest event.
 */
App::uses('TaxonomyTagFilters', 'Tools');

$enabled = !empty($taxonomy['enabled']);
$tagger = !empty($isAclTagger);
$canViewTags = $this->Acl->canAccess('tags', 'view');
$tagsUrl = $baseurl . '/taxonomies/taxonomy_tags/' . (int)$id;

// What the table and the cards read off each entry
foreach ($entries as $k => $entry) {
    $entries[$k]['meaning'] = $entry['value'] !== null ? $entry['value_label'] : $entry['expanded'];
    // The id column names the tags that can be attached, not the hidden ones
    $entries[$k]['enabled_tag_id'] = $entry['state'] === 'created' ? (int)$entry['existing_tag']['Tag']['id'] : null;
    $entries[$k]['usage'] = [
        'event_count' => (int)($entry['events'] ?? 0),
        'attribute_count' => (int)($entry['attributes'] ?? 0),
        'tag_id' => (int)($entry['existing_tag']['Tag']['id'] ?? 0),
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
$panelList = function ($name, $label, $icon, $group, array $labels, array $html, $always = true) use ($panelCounts, $panelFilters) {
    return TaxonomyTagFilters::panelList(
        $panelCounts[$name] ?? [],
        $panelFilters[$name] ?? null,
        compact('name', 'label', 'icon', 'group', 'labels', 'html', 'always')
    );
};
$predicateLabels = $predicateHtml = [];
foreach ($predicates ?? [] as $value => $predicate) {
    $predicateLabels[$value] = $predicate['label'];
    $predicateHtml[$value] = '<span class="ttk-pf"><span>' . h($predicate['label']) . '</span>'
        . ($predicate['label'] !== $value ? '<code>' . h($value) . '</code>' : '') . '</span>';
}
$panelLists = array_values(array_filter([
    $panelList('state', __('State'), 'fas fa-tag', __('On this instance'), [
        'created' => __('Created'),
        'hidden' => __('Hidden'),
        'missing' => __('Not created'),
    ], [
        'created' => $line('fas fa-circle-check', __('Created'), 'text-success'),
        'hidden' => $line('fas fa-eye-slash', __('Hidden'), 'text-warning'),
        'missing' => $none(__('Not created yet')),
    ]),
    $panelList('usage', __('Used on'), 'fas fa-diagram-project', __('On this instance'), [
        'events' => __('Events'),
        'attributes' => __('Attributes'),
        'unused' => __('Not used'),
    ], [
        'events' => $line('misp-icon misp-icon-event misp-simple', __('Events'), 'text-event'),
        'attributes' => $line('misp-icon misp-icon-attribute misp-simple', __('Attributes'), 'text-attribute'),
        'unused' => $none(__('Not used')),
    ]),
    empty($twoLevel) ? null : $panelList('predicate', __('Predicate'), 'fas fa-list-ul', __('Vocabulary'), $predicateLabels, $predicateHtml, false),
]));

$actions = [
    [
        'type' => 'navigate',
        'label' => __('View tag'),
        'icon' => 'eye',
        'url' => $baseurl . '/tags/view/%id%',
        'requirement' => function ($row) use ($canViewTags) {
            return $canViewTags && !empty($row['existing_tag']);
        },
    ],
    [
        'type' => 'navigate',
        'label' => __('View graph'),
        'icon' => 'share-nodes',
        'url' => $baseurl . '/tags/viewGraph/%id%',
        'requirement' => function ($row) use ($canViewTags) {
            return $canViewTags && !empty($row['existing_tag']);
        },
    ],
    [
        'type' => 'divider',
        'requirement' => function ($row) use ($tagger, $canViewTags) {
            return $tagger && $canViewTags && !empty($row['existing_tag']);
        },
    ],
    [
        'type' => 'modal',
        'label' => __('Create tag'),
        'icon' => 'plus',
        'url' => $baseurl . '/taxonomies/addTag/taxonomy_id:' . (int)$id . '/name:%tag%',
        'url_params_data_paths' => ['tag' => 'tag'],
        'requirement' => function ($row) use ($tagger) {
            return $tagger && empty($row['existing_tag']);
        },
    ],
    [
        'type' => 'modal',
        'label' => __('Update'),
        'icon' => 'sync',
        'url' => $baseurl . '/taxonomies/addTag/taxonomy_id:' . (int)$id . '/update:1/name:%tag%',
        'url_params_data_paths' => ['tag' => 'tag'],
        'requirement' => function ($row) use ($tagger) {
            return $tagger && $row['state'] === 'created';
        },
    ],
    [
        'type' => 'modal',
        'label' => __('Show'),
        'icon' => 'circle-check',
        'url' => $baseurl . '/taxonomies/addTag/taxonomy_id:' . (int)$id . '/enable:1/name:%tag%',
        'url_params_data_paths' => ['tag' => 'tag'],
        'requirement' => function ($row) use ($tagger) {
            return $tagger && $row['state'] === 'hidden';
        },
    ],
    [
        'type' => 'modal',
        'label' => __('Hide'),
        'icon' => 'eye-slash',
        'url' => $baseurl . '/taxonomies/disableTag/taxonomy_id:' . (int)$id . '/name:%tag%',
        'url_params_data_paths' => ['tag' => 'tag'],
        'requirement' => function ($row) use ($tagger) {
            return $tagger && $row['state'] === 'created';
        },
    ],
];

// The card view draws its own card (Taxonomies/tag_card).
$fields = array_values(array_filter([
    [
        'name' => __('ID'),
        'data_path' => 'enabled_tag_id',
        'element' => 'id',
        'url' => $baseurl . '/tags/view/%id%',
        'header_title' => __('The id of the tags that can be attached'),
        'class' => 'ttk-c-id',
        'header_class' => 'ttk-c-id',
        'display_in' => ['table'],
    ],
    [
        'element' => 'taxonomy_tag_state',
        'header_html' => '<span class="te-hicon"><i class="fas fa-tag"></i></span>',
        'header_title' => __('On this instance'),
        'class' => 'ttk-c-state',
        'header_class' => 'ttk-c-state',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Tag'),
        'data_path' => 'existing_tag.Tag',
        'element' => 'tag_name',
        'uncreated' => true,
        'class' => 'ttk-c-tag',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Meaning'),
        'data_path' => 'meaning, description',
        'element' => 'name_description',
        'display_in' => ['table'],
    ],
    empty($scored) ? null : [
        'name' => __('Score'),
        'data_path' => 'numerical_value',
        'class' => 'te-num ttk-c-score',
        'header_class' => 'te-num',
        'header_title' => __('The numerical value its tag carries'),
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
        'name' => __('Actions'),
        'element' => 'row_actions',
        'data_path' => 'existing_tag.Tag.id',
        'class' => 'ttk-c-actions',
        'header_class' => 'ttk-c-actions',
        'card_section' => 'extra',
        'display_in' => ['table', 'card'],
        'disabled' => $enabled ? null : __('No action available: the taxonomy is disabled'),
        'actions' => $actions,
    ],
]));

echo $this->element('genericElements/assetLoader', [
    'css' => ['events-index-table', 'events-index-cards', 'taxonomy-tags'],
    'js' => ['events-index-cards'],
]);
// The events index's cards and grid (events-index-cards.css) hang off .dk-index
echo '<div class="dk-index ttk-index">';
echo $this->element('genericElementsBS5/IndexTable/scaffold', [
    'scaffold_data' => [
        'data' => [
            'data' => $entries,
            'cards_per_row' => 1,
            'card_element' => 'Taxonomies/tag_card',
            'empty_message' => __('No tag matches these filters.'),
            'filter_bar' => [
                'action' => 'taxonomy_tags',
                'pull' => 'right',
                'base_url' => $tagsUrl,
                'children' => [
                    [
                        'type' => 'search',
                        'button' => __('Search'),
                        'placeholder' => __('Search by tag name'),
                        'name' => 'filter',
                        'mode' => 'legacy',
                    ],
                    [
                        'type' => 'more_filters',
                        'label' => __('More filters'),
                        'children' => $panelLists,
                    ],
                ],
            ],
            'fields' => $fields,
        ]
    ],
    'item_url' => '/taxonomies'
]);
echo '</div>';
