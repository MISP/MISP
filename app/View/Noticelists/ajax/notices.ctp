<?php
/*
 * A noticelist's Notices tab (NoticelistsController::notices()): its rules as
 * an index, table or cards (Noticelists/notice_card), in their order, with
 * the Filters panel of NoticelistRuleFilters. Rules have no page of their own.
 */
App::uses('NoticelistRuleFilters', 'Tools');

$np = $this->NoticelistProfile;
$panelCounts = $panelCounts ?? [];
$panelFilters = $panelFilters ?? [];
$panelList = function ($name, $label, $icon, array $labels, array $html, $always = false) use ($panelCounts, $panelFilters) {
    return NoticelistRuleFilters::panelList(
        $panelCounts[$name] ?? [],
        $panelFilters[$name] ?? null,
        compact('name', 'label', 'icon', 'labels', 'html', 'always')
    );
};
$line = function ($icon, $text) {
    return '<i class="fa-fw ' . h($icon) . '" aria-hidden="true"></i><span>' . h($text) . '</span>';
};
$taxonomies = array_keys($panelCounts['taxonomy'] ?? []);
$panelLists = array_values(array_filter([
    $panelList('field', __('Fires on'), 'fas fa-crosshairs', [
        'category' => __('Category'),
        'type' => __('Type'),
    ], [
        'category' => $line('fas fa-layer-group', __('Category')),
        'type' => $line('fas fa-shapes', __('Type')),
    ]),
    $panelList('taxonomy', __('Suggested tags'), 'fas fa-tags', array_combine($taxonomies, $taxonomies), []),
    $panelList('flag', __('Flags'), 'fas fa-flag', [
        'unmatched' => __('A value never matches'),
        'untagged' => __('Suggests no tag'),
    ], [
        'unmatched' => $line('fas fa-triangle-exclamation', __('A value never matches')),
        'untagged' => $line('fas fa-tag', __('Suggests no tag')),
    ]),
]));

// The card view draws its own card (Noticelists/notice_card).
$fields = [
    [
        'name' => '#',
        'header_title' => __('Its place in the list'),
        'sort' => 'position',
        'data_path' => 'position',
        'class' => 'dk-c-flag nlr-c-pos',
        'header_class' => 'dk-c-flag',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Fires on'),
        'header_title' => __('The category or type picked on the attribute form'),
        'element' => 'custom',
        'function' => function (array $row) use ($np) {
            return '<div class="nlr-on">' . $np->ruleFields($row) . $np->ruleIssue($row) . '</div>' . $np->ruleValues($row);
        },
        'class' => 'nlr-c-on',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Notice'),
        'header_title' => __('What the form shows under the field'),
        'element' => 'custom',
        'function' => function (array $row) use ($np) {
            return $np->ruleMessage($row);
        },
        'class' => 'nlr-c-message',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Suggested tags'),
        'element' => 'custom',
        'function' => function (array $row) use ($np) {
            return $np->ruleTags($row, true);
        },
        'class' => 'nlr-c-tags',
        'display_in' => ['table'],
    ],
];

echo $this->element('genericElements/assetLoader', [
    'css' => ['index-cards', 'noticelist-view'],
]);
// The events index's cards and grid (index-cards.css) hang off .dk-index
echo '<div class="dk-index nlr-index">';
if (empty($enabled)) {
    echo sprintf(
        '<p class="nlr-off"><i class="fas fa-power-off" aria-hidden="true"></i>%s</p>',
        h(__('This noticelist is disabled: the attribute form shows none of these notices.'))
    );
}
echo $this->element('genericElementsBS5/IndexTable/scaffold', [
    'scaffold_data' => [
        'data' => [
            'data' => $rules,
            'card_element' => 'Noticelists/notice_card',
            'cards_per_row' => 2,
            'empty_message' => __('No notice matches these filters.'),
            'filter_bar' => [
                'action' => 'notices',
                'pull' => 'right',
                'base_url' => $baseurl . '/noticelists/notices/' . (int)$noticelistId,
                'children' => [
                    [
                        'type' => 'search',
                        'button' => __('Search'),
                        'placeholder' => __('Search values, notices and tags'),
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
        ],
    ],
    'item_url' => '/noticelists/notices/' . (int)$noticelistId,
]);
echo '</div>';
