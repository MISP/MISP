<?php
/*
 * An object template's Elements tab (ObjectTemplateElementsController::viewElements()):
 * its attributes as an index, table or cards (ObjectTemplateElements/index_card),
 * in the order the object form offers them, with the Filters panel of
 * ObjectTemplateElementFilters. Elements have no page of their own.
 */
App::uses('ObjectTemplateElementFilters', 'Tools');

$te = $this->TemplateElement;
$panelCounts = $panelCounts ?? [];
$panelFilters = $panelFilters ?? [];
$panelList = function ($name, $label, $icon, array $labels, array $html, $always = false) use ($panelCounts, $panelFilters) {
    return ObjectTemplateElementFilters::panelList(
        $panelCounts[$name] ?? [],
        $panelFilters[$name] ?? null,
        compact('name', 'label', 'icon', 'labels', 'html', 'always')
    );
};
$line = function ($icon, $text) {
    return '<i class="fa-fw ' . h($icon) . '" aria-hidden="true"></i><span>' . h($text) . '</span>';
};
$types = array_keys($panelCounts['type'] ?? []);
$panelLists = array_values(array_filter([
    $panelList('requirement', __('Requirement'), 'fas fa-list-check', [
        'required' => __('Required'),
        'oneof' => __('At least one of'),
        'optional' => __('Optional'),
    ], [
        'required' => $te->need(['requirement' => 'required']),
        'oneof' => $te->need(['requirement' => 'oneof']),
        'optional' => $te->need(['requirement' => 'optional']),
    ], true),
    $panelList('type', __('Type'), 'misp-icon misp-icon-attribute misp-simple',
        array_combine($types, $types),
        array_combine($types, array_map(function ($type) {
            return '<code class="ote-type">' . h($type) . '</code>';
        }, $types))
    ),
    $panelList('flag', __('Flags'), 'fas fa-flag', [
        'multiple' => __('Repeatable'),
        'nocorrelation' => __('Never correlated'),
        'values' => __('Fixed values'),
        'suggested' => __('Suggested values'),
    ], [
        'multiple' => $line('fas fa-clone', __('Repeatable')),
        'nocorrelation' => $line('fas fa-link-slash', __('Never correlated')),
        'values' => $line('fas fa-lock', __('Fixed values')),
        'suggested' => $line('fas fa-lightbulb', __('Suggested values')),
    ]),
]));

// The card view draws its own card (ObjectTemplateElements/index_card).
$fields = [
    [
        'header_html' => '<i class="fas fa-list-check" aria-hidden="true"></i><span class="visually-hidden">' . h(__('Requirement')) . '</span>',
        'header_title' => __('Requirement: what an object needs of it'),
        'sort' => 'need',
        'element' => 'custom',
        'function' => function (array $row) use ($te) {
            return $te->needIcon($row);
        },
        'class' => 'dk-c-flag',
        'header_class' => 'dk-c-flag',
        'display_in' => ['table'],
    ],
    [
        'name' => '#',
        'header_title' => __('Its place in the object form'),
        'sort' => 'position',
        'data_path' => 'position',
        'class' => 'dk-c-flag ote-c-pos',
        'header_class' => 'dk-c-flag',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Attribute'),
        'sort' => 'object_relation',
        'element' => 'custom',
        'function' => function (array $row) use ($te) {
            return $te->name($row);
        },
        'class' => 'ote-c-name',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Category'),
        'header_title' => __('The categories the template allows, or the type\'s default'),
        'element' => 'custom',
        'function' => function (array $row) use ($te) {
            return $te->categories($row);
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('Type'),
        'sort' => 'type',
        'element' => 'custom',
        'function' => function (array $row) use ($te) {
            return $te->type($row);
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('Values'),
        'header_title' => __('The values the template allows or suggests'),
        'element' => 'custom',
        'function' => function (array $row) use ($te) {
            return $te->values($row);
        },
        'class' => 'ote-c-values',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Repeatable'),
        'header_title' => __('Can appear more than once on one object'),
        'sort' => 'multiple',
        'element' => 'custom',
        'function' => function (array $row) use ($te) {
            return $te->repeatable($row);
        },
        'class' => 'dk-c-flag',
        'header_class' => 'dk-c-flag',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Correlation'),
        'header_title' => __('Whether it is correlated with other attributes'),
        'sort' => 'disable_correlation',
        'element' => 'custom',
        'function' => function (array $row) use ($te) {
            return $te->correlation($row);
        },
        'class' => 'dk-c-flag',
        'header_class' => 'dk-c-flag',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Priority'),
        'header_title' => __('UI priority: the object form offers the highest first'),
        'sort' => 'ui-priority',
        'element' => 'custom',
        'function' => function (array $row) use ($te) {
            return $te->priority($row);
        },
        'class' => 'dk-c-flag',
        'header_class' => 'dk-c-flag',
        'display_in' => ['table'],
    ],
];

echo $this->element('genericElements/assetLoader', [
    'css' => ['index-cards', 'object-template-view'],
]);
// The events index's cards and grid (index-cards.css) hang off .dk-index
echo '<div class="dk-index ote-index">';
echo $this->element('genericElementsBS5/IndexTable/scaffold', [
    'scaffold_data' => [
        'data' => [
            'data' => $list,
            'card_element' => 'ObjectTemplateElements/index_card',
            'cards_per_row' => 3,
            'empty_message' => __('No attribute matches these filters.'),
            'filter_bar' => [
                'action' => 'viewElements',
                'pull' => 'right',
                'base_url' => $baseurl . '/objectTemplateElements/viewElements/' . (int)$templateId . '/all',
                'children' => [
                    [
                        'type' => 'search',
                        'button' => __('Search'),
                        'placeholder' => __('Search by name, type or description'),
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
    'item_url' => '/objectTemplateElements',
]);
echo '</div>';
