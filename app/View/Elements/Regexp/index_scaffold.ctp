<?php
/*
 * The import regexp index, in its card and table views, for
 * Regexp/index (read only) and Regexp/admin_index ($admin: selection, edit
 * and delete).
 */
$admin = !empty($admin);
$canModify = $admin && !empty($me['Role']['perm_regexp_access']);
$rp = $this->RegexpProfile;
$duplicates = $regexpDuplicates ?? [];

$fields = [];
if ($admin) {
    $fields[] = [
        'element' => 'checkbox',
        'data_path' => 'Regexp.id',
        'card_section' => 'selector',
    ];
}
$fields = array_merge($fields, [
    [
        'name' => __('ID'),
        'sort' => 'Regexp.id',
        'data_path' => 'Regexp.id',
        'element' => 'id',
        'url' => '#',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Expression'),
        'sort' => 'Regexp.regexp',
        'element' => 'custom',
        'function' => function (array $row) use ($rp, $duplicates) {
            $r = $row['Regexp'];
            $issues = $rp->issues($r, $duplicates[(int)$r['id']] ?? null);
            return '<span class="rxk-cell">' . $rp->pattern($r) . $issues . '</span>';
        },
        'display_in' => ['table'],
    ],
    [
        // An entry with no replacement blocks: it says so in place of one
        'name' => __('Replacement'),
        'sort' => 'Regexp.replacement',
        'element' => 'custom',
        'function' => function (array $row) use ($rp) {
            $r = $row['Regexp'];
            return $rp->blocks($r) ? $rp->action($r) : $rp->replacement($r);
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('Applies to'),
        'sort' => 'Regexp.type',
        'element' => 'custom',
        'function' => function (array $row) use ($rp) {
            return $rp->scope($row['Regexp']);
        },
        'display_in' => ['table'],
    ],
]);
if ($admin) {
    $fields[] = [
        'name' => __('Actions'),
        'element' => 'row_actions',
        'data_path' => 'Regexp.id',
        'card_section' => 'extra',
        'actions' => [
            [
                'type' => 'modal',
                'label' => __('Edit'),
                'icon' => 'pen-to-square',
                'url' => $baseurl . '/admin/regexp/edit/%id%',
                'requirement' => $canModify
            ],
            [
                'type' => 'modal',
                'label' => __('Delete'),
                'icon' => 'trash',
                'url' => $baseurl . '/admin/regexp/deleteSelection/%id%',
                'class' => 'text-danger',
                'requirement' => $canModify
            ]
        ]
    ];
}

$filterBar = [
    'pull' => 'right',
    'children' => [
        [
            'type' => 'search',
            'button' => 'Search',
            'placeholder' => __('Search by expression, replacement or type'),
            'name' => 'value',
            'mode' => $admin ? 'quickFilter' : 'legacy',
        ],
    ],
];
if ($admin) {
    $filterBar['delete'] = '/deleteSelection';
}

echo $this->element('genericElements/assetLoader', [
    'css' => ['events-index-cards', 'regexp-index'],
    'js' => ['events-index-cards'],
]);
// The events index's cards and grid (events-index-cards.css) hang off .dk-index
echo '<div class="dk-index rxk-index">';
echo $this->element('genericElementsBS5/IndexTable/scaffold', [
    'scaffold_data' => [
        'data' => [
            'data' => $list,
            'cards_per_row' => 1,
            'card_element' => 'Regexp/index_card',
            'card_params' => ['regexpDuplicates' => $duplicates],
            'filter_bar' => $filterBar,
            'fields' => $fields,
        ]
    ],
    'item_url' => $admin ? '/admin/regexp' : '/regexp'
]);
echo '</div>';
