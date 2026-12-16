<?php
/*
 * A warninglist's Entries tab (WarninglistsController::entries()): its
 * entries as an index, table or cards (Warninglists/entry_card), in the
 * order the list was written. Each shows its kind of value and what its
 * shape tells (a range's size, a domain's top-level domain); the comment
 * column only shows when an entry on the page has one. Entries have no page
 * of their own.
 */
App::uses('WarninglistValueKind', 'Tools');

$wp = $this->WarninglistProfile;
$listType = (string)($listType ?? '');
$rows = [];
$details = $comments = 0;
foreach ($entries as $entry) {
    $value = (string)$entry['WarninglistEntry']['value'];
    $kind = WarninglistValueKind::of($value, $listType);
    $detail = $wp->entryDetail($value, $kind, true);
    $comment = trim((string)$entry['WarninglistEntry']['comment']);
    $details += $detail !== '';
    $comments += $comment !== '';
    $rows[] = [
        'id' => (int)$entry['WarninglistEntry']['id'],
        'value' => $value,
        'comment' => $comment,
        'kind' => $kind,
        'detail' => $detail,
    ];
}
$detailHeader = __('Detail');
if ($listType === 'cidr') {
    $detailHeader = __('Range');
} else if ($listType === 'hostname') {
    $detailHeader = __('Top-level domain');
}

$fields = [
    [
        'header_html' => '<i class="fas fa-shapes" aria-hidden="true"></i><span class="visually-hidden">' . h(__('Kind')) . '</span>',
        'header_title' => __('The kind of value'),
        'element' => 'custom',
        'function' => function (array $row) use ($wp) {
            return $wp->kindTile($row['kind']);
        },
        'class' => 'dk-c-flag',
        'header_class' => 'dk-c-flag',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Value'),
        'element' => 'custom',
        'function' => function (array $row) use ($wp) {
            return $wp->entryValue($row['value']);
        },
        'class' => 'wle-c-value',
        'display_in' => ['table'],
    ],
    [
        'name' => $detailHeader,
        'header_title' => __('A range\'s size, a domain\'s top-level domain'),
        'element' => 'custom',
        'function' => function (array $row) {
            return $row['detail'];
        },
        'requirement' => $details > 0,
        'class' => 'wle-c-detail',
        'header_class' => 'wle-c-detail',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Comment'),
        'element' => 'custom',
        'function' => function (array $row) {
            return $row['comment'] === '' ? '' : '<span class="wle-comment">' . h($row['comment']) . '</span>';
        },
        'requirement' => $comments > 0,
        'class' => 'wle-c-comment',
        'display_in' => ['table'],
    ],
];

echo $this->element('genericElements/assetLoader', [
    'css' => ['index-cards', 'warninglist-view'],
]);
// The events index's cards and grid (index-cards.css) hang off .dk-index
echo '<div class="dk-index wle-index">';
echo $this->element('genericElementsBS5/IndexTable/scaffold', [
    'scaffold_data' => [
        'data' => [
            'data' => $rows,
            'card_element' => 'Warninglists/entry_card',
            'card_params' => ['comments' => $comments > 0],
            'cards_per_row' => 5,
            'empty_message' => __('No entry matches this search.'),
            'filter_bar' => [
                'pull' => 'right',
                'base_url' => $baseurl . '/warninglists/entries/' . (int)$id,
                'children' => [
                    [
                        'type' => 'search',
                        'button' => __('Search'),
                        'placeholder' => __('Search values and comments'),
                        'name' => 'filter',
                        'mode' => 'legacy',
                    ],
                ],
            ],
            'fields' => $fields,
        ],
    ],
    'item_url' => '/warninglists/entries/' . (int)$id,
]);
echo '</div>';
