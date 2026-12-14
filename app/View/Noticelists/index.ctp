<?php
// Title of the index displayed in the header section, leaving it empty will fallback to controller name
$headerTitle = __('');

// Description displayed under the title in the header section, leave empty if not needed
$headerDescription = __('');

// Actions displayed as buttons in the header section, leave empty if not needed
$headerActions = [];
if ($this->Acl->canAccess('noticelists', 'update')) {
    $headerActions[] = [
        'type' => 'action',
        'label' => __('Update Noticelists'),
        'icon' => 'sync',
        'url' => $baseurl . '/noticelists/update'
    ];
}

$this->set('headerTitle', $headerTitle);
$this->set('headerDescription', $headerDescription);
$this->set('headerActions', $headerActions);


$np = $this->NoticelistProfile;
$facts = $noticelistFacts ?? [];
$factOf = function (array $row) use ($facts) {
    return $facts[(int)$row['Noticelist']['id']] ?? ['rules' => 0, 'fields' => [], 'tags' => []];
};
$viewUrl = function (array $row) use ($baseurl) {
    return $baseurl . '/noticelists/view/' . (int)$row['Noticelist']['id'];
};
// A lane's +N opens the row's popover, which every lane cell carries
$laneCell = function (array $row, $lanes) use ($np, $factOf) {
    if ($lanes === '') {
        return '<span class="text-muted">&mdash;</span>';
    }
    $n = $row['Noticelist'];
    return sprintf(
        '<div class="nlk-ctx" data-dk-root="1" data-dk-label="%s">%s%s</div>',
        h(__('Rules of %s', $n['name'])),
        $lanes,
        $np->contextPopover($n, $factOf($row))
    );
};

$fields = [
    [
        'element' => 'checkbox',
        'data_path' => 'Noticelist.id',
        'enable_path' => 'Noticelist.enabled',
        'card_section' => 'selector',
    ],
    [
        'name' => __('ID'),
        'sort' => 'Noticelist.id',
        'data_path' => 'Noticelist.id',
        'element' => 'id',
        'url' => $baseurl . '/noticelists/view/%id%',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Name'),
        'sort' => 'Noticelist.name',
        'element' => 'custom',
        'function' => function (array $row) use ($np, $viewUrl) {
            return $np->identity($row['Noticelist'], $viewUrl($row));
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('Applies in'),
        'element' => 'custom',
        'function' => function (array $row) use ($np) {
            return $np->areas($row['Noticelist']);
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('Fires on'),
        'element' => 'custom',
        'function' => function (array $row) use ($np, $factOf, $laneCell) {
            return $laneCell($row, $np->fieldLanes($factOf($row)));
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('Suggested tags'),
        'element' => 'custom',
        'function' => function (array $row) use ($np, $factOf, $laneCell) {
            return $laneCell($row, $np->tagsLane($factOf($row)));
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('Version'),
        'sort' => 'Noticelist.version',
        'data_path' => 'Noticelist.version',
        'element' => 'version',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Enabled'),
        'sort' => 'Noticelist.enabled',
        'data_path' => 'Noticelist.enabled',
        'element' => 'enabled',
        'display_in' => ['table'],
    ],
    [
        'header_html' => '<span class="nlk-hicon"><i class="fas fa-bell"></i></span>',
        'header_title' => __('Rules'),
        'element' => 'custom',
        'function' => function (array $row) use ($np, $factOf, $viewUrl) {
            return $np->ruleCount($factOf($row), $viewUrl($row));
        },
        'class' => 'nlk-num',
        'header_class' => 'nlk-num',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Actions'),
        'element' => 'row_actions',
        'data_path' => 'Noticelist.id',
        'enable_path' => 'Noticelist.enabled',
        'card_section' => 'extra',
        'actions' => [
            [
                'type' => 'navigate',
                'label' => __('View'),
                'icon' => 'eye',
                'url' => $baseurl . '/noticelists/view/%id%'
            ],
            [
                'type' => 'modal',
                'label' => __('Disable'),
                'icon' => 'fas fa-stop text-danger',
                'url' => $baseurl . '/noticelists/massDisable/%id%',
                'size' => 'md',
                'requirement' => function ($row) use ($isSiteAdmin) {
                    return $isSiteAdmin && !empty($row['Noticelist']['enabled']);
                },
            ],
            [
                'type' => 'modal',
                'label' => __('Enable'),
                'icon' => 'fas fa-play text-success',
                'url' => $baseurl . '/noticelists/massEnable/%id%',
                'size' => 'md',
                'requirement' => function ($row) use ($isSiteAdmin) {
                    return $isSiteAdmin && empty($row['Noticelist']['enabled']);
                },
            ]
        ]
    ]
];

echo $this->element('genericElements/assetLoader', [
    'css' => ['events-index-cards', 'noticelists-index'],
    'js' => ['events-index-cards'],
]);
// The events index's cards and grid (events-index-cards.css) hang off .dk-index;
// .dk-lanes has events-index-cards.js fit the table's lanes
echo '<div class="dk-index dk-lanes nlk-index">';
echo $this->element('genericElementsBS5/IndexTable/scaffold', [
    'scaffold_data' => [
        'data' => [
            'data' => $data,
            'cards_per_row' => 1,
            'card_element' => 'Noticelists/index_card',
            'card_params' => ['noticelistFacts' => $facts],
            'filter_bar' => [
                'pull' => 'right',
                'children' => [
                    [
                        'type' => 'search',
                        'button' => __('Filter'),
                        'placeholder' => __('Not available for the moment'),
                        'searchKey' => 'quickFilter',
                    ]
                ],
                'enable' => 1
            ],
            'fields' => $fields,
            'primary_id_path' => 'Noticelist.id',
            'row_dblclick_url' => $baseurl . '/noticelists/view/%id%',
        ]
    ],
    'item_url' => '/noticelists'
]);
echo '</div>';
