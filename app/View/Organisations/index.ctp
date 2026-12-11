<?php

$headerTitle =  __("Instance's Organisations");
$headerDescription = __('Organisations known to this instance, both local members and remote entities referenced in sharing groups.');

$headerActions = [];
if ($isSiteAdmin) {
    $headerActions[] = [
        'type' => 'modal',
        'label' => __('Merge organisations'),
        'icon' => 'code-merge',
        'class' => 'btn btn-outline-danger',
        'url' => $baseurl . '/admin/organisations/merge'
    ];
    $headerActions[] = [
        'type' => 'modal',
        'label' => __('Add organisation'),
        'icon' => 'plus',
        'url' => $baseurl . '/admin/organisations/add'
    ];
}

$this->set('headerTitle', $headerTitle);
$this->set('headerDescription', $headerDescription);
$this->set('headerActions', $headerActions);

$op = $this->OrgProfile;
$canListUsers = function (array $org) use ($isSiteAdmin, $me) {
    return !empty($isSiteAdmin) || (
        !empty($me['Role']['perm_admin'])
        && isset($org['id'])
        && $org['id'] == ($me['org_id'] ?? null)
    );
};

$fields = [
    [
        'element' => 'checkbox',
        'data_path' => 'Organisation.id',
        'card_section' => 'selector',
    ],
    [
        'name' => __('ID'),
        'sort' => 'Organisation.id',
        'data_path' => 'Organisation.id',
        'element' => 'id',
        'url' => $baseurl . '/organisations/view/%id%',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Name'),
        'sort' => 'Organisation.name',
        'data_path' => 'Organisation',
        'element' => 'organisation',
        'show_description' => true,
        'display_in' => ['table'],
    ],
    [
        'name' => __('Users'),
        'sort' => 'user_count',
        'element' => 'custom',
        'function' => function (array $row) use ($op, $baseurl, $canListUsers) {
            $org = $row['Organisation'];
            $url = $canListUsers($org) ? $baseurl . '/admin/users/index/searchorg:' . $org['id'] : null;
            return $op->users($org, $url);
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('Type'),
        'sort' => 'Organisation.type',
        'data_path' => 'Organisation.type',
        'element' => 'type',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Sector'),
        'sort' => 'Organisation.sector',
        'data_path' => 'Organisation.sector',
        'element' => 'labeled_text',
        'icon' => 'industry',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Nationality'),
        'sort' => 'Organisation.nationality',
        'element' => 'custom',
        'function' => function (array $row) use ($op) {
            $country = $op->country($row['Organisation']);
            return $country === '' ? '<span class="text-muted">&mdash;</span>' : $country;
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('Local'),
        'sort' => 'Organisation.local',
        'element' => 'custom',
        'function' => function (array $row) use ($op) {
            return $op->state($row['Organisation']);
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('Email restrictions'),
        'sort' => 'Organisation.restricted_to_domain',
        'element' => 'custom',
        'function' => function (array $row) use ($op) {
            return $op->domains($row['Organisation']);
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('Actions'),
        'element' => 'row_actions',
        'data_path' => 'Organisation.id',
        'card_section' => 'extra',
        'actions' => array_values(array_filter([
            [
                'type' => 'navigate',
                'label' => __('View'),
                'icon' => 'eye',
                'url' => $baseurl . '/organisations/view/%id%',
            ],
            $isSiteAdmin ? [
                'type' => 'modal',
                'label' => __('Edit'),
                'icon' => 'pen-to-square',
                'url' => $baseurl . '/admin/organisations/edit/%id%',
            ] : null,
            $isSiteAdmin ? [
                'type' => 'modal',
                'label' => __('Delete'),
                'icon' => 'trash',
                'size' => 'md',
                'url' => $baseurl . '/admin/organisations/deleteSelection/%id%',
                'class' => 'text-danger',
            ] : null,
        ])),
    ],
];


$scaffoldFilterBar = [
    'children' => [
        [
            'type' => 'search',
            'mode' => 'legacy',
            'name' => 'searchall',
            'placeholder' => __('Enter value to search'),
        ],
        [
            'type' => 'more_filters',
            'label' => __('More filters'),
            'children' => [
                [
                    'type' => 'dropdown',
                    'name' => 'scope',
                    'label' => __('Local'),
                    'options' => [
                        'local'    => __('Local organisations'),
                        'external' => __('Known remote organisations'),
                        'all'      => __('All organisations'),
                    ],
                ],
            ]
        ],
    ],
];

if ($isSiteAdmin) {
    $scaffoldFilterBar['delete'] = '/deleteSelection';
    $scaffoldFilterBar['delete_url'] = '/admin/organisations/deleteSelection';
}

echo $this->OrgGrade->config($orgGrading ?? null);
echo $this->element('genericElements/assetLoader', [
    'css' => ['events-index-cards', 'organisations-index'],
    'js' => ['events-index-cards'],
]);

// The events index's cards and grid (events-index-cards.css) hang off .dk-index
echo '<div class="dk-index ogk-index">';
echo $this->element('genericElementsBS5/IndexTable/scaffold', [
    'scaffold_data' => [
        'data' => [
            'data' => $data,
            'cards_per_row' => 1,
            'card_element' => 'Organisations/index_card',
            'card_params' => [
                'meOrgId' => $me['org_id'] ?? null,
                'canListUsers' => $canListUsers,
                'showUuid' => $isSiteAdmin,
            ],
            'primary_id_path' => 'Organisation.id',
            'row_dblclick_url' => $baseurl . '/organisations/view/%id%',
            'filter_bar' => $scaffoldFilterBar,
            'fields' => $fields,
        ]
    ],
    'item_url' => '/organisations'
]);
echo '</div>';
