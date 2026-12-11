<?php
$this->set('headerTitle', __('Users'));

$canAdmin = !empty($isSiteAdmin) || !empty($me['Role']['perm_admin']);

$headerActions = [];

$headerActions[] = [
    'type'  => 'navigate',
    'label' => __('View registrations'),
    'icon'  => 'person-circle-plus',
    'url'   => $baseurl . '/users/registrations',
];


if ($canAdmin) {
    $headerActions[] = [
        'type'  => 'modal',
        'label' => __('Contact users'),
        'icon'  => 'envelope',
        'url'   => $baseurl . '/admin/users/email',
        'class' => 'btn btn-outline-primary',
    ];
}

$headerActions[] = [
    'type'  => 'modal',
    'label' => __('Add user'),
    'icon'  => 'plus',
    'url'   => $baseurl . '/admin/users/add',
];

$this->set('headerActions', $headerActions);

$monitoring = !empty(Configure::read('Security.user_monitoring_enabled'));
$security = [
    'otp' => empty(Configure::read('Security.otp_disabled')),
    'smime' => (bool)Configure::read('SMIME.enabled'),
    'external' => (bool)Configure::read('Plugin.CustomAuth_enable'),
    'external_name' => Configure::read('Plugin.CustomAuth_name') ?: __('External authentication'),
];
$up = $this->UserProfile;

$fields = [
    [
        'element' => 'checkbox',
        'data_path' => 'User.id',
        'card_section' => 'selector',
    ],
    [
        'name' => __('ID'),
        'sort' => 'User.id',
        'data_path' => 'User.id',
        'element' => 'id',
        'url' => $baseurl . '/admin/users/view/%id%',
        'display_in' => ['table'],
    ],
    [
        'name' => __('User'),
        'sort' => 'User.email',
        'data_path' => 'User',
        'element' => 'user_identity',
        'states' => ['me' => $me['id'] ?? null, 'monitoring' => $monitoring],
        'display_in' => ['table'],
    ],
    [
        'name' => __('Organisation'),
        'sort' => 'User.org_id',
        'data_path' => 'Organisation',
        'element' => 'organisation',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Role'),
        'sort' => 'User.role_id',
        'data_path' => 'Role',
        'element' => 'role',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Signed in'),
        'header_title' => __('Latest sign-in'),
        'sort' => 'User.current_login',
        'element' => 'custom',
        'function' => function (array $row) use ($up, $me) {
            return $up->signIn($row['User'], $me['id'] ?? null);
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('API'),
        'header_title' => __('Latest API call'),
        'sort' => 'User.last_api_access',
        'element' => 'custom',
        'function' => function (array $row) use ($up) {
            return $up->api($row['User'], $row['Role'] ?? []);
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('Security'),
        'header_title' => $security['otp'] ? __('Sorts by two-factor') : __('Sorts by PGP key'),
        'sort' => $security['otp'] ? 'User.totp' : 'User.gpgkey',
        'element' => 'custom',
        'function' => function (array $row) use ($up, $security) {
            return '<span class="usk-secs">' . $up->security($row['User'], $security) . '</span>';
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('Status'),
        'sort' => 'User.disabled',
        'element' => 'custom',
        'function' => function (array $row) use ($up) {
            return $up->status($row['User']);
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('Actions'),
        'element' => 'row_actions',
        'data_path' => 'User.id',
        'card_section' => 'extra',
        'actions' => [
            [
                'type' => 'navigate',
                'label' => __('View'),
                'icon' => 'eye',
                'url' => $baseurl . '/admin/users/view/%id%',
            ],
            [
                'type' => 'modal',
                'label' => __('Edit'),
                'icon' => 'pen-to-square',
                'url' => $baseurl . '/admin/users/edit/%id%',
                'requirement' => $canAdmin,
            ],
            [
                'type' => 'modal',
                'label' => __('Send email'),
                'icon' => 'envelope',
                'url' => $baseurl . '/admin/users/quickEmail/%id%',
                'requirement' => $canAdmin,
            ],
            [
                'type' => 'modal',
                'label' => __('Create new credentials'),
                'icon' => 'key',
                'size' => 'lg',
                'url' => $baseurl . '/users/initiatePasswordReset/%id%',
                // perm_admin over a user in the same org, or any site admin.
                'requirement' => function ($row) use ($me, $isSiteAdmin) {
                    return !empty($isSiteAdmin)
                        || (!empty($me['Role']['perm_admin'])
                            && isset($row['User']['org_id'])
                            && $row['User']['org_id'] == $me['org_id']);
                },
            ],
            [
                'type' => 'divider',
                'requirement' => !empty($isSiteAdmin),
            ],
            [
                'type' => 'modal',
                'label' => __('Destroy sessions'),
                'icon' => 'bomb',
                'class' => 'text-danger',
                'size' => 'md',
                'url' => $baseurl . '/admin/users/destroy/%id%',
                'requirement' => !empty($isSiteAdmin),
            ],
            [
                'type' => 'modal',
                'label' => __('Delete'),
                'icon' => 'trash',
                'class' => 'text-danger',
                'size' => 'md',
                'url' => $baseurl . '/admin/users/delete/%id%',
                'requirement' => !empty($isSiteAdmin),
            ],
        ],
    ],
];

$moreFilters = [];

// `org` is only a filterable field for a site admin
if (!empty($isSiteAdmin)) {
    $moreFilters[] = [
        'type' => 'dropdown',
        'name' => 'org',
        'label' => __('Organisation'),
        'options' => $orgOptions ?? [],
        'separator' => '|',
        'exclude' => true,
    ];
}

$moreFilters[] = [
    'type' => 'dropdown',
    'name' => 'role',
    'label' => __('Role'),
    'options' => $roleOptions ?? [],
    'separator' => '|',
    'exclude' => true,
];


$moreFilters[] = [
    'type' => 'dropdown',
    'name' => 'status',
    'label' => __('Status'),
    'options' => [
        ''         => __('Any status'),
        'enabled'  => __('Enabled'),
        'disabled' => __('Disabled'),
        'inactive' => __('Inactive'),
    ],
];


echo $this->element('genericElements/assetLoader', [
    'css' => ['events-index-cards', 'user-identity', 'users-index'],
    'js' => ['events-index-cards'],
]);
// The events index's cards and grid (events-index-cards.css) hang off .dk-index
echo '<div class="dk-index usk-index">';
echo $this->element('genericElementsBS5/IndexTable/scaffold', [
    'scaffold_data' => [
        'data' => [
            'data' => $users,
            'cards_per_row' => 1,
            'card_element' => 'Users/index_card',
            'card_params' => [
                'meId' => $me['id'] ?? null,
                'monitoring' => $monitoring,
                'security' => $security,
                'keyCounts' => $userKeyCounts ?? [],
                'canSeeKeys' => !empty($me['Role']['perm_auth']),
                'notificationKeys' => array_merge(['autoalert'], $periodic_notifications ?? []),
            ],
            'primary_id_path' => 'User.id',
            'row_dblclick_url' => $baseurl . '/admin/users/view/%id%',
            'filter_bar' => [
                'children' => [
                    [
                        'type' => 'search',
                        'mode' => 'event',
                        'name' => 'all',
                        'placeholder' => __('Search by email, org or role'),
                    ],
                    [
                        'type' => 'more_filters',
                        'label' => __('More filters'),
                        'children' => $moreFilters,
                    ],
                ],
            ],
            'fields' => $fields,
        ],
    ],
    'item_url' => '/admin/users',
]);
echo '</div>';
?>
