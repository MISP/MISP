<?php
$seenIpsEnabled = !Configure::read('MISP.disable_seen_ips_authkeys');
$canModify = !empty($canCreateAuthkey);

// Show the User cloumn only if we are not viewing the main index
$showUserColumn = empty($user_id) && (!empty($me['Role']['perm_admin']) || !empty($me['Role']['perm_site_admin']));
// The admin view of a user is the one an org admin may open for its org's users
$userUrl = $baseurl . (!empty($me['Role']['perm_admin']) || !empty($me['Role']['perm_site_admin']) ? '/admin/users/view/%id%' : '/users/view/%id%');

$fields = [
    [
        'element' => 'checkbox',
        'data_path' => 'AuthKey.id',
        'card_section' => 'selector',
    ],
    [
        'name' => 'ID',
        'sort' => 'AuthKey.id',
        'data_path' => 'AuthKey.id',
        'element' => 'id',
        'url' => $baseurl . '/auth_keys/view/%id%',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Auth Key'),
        'data_path' => 'AuthKey',
        'element' => 'authkey',
        'link_to_view' => true,
        'display_in' => ['table'],
    ],
    [
        'name' => __('User'),
        'sort' => 'User.email',
        'data_path' => 'User',
        'element' => 'user_identity',
        'url' => $userUrl,
        'states' => ['status' => true],
        'requirement' => $showUserColumn,
        'display_in' => ['table'],
    ],
    [
        'name' => __('Expiration'),
        'sort' => 'AuthKey.expiration',
        'data_path' => 'AuthKey',
        'element' => 'expiration',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Last used'),
        'element' => 'custom',
        'function' => function (array $row) {
            return $this->AuthKeyProfile->lastUsed($row['AuthKey']['last_used'] ?? null, false);
        },
        'requirement' => !empty($keyUsageEnabled),
        'display_in' => ['table'],
    ],
    [
        'name' => __('Allowed IPs'),
        'data_path' => 'AuthKey.allowed_ips',
        'element' => 'ip_list',
        'chip_class' => 'is-allowed',
        'limit' => 2,
        'empty' => __('Any address'),
        'empty_icon' => 'fas fa-globe',
        'display_in' => ['table'],
    ],
];

if ($seenIpsEnabled) {
    $fields[] = [
        'name' => __('Seen IPs'),
        'data_path' => 'AuthKey.unique_ips',
        'element' => 'ip_list',
        'chip_class' => 'is-seen',
        'limit' => 3,
        'empty' => __('None yet'),
        'display_in' => ['table'],
    ];
}

$rowActions = [
    [
        'type' => 'navigate',
        'label' => __('View'),
        'icon' => 'eye',
        'url' => $baseurl . '/auth_keys/view/%id%',
    ],
    [
        'type' => 'modal',
        'label' => __('Edit'),
        'icon' => 'pen-to-square',
        'url' => $baseurl . '/auth_keys/edit/%id%',
        'requirement' => $canModify,
    ],
    [
        // Revoking expires the key on the spot. If it is
        // already expired, the action is hidden.
        'type' => 'modal',
        'label' => __('Revoke'),
        'icon' => 'ban',
        'class' => 'text-warning-emphasis',
        'size' => 'md',
        'url' => $baseurl . '/auth_keys/revoke/%id%',
        'requirement' => function ($row) use ($canModify) {
            if (!$canModify) {
                return false;
            }
            $expiration = (int)(Hash::get($row, 'AuthKey.expiration') ?? 0);
            return $expiration === 0 || $expiration > time();
        },
    ],
    [
        'type' => 'divider',
        'requirement' => $canModify,
    ],
    [
        'type' => 'modal',
        'label' => __('Delete'),
        'icon' => 'trash',
        'class' => 'text-danger',
        'url' => $baseurl . '/auth_keys/deleteSelection/%id%',
        'requirement' => $canModify,
    ],
];
$fields[] = [
    'name' => __('Actions'),
    'element' => 'row_actions',
    'data_path' => 'AuthKey.id',
    'card_section' => 'extra',
    'actions' => $rowActions,
];

// Filter bar: quick search
$filterChildren = [];
$filterChildren[] = [
    'type' => 'search',
    'placeholder' => __('Search auth keys'),
    'name' => 'quickFilter',
    'mode' => 'quickFilter',
];
?>

<?php
echo $this->element('genericElements/assetLoader', [
    'css' => ['events-index-cards', 'user-identity', 'authkeys-index'],
    'js' => ['events-index-cards'],
]);
// The events index's cards and grid (events-index-cards.css) hang off .dk-index
echo '<div class="dk-index akk-index">';
echo $this->element('genericElementsBS5/IndexTable/scaffold', [
    'scaffold_data' => [
        'data' => [
            'data' => $data,
            'cards_per_row' => 1,
            'card_element' => 'AuthKeys/index_card',
            'card_params' => [
                'showUser' => $showUserColumn,
                'userUrl' => $userUrl,
                'showSeen' => $seenIpsEnabled,
                'usageEnabled' => !empty($keyUsageEnabled),
            ],
            'primary_id_path' => 'AuthKey.id',
            'row_dblclick_url' => $baseurl . '/auth_keys/view/%id%',
            'filter_bar' => [
                'children' => $filterChildren,
                'delete' => $canModify ? '/deleteSelection' : null,
            ],
            'fields' => $fields,
        ],
    ],
    'item_url' => '/auth_keys',
]);
echo '</div>';
?>
