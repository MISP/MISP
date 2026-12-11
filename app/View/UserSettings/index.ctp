<?php
App::uses('EventCardTool', 'Tools/EventOverview');

$this->set('headerTitle', __('User settings'));
$this->set('headerDescription', __('Manage the individual user settings.'));
$this->set('headerActions', [
    [
        'type' => 'modal',
        'label' => __('Add setting'),
        'icon' => 'plus',
        'url' => $baseurl . '/user_settings/setSetting',
    ],
]);

$settingDescriptions = $settingDescriptions ?? [];
// Set when the index is the Settings tab of a user's profile: one user, no scope buttons
$scopedUserId = $scopedUserId ?? null;

// Internal settings are refused by setSetting() and deleteSelection() outright, so they get no action menu at all.
$settingIsManageable = function (array $row) {
    return !empty($row['UserSetting']['_canDelete']);
};

// The admin view of a user is the one an org admin may open for its org's users
$userUrl = $baseurl . (!empty($isSiteAdmin) || !empty($me['Role']['perm_admin']) ? '/admin/users/view/%id%' : '/users/view/%id%');
$sp = $this->UserSettingProfile;

$fields = [
    [
        'element' => 'checkbox',
        'data_path' => 'UserSetting.id',
        'card_section' => 'selector',
    ],
    [
        'name' => __('ID'),
        'sort' => 'UserSetting.id',
        'data_path' => 'UserSetting.id',
        'element' => 'id',
        'url' => '#',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Setting'),
        'sort' => 'UserSetting.setting',
        'element' => 'custom',
        'function' => function (array $row) use ($sp, $settingDescriptions) {
            $setting = $row['UserSetting'];
            $name = (string)($setting['setting'] ?? '');
            $label = $sp->label($name);
            $description = $settingDescriptions[$name] ?? '';
            $states = $sp->states($setting);
            return sprintf(
                '<div class="ust-set-cell%s"><span class="ust-set-line"><code class="ust-key" title="%s">%s</code>%s</span>%s</div>',
                empty($setting['_internal']) ? '' : ' is-internal',
                h($label),
                h($name),
                $states === '' ? '' : '<span class="ust-flags">' . $states . '</span>',
                $description === '' ? '' : '<span class="ust-desc" title="' . h($description) . '">' . h($description) . '</span>'
            );
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('User'),
        'sort' => 'User.email',
        'data_path' => 'User',
        'element' => 'user_identity',
        'url' => $userUrl,
        'states' => false,
        'requirement' => empty($scopedUserId),
        'display_in' => ['table'],
    ],
    [
        'name' => __('Organisation'),
        'sort' => 'User.org_id',
        'data_path' => 'User.Organisation',
        'element' => 'organisation',
        'org_title' => '%s',
        'requirement' => empty($scopedUserId),
        'display_in' => ['table'],
    ],
    [
        'name' => __('Value'),
        'element' => 'custom',
        'function' => function (array $row) {
            return $this->element('UserSettings/setting_value', [
                'value' => $row['UserSetting']['value'] ?? null,
            ]);
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('Modified'),
        'sort' => 'UserSetting.timestamp',
        'element' => 'custom',
        'function' => function (array $row) {
            $modified = (int)($row['UserSetting']['timestamp'] ?? 0);
            if ($modified === 0) {
                return '<span class="dk-none">&mdash;</span>';
            }
            return sprintf(
                '<span class="ust-when" title="%s">%s</span>',
                h(__('Last modified on %s', date('Y-m-d H:i', $modified))),
                h(EventCardTool::ago($modified, time()))
            );
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('Actions'),
        'element' => 'row_actions',
        'data_path' => 'UserSetting.id',
        'card_section' => 'extra',
        'actions' => [
            [
                'type' => 'modal',
                'label' => __('Edit'),
                'icon' => 'pen-to-square',
                'url' => $baseurl . '/user_settings/setSetting/%user_id%/%setting%',
                'url_params_data_paths' => [
                    'user_id' => 'UserSetting.user_id',
                    'setting' => 'UserSetting.setting',
                ],
                'requirement' => $settingIsManageable,
            ],
            [
                'type' => 'modal',
                'label' => __('Delete'),
                'icon' => 'trash',
                'size' => 'md',
                'url' => $baseurl . '/user_settings/deleteSelection/%id%',
                'class' => 'text-danger',
                'requirement' => $settingIsManageable,
            ],
        ],
    ],
];

// Keep the active scope + search across pagination / sort links — the Paginator
// would otherwise drop these named params.
$paginatorUrl = [];
foreach (['user_id', 'quickFilter', 'setting'] as $namedParam) {
    if (isset($this->request->params['named'][$namedParam])) {
        $paginatorUrl[$namedParam] = $this->request->params['named'][$namedParam];
    }
}
?>

<?php
$filterChildren = [
    [
        'type' => 'search',
        'button' => __('Search'),
        'placeholder' => __('Search a setting'),
        'name'        => 'quickFilter',
        'mode'        => 'quickFilter',
    ],
];
if (empty($scopedUserId)) {
    $filterChildren[] = [
        'type' => 'button',
        'label' => __('My settings'),
        'icon' => 'misp-icon misp-icon-user1 misp-simple',
        'class' => 'btn btn-primary',
        'url' => $baseurl . '/user_settings/index/user_id:me'
    ];
    $filterChildren[] = [
        'type' => 'button',
        'label' => __('Org settings'),
        'icon' => 'misp-icon misp-icon-organisation misp-simple',
        'class' => 'btn btn-primary',
        'url' => $baseurl . '/user_settings/index/user_id:org'
    ];
}

echo $this->element('genericElements/assetLoader', [
    'css' => ['events-index-cards', 'user-identity', 'user-settings-index'],
    'js' => ['events-index-cards'],
]);
// The events index's cards and grid (events-index-cards.css) hang off .dk-index
echo '<div class="dk-index ust-index">';
echo $this->element('genericElementsBS5/IndexTable/scaffold', [
    'scaffold_data' => [
        'data' => [
            'data' => $data,
            'cards_per_row' => 1,
            'card_element' => 'UserSettings/index_card',
            'card_params' => [
                'showUser' => empty($scopedUserId),
                'userUrl' => $userUrl,
                'descriptions' => $settingDescriptions,
            ],
            'paginatorOptions' => ['url' => $paginatorUrl],
            'filter_bar' => [
                'pull' => 'right',
                'children' => $filterChildren,
                'delete' => '/deleteSelection'
            ],
            'fields' => $fields,
            'primary_id_path' => 'UserSetting.id',
        ]
    ],
    'item_url' => '/user_settings',
]);
echo '</div>';
