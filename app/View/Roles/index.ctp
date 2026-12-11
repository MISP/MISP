<?php
// Header section
$headerTitle = __('Roles');
$headerDescription = __('Instance specific permission roles.');

$headerActions = [];
if ($isSiteAdmin) {
    $headerActions[] = [
        'type' => 'modal',
        'label' => __('Add role'),
        'icon' => 'plus',
        'url' => $baseurl . '/admin/roles/add'
    ];
}

$this->set('headerTitle', $headerTitle);
$this->set('headerDescription', $headerDescription);
$this->set('headerActions', $headerActions);

$userCounts = $roleUserCounts ?? null;

$fields = [];

$fields[] = [
    'element' => 'checkbox',
    'data_path' => 'Role.id',
    'card_section' => 'selector',
];

$fields[] = [
    'name' => __('ID'),
    'sort' => 'Role.id',
    'data_path' => 'Role.id',
    'element' => 'id',
    'url' => $baseurl . '/roles/view/%id%',
    'display_in' => ['table']
];

$fields[] = [
    'name' => __('Name'),
    'sort' => 'Role.name',
    'data_path' => 'Role',
    'element' => 'role_name',
    'permFlags' => $permFlags,
    'display_in' => ['table']
];

$fields[] = [
    'name' => __('Users'),
    'header_title' => __('Users holding the role'),
    'requirement' => $isSiteAdmin && $userCounts !== null,
    'element' => 'custom',
    'function' => function (array $row) use ($userCounts, $baseurl) {
        $id = (int)$row['Role']['id'];
        $n = (int)($userCounts[$id] ?? 0);
        $inner = '<i class="fas fa-users" aria-hidden="true"></i><b>' . h($n) . '</b>';
        return $n
            ? sprintf('<a class="rlk-count" href="%s" title="%s">%s</a>', h($baseurl . '/admin/users/index/searchrole:' . $id), h(__('Show these users')), $inner)
            : '<span class="rlk-count is-zero">' . $inner . '</span>';
    },
    'display_in' => ['table']
];

$fields[] = [
    'name' => __('Access Level'),
    'sort' => 'Role.permission',
    'data_path' => 'Role',
    'element' => 'role_access_level',
    'levels' => $options,
    'display_in' => ['table']
];

$fields[] = [
    'name' => __('Permissions'),
    'header_title' => __('One dot per permission, by family: access, sync, content, sharing, analysis'),
    'data_path' => 'Role',
    'element' => 'role_permissions',
    'permFlags' => $permFlags,
    'display_in' => ['table']
];

$limitDefaults = [$default_memory_limit ?? '', $default_max_execution_time ?? ''];
$limitColumns = [
    'memory' => [__('Memory'), __('Memory limit'), 'Role.memory_limit'],
    'time' => [__('Runtime'), __('Maximum execution time'), 'Role.max_execution_time'],
    'rate' => [__('Searches'), __('Searches per 15 minutes'), 'Role.rate_limit_count'],
    'restsearch' => [__('restSearch'), __('Maximum number of attributes returned by restSearch calls. For Objects and Events, this limit is divided by 3 and 10 respectively. If undefined, the server default is used.'), 'Role.restsearch_limit_result'],
];
foreach ($limitColumns as $limit => [$name, $title, $sort]) {
    $fields[] = [
        'name' => $name,
        'header_title' => $title,
        'sort' => $sort,
        'requirement' => $isAdmin,
        'data_path' => 'Role',
        'element' => 'role_limit',
        'limit' => $limit,
        'defaults' => $limitDefaults,
        'display_in' => ['table']
    ];
}

$fields[] = [
    'name' => __('Actions'),
    'element' => 'row_actions',
    'data_path' => 'Role.id',
    'card_section' => 'extra',
    'actions' => array_values(array_filter([
        [
            'type' => 'navigate',
            'label' => __('View'),
            'icon' => 'eye',
            'url' => $baseurl . '/roles/view/%id%',
        ],
        $isSiteAdmin ? [
            'type' => 'modal',
            'label' => __('Edit'),
            'icon' => 'pen-to-square',
            'url' => $baseurl . '/admin/roles/edit/%id%',
        ] : null,
        $isSiteAdmin ? [
            'type' => 'postLink',
            'label' => __('Set as default'),
            'icon' => 'star',
            'url' => $baseurl . '/admin/roles/set_default/%id%',
            'requirement' => function ($row) {
                return empty($row['Role']['default']);
            },
        ] : null,
        $isSiteAdmin ? [
            'type' => 'modal',
            'label' => __('Delete'),
            'icon' => 'trash',
            'size' => 'md',
            'url' => $baseurl . '/admin/roles/deleteSelection/%id%',
            'class' => 'text-danger',
        ] : null,
    ])),
];

$scaffoldFilterBar = [
    'pull' => 'right',
    'children' => [
        [
            'type' => 'search',
            'button' => __('Filter'),
            'placeholder' => __('Enter value to search'),
            'name'        => 'name',
            'mode'        => 'quickFilter',
        ],
    ],
];

if ($isSiteAdmin) {
    $scaffoldFilterBar['delete'] = '/deleteSelection';
    $scaffoldFilterBar['delete_url'] = '/admin/roles/deleteSelection';
}

echo $this->element('genericElements/assetLoader', [
    'css' => ['events-index-cards', 'roles-index'],
    'js' => ['events-index-cards'],
]);
// The events index's cards and grid (events-index-cards.css) hang off .dk-index
echo '<div class="dk-index rlk-index">';
echo $this->element('genericElementsBS5/IndexTable/scaffold', [
    'scaffold_data' => [
        'data' => [
            'data' => $data,
            'cards_per_row' => 1,
            'card_element' => 'Roles/index_card',
            'card_params' => [
                'permFlags' => $permFlags,
                'levels' => $options,
                'userCounts' => $userCounts,
                'showLimits' => $isAdmin || $isSiteAdmin,
                'defaultMemoryLimit' => $default_memory_limit ?? '',
                'defaultMaxExecutionTime' => $default_max_execution_time ?? '',
            ],
            'primary_id_path' => 'Role.id',
            'row_dblclick_url' => $baseurl . '/roles/view/%id%',
            'filter_bar' => $scaffoldFilterBar,
            'fields' => $fields,
        ]
    ],
    'item_url' => '/roles'
]);
echo '</div>';
