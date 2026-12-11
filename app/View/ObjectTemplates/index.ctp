<?php
// Title of the index displayed in the header section, leaving it empty will fallback to controller name
$headerTitle = __('');

// Description displayed under the title in the header section, leave empty if not needed
$headerDescription = __('');

// Actions displayed as buttons in the header section, leave empty if not needed
$headerActions = [];
if ($this->Acl->canAccess('objectTemplates', 'update')) {
    $headerActions[] = [
        'type' => 'action',
        'label' => __('Update Object'),
        'icon' => 'sync',
        'url' => $baseurl . '/objectTemplates/update'
    ];
}

$this->set('headerTitle', __('Object Templates'));
$this->set('headerDescription', $headerDescription);
$this->set('headerActions', $headerActions);
$this->set('headerBreadcrumb', array(
    array('label' => __('Object Templates'),
            'url' => array('action' => 'index')),
        __('Index'),
    ));

$op = $this->ObjectTemplateProfile;
$facts = $templateFacts ?? [];
$factOf = function (array $row) use ($facts) {
    return $facts[(int)$row['ObjectTemplate']['id']] ?? ['count' => 0, 'types' => 0, 'shipped' => null];
};

$fields = [
    [
        'element' => 'checkbox',
        'data_path' => 'ObjectTemplate.id',
        'card_section' => 'selector',
    ],
    [
        'name' => __('ID'),
        'sort' => 'ObjectTemplate.id',
        'data_path' => 'ObjectTemplate.id',
        'element' => 'id',
        'url' => $baseurl . '/objectTemplates/view/%id%',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Name'),
        'sort' => 'ObjectTemplate.name',
        'element' => 'custom',
        'function' => function (array $row) use ($op, $baseurl) {
            $t = $row['ObjectTemplate'];
            return $op->identity($t, $baseurl . '/objectTemplates/view/' . (int)$t['id']);
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('Meta-category'),
        'sort' => 'ObjectTemplate.meta-category',
        'element' => 'custom',
        'function' => function (array $row) use ($op) {
            return $op->family($row['ObjectTemplate']['meta-category'] ?? '');
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('Version'),
        'sort' => 'ObjectTemplate.version',
        'element' => 'custom',
        'function' => function (array $row) use ($op, $factOf) {
            return '<span class="otk-vers">' . $op->version($row['ObjectTemplate'], $factOf($row)['shipped']) . '</span>';
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('Active'),
        'sort' => 'ObjectTemplate.active',
        'element' => 'custom',
        'function' => function (array $row) use ($op) {
            return $op->state($row['ObjectTemplate']);
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('Requirements'),
        'element' => 'custom',
        'function' => function (array $row) use ($op) {
            $t = $row['ObjectTemplate'];
            $lanes = $op->requirementLane($t, 'required') . $op->requirementLane($t, 'requiredOneOf');
            if ($lanes === '') {
                return '<span class="text-muted">&mdash;</span>';
            }
            return sprintf(
                '<div class="otk-reqs" data-dk-root="1" data-dk-label="%s">%s%s</div>',
                h(__('Requirements of %s', $t['name'])),
                $lanes,
                $op->requirementsPopover($t)
            );
        },
        'display_in' => ['table'],
    ],
    [
        'header_html' => '<span class="otk-hicon"><i class="misp-icon misp-icon-attribute misp-simple text-attribute"></i></span>',
        'header_title' => __('Attributes'),
        'element' => 'custom',
        'function' => function (array $row) use ($op, $factOf, $baseurl) {
            return $op->attributeCount($factOf($row), $baseurl . '/objectTemplates/view/' . (int)$row['ObjectTemplate']['id'] . '#tab-elements');
        },
        'class' => 'otk-num',
        'header_class' => 'otk-num',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Actions'),
        'element' => 'row_actions',
        'data_path' => 'ObjectTemplate.id',
        'active_path' => 'ObjectTemplate.active',
        'card_section' => 'extra',
        'actions' => [
            [
                'type' => 'navigate',
                'label' => __('View'),
                'icon' => 'eye',
                'url' => $baseurl . '/objectTemplates/view/%id%'
            ],
            [
                'type' => 'modal',
                'size' => 'md',
                'label' => __('Force update'),
                'icon' => 'sync',
                'url' => $baseurl . '/objectTemplates/update/%name%/%id%',
                'url_params_data_paths' => ['name' => 'ObjectTemplate.name'],
                'requirement' => $isSiteAdmin
            ],
            [
                'type' => 'modal',
                'label' => __('Delete'),
                'icon' => 'trash',
                'url' => $baseurl . '/objectTemplates/deleteSelection/%id%',
                'class' => 'text-danger',
                'requirement' => $isSiteAdmin
            ],
            [
                'type' => 'divider',
                'url' => '#',
                'requirement' => $isSiteAdmin
            ],
            [
                'type' => 'toggle',
                'label_on' => __('Deactivate'),
                'label_off' => __('Activate'),
                'icon_on' => 'fas fa-stop text-danger',
                'icon_off' => 'fas fa-play text-success',
                'url' => '/objectTemplates/%action%/%id%',
                'state_path' => 'ObjectTemplate.active',
                'action_on' => 'toggleActive',
                'action_off' => 'toggleActive',
                'requirement' => $isSiteAdmin
            ]
        ]
    ],
];

echo $this->element('genericElements/assetLoader', [
    'css' => ['events-index-cards', 'object-templates-index'],
    'js' => ['events-index-cards'],
]);
// The events index's cards and grid (events-index-cards.css) hang off .dk-index;
// .dk-lanes has events-index-cards.js fit the table's requirement lanes
echo '<div class="dk-index dk-lanes otk-index">';
echo $this->element('genericElementsBS5/IndexTable/scaffold', [
    'scaffold_data' => [
        'data' => [
            'data' => $data,
            'cards_per_row' => 1,
            'card_element' => 'ObjectTemplates/index_card',
            'card_params' => ['templateFacts' => $facts],
            'filter_bar' => [
                'pull' => 'right',
                'children' => [
                    [
                        'type' => 'search',
                        'button' => 'Search',
                        'placeholder' => 'Search in all fields',
                        'name'        => 'searchall',
                        'mode'        => 'legacy',
                    ],
                ],
                'delete' => '/deleteSelection',
                'active' => 1,
            ],
            'fields' => $fields,
            'primary_id_path' => 'ObjectTemplate.id',
            'row_dblclick_url' => $baseurl . '/objectTemplates/view/%id%',
        ]
    ],
    'item_url' => '/objectTemplates'
]);
echo '</div>';
