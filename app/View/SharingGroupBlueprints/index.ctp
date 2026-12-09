<?php
$headerTitle = __('Sharing Group Blueprints');
$headerDescription = __('Rules that select organisations; each run keeps a sharing group in step with them.');
$headerActions = [];
$canAdd = $this->Acl->canAccess('SharingGroupBlueprints', 'add');
if ($canAdd) {
    $headerActions[] = [
        'type' => 'modal',
        'label' => __('Add Blueprint'),
        'icon' => 'plus',
        'url' => $baseurl . '/SharingGroupBlueprints/add'
    ];
}
$this->set('headerTitle', $headerTitle);
$this->set('headerDescription', $headerDescription);
$this->set('headerActions', $headerActions);
$this->set('headerBreadcrumb', array(
    array('label' => __('Sharing Group Blueprints'),
            'url' => array('action' => 'index')),
        __('Index'),
    ));
$canManage = !empty($me['Role']['perm_sharing_group']);

$fields = [
    [
        'element' => 'checkbox',
        'data_path' => 'SharingGroupBlueprint.id',
        'card_section' => 'selector',
    ],
    // The card view draws its own card (sharingGroupBlueprints/index_card).
    [
        'name' => __('ID'),
        'sort' => 'SharingGroupBlueprint.id',
        'data_path' => 'SharingGroupBlueprint.id',
        'element' => 'id',
        'url' => $baseurl . '/SharingGroupBlueprints/view/%id%',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Name'),
        'sort' => 'SharingGroupBlueprint.name',
        'data_path' => 'SharingGroupBlueprint',
        'element' => 'blueprint_name',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Selects'),
        'data_path' => 'SharingGroupBlueprint',
        'element' => 'blueprint_selects',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Sharing group'),
        'sort' => 'SharingGroupBlueprint.sharing_group_id',
        'data_path' => 'SharingGroupBlueprint',
        'element' => 'blueprint_sharing_group',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Next run'),
        'data_path' => 'SharingGroupBlueprint',
        'element' => 'blueprint_next_run',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Owner'),
        'sort' => 'Organisation.name',
        'data_path' => 'Organisation',
        'element' => 'organisation',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Actions'),
        'element' => 'row_actions',
        'data_path' => 'SharingGroupBlueprint.id',
        'card_section' => 'extra',
        'actions' => [
            [
                'type' => 'navigate',
                'label' => __('View'),
                'icon' => 'eye',
                'url' => $baseurl . '/SharingGroupBlueprints/view/%id%',
            ],
            [
                'type' => 'modal',
                'label' => __('Edit'),
                'icon' => 'pen-to-square',
                'url' => $baseurl . '/SharingGroupBlueprints/edit/%id%',
                'requirement' => $canManage
            ],
            [
                'type' => 'modal',
                'label' => __('Delete'),
                'icon' => 'trash',
                'url' => $baseurl . '/SharingGroupBlueprints/deleteSelection/%id%',
                'class' => 'text-danger',
                'requirement' => $canManage
            ],
            [
                'type' => 'divider',
                'url' => '#',
                'requirement' => $canManage
            ],
            [
                'type' => 'modal',
                'label' => __('(Re)generate sharing group based on blueprint'),
                'icon' => 'recycle',
                'url' => $baseurl . '/SharingGroupBlueprints/execute/%id%',
                'requirement' => $canManage
            ],
            [
                'type' => 'modal',
                'label' => __("Encode blueprint's contents as a sync rule"),
                'icon' => 'filter',
                'url' => $baseurl . '/SharingGroupBlueprints/encodeSyncRule/%id%',
                'requirement' => $canManage
            ],
            [
                'type' => 'modal',
                'label' => __('Detach sharing group'),
                'icon' => 'link-slash',
                'url' => $baseurl . '/SharingGroupBlueprints/detach/%id%',
                'size' => 'md',
                'class' => 'text-danger',
                'requirement' => function ($row) use ($canManage) {
                    return $canManage && !empty($row['SharingGroupBlueprint']['sharing_group_id']);
                },
            ]
        ]
    ]
];

// No blueprint at all, as opposed to a search that found none.
$filterActive = !empty($this->request->params['named']) || !empty($this->request->query);
if (empty($data) && !$filterActive) {
    ?>
    <div class="container-fluid mt-4">
        <div class="card border-0 shadow-sm">
            <div class="card-body text-center py-5">
                <div class="mb-3 text-accent" style="font-size:3rem;"><i class="fas fa-sitemap"></i></div>
                <h4 class="mb-2"><?= __('No sharing group blueprints yet') ?></h4>
                <p class="text-muted mb-4 mx-auto" style="max-width:560px;">
                    <?= __('A blueprint selects organisations by rules (their country, sector, type, or membership of other sharing groups). Each run creates or updates a sharing group with exactly the organisations they select.') ?>
                </p>
                <?php if ($canAdd): ?>
                    <a href="<?= h($baseurl . '/SharingGroupBlueprints/add') ?>" class="btn btn-primary"
                       onclick="event.preventDefault(); openModal('<?= h($baseurl . '/SharingGroupBlueprints/add') ?>');">
                        <i class="fas fa-plus me-1"></i><?= __('Add your first blueprint') ?>
                    </a>
                <?php endif; ?>
            </div>
        </div>
    </div>
    <?php
    return;
}

echo $this->element('genericElements/assetLoader', [
    'css' => ['events-index-cards', 'sharing-group-blueprints-index'],
    'js' => ['events-index-cards'],
]);
// The events index's cards, grid and sharing group chip (events-index-cards.css) hang off .dk-index
echo '<div class="dk-index sgbi-index">';
echo $this->element('genericElementsBS5/IndexTable/scaffold', [
    'scaffold_data' => [
        'data' => [
            'data' => $data,
            'cards_per_row' => 1,
            'card_element' => 'sharingGroupBlueprints/index_card',
            'filter_bar' => [
                'pull' => 'right',
                'children' => [
                    [
                        'type' => 'search',
                        'button' => __('Search'),
                        'placeholder' => __('Search by name'),
                        'name' => '',
                        'mode' => 'quickFilter',
                    ],
                ],
                'delete' => $canManage ? '/deleteSelection' : null,
            ],
            'fields' => $fields,
            'primary_id_path' => 'SharingGroupBlueprint.id',
            'row_dblclick_url' => $baseurl . '/SharingGroupBlueprints/view/%id%',
        ]
    ],
    'item_url' => '/SharingGroupBlueprints'
]);
echo '</div>';
