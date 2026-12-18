<?php
// Header section
$headerTitle = __('Correlation Rules');
$headerDescription = __('Rules that block the creation of correlations between events matching the defined criteria.');

$headerActions = [];
if ($this->Acl->canAccess('correlationRules', 'add')) {
    $headerActions[] = [
        'type' => 'modal',
        'label' => __('Add Correlation Rule'),
        'icon' => 'plus',
        'url' => $baseurl . '/correlationRules/add'
    ];
}

$this->set('headerTitle', $headerTitle);
$this->set('headerDescription', $headerDescription);
$this->set('headerActions', $headerActions);
$this->set('headerBreadcrumb', array(
    array('label' => __('Correlation Rules'),
            'url' => array('action' => 'index')),
        __('Index'),
    ));

$canEdit = $this->Acl->canAccess('correlationRules', 'edit');
$canDelete = $this->Acl->canAccess('correlationRules', 'delete');
$canExecute = $this->Acl->canAccess('correlationRules', 'executeRule');

$cp = $this->CorrelationRuleProfile;
$orgs = $orgs ?? [];

$fields = [
    [
        'element' => 'checkbox',
        'data_path' => 'CorrelationRule.id',
        'card_section' => 'selector',
    ],
    [
        'name' => __('ID'),
        'sort' => 'CorrelationRule.id',
        'data_path' => 'CorrelationRule.id',
        'element' => 'id',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Name'),
        'sort' => 'CorrelationRule.name',
        'element' => 'custom',
        'function' => function (array $row) use ($cp) {
            return $this->element('genericElementsBS5/IndexTable/Fields/name_description', [
                'row' => $row,
                'field' => [
                    'data_path' => 'CorrelationRule.name, CorrelationRule.comment',
                    'before_name' => $cp->typeIcon($row['CorrelationRule']),
                ],
            ]);
        },
        'class' => 'crk-c-name',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Selectors'),
        'element' => 'custom',
        'function' => function (array $row) use ($cp, $orgs) {
            $rule = $row['CorrelationRule'];
            $lane = $cp->lane($rule, $orgs);
            if ($lane === '') {
                return '<span class="dk-none">' . h(__('None')) . '</span>';
            }
            return sprintf(
                '<div data-dk-root="1" data-dk-label="%s">%s%s</div>',
                h(__('Selectors of %s', $rule['name'] ?? '')),
                $lane,
                $cp->popover($rule, $orgs)
            );
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('Modified'),
        'sort' => 'CorrelationRule.timestamp',
        'element' => 'custom',
        'function' => function (array $row) use ($cp) {
            return $cp->when($row['CorrelationRule']);
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('Actions'),
        'element' => 'row_actions',
        'data_path' => 'CorrelationRule.id',
        'card_section' => 'extra',
        'actions' => array_values(array_filter([
            $canExecute ? [
                'type' => 'modal',
                'label' => __('Execute rule on instance'),
                'icon' => 'rocket',
                'url' => $baseurl . '/correlationRules/executeRule/%id%',
            ] : null,
            $canEdit ? [
                'type' => 'modal',
                'label' => __('Edit'),
                'icon' => 'pen-to-square',
                'url' => $baseurl . '/correlationRules/edit/%id%',
            ] : null,
            $canDelete ? [
                'type' => 'modal',
                'label' => __('Delete'),
                'icon' => 'trash',
                'url' => $baseurl . '/correlationRules/deleteSelection/%id%',
                'class' => 'text-danger',
            ] : null,
        ]))
    ]
];

echo $this->element('genericElements/assetLoader', [
    'css' => ['index-cards', 'correlation-rules-index'],
    'js' => ['events-index-cards'],
]);
// .dk-lanes has events-index-cards.js fit the table's selector lanes
echo '<div class="dk-index dk-lanes crk-index">';
echo $this->element('genericElementsBS5/IndexTable/scaffold', [
    'scaffold_data' => [
        'data' => [
            'data' => $data,
            'primary_id_path' => 'CorrelationRule.id',
            'card_element' => 'CorrelationRules/index_card',
            'card_params' => ['orgs' => $orgs],
            'cards_per_row' => 3,
            'filter_bar' => [
                'pull' => 'right',
                'children' => [
                    [
                        'type' => 'search',
                        'button' => __('Search'),
                        'placeholder' => __('Search by name'),
                        'name'        => 'name',
                        'mode'        => 'quickFilter',
                    ],
                ],
                'delete' => '/deleteSelection'
            ],
            'fields' => $fields,
        ]
    ],
    'item_url' => '/correlationRules'
]);
echo '</div>';
