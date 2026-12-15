<?php
$canExclude = $this->Acl->canAccess('correlation_exclusions', 'add')
    && $this->Acl->canAccess('correlations', 'excludeOverCorrelations');
$limit = (int)($correlationLimit ?? 0);
$op = $this->OverCorrelationProfile;
$panelCounts = $panelCounts ?? [];
$panelFilters = $panelFilters ?? [];

$this->set('headerTitle', __('Over-correlating values'));
$this->set('headerDescriptionHtml', '<span class="d-inline-flex align-items-center gap-3 flex-wrap">'
    . $op->limitPill($limit)
    . '<span>' . h(__('Values that correlate so often they are blocked from generating further correlations.')) . '</span>'
    . '</span>');
$this->set('headerActions', [
    [
        'type' => 'action',
        'label' => __('Regenerate occurrence counts'),
        'icon' => 'sync',
        'url' => $baseurl . '/correlations/generateOccurrences',
    ],
]);

$fields = [
    [
        'element' => 'checkbox',
        'data_path' => 'OverCorrelatingValue.id',
        'card_section' => 'selector',
    ],
    [
        'name' => __('Value'),
        'element' => 'custom',
        'function' => function (array $row) use ($op, $baseurl) {
            return $op->valueLink($row['OverCorrelatingValue'], $baseurl);
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('Occurrences'),
        'element' => 'custom',
        'function' => function (array $row) use ($op) {
            return $op->occurrences($row['OverCorrelatingValue']);
        },
        'class' => 'ocv-num',
        'header_class' => 'ocv-num',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Status'),
        'element' => 'custom',
        'function' => function (array $row) use ($op, $limit) {
            return $op->status($row['OverCorrelatingValue'], $limit);
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('Actions'),
        'element' => 'row_actions',
        'data_path' => 'OverCorrelatingValue.id',
        'card_section' => 'extra',
        'actions' => [
            [
                'type' => 'navigate',
                'label' => __('Find the attributes'),
                'icon' => 'magnifying-glass',
                'url' => function (array $row) use ($op, $baseurl) {
                    return $op->searchUrl($row['OverCorrelatingValue'], $baseurl);
                },
            ],
            [
                'type' => 'modal',
                'label' => __('Exclude from correlation'),
                'icon' => 'ban',
                'url' => function (array $row) use ($baseurl) {
                    return $baseurl . '/correlation_exclusions/add/value:' . urlencode((string)$row['OverCorrelatingValue']['value']);
                },
                'requirement' => function (array $row) use ($canExclude) {
                    return $canExclude && empty($row['OverCorrelatingValue']['excluded'])
                        && (string)($row['OverCorrelatingValue']['value'] ?? '') !== '';
                },
            ],
        ],
    ],
];

echo $this->element('genericElements/assetLoader', [
    'css' => ['index-cards', 'over-correlations-index'],
    'js' => ['events-index-cards'],
]);
echo '<div class="dk-index ocv-index">';
echo $this->element('genericElementsBS5/IndexTable/scaffold', [
    'scaffold_data' => [
        'data' => [
            'data' => $data,
            'primary_id_path' => 'OverCorrelatingValue.id',
            'card_element' => 'Correlations/over_correlation_card',
            'card_params' => ['correlationLimit' => $limit],
            'cards_per_row' => 4,
            'filter_bar' => [
                // Drive the bar against overCorrelations instead of /index.
                'action' => 'overCorrelations',
                'custom_actions' => !$canExclude ? [] : [
                    [
                        'id' => 'mass-exclude-button',
                        'label' => __('Exclude'),
                        'icon' => 'ban',
                        'onclick' => sprintf("multiSelectItems('%s/correlations/excludeOverCorrelations', '', 'lg')", $baseurl),
                    ],
                ],
                'children' => [
                    [
                        'type' => 'search',
                        'mode' => 'quickFilter',
                        'name' => 'quickFilter',
                        'placeholder' => __('Enter value to search'),
                    ],
                    [
                        'type' => 'more_filters',
                        'label' => __('More filters'),
                        'children' => array_values(array_filter([
                            $op->scopeList($panelCounts['scope'] ?? [], $panelFilters['scope'] ?? null),
                        ])),
                    ],
                ],
            ],
            'fields' => $fields,
        ],
    ],
    'item_url' => '/correlations'
]);
echo '</div>';
