<?php
$onDemand = !empty($onDemandEngine);
$canExclude = $this->Acl->canAccess('correlation_exclusions', 'add');
$canMassExclude = $canExclude && $this->Acl->canAccess('correlations', 'excludeTopCorrelations');
$topCount = (int)($topCount ?? 0);
$searchOverflow = (int)($searchOverflow ?? 0);
$tp = $this->TopCorrelationProfile;
$cv = $this->CorrelationValue;

$this->set('headerTitle', __('Top correlations'));
$this->set('headerDescriptionHtml', $cv->headerLine(
    $onDemand ? [] : [$tp->rankedPill((int)($rankedAt ?? 0))],
    $onDemand
        ? __('The values carried by the most attributes: the on-demand engine counts attributes, not correlations.')
        : __('The values with the most correlations.')
));
$this->set('headerActions', [
    [
        'type' => 'action',
        'label' => __('Regenerate the ranking'),
        'icon' => 'sync',
        'url' => $baseurl . '/correlations/generateTopCorrelations',
    ],
]);

$fields = [
    [
        'element' => 'checkbox',
        'data_path' => 'Correlation.value_id',
        'card_section' => 'selector',
    ],
    [
        'name' => __('Rank'),
        'data_path' => 'Correlation.rank',
        'element' => 'id',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Value'),
        'element' => 'custom',
        'function' => function (array $row) use ($cv, $baseurl) {
            return $cv->valueLink($row['Correlation']['value'], $baseurl);
        },
        'display_in' => ['table'],
    ],
    [
        'name' => $tp->countName($onDemand),
        'element' => 'custom',
        'function' => function (array $row) use ($tp, $topCount, $onDemand) {
            return $tp->share($row['Correlation'], $topCount, $onDemand);
        },
        'class' => 'crv-num',
        'header_class' => 'crv-num',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Status'),
        'element' => 'custom',
        'function' => function (array $row) use ($tp) {
            return $tp->status($row['Correlation']);
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('Actions'),
        'element' => 'row_actions',
        'data_path' => 'Correlation.value_id',
        'card_section' => 'extra',
        'actions' => [
            [
                'type' => 'navigate',
                'label' => __('Find the attributes'),
                'icon' => 'magnifying-glass',
                'url' => function (array $row) use ($cv, $baseurl) {
                    return $cv->searchUrl($row['Correlation']['value'], $baseurl);
                },
            ],
            [
                'type' => 'modal',
                'label' => __('Exclude from correlation'),
                'icon' => 'ban',
                'url' => function (array $row) use ($baseurl) {
                    return $baseurl . '/correlation_exclusions/add/value:' . urlencode((string)$row['Correlation']['value']);
                },
                'requirement' => function (array $row) use ($canExclude) {
                    return $canExclude && empty($row['Correlation']['excluded'])
                        && (string)($row['Correlation']['value'] ?? '') !== '';
                },
            ],
        ],
    ],
];

echo $this->element('genericElements/assetLoader', [
    'css' => ['index-cards', 'correlation-values'],
    'js' => ['events-index-cards'],
]);
echo '<div class="dk-index crv-index">';
echo $this->element('genericElementsBS5/IndexTable/scaffold', [
    'scaffold_data' => [
        'data' => [
            'data' => $data,
            'primary_id_path' => 'Correlation.value_id',
            'card_element' => 'Correlations/top_correlation_card',
            'card_params' => ['topCount' => $topCount, 'onDemandEngine' => $onDemand],
            'cards_per_row' => 4,
            'filter_bar' => [
                // Drive the bar against top instead of /index.
                'action' => 'top',
                'custom_actions' => !$canMassExclude ? [] : [
                    [
                        'id' => 'mass-exclude-button',
                        'label' => __('Exclude'),
                        'icon' => 'ban',
                        'onclick' => sprintf("multiSelectItems('%s/correlations/excludeTopCorrelations', '', 'lg')", $baseurl),
                    ],
                ],
                'count_html' => $searchOverflow ? $tp->overflowNote($searchOverflow) : null,
                'children' => [
                    [
                        'type' => 'search',
                        'mode' => 'quickFilter',
                        'name' => 'quickFilter',
                        'placeholder' => __('Enter value to search'),
                    ],
                ],
            ],
            'fields' => $fields,
        ],
    ],
    'item_url' => '/correlations'
]);
echo '</div>';
