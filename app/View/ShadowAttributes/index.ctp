<?php
// Title of the index displayed in the header section
$headerTitle = __('Proposals');

// Description displayed under the title in the header section
$headerDescription = __('');

$headerActions = [];

$this->set('headerTitle', $headerTitle);
$this->set('headerDescription', $headerDescription);
$this->set('headerActions', $headerActions);
$pp = $this->ProposalProfile;

/**
 * ==============================================================
 * Definition of fields displayed in the scaffold
 * ==============================================================
 */

$fields = [
    [
        'element' => 'checkbox',
        'data_path' => 'ShadowAttribute.id',
        'card_section' => 'selector',
    ],
    [
        'name' => __('ID'),
        'sort' => 'id',
        'data_path' => 'ShadowAttribute.id',
        'element' => 'id',
        'display_in' => ['table'],
    ],
    // The event the proposal is for, a peek on hover.
    [
        'name' => __('Event'),
        'sort' => 'Event.id',
        'data_path' => 'Event.id, Event.info',
        'element' => 'event_peek',
        'header_class' => 'idx-col-event_peek',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Proposed value'),
        'sort' => 'value',
        'data_path' => 'ShadowAttribute.value',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Category'),
        'sort' => 'category',
        'data_path' => 'ShadowAttribute.category',
        'element' => 'category',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Type'),
        'sort' => 'type',
        'data_path' => 'ShadowAttribute.type',
        'element' => 'type',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Proposal by'),
        'data_path' => 'Org',
        'element' => 'organisation',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Proposal'),
        'sort' => 'old_id',
        'element' => 'custom',
        'function' => function (array $row) use ($pp) {
            return $pp->kindPill($row['ShadowAttribute']);
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('Actions'),
        'element' => 'row_actions',
        'data_path' => 'ShadowAttribute.event_id',
        'card_section' => 'extra',
        'actions' => [
            [
                'type' => 'navigate',
                'label' => __('View Event'),
                'icon' => 'eye',
                'url' => $baseurl . '/events/view/%id%/focus:%focus%',
                'url_params_data_paths' => ['focus' => 'ShadowAttribute.uuid'],
            ],
        ],
    ],
];

/**
 * ==============================================================
 * Call the generic scaffold
 * ==============================================================
 *
 * The proposals index defaults to "All Events" (the controller sets
 * $all = 1 when no `all` named param is provided). The legacy
 * My Org's Events / All Events toggle is replaced by a single
 * "My org's events" button in the filter bar, mirroring the events
 * index: the button links to `all:0`, and the default (no filter) /
 * "Clear all" resets back to all events.
 */

echo $this->element('genericElements/assetLoader', [
    'css' => ['index-cards', 'attributes-index', 'proposals-index'],
    'js' => ['events-index-cards'],
]);
echo $this->element('genericElementsBS5/IndexTable/scaffold', [
    'scaffold_data' => [
        'data' => [
            'data' => $shadowAttributes,
            'card_element' => 'ShadowAttributes/index_card',
            'card_params' => ['targets' => $proposalTargets ?? []],
            'cards_per_row' => ['' => 1, 'lg' => 2, 'xxl' => 3, 'xxxxl' => 4],
            'row_dblclick_url' => function (array $row) use ($baseurl) {
                return $baseurl . '/events/view/' . (int)$row['ShadowAttribute']['event_id']
                    . '/focus:' . rawurlencode((string)$row['ShadowAttribute']['uuid']);
            },
            'filter_bar' => [
                'pull' => 'right',
                'children' => [
                    [
                        'type' => 'search',
                        'button' => __('Search'),
                        'placeholder' => __('Enter value to search'),
                        'name' => 'searchall',
                        'mode' => 'legacy',
                    ],
                    [
                        'type' => 'button',
                        'label' => __('Org events'),
                        'icon' => 'misp-icon misp-icon-organisation misp-simple',
                        'class' => 'btn btn-primary',
                        'url' => $baseurl . '/shadow_attributes/index/all:0',
                    ],
                ],
            ],
            'fields' => $fields,
            'primary_id_path' => 'ShadowAttribute.event_id',
        ]
    ],
    'item_url' => '/shadow_attributes'
]);
