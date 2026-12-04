<?php
/*
 * A collection's members, as the collection view's Elements tab loads them
 * (CollectionElementsController::index): each drawn by its kind, filtered by
 * a search on what it shows, its kind and the event it comes from.
 */
$collectionId = (int)($collection['id'] ?? 0);
$facets = $elementFacets ?? ['kinds' => [], 'events' => [], 'eventInfo' => []];
$named = $this->request->params['named'] ?? [];

$kindMeta = [
    'Event' => ['misp-icon misp-icon-event misp-simple', 'event', __('Event')],
    'Attribute' => ['misp-icon misp-icon-attribute misp-simple', 'attribute', __('Attribute')],
    'Object' => ['misp-icon misp-icon-object misp-simple', 'object', __('Object')],
    'StandaloneObject' => ['misp-icon misp-icon-object misp-simple', 'object', __('Standalone object')],
    'GalaxyCluster' => ['misp-icon misp-icon-galaxy misp-simple', 'galaxy', __('Galaxy cluster')],
    'AttributeValue' => ['misp-icon misp-icon-value-intelligence misp-simple', 'valueIntelligence', __('Value')],
];
$kinds = $kindHtml = [];
foreach ($kindMeta as $kind => list($icon, $colour, $label)) {
    if (!isset($facets['kinds'][$kind]) && ($named['element_type'] ?? null) !== $kind) {
        continue;
    }
    $kinds[$kind] = $label;
    $kindHtml[$kind] = sprintf('<i class="%s" style="color:var(--bs-%s)"></i><span>%s</span>', h($icon), h($colour), h($label));
}
$events = $eventHtml = [];
foreach ($facets['events'] as $eventId => $count) {
    $info = $facets['eventInfo'][$eventId] ?? '';
    $events[(string)$eventId] = '#' . $eventId . ' ' . $info;
    // One span, so the title is cut before the id
    $eventHtml[(string)$eventId] = '<span><span class="ifp-lv-code">#' . (int)$eventId . '</span> ' . h($info) . '</span>';
}
$picked = $named['event_id'] ?? null;
if (is_scalar($picked) && $picked !== '' && !isset($events[(string)$picked])) {
    $events[(string)$picked] = '#' . $picked;
}

$fields = [
    [
        'element' => 'checkbox',
        'data_path' => 'id',
        'card_section' => 'selector',
    ],
    [
        'name' => __('ID'),
        'sort' => 'id',
        'data_path' => 'id',
        'element' => 'id',
        'card_section' => 'top',
        'display_in' => ['table', 'card'],
    ],
    [
        'name' => __('Element'),
        'sort' => 'element_type',
        'data_path' => 'id',
        'element' => 'collection_member',
        'card_section' => 'title',
        'display_in' => ['table', 'card'],
    ],
    [
        'name' => __('Added'),
        'sort' => 'created',
        'data_path' => 'created',
        'element' => 'collection_member_added',
        'card_section' => 'meta',
        'display_in' => ['table', 'card'],
    ],
    [
        'name' => __('Actions'),
        'data_path' => 'id',
        'element' => 'row_actions',
        'card_section' => 'extra',
        'actions' => [
            [
                'type' => 'modal',
                'label' => __('Remove from the collection'),
                'icon' => 'trash',
                'url' => $baseurl . '/collectionElements/deleteSelection/%id%',
                'class' => 'text-danger',
                'requirement' => 'check_edit_rights',
            ],
        ],
    ],
];

echo $this->element('genericElements/assetLoader', [
    'css' => ['events-index-cards', 'collection-view'],
    'js' => ['events-index-cards'],
]);
// The events index's cards and grid (events-index-cards.css) hang off .dk-index
echo '<div class="dk-index cmk-index">';
echo $this->element('genericElementsBS5/IndexTable/scaffold', [
    'scaffold_data' => [
        'data' => [
            'data' => $data,
            'cards_per_row' => 1,
            'card_element' => 'CollectionElements/index_card',
            'filter_bar' => [
                'base_url' => $baseurl . '/collectionElements/index/' . $collectionId,
                'children' => [
                    [
                        'type' => 'search',
                        'button' => __('Search'),
                        'placeholder' => __('Search the elements: values, titles, why they are here…'),
                        'name' => 'quickFilter',
                        'mode' => 'quickFilter',
                    ],
                    [
                        'type' => 'dropdown',
                        'display' => 'list',
                        'name' => 'element_type',
                        'label' => __('Kind'),
                        'icon' => 'fas fa-shapes',
                        'options' => ['' => __('Any')] + $kinds,
                        'counts' => $facets['kinds'],
                        'html' => $kindHtml,
                    ],
                    [
                        'type' => 'dropdown',
                        'display' => 'list',
                        'name' => 'event_id',
                        'label' => __('Source event'),
                        'icon' => 'misp-icon misp-icon-event misp-simple',
                        'options' => ['' => __('Any')] + $events,
                        'counts' => $facets['events'],
                        'html' => $eventHtml,
                        'fold' => 8,
                    ],
                ],
                'delete' => '/deleteSelection',
            ],
            'fields' => $fields,
        ],
    ],
    'item_url' => '/collectionElements',
]);
echo '</div>';
