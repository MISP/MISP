<?php
App::uses('ValueUrlTool', 'Tools/ValueIntelligence');

// Title of the index displayed in the header section, leaving it empty will fallback to controller name
$headerTitle = __('');

// Description displayed under the title in the header section, leave empty if not needed
$headerDescription = __('');

// Actions displayed as buttons in the header section, leave empty if not needed
$headerActions = [];

$this->set('headerTitle', $headerTitle);
$this->set('headerDescription', $headerDescription);
$this->set('headerActions', $headerActions);


// Temporary fix to avoid errors as these variables are defined in AttributesController
$categoryOptions = isset($categoryOptions) ? $categoryOptions : null;
$typeOptions = isset($typeOptions) ? $typeOptions : null;
$orgOptions = isset($orgOptions) ? $orgOptions : null;
$tagOptions = isset($tagOptions) ? $tagOptions : null;
$galaxyOptions = isset($galaxyOptions) ? $galaxyOptions : null;

/**
 * ==============================================================
 * Definition of fields displayed in the scaffold
 * ==============================================================
 *
 * Possible fields for each entry:
 *
 * - name           : Label displayed in the table
 * - sort           : Database field used for sorting
 * - data_path      : Path to the data in the $events array
 * - element        : Template used for rendering
 * - url            : Associated link (supports %id%)
 * - card_section   : Display section in card mode
 * - display_in     : ['table', 'card']
 * - mode           : Specific option for certain elements (ex: timestamp)
 * - actions        : Available actions (for element = selector)
 *
 * Fields specific to actions:
 *
 * - type           : modal | navigate | toggle | copy | divider | intelGraph
 * - items          : intelGraph only: fn($row) → the records the add control acts on
 * - label          : Displayed text
 * - label_on/off   : Text for toggle
 * - icon           : FontAwesome icon
 * - icon_on/off    : Toggle icon
 * - url            : URL (supports %id% and %action%), or fn($row) → URL
 * - data_path      : Value to copy (for type = copy)
 * - copy_message   : Toast text shown after copy (for type = copy)
 * - class          : CSS class
 * - requirement    : Permission check function
 * - state_path     : Path to the boolean value (toggle)
 */

$firstRow   = !empty($attributes) ? reset($attributes) : [];
$model      = !empty($firstRow['Attribute']) ? 'Attribute' : null;
$_canModify = !empty($mayModify);
$_canPropose = !empty($me['Role']['perm_add']);
$_canAnalystData = !empty($me['Role']['perm_analyst_data']);
$_canGraph = $this->Acl->canAccess('collectionElements', 'addItems');
// Enrichment / Cortex expansion (misp-modules): the "Enrich" actions are only
// offered when the matching services plugin is enabled and the user can add data.
$_enrichmentEnabled = (bool)Configure::read('Plugin.Enrichment_services_enable');
$_cortexEnabled = (bool)Configure::read('Plugin.Cortex_services_enable');
$inEventView = empty($show_event_id) && !empty($event['Event']['id']);
// Extended / extending event view: rows can belong to any event of the merged
// set, so each one says where it comes from and wears its origin's accent.
$extensionEvents = $extensionEvents ?? [];
$inExtensionView = count($extensionEvents) > 1;

$path = function($field) use ($model) {
    if (empty($model)) return $field;
    if (empty($field)) return $model;
    return $model . '.' . $field;
};

// The table draws an attribute's labels as the events index's lanes.
App::uses('AttributeLanes', 'Tools/EventOverview');
App::uses('MispAttribute', 'Model');
$attributes = AttributeLanes::attach($attributes ?? [], $me, $model);

$canTagAttr = false;
if (empty($show_event_id) && !empty($event['Event']['id'])) {
    $canTagAttr = $this->Acl->canModifyTag($event, true);
}

// In an extended / extending view a row may belong to an event you cannot
// touch, so the row actions ask the origin event rather than the one whose
// page you are on.
$_rowMayModify = function ($row) use ($_canModify, $inExtensionView, $extensionEvents) {
    if (!$inExtensionView) {
        return $_canModify;
    }
    $origin = $extensionEvents[(int)($row['event_id'] ?? 0)] ?? null;
    return $origin !== null && !empty($origin['mayModify']);
};
// On the event page, a row of an event the user may not modify is enriched
// into their organisation's extension of it, so adding is enough.
$_rowMayEnrich = function ($row) use ($_rowMayModify, $_canPropose, $inEventView) {
    return $_rowMayModify($row) || ($inEventView && $_canPropose);
};
$_enrichSuffix = $inExtensionView
    ? '/extendedIds:' . implode(',', array_map('intval', array_keys($extensionEvents)))
    : '';
$_rowMayTag = function ($row) use ($canTagAttr, $inExtensionView, $extensionEvents) {
    if (!$inExtensionView) {
        return $canTagAttr;
    }
    $origin = $extensionEvents[(int)($row['event_id'] ?? 0)] ?? null;
    return $origin !== null && !empty($origin['mayModifyTag']);
};

$fields = [
    [
        'element' => 'checkbox',
        'data_path' => 'Attribute.id',
        'card_section' => 'selector',
        'graph_item' => function ($row) use ($path) {
            if (!empty(Hash::get($row, $path('deleted')))) {
                return null;
            }
            return ['type' => 'Attribute', 'uuid' => Hash::get($row, $path('uuid')), 'label' => Hash::get($row, $path('value'))];
        },
    ]
];

// Rows from any event say which, before their value: its id and icon, a peek of it on hover.
// A card has it in its head, where the event's own tab shows the distribution.
if (!empty($show_event_id)) {
    $fields[] = [
        'name' => __('Event'),
        'sort' => 'Attribute.event_id',
        'element' => 'event_peek',
        'data_path' => 'Event.id, Event.info',
        'header_class' => 'idx-col-event_peek',
        'card_section' => 'event',
        'display_in' => ['table', 'card'],
    ];
}

// Inside an event every row shares the event's distribution unless set
// apart, so the column is there; the instance-wide index leaves it out.
if ($inEventView) {
    $fields[] = [
        'name' => __('Distribution'),
        'header_html' => '<i class="fas fa-share-nodes"></i>',
        'header_title' => __('Distribution'),
        'data_path' => $path('distribution'),
        'element' => 'distribution',
        'display_in' => ['table']
    ];
}

// Object attributes listed among the standalone ones (the instance-wide
// index, an event's flattened tab) say which object holds them: a chip leading
// the value, opening the object's peek, and the relation after the category,
// as the objects index lists them. A card has a slot of its own for both.
$flattened = $inEventView && !empty($flatten);
$objectField = [
    'name' => __('Object'),
    'data_path' => $inEventView ? $path('Object') : 'Object',
    'element' => 'attribute_object',
    'relation_path' => $path('object_relation'),
    'uuid_path' => $path('uuid'),
    'event_id_path' => $path('event_id'),
    'card_section' => 'relation',
];

// In the event's Attributes tab a row's value, category and type change in
// place (js/attribute-inline-edit.js), locked as the edit form locks them: an
// object's attribute keeps its category and type, an attachment its type and
// value.
$_inlineEdit = function ($row, $field) use ($inEventView, $model, $_rowMayModify) {
    $attribute = $model === null ? $row : ($row[$model] ?? []);
    if (!$inEventView || !$_rowMayModify($attribute)
        || !empty($attribute['deleted']) || !empty($row['is_proposal'])) {
        return 0;
    }
    if ($field !== 'value' && !empty($attribute['object_id'])) {
        return 0;
    }
    $attachment = array_merge(MispAttribute::ZIPPED_DEFINITION, MispAttribute::UPLOAD_DEFINITIONS);
    if ($field !== 'category' && in_array($attribute['type'] ?? '', $attachment, true)) {
        return 0;
    }
    return (int)($attribute['id'] ?? 0);
};

$fields = array_merge($fields, [
    [
        'name' => __('Value'),
        'data_path' => $path(''),
        'element' => 'attribute_value',
        'edit' => $_inlineEdit,
        'show_distribution' => false,
        // The one cell that wraps, up to about two lines.
        'value_cap' => 128,
        'object' => $flattened || !empty($show_event_id) ? $objectField + ['compact' => true] : null,
        'card_section' => 'value',
        'display_in' => ['table', 'card']
    ],
]);

if ($flattened || !empty($show_event_id)) {
    $fields[] = $objectField + ['display_in' => ['card']];
}

$fields = array_merge($fields, [
    [
        'name' => __('Category'),
        'sort' => $path('category'),
        'data_path' => $path('category'),
        'element' => 'category',
        'relation_path' => $path('object_relation'),
        'edit' => $_inlineEdit,
        'card_section' => 'category',
        'display_in' => ['table', 'card']
    ],
    [
        'name' => __('Type'),
        'sort' => $path('type'),
        'data_path' => $path('type'),
        'element' => 'type',
        'edit' => $_inlineEdit,
        'card_section' => 'type',
        'display_in' => ['table', 'card']
    ],
]);


// A table's lanes, as the events index's (Elements/Events/index.ctp); adding
// a label goes through the + ending the classification lane.
$ei = $this->EventIndex;
$lane = function ($key, $lane, $title = null, $add = null) use ($ei) {
    return [
        'name' => $ei->laneLabel($lane),
        'header_html' => '<span class="te-lanecap"' . ($title ? ' title="' . h($title) . '"' : '') . '>'
            . $ei->laneIcon($lane) . '<span>' . h($ei->laneLabel($lane)) . '</span></span>',
        'element' => 'event_lane',
        'lane' => $lane,
        'add' => $add,
        'class' => 'te-lane te-c-' . $key,
        'header_class' => 'te-lane te-c-' . $key,
        'display_in' => ['table'],
    ];
};
$laneAdd = function ($row) use ($model, $_rowMayTag, $baseurl) {
    if (!empty($row['is_proposal']) || !$_rowMayTag($row)) {
        return [];
    }
    return AttributeLanes::addMenu($model === null ? $row : ($row[$model] ?? []), $baseurl);
};

$fields = array_merge($fields, [
    $lane('attrib', 'attribution'),
    $lane('behav', 'behaviour', __('ATT&CK techniques, then mitigations')),
    $lane('classif', 'classification', __('Markings, other clusters and tags'), $laneAdd),
    [
        'name' => __('Tags'),
        'data_path' => $path('AttributeTag'),
        'element' => 'tag_list',
        'plan' => $labelPlan ?? null,
        'card_section' => 'tags',
        'display_in' => ['card'],
        // Cell actions are handled by the tag_list element
        'add_tag' => $_rowMayTag,
        'add_tag_url' => $baseurl . '/attributes/editAttributeTags/%id%',
        'add_tag_id_path' => $path('id'),
        'add_relationship_url' => $baseurl
            . '/attributes/editAttributeTagRelationships/%id%',
    ],
    [
        'name' => __('Galaxy'),
        'data_path' => $path('Galaxy'),
        'element' => 'galaxy',
        'plan' => $labelPlan ?? null,
        'card_section' => 'galaxies',
        'display_in' => ['card'],
        // Cell actions are handled by the galaxy element
        'add_galaxy' => $_rowMayTag,
        'add_galaxy_url' => $baseurl . '/attributes/editAttributeGalaxies/%id%',
        'add_galaxy_id_path' => $path('id'),
        'add_galaxy_relationship_url' => $baseurl
            . '/attributes/editAttributeGalaxyRelationships/%id%',
    ],
    [
        'name' => __('IDS'),
        'header_html' => '<i class="fas fa-shield-halved"></i>',
        'header_title' => __('IDS'),
        'header_class' => 'text-center',
        'class' => 'text-center',
        'data_path' => $path('to_ids'),
        'element' => 'ids',
        'display_in' => ['table']
    ],
    [
        'name' => __('Correlate'),
        'header_html' => '<i class="fas fa-link"></i>',
        'header_title' => __('Correlate'),
        'header_class' => 'text-center',
        'class' => 'text-center',
        'data_path' => $path('disable_correlation'),
        'element' => 'correlate',
        'display_in' => ['table']
    ],
    [
        'name' => __('Related Events'),
        'header_html' => h(__('Related')),
        'header_title' => __('Related Events'),
        'element' => 'relatedEvents',
        'max_visible' => 2,
        'card_section' => 'related',
        'display_in' => ['table', 'card']
    ],
    [
        'name' => __('Feed hits'),
        'header_html' => h(__('Feeds')),
        'header_title' => __('Feed hits'),
        'element' => 'feedHits',
        'card_section' => 'feeds',
        'display_in' => ['table', 'card']
    ],
    [
        'name' => __('Sightings'),
        'element' => 'sightings',
        'sightings' => isset($sightingsData) ? $sightingsData : ['data' => [], 'csv' => []],
        'card_section' => 'sightings',
        'display_in' => ['table', 'card']
    ],
    [
        'name' => __('Analyst data'),
        'header_html' => h(__('Analyst')),
        'header_title' => __('Analyst data'),
        'element' => 'analyst_data_badges',
        'note_path' => $path('Note'),
        'opinion_path' => $path('Opinion'),
        'relationship_path' => $path('Relationship'),
        'relationship_inbound_path' => $path('RelationshipInbound'),
        'uuid_path' => $path('uuid'),
        'object_type' => 'Attribute',
        'card_section' => 'analyst',
        'display_in' => ['table', 'card'],
    ],
    [
        'name' => __('Actions'),
        'header_html' => '',
        'header_title' => __('Actions'),
        'element' => 'row_actions',
        'data_path' => 'Attribute.id',
        'card_section' => 'actions',
        'actions' => [
            [
                'type' => 'navigate',
                'label' => __('Open value intelligence'),
                'icon' => 'misp-icon misp-icon-value-intelligence misp-simple',
                'url' => function ($row) use ($path, $baseurl) {
                    return $baseurl . '/values/view/'
                        . ValueUrlTool::address(Hash::get($row, $path('value')));
                },
                'requirement' => function ($row) use ($path) {
                    return empty($row['is_proposal'])
                        && (string)Hash::get($row, $path('value')) !== '';
                }
            ],
            [
                'type' => 'copy',
                'label' => __('Copy UUID'),
                'icon' => 'copy',
                'data_path' => $path('uuid'),
                'copy_message' => __('UUID copied to clipboard'),
            ],
            [
                'type' => 'divider',
                'requirement' => function($row) use ($_rowMayModify) {
                    return $_rowMayModify($row) && empty($row['is_proposal']);
                }
            ],
            [
                'type' => 'modal',
                'label' => __('Edit'),
                'icon' => 'pen-to-square',
                'url' => $baseurl . '/attributes/edit/%id%',
                'requirement' => function($row) use ($_rowMayModify) {
                    return $_rowMayModify($row) && empty($row['deleted']) && empty($row['is_proposal']);
                }
            ],
            [
                'type' => 'modal',
                'label' => __('Restore'),
                'icon' => 'rotate-left',
                'url' => $baseurl . '/attributes/restore/%id%',
                'class' => 'text-success',
                'requirement' => function($row) use ($_rowMayModify) {
                    return $_rowMayModify($row) && !empty($row['deleted']) && empty($row['is_proposal']);
                }
            ],
            [
                'type' => 'modal',
                'label' => __('Delete permanently'),
                'icon' => 'trash',
                'url' => $baseurl . '/attributes/delete/%id%/1',
                'class' => 'text-danger',
                'requirement' => function($row) use ($_rowMayModify) {
                    return $_rowMayModify($row) && !empty($row['deleted']) && empty($row['is_proposal']);
                }
            ],
            [
                'type' => 'modal',
                'label' => __('Delete'),
                'icon' => 'trash',
                'url' => $baseurl . '/attributes/delete/%id%',
                'class' => 'text-danger',
                'requirement' => function($row) use ($_rowMayModify) {
                    return $_rowMayModify($row) && empty($row['deleted']) && empty($row['is_proposal']);
                }
            ],
            [
                'type' => 'divider',
                'requirement' => function($row) use ($_rowMayModify, $_rowMayEnrich, $_enrichmentEnabled, $_cortexEnabled) {
                    return (($_rowMayEnrich($row) && $_enrichmentEnabled) || ($_rowMayModify($row) && $_cortexEnabled))
                        && empty($row['deleted']) && empty($row['is_proposal']);
                }
            ],
            [
                'type' => 'modal',
                'label' => __('Enrich'),
                'icon' => 'fas fa-wand-magic-sparkles text-enrichment',
                'url' => $baseurl . '/events/queryEnrichment/%id%/0/Enrichment/Attribute' . $_enrichSuffix,
                'requirement' => function($row) use ($_rowMayEnrich, $_enrichmentEnabled) {
                    return $_rowMayEnrich($row) && $_enrichmentEnabled && empty($row['deleted']) && empty($row['is_proposal']);
                }
            ],
            [
                'type' => 'modal',
                'label' => __('Enrich (Cortex)'),
                'icon' => 'eye',
                'url' => $baseurl . '/events/queryEnrichment/%id%/0/Cortex/Attribute',
                'requirement' => function($row) use ($_rowMayModify, $_cortexEnabled) {
                    return $_rowMayModify($row) && $_cortexEnabled && empty($row['deleted']) && empty($row['is_proposal']);
                }
            ],
            [
                'type' => 'divider',
                'requirement' => function($row) use ($_canPropose) {
                    return $_canPropose && empty($row['is_proposal']) && empty($row['deleted']);
                }
            ],
            [
                'type' => 'modal',
                'label' => __('Propose change'),
                'icon' => 'comment-dots',
                'url' => $baseurl . '/shadow_attributes/edit/%id%',
                'requirement' => function($row) use ($_canPropose) {
                    return  $_canPropose && empty($row['is_proposal']) && empty($row['deleted']);
                }
            ],
            [
                'type' => 'divider',
                'requirement' => function($row) use ($inEventView, $_canAnalystData) {
                    return $inEventView && $_canAnalystData && empty($row['deleted']) && empty($row['is_proposal']);
                }
            ],
            [
                'type' => 'modal',
                'label' => __('Add note'),
                'icon' => 'text-accent misp-icon misp-icon-analyst-note misp-simple',
                'url' => $baseurl . '/analystData/add/Note/%uuid%/Attribute',
                'url_params_data_paths' => ['uuid' => $path('uuid')],
                'requirement' => function($row) use ($inEventView, $_canAnalystData) {
                    return $inEventView && $_canAnalystData && empty($row['deleted']) && empty($row['is_proposal']);
                }
            ],
            [
                'type' => 'modal',
                'label' => __('Add opinion'),
                'icon' => 'text-success misp-icon misp-icon-analyst-opinion misp-simple',
                'url' => $baseurl . '/analystData/add/Opinion/%uuid%/Attribute',
                'url_params_data_paths' => ['uuid' => $path('uuid')],
                'requirement' => function($row) use ($inEventView, $_canAnalystData) {
                    return $inEventView && $_canAnalystData && empty($row['deleted']) && empty($row['is_proposal']);
                }
            ],
            [
                'type' => 'modal',
                'label' => __('Add relationship'),
                'icon' => 'text-correlation fas fa-diagram-project',
                'url' => $baseurl . '/analystData/add/Relationship/%uuid%/Attribute',
                'url_params_data_paths' => ['uuid' => $path('uuid')],
                'requirement' => function($row) use ($inEventView, $_canAnalystData) {
                    return $inEventView && $_canAnalystData && empty($row['deleted']) && empty($row['is_proposal']);
                }
            ],
            [
                'type' => 'divider',
                'requirement' => function($row) use ($_canGraph) {
                    return $_canGraph && empty($row['deleted']) && empty($row['is_proposal']);
                }
            ],
            [
                'type' => 'intelGraph',
                'items' => function ($row) use ($path) {
                    return [['type' => 'Attribute', 'uuid' => Hash::get($row, $path('uuid')), 'label' => Hash::get($row, $path('value'))]];
                },
                'requirement' => function($row) use ($_canGraph) {
                    return $_canGraph && empty($row['deleted']) && empty($row['is_proposal']);
                }
            ]
        ]
    ]
]);



/**
 * ==============================================================
 * Call the generic scaffold
 * ==============================================================
 *
 * Main parameters:
 *
 * - scaffold_data.data.data       : Main dataset
 * - scaffold_data.data.filter_bar    : Filter bar configuration
 * - scaffold_data.data.fields     : Column definitions
 * - item_url                     : Base URL for pagination / filters
 */

$children = [
    array_merge(
        [
            'type' => 'search',
            'button' => 'Search',
            'placeholder' => __('Filter by attribute value, UUID or comment'),
        ],
        $inEventView ? ['mode' => 'legacy', 'name' => 'searchFor'] : []
    )
];

// Inside an event the attribute tab reloads itself over ajax and drives its own
// URLs (Events/view_attributes.ctp). The global index has no such wrapper: its
// controls write the filters AttributesController::index() harvests, and they
// write them into the query string rather than into named URL segments - an
// attribute value is free text, and `https://host/path/` cannot survive as a
// path segment (see the `transport` note in filter_bar.ctp). This is the same
// reason attributes/search POSTs its expression field.
// The global index matches words starting with the term (value_search, through
// the index); `value` still matches anywhere, and a page opened with it keeps
// that mode until the reader switches back.
$valueNotice = '';
if (!$inEventView) {
    $valueQuery = $this->request->query ?? [];
    $containsTerm = $valueQuery['value'] ?? ($this->request->params['named']['value'] ?? null);
    $wordTerm = $valueQuery['value_search'] ?? null;
    $valueMode = $wordTerm === null && is_string($containsTerm) && $containsTerm !== '' ? 'contains' : 'words';
    $children[0]['mode'] = 'legacy';
    $children[0]['name'] = $valueMode === 'contains' ? 'value' : 'value_search';
    $children[0]['chip_label'] = __('Value');
    $children[0]['placeholder'] = __('Filter by attribute value');
    $valueTerm = $valueMode === 'contains' ? $containsTerm : $wordTerm;
    if (is_string($valueTerm) && $valueTerm !== '' && strpos($valueTerm, '%') === false) {
        $switchQuery = array_diff_key($valueQuery, array_flip(['value', 'value_search', 'page']));
        $switchQuery[$valueMode === 'contains' ? 'value_search' : 'value'] = $valueTerm;
        $valueNotice = $this->element('Attributes/value_match_notice', [
            'mode' => $valueMode,
            'term' => $valueTerm,
            'switchUrl' => $baseurl . '/attributes/index?' . http_build_query($switchQuery),
        ]);
    }
} else {
    // Inside an event the tab filters on `searchFor:`. Naming it here is what
    // lets the bar render the term back into the box.
    $children[0]['mode'] = 'legacy';
    $children[0]['name'] = 'searchFor';
}

App::uses('AttributeFilterPanel', 'Tools');
App::uses('IndexPicker', 'Tools');

if (!empty($show_filters)) {
    $children[] = [
        'type' => 'button',
        'label' => __('My attributes'),
        'icon' => 'misp-icon misp-icon-user1 misp-simple',
        'class' => 'btn btn-primary',
        'url' => $baseurl . '/attributes/index?email=' . urlencode($me['email'])
    ];
    // With the creator org picker, the reader's own org heads its list instead.
    if (!IndexPicker::canPickOrgs($me)) {
        $myOrg = !empty($me['Organisation']['name'])
            ? $me['Organisation']['name']
            : $me['org_id'];
        $children[] = [
            'type' => 'button',
            'label' => __('Org attributes'),
            'icon' => 'misp-icon misp-icon-organisation misp-simple',
            'class' => 'btn btn-primary',
            'url' => $baseurl . '/attributes/index?org=' . urlencode($myOrg)
        ];
    }
}

$filterLabels = $filterLabels ?? ['org' => [], 'tag' => [], 'galaxy' => []];
/*
 * The global index's filters go through restSearch, which takes several values
 * joined with || and ! to exclude one; the event tab's take one value, except
 * `type`, which takes a comma list.
 */
$pickerSettings = $inEventView
    ? ['type' => ['separator' => ',']]
    : ['category' => ['separator' => '||'], 'type' => ['separator' => '||']];
$remotePickers = [];
if (!$inEventView && IndexPicker::canPickOrgs($me)) {
    $remotePickers[] = [
        'type' => 'picker',
        'name' => 'org',
        'label' => __('Creator Org'),
        'icon' => 'misp-icon misp-icon-organisation misp-simple',
        'source' => $baseurl . '/organisations/pickerSearch',
        'separator' => '||',
        'exclude' => true,
        'resolved' => $filterLabels['org'],
        'suggest' => IndexPicker::orgSuggestions($me, Hash::extract($attributes ?? [], '{n}.Event.Orgc')),
    ];
}
$remotePickers[] = [
    'type' => 'picker',
    'name' => 'tags',
    'label' => __('Tags'),
    'icon' => 'fas fa-tag',
    'source' => $baseurl . '/tags/pickerSearch',
    'resolved' => $filterLabels['tag'],
] + ($inEventView ? ['single' => true] : [
    'separator' => '||',
    'exclude' => true,
    'hint' => __('Attribute or event tags.'),
    'browser' => [
        'kind' => 'tag',
        'scopes' => $baseurl . '/tags/pickerScopes',
        'tree' => $baseurl . '/tags/pickerTree',
    ],
]);
// The event tab filters on a whole galaxy; here on clusters, as on the events index.
if (!$inEventView) {
    $remotePickers[] = [
        'type' => 'picker',
        'name' => 'galaxy',
        'label' => __('Galaxy'),
        'icon' => 'misp-icon misp-icon-galaxy misp-simple',
        'source' => $baseurl . '/galaxy_clusters/pickerSearch',
        'separator' => '||',
        'exclude' => true,
        'resolved' => $filterLabels['galaxy'],
        'hint' => __('Clusters attached to the attribute or its event.'),
        'browser' => [
            'kind' => 'galaxy',
            'scopes' => $baseurl . '/galaxies/pickerScopes',
        ],
    ];
}
// Org, tags and galaxy sit with the other attribute filters of the panel.
foreach ($remotePickers as $i => $picker) {
    $remotePickers[$i]['group'] = __('Attributes');
}
foreach (AttributeFilterPanel::children(
    compact('categoryOptions', 'typeOptions', 'orgOptions')
        + ['galaxyOptions' => $inEventView ? ($galaxyOptions ?? null) : null],
    $inEventView
) as $filter) {
    $children[] = $filter + ($pickerSettings[$filter['name']] ?? []);
    if ($filter['name'] === 'type') {
        $children = array_merge($children, $remotePickers);
        $remotePickers = [];
    }
}
$children = array_merge($children, $remotePickers);

if (empty($show_event_id) && !empty($event['Event']['id'])) {
    $attrEventId     = $event['Event']['id'];
    $namedParams     = $this->request->params['named'] ?? [];
    $currentDeleted  = (int)($namedParams['deleted'] ?? 0);
    $currentProposal = (int)($namedParams['proposal'] ?? 0);
    // deleted:2 is "only the soft-deleted ones"
    $toggleDeleted   = $currentDeleted ? 0 : 2;
    $toggleProposal  = $currentProposal ? 0 : 1;
    $attrBaseUrl     = $baseurl . '/events/viewAttributes/' . $attrEventId
        . ($extensionSuffix ?? '');

    // The toggles keep every other filter of the tab.
    App::uses('IndexFilterState', 'Tools');
    $tabState = new IndexFilterState(
        $attrBaseUrl,
        array_diff_key($namedParams, array_flip(['extended', 'extending']))
    );
    $deletedUrl  = $tabState->url(['deleted' => $toggleDeleted ?: null]);
    $proposalUrl = $tabState->url(['proposal' => $toggleProposal ?: null]);
    if (!$flattened && empty($tabState->filters())) {
        $emptyMessage = __('No standalone attributes. Switch on Object attributes to list those held in objects.');
    }

    $children[] = [
        'type' => 'button',
        'in_bar' => true,
        'url' => $tabState->url(['flatten' => $flattened ? null : 1]),
        'id' => 'attr-flatten-toggle',
        'icon' => 'misp-icon misp-icon-object misp-simple',
        'label' => __('Object attributes'),
        'title' => $flattened
            ? __('List the standalone attributes only')
            : __('Also list the attributes held in objects'),
        'pressed' => $flattened,
    ];

    $children[] = [
        'type'  => 'button',
        'url'   => $proposalUrl,
        'class' => 'btn attr-proposal-toggle ' . ($currentProposal ? 'btn-warning' : 'btn-outline-warning'),
        'id' => 'attr-proposal-toggle',
        'icon'  => 'fas fa-comment-dots',
        'label' => __('Proposals'),
        'count' => (int)($proposalCount ?? 0),
        'pressed' => (bool)$currentProposal,
    ];

    $children[] = [
        'type'  => 'button',
        'url'   => $deletedUrl,
        'class' => 'btn attr-deleted-toggle ' . ($currentDeleted ? 'btn-danger' : 'btn-outline-danger'),
        'id' => 'attr-deleted-toggle',
        'icon'  => 'fas fa-trash',
        'label' => __('Deleted'),
        'count' => (int)($deletedCount ?? 0),
        'pressed' => (bool)$currentDeleted,
    ];
}


$filterBar = [
    'pull' => 'right',
    'children' => $children,
    'soft_delete' => '/deleteSelection',
    'chips' => [
        'labels' => [
            'deleted' => __('Deleted'),
            'proposal' => __('Proposals'),
            'warninglist' => __('Warninglist'),
            'email' => __('Creator'),
        ],
        'values' => [
            'deleted' => ['1' => __('included'), '2' => __('only')],
            'proposal' => ['1' => __('only')],
        ],
        // Its own switch on the bar says it, and "Clear all" keeps it
        'scope' => ['flatten'],
    ],
];
if ($inEventView) {
    $filterBar['base_url'] = $baseurl . '/events/viewAttributes/' . $event['Event']['id'] . ($extensionSuffix ?? '');
} else {
    // The instance-wide index is the heaviest query MISP pages: a picker asks first.
    $filterBar['apply'] = 'draft';
}

// Mass actions beside delete. A soft-deleted row can only be deleted for good,
// and edit / object / relationship are scoped to the event whose page this is,
// so an extended view (rows from several events) offers tagging only.
$massActions = [];
$showingDeleted = !empty($this->request->params['named']['deleted']);
if ($inEventView && !$showingDeleted) {
    $massEventId = (int)$event['Event']['id'];
    if ($_canModify && !$inExtensionView) {
        $massActions['mass_edit'] = '/attributes/getMassEditForm/' . $massEventId;
    }
    if ($canTagAttr) {
        $massActions['mass_tag'] = '/attributes/tagSelection';
        $massActions['mass_cluster'] = '/attributes/galaxySelection';
    }
    if ($_canModify && !$inExtensionView) {
        $massActions['mass_object'] = '/objects/proposeObjectsFromAttributes/' . $massEventId;
        $massActions['mass_relationship'] = '/objectReferences/bulkAdd/' . $massEventId;
    }
}

if (!$showingDeleted) {
    $massActions['mass_sighting'] = true;
}
if ($_canGraph) {
    $massActions['mass_graph'] = true;
}

if (!$inEventView) {
    $filterBar['transport'] = 'query';
    $queryFilters = array_diff_key(
        $this->request->query ?? [],
        array_flip(['page', 'limit', 'sort', 'direction'])
    );
    $this->Paginator->options(['url' => ['?' => $queryFilters]]);
}

// The lanes' chips, +N and popover are the events index's.
echo $this->element('genericElements/assetLoader', [
    'css' => ['index-cards', 'events-index-table'],
    'js' => $inEventView ? ['events-index-cards', 'attribute-inline-edit'] : ['events-index-cards'],
]);
echo '<div class="dk-lanes">';
echo $this->element('genericElementsBS5/IndexTable/scaffold', [
    'scaffold_data' => [
        'data' => [
            'data' => $attributes,
            'table_class' => 'ai-table',
            // Where the lanes' popover finds its template
            'row_data_callable' => function ($row) {
                return ['dk-root' => '1'];
            },
            'cards_per_row' => ['' => 1, 'lg' => 2, 'xxl' => 3, 'xxxxl' => 4],
            'card_element' => 'Attributes/index_card_tile',
            'primary_id_path' => $path('id'),
            'row_class_callable' => function($row) use ($inExtensionView, $extensionEvents) {
                $classes = [];
                if (!empty($row['is_proposal'])) {
                    $classes[] = 'attr-proposal-row';
                } elseif (!empty($row['deleted'])) {
                    $classes[] = 'attr-deleted';
                }
                if ($inExtensionView) {
                    $origin = $extensionEvents[(int)($row['event_id'] ?? 0)] ?? null;
                    if ($origin !== null && $origin['role'] !== 'self') {
                        $classes[] = 'evt-extension-row';
                    }
                }
                return implode(' ', $classes);
            },
            'row_style_callable' => function($row) use ($inExtensionView, $extensionEvents) {
                if (!$inExtensionView) {
                    return '';
                }
                $origin = $extensionEvents[(int)($row['event_id'] ?? 0)] ?? null;
                if ($origin === null || $origin['role'] === 'self') {
                    return '';
                }
                return sprintf(
                    '--extension-tint:%s;--extension-accent:%s;',
                    $origin['palette']['sectionBg'],
                    $origin['palette']['badgeBorder']
                );
            },
            'row_marker_callable' => function($row) use ($inExtensionView) {
                if (!$inExtensionView) {
                    return '';
                }
                return $this->element('Events/View/extension_band', [
                    'event_id' => $row['event_id'] ?? 0,
                ]);
            },
            'filter_bar' => $filterBar + $massActions,
            'empty_message' => $emptyMessage ?? null,
            'before_results' => $valueNotice,
            'fields' => $fields,
        ]
    ],
    'item_url' => '/attributes'
]);
echo '</div>';

?>