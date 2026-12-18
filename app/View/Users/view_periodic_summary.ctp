<?php
/**
 * The periodic summary: the events published over a period that match the
 * user's summary settings, with what the email digest says about them.
 * UsersController::viewPeriodicSummary() hands over the collected summary,
 * its digest (PeriodicSummaryTool::digest()) and trends, or null when no
 * event matches.
 *
 * @var array|null $summary
 * @var array|null $matrix
 * @var string $period
 * @var int $periodDays
 * @var int|false $lastdays
 * @var array $periodicSettings decoded fetchPeriodicSettingForUser()
 * @var array $settingLabels orgs and sharingGroups, id => name
 * @var array $distributionLevels
 */
App::uses('RailCard', 'Tools/RailCards');
App::uses('GalaxyColour', 'Tools');

$now = time();
$since = $now - $periodDays * 86400;
$dateFormat = $periodDays <= 1 ? 'M j, H:i' : 'M j, Y';
$settings = $periodicSettings;
$digest = $summary['digest'] ?? null;
$eventCount = (int)($summary['eventCount'] ?? 0);
$withCorrelations = !empty($settings['include_correlations']);

$periodNames = [
    'daily' => __('Daily'),
    'weekly' => __('Weekly'),
    'monthly' => __('Monthly'),
];
$title = $period === 'custom'
    ? __n('Summary of the last day', 'Summary of the last %s days', $periodDays, $periodDays)
    : __('%s summary', $periodNames[$period] ?? ucfirst($period));
$summaryUrl = function ($action) use ($baseurl, $period, $lastdays) {
    return $baseurl . '/users/' . $action . '/' . rawurlencode($period)
        . ($lastdays === false ? '' : '/lastdays:' . (int)$lastdays);
};

/* The events index holding the same events: the summary's filters as its
 * named search terms, the period as a publication delta. */
$asList = function ($value) {
    return array_values(array_filter((array)$value, function ($v) {
        return is_scalar($v) && (string)$v !== '';
    }));
};
$distribution = $settings['distribution'] ?? -1;
$distribution = ($distribution === '' || $distribution === null) ? -1 : (int)$distribution;
$named = [
    'searchpublished' => '1',
    'searchpublishtimestamp' => $periodDays . 'd',
];
if ($orgIds = $asList($settings['orgc_id'] ?? [])) {
    $named['searchorg'] = implode('|', $orgIds);
}
if ($distribution >= 0) {
    $named['searchdistribution'] = (string)$distribution;
}
if ($sgIds = $asList($settings['sharing_group_id'] ?? [])) {
    $named['searchsharinggroup'] = implode('|', $sgIds);
}
if (trim((string)($settings['event_info'] ?? '')) !== '') {
    $named['searcheventinfo'] = trim($settings['event_info']);
}
$settingTags = $asList($settings['tags'] ?? []);
if ($settingTags) {
    $named['searchtag'] = implode('|', $settingTags);
}
$eventsIndexUrl = function (array $extra = []) use ($baseurl, $named) {
    $parts = [];
    foreach ($extra + $named as $key => $value) {
        $parts[] = $key . ':' . rawurlencode($value);
    }
    return $baseurl . '/events/index/' . implode('/', $parts);
};

/* ── Header ─────────────────────────────────────────────────────────── */
$this->set('headerTitle', $title);
$this->set('headerBreadcrumb', [
    ['label' => __('My Profile'), 'url' => '/users/view/me'],
    __('Periodic summary'),
]);
$this->set('headerDescription', __(
    'Events published from %s to %s that match your summary settings.',
    date($dateFormat, $since),
    date($dateFormat, $now)
));
if ($summary !== null) {
    $this->set('headerCount', $eventCount);
} else {
    $this->set('headerCountText', '');
}
$this->set('headerActions', [
    [
        'type' => 'html',
        'html' => $this->element('Users/PeriodicSummary/period_switch', [
            'period' => $period,
            'periodDays' => $periodDays,
        ]),
    ],
    [
        'type' => 'modal',
        'label' => __('Settings'),
        'icon' => 'sliders',
        'url' => $baseurl . '/users/notificationSettings',
        'size' => 'xl',
    ],
]);

echo $this->element('genericElements/assetLoader', [
    'css' => ['index-filters', 'periodic-summary', 'misp-matrix'],
    'js' => ['misp-matrix'],
]);

/* ── Rail: the settings the summary was built with ──────────────────── */
$any = __('Any');
$facts = [];
$digests = [];
foreach (['daily', 'weekly', 'monthly'] as $digestPeriod) {
    if (!empty($me['notification_' . $digestPeriod])) {
        $digests[] = ['text' => $periodNames[$digestPeriod]];
    }
}
$facts[] = ['label' => __('Emailed'), 'values' => $digests ?: [['text' => __('No digest')]]];
$facts[] = [
    'label' => __('Creator orgs'),
    'values' => empty($settingLabels['orgs']) ? [['text' => $any]] : array_map(function ($id, $name) {
        return ['text' => $name, 'href' => '/organisations/view/' . (int)$id];
    }, array_keys($settingLabels['orgs']), $settingLabels['orgs']),
];
$facts[] = [
    'label' => __('Distribution'),
    'values' => [['text' => $distribution >= 0 ? ($distributionLevels[$distribution] ?? (string)$distribution) : __('Any level')]],
];
if ($distribution === 4) {
    $facts[] = [
        'label' => __('Sharing groups'),
        'values' => empty($settingLabels['sharingGroups']) ? [['text' => $any]] : array_map(function ($id, $name) {
            return ['text' => $name, 'href' => '/sharing_groups/view/' . (int)$id];
        }, array_keys($settingLabels['sharingGroups']), $settingLabels['sharingGroups']),
    ];
}
$facts[] = [
    'label' => __('Event info'),
    'values' => [['text' => trim((string)($settings['event_info'] ?? '')) !== '' ? trim($settings['event_info']) : $any]],
];
$facts[] = [
    'label' => __('Event tags'),
    'values' => $settingTags ? array_map(function ($tag) {
        return ['text' => $tag];
    }, $settingTags) : [['text' => $any]],
];
$trendFor = $asList($settings['trending_for_tags'] ?? []);
$facts[] = [
    'label' => __('Trends for'),
    'values' => $trendFor ? array_map(function ($ns) {
        return ['text' => $ns];
    }, $trendFor) : [['text' => __('MITRE ATT&CK techniques')]],
];
$facts[] = [
    'label' => __('Earlier periods'),
    'values' => [['text' => (string)max(1, (int)($settings['trending_period_amount'] ?? 2))]],
];
$facts[] = [
    'label' => __('Correlations'),
    'values' => [['text' => $withCorrelations ? __('Listed') : __('Left out')]],
];
$cards = [
    RailCard::facts('ps-settings', __('Summary settings'), 'fas fa-sliders', $facts, [
        'link' => ['label' => __('Edit'), 'href' => '/users/notificationSettings', 'modal' => 'xl'],
    ]),
];

/* ── No event: the period, the settings and the ways out ────────────── */
if ($summary === null) {
    $cards = RailCard::byId($cards);
    echo $this->element('genericElementsBS5/Layout/view_layout', [
        'data' => [],
        'tabs' => [[
            'id' => 'overview',
            'title' => __('Overview'),
            'icon' => 'fas fa-chart-simple',
            'left' => [[
                'element' => 'Users/PeriodicSummary/empty',
                'params' => [
                    'period' => $period,
                    'periodDays' => $periodDays,
                    'since' => $since,
                    'filtered' => count($named) > 2,
                ],
            ]],
            'right' => $this->RailCard->rail($cards, ['ps-settings'], 'overview'),
        ]],
    ]);
    return;
}

/* ── Overview cards ─────────────────────────────────────────────────── */
$entityColours = function ($entity) {
    return [
        'bg' => 'color-mix(in srgb, var(--bs-' . $entity . ') 13%, transparent)',
        'fg' => 'var(--bs-' . $entity . ')',
        'solid' => 'var(--bs-' . $entity . ')',
        'solidText' => '#fff',
    ];
};
$tint = function (array $colours) {
    return ['bg' => $colours['bg'], 'fg' => $colours['fg']];
};
$eventsCarrying = function ($count) {
    return __n('%s event carries it — list them', '%s events carry it — list them', $count, number_format($count));
};

$techniqueRows = [];
foreach ($digest['top_mitre_attack_techniques'] as $technique => $relation) {
    $tagName = $relation['Tag']['name'];
    $count = (int)$digest['all_tag_amount'][$tagName];
    $code = '';
    $label = $technique;
    if (preg_match('/^(.*?) - (T\d{4}(?:\.\d{3})?)$/', $technique, $m)) {
        $label = $m[1];
        $code = $m[2];
    }
    $techniqueRows[] = [
        'label' => $label,
        'title' => $technique,
        'href' => $this->TagChip->indexUrl($tagName),
        'count' => $count,
        'countHref' => $eventsIndexUrl(['searchtag' => $tagName]),
        'countTitle' => $eventsCarrying($count),
        'code' => $code,
    ];
}
$tagRows = [];
foreach ($digest['top_all_tag_amount'] as $tagName => $count) {
    $tagRows[] = [
        'label' => $tagName,
        'href' => $this->TagChip->indexUrl($tagName),
        'count' => (int)$count,
        'countHref' => $eventsIndexUrl(['searchtag' => $tagName]),
        'countTitle' => $eventsCarrying((int)$count),
        'swatch' => $digest['tag_color_mapping'][$tagName] ?? null,
    ];
}
$plainRows = function (array $counts, $countTitle) {
    $rows = [];
    foreach ($counts as $label => $count) {
        $rows[] = ['label' => (string)$label, 'count' => (int)$count, 'countTitle' => sprintf($countTitle, number_format($count))];
    }
    return $rows;
};
$techniqueColours = $entityColours('galaxy');
$rankingCard = function ($id, $title, $icon, array $rows, array $colours, $aside, $empty) use ($tint) {
    return RailCard::element($id, $title, $icon, 'Users/PeriodicSummary/ranking', [
        'rows' => $rows,
        'colours' => $colours,
    ], empty($rows), ['aside' => $aside, 'empty' => $empty, 'tint' => $tint($colours)]);
};
$cards[] = $rankingCard(
    'ps-techniques',
    __('Top ATT&CK techniques'),
    'misp-icon misp-icon-galaxy misp-simple',
    $techniqueRows,
    $techniqueColours,
    __n('%s technique', '%s techniques', count($digest['mitre_attack_techniques']), number_format(count($digest['mitre_attack_techniques']))),
    __('No ATT&CK technique on these events.')
);
$cards[] = $rankingCard(
    'ps-tags',
    __('Top tags'),
    'fas fa-tags',
    $tagRows,
    $entityColours('tag'),
    __n('%s tag', '%s tags', $digest['unique_tag_number'], number_format($digest['unique_tag_number'])),
    __('No tag on these events.')
);
$cards[] = $rankingCard(
    'ps-types',
    __('Top attribute types'),
    'misp-icon misp-icon-attribute misp-simple',
    $plainRows($digest['top_attribute_types'], __('%s attributes of this type')),
    $entityColours('attribute'),
    __n('%s type', '%s types', count($digest['attribute_types']), number_format(count($digest['attribute_types']))),
    __('No attribute on these events.')
);
$cards[] = $rankingCard(
    'ps-objects',
    __('Top object names'),
    'misp-icon misp-icon-object misp-simple',
    $plainRows($digest['top_object_types'], __('%s objects of this kind')),
    $entityColours('object'),
    __n('%s kind', '%s kinds', count($digest['object_types']), number_format(count($digest['object_types']))),
    __('No object on these events.')
);

$reportRows = [];
foreach ($digest['all_event_report'] as $report) {
    $reportRows[] = [
        'label' => $report['name'],
        'href' => '/eventReports/view/' . $report['uuid'],
        'meta' => [$report['event_info']],
    ];
}
$reportCount = count($reportRows);
$cards[] = RailCard::rows('ps-reports', __('Event reports'), 'misp-icon misp-icon-report misp-simple', $reportRows,
    $reportCount > 6 ? ['label' => __n('%s more report', '%s more reports', $reportCount - 6, number_format($reportCount - 6)), 'fold' => 6] : null,
    ['aside' => number_format($reportCount), 'empty' => __('No event report on these events.')]
);
$cards = RailCard::byId($cards);

/* ── Tab cards ──────────────────────────────────────────────────────── */
$correlationCount = count($digest['new_correlations']);
$trends = $summary['trends'];
$context = $summary['context'];
$mitigations = $summary['courseOfAction'];
$tagHref = function ($name) use ($eventsIndexUrl) {
    return $eventsIndexUrl(['searchtag' => $name]);
};
$taxonomyCount = 0;
$clusterCount = 0;
foreach ((array)($context['tags'] ?? []) as $entries) {
    $taxonomyCount += count($entries);
}
foreach ((array)($context['clusters'] ?? []) as $entries) {
    $clusterCount += count($entries);
}
$correlationValues = [];
foreach ($digest['new_correlations'] as $correlation) {
    $correlationValues[$correlation['attribute_type'] . '|' . $correlation['attribute_value']] = true;
}

$tabCards = [];
$tabCards[] = RailCard::element('ps-correlations', __('New correlations'), 'fas fa-link',
    'Users/PeriodicSummary/correlations', ['correlations' => $digest['new_correlations']], $correlationCount === 0, [
        'tint' => $tint($entityColours('correlation')),
        'aside' => __n('%s value', '%s values', count($correlationValues), number_format(count($correlationValues))),
        'empty' => __('No value on these events correlates with another event.'),
    ]);
$trendIds = [];
foreach ($trends['namespaces'] as $namespace => $rows) {
    $id = 'ps-trend-' . substr(md5($namespace), 0, 10);
    $trendIds[] = $id;
    $tabCards[] = RailCard::element($id, $namespace, 'fas fa-arrow-trend-up', 'Users/PeriodicSummary/trends', [
        'rows' => $rows,
        'periods' => $trends['periods'],
        'tagRows' => $digest['tag_rows'],
        'tagHref' => $tagHref,
        'fold' => 12,
    ], empty($rows), ['aside' => __n('%s tag', '%s tags', count($rows), number_format(count($rows)))]);
}
if (empty($trendIds)) {
    $trendIds[] = 'ps-trend-none';
    $tabCards[] = RailCard::element('ps-trend-none', __('Trends'), 'fas fa-arrow-trend-up', 'Users/PeriodicSummary/trends', [], true, [
        'empty' => __('None of the tags the trends follow is on these events. Pick other namespaces in the settings.'),
    ]);
}
$tabCards[] = RailCard::element('ps-taxonomies', __('Taxonomies'), 'fas fa-tags', 'Users/PeriodicSummary/taxonomies', [
    'tags' => $context['tags'] ?? [],
    'tagCounts' => $digest['all_tag_amount'],
    'tagHref' => $tagHref,
    'fold' => 6,
], $taxonomyCount === 0, [
    'aside' => __n('%s tag', '%s tags', $taxonomyCount, number_format($taxonomyCount)),
    'empty' => __('No tag on these events.'),
    'tint' => $tint($entityColours('tag')),
]);
$tabCards[] = RailCard::element('ps-galaxies', __('Galaxies'), 'misp-icon misp-icon-galaxy misp-simple', 'Users/PeriodicSummary/galaxies', [
    'clusters' => $context['clusters'] ?? [],
    'tagCounts' => $digest['all_tag_amount'],
    'tagHref' => $tagHref,
    'fold' => 5,
], $clusterCount === 0, [
    'aside' => __n('%s cluster', '%s clusters', $clusterCount, number_format($clusterCount)),
    'empty' => __('No galaxy cluster on these events.'),
    'tint' => $tint($techniqueColours),
]);
$tabCards[] = RailCard::element('ps-mitigations', __('Mitigations'), 'fas fa-shield-halved', 'Users/PeriodicSummary/mitigations', [
    'mitigations' => $mitigations,
    'tagCounts' => $digest['all_tag_amount'],
    'fold' => 8,
], empty($mitigations), [
    'aside' => __n('%s course of action', '%s courses of action', count($mitigations), number_format(count($mitigations))),
    'empty' => __('No known course of action mitigates the ATT&CK techniques on these events.'),
]);
$tabCards = RailCard::byId($tabCards);
$trendNote = __('How often the followed tags come up over the last %s periods: each cell is the share of the period\'s events that carry the tag, an event counting in the period of its last change.', count($trends['periods']));
$trendLeftOut = $eventCount - array_sum(array_column($trends['periods'], 'events'));
if ($trendLeftOut > 0 && !empty($trends['periods'])) {
    $trendNote .= ' ' . __n(
        '%s event last changed before %s is left out.',
        '%s events last changed before %s are left out.',
        $trendLeftOut,
        number_format($trendLeftOut),
        date('M j, Y', $trends['periods'][0]['start'])
    );
}

/* ── Tabs ───────────────────────────────────────────────────────────── */
$tabs = [[
    'id' => 'overview',
    'title' => __('Overview'),
    'icon' => 'fas fa-chart-simple',
    'top' => [[
        'element' => 'Users/PeriodicSummary/stats',
        'params' => [
            'digest' => $digest,
            'withCorrelations' => $withCorrelations,
            'correlationCount' => count($correlationValues),
        ],
    ]],
    'left' => [
        ['row' => $this->RailCard->rail($cards, ['ps-techniques', 'ps-tags'], 'overview')],
        ['row' => $this->RailCard->rail($cards, ['ps-types', 'ps-objects'], 'overview')],
    ],
    'right' => $this->RailCard->rail($cards, ['ps-settings', 'ps-reports'], 'overview'),
]];
$tabs[] = [
    'id' => 'events',
    'title' => __('Events'),
    'icon' => 'misp-icon misp-icon-event misp-simple',
    'count' => $eventCount,
    'left' => [['ajax' => $eventsIndexUrl()]],
];
if ($withCorrelations) {
    $tabs[] = [
        'id' => 'correlations',
        'title' => __('New correlations'),
        'icon' => 'fas fa-link',
        'iconColor' => 'var(--bs-correlation)',
        'count' => count($correlationValues),
        'description' => __('Values on the events of this period that other events you can see already hold.'),
        'left' => $this->RailCard->rail($tabCards, ['ps-correlations'], 'correlations'),
    ];
}
$tabs[] = [
    'id' => 'trends',
    'title' => __('Trends'),
    'icon' => 'fas fa-arrow-trend-up',
    'description' => $trendNote,
    'left' => $this->RailCard->rail($tabCards, $trendIds, 'trends'),
];
$contextLeft = [];
if ($matrix !== null) {
    $contextLeft[] = [
        'element' => 'Users/PeriodicSummary/matrix',
        'params' => ['matrix' => $matrix, 'matrixUrl' => $summaryUrl('periodicSummaryMatrix')],
    ];
}
$contextLeft[] = ['row' => $this->RailCard->rail($tabCards, ['ps-taxonomies', 'ps-galaxies'], 'context')];
$tabs[] = [
    'id' => 'context',
    'title' => __('Context'),
    'icon' => 'fas fa-layer-group',
    'count' => $taxonomyCount + $clusterCount,
    'left' => $contextLeft,
];
$tabs[] = [
    'id' => 'mitigations',
    'title' => __('Mitigations'),
    'icon' => 'fas fa-shield-halved',
    'count' => count($mitigations),
    'description' => __('Courses of action that mitigate the ATT&CK techniques on these events, those answering the most uses first.'),
    'left' => $this->RailCard->rail($tabCards, ['ps-mitigations'], 'mitigations'),
];

echo $this->element('genericElementsBS5/Layout/view_layout', [
    'data' => [],
    'tabs' => $tabs,
]);
