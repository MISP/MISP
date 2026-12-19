<?php
// Overmind BS5 single-view for a Feed.
$feed = $data['Feed'] ?? [];
$feedId = (int)($feed['id'] ?? 0);

$this->set('headerIdentity', $feed);
$this->set('headerTitle', $feed['name'] ?? '');
$this->set('headerDescriptionHtml', empty($feed['provider'])
    ? ''
    : '<span title="' . h(__('Provider')) . '"><i class="fas fa-building me-1 opacity-50"></i>'
        . h(__('Provided by %s', $feed['provider'])) . '</span>');

$tabs = [
    [
        'id' => 'general',
        'title' => __('General'),
        'icon' => 'fas fa-info-circle',
        'left' => [
            'Feeds/View/feeds_general',
            'Feeds/View/feeds_settings',
        ],
        'right' => [
            'Feeds/View/feeds_actions',
        ],
    ],
];

// The coverage tool compares this feed's cache against the other caching-enabled
// sources, so it has nothing to work with until this feed is itself cached.
if (!empty($feed['caching_enabled'])) {
    $tabs[] = [
        'id' => 'coverage',
        'title' => __('Coverage'),
        'icon' => 'fas fa-chart-pie',
        'left' => [
            'Feeds/View/feeds_coverage',
        ],
    ];
}

echo $this->element('genericElementsBS5/Layout/view_layout', [
    'data' => $data,
    'ownership' => [
        'orgc' => $data['Orgc'] ?? [],
        'noOrgText' => __('Pulled events keep their own creator organisation'),
        'distribution' => $feed['distribution'] ?? null,
        'sharingGroup' => $data['SharingGroup'] ?? [],
    ],
    'tabs' => $tabs,
]);
