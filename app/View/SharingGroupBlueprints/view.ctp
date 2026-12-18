<?php
$blueprint = $data['SharingGroupBlueprint'] ?? [];
$generated = $data['SharingGroup'] ?? [];
$railCards = $railCards ?? [];

$this->set('headerIdentity', $blueprint);
$this->set('headerTitle', $blueprint['name'] ?? '');
$this->set('headerTimestamps', $blueprint);

// The ownership card's distribution column holds the sharing group the blueprint generates.
$detachUrl = $baseurl . '/sharing_group_blueprints/detach/' . (int)$blueprint['id'];
if (!empty($generated['id'])) {
    $memberCount = (int)($generatedMemberCount ?? 0);
    $reach = [
        'level' => 4,
        'label' => $generated['name'],
        'url' => $baseurl . '/sharing_groups/view/' . (int)$generated['id'],
        'meta' => ['#' . h($generated['id']), h(__('Kept in step with the rules on each run'))],
        'chips' => [[
            'icon' => 'fas fa-building',
            'text' => __n('%s organisation', '%s organisations', $memberCount, $memberCount),
        ]],
    ];
    if (!empty($isSiteAdmin)) {
        $reach['action'] = [
            'label' => __('Detach Sharing Group'),
            'icon' => 'fas fa-link-slash',
            'modal' => $detachUrl,
            'danger' => true,
            'iconOnly' => true,
        ];
    }
} elseif (!empty($blueprint['sharing_group_id'])) {
    $reach = [
        'tone' => 'warning',
        'icon' => 'fas fa-triangle-exclamation',
        'label' => __('Sharing group #%s no longer exists', $blueprint['sharing_group_id']),
        'meta' => [h(__('Running the blueprint fails until it is detached; the next run then creates a new group.'))],
        'action' => [
            'label' => __('Detach'),
            'icon' => 'fas fa-link-slash',
            'modal' => $detachUrl,
            'danger' => true,
        ],
    ];
} else {
    $reach = [
        'tone' => 'secondary',
        'icon' => 'fas fa-recycle',
        'label' => __('Not generated yet'),
        'meta' => [h(__('Running the blueprint creates the sharing group from its rules.'))],
    ];
}

echo $this->element('genericElements/assetLoader', [
    'css' => ['sharing-group-blueprint-view', 'org-peek'],
    'js' => ['org-peek'],
]);

// Two bands, so "If run now" always starts level with the organisations it acts on.
echo $this->element('genericElementsBS5/Layout/view_layout', [
    'data' => $data,
    'ownership' => [
        'orgc' => $data['Organisation'] ?? [],
        'orgNote' => __('Its rules only reach the sharing groups it can see'),
        'noOrgText' => __('No owner organisation'),
        'reach' => $reach,
    ],
    'tabs' => [
        [
            'id' => 'general',
            'title' => __('General'),
            'icon' => 'fas fa-info-circle',
            'bands' => [
                [
                    'left' => ['SharingGroupBlueprints/View/sharingGroupBlueprints_general'],
                    'right' => array_merge(
                        ['SharingGroupBlueprints/View/sharingGroupBlueprints_actions'],
                        $this->RailCard->rail($railCards, ['blueprint-result'], 'general')
                    ),
                ],
                [
                    'left' => ['SharingGroupBlueprints/View/sharingGroupBlueprints_orgs_card'],
                    'right' => $this->RailCard->rail($railCards, ['blueprint-pending'], 'general'),
                ],
            ],
        ],
    ],
]);
