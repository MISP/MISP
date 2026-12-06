<?php
$this->set('headerIdentity', $org['Organisation'] ?? []);
$orgData = $org['Organisation'] ?? [];
$orgId   = $orgData['id'] ?? $id;
$railCards = $railCards ?? [];

// ── PAGE HEADER ──────────────────────────────────────────────────

$this->set('headerTitle', $orgData['name'] ?? '');

// Creation and modification details are only shown to those who could see
// them before: site admins and the organisation's own admins.
if (!empty($isSiteAdmin) || !empty($fullAccess)) {
    $this->set('headerTimestamps', $orgData);
    if (!empty($orgData['created_by_email'])) {
        $this->set('headerDescriptionHtml', '<span title="' . h(__('Created by')) . '"><i class="fas fa-user-plus me-1 opacity-50"></i>'
            . h($orgData['created_by_email']) . '</span>');
    }
}

// ── TABS ─────────────────────────────────────────────────────────
$tabs = [
    [
        'id' => 'general',
        'title' => __('General'),
        'icon' => 'fas fa-circle-info',
        'left' => [
            'Organisations/View/organisations_general',
            'Organisations/View/organisations_related',
        ],
        'right' => array_merge([
            'Organisations/View/organisations_actions',
        ], $this->RailCard->rail($railCards, ['org-glance', 'org-activity'], 'general')),
    ],
];

$canViewUsers = !empty($isSiteAdmin)
    || (!empty($me['Role']['perm_admin']) && isset($me['org_id']) && $me['org_id'] == $orgId);
if ($canViewUsers) {
    $tabs[] = [
        'id' => 'users',
        'title' => __('Users'),
        'icon' => 'fas fa-users',
        'left' => [
            ['ajax' => sprintf('%s/admin/users/index/searchorg:%s', $baseurl, h($orgId))],
        ],
    ];
}

// Events created by this organisation: the Event date strip in the filter
// bar and its figures in the count line, instead of the index's stat cards.
$tabs[] = [
    'id'    => 'events',
    'title' => __('Events'),
    'icon'  => 'misp-icon misp-icon-event misp-simple',
    'left'  => [
        ['ajax' => sprintf(
            '%s/events/index/searchorg:%s?stats=0&strip=date',
            $baseurl,
            urlencode(h($orgId))
        )],
    ],
];

// Sharing groups this organisation is a member of.
$tabs[] = [
    'id' => 'sharing_groups',
    'title' => __('Sharing groups'),
    'icon' => 'fas fa-share-nodes',
    'left' => [
        ['ajax' => sprintf('%s/sharing_groups/index/searchorg:%s', $baseurl, h($orgId))],
    ],
];

// Header action for Users tab
$headerActions = [];
if ($canViewUsers) {
    $headerActions[] = [
        'type' => 'modal',
        'tab' => 'users',
        'label' => __('Add user'),
        'icon' => 'plus',
        'url' => sprintf('%s/admin/users/add/organisation:%s', $baseurl, h($orgId)),
    ];
}
$this->set('headerActions', $headerActions);

echo $this->element('genericElementsBS5/Layout/view_layout', [
    'data' => $org,
    'tabs' => $tabs,
]);
