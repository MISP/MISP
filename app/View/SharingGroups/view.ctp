<?php
$group = $sg['SharingGroup'] ?? [];
$railCards = $railCards ?? [];

$this->set('headerIdentity', $group);
$this->set('headerTitle', $group['name'] ?? '');
$this->set('headerTimestamps', $group);
$this->set('headerBreadcrumb', array(
    array('label' => __('Sharing Groups'),
            'url' => array('action' => 'index')),
        __('View'),
    ));

// The ownership card's distribution column says who the group reaches.
$members = $sg['SharingGroupOrg'] ?? null;
$memberCount = $members === null ? (int)($group['org_count'] ?? 0) : count($members);
$reachMeta = [];
if (!empty($group['roaming'])) {
    $reachMeta[] = '<i class="fas fa-street-view me-1 opacity-75"></i>' . h(__('Roaming: wherever its members are'));
} elseif (isset($sg['SharingGroupServer'])) {
    $others = count(array_filter(array_column($sg['SharingGroupServer'], 'server_id')));
    $reachMeta[] = h($others
        ? __n('Pushed to %s other instance', 'Pushed to %s other instances', $others, $others)
        : __('Stays on this instance'));
} else {
    $reachMeta[] = h(__('Who they are is not shown on this instance'));
}
$reachChips = [];
if ($members !== null) {
    $local = count(array_filter($members, function ($member) {
        return !empty($member['Organisation']['local']);
    }));
    $remote = $memberCount - $local;
    if ($local) {
        $reachChips[] = ['icon' => 'fas fa-house', 'text' => __n('%s local', '%s local', $local, $local)];
    }
    if ($remote) {
        $reachChips[] = ['icon' => 'fas fa-globe', 'text' => __n('%s remote', '%s remote', $remote, $remote)];
    }
}

$syncOrg = is_array($group['sync_org'] ?? null) ? $group['sync_org'] : [];
$ownership = [
    'orgc' => $sg['Organisation'] ?? [],
    'reach' => [
        'level' => 4,
        'label' => __n('%s organisation', '%s organisations', $memberCount, $memberCount),
        'meta' => $reachMeta,
        'chips' => $reachChips,
    ],
];
if (!empty($syncOrg)) {
    $ownership['org'] = $syncOrg;
    $ownership['orgRole'] = __('synchronised by %s');
} elseif (!empty($group['sync_user_id'])) {
    $ownership['orgNote'] = __('Synchronised by a user no longer on this instance');
}

// The Assessment card is drawn as on the event view.
echo $this->element('genericElements/assetLoader', [
    'css' => ['event-overview', 'sharing-group-view', 'org-peek'],
    'js' => ['event-overview', 'org-peek'],
]);

echo $this->element('genericElementsBS5/Layout/view_layout', [
    'data' => $sg,
    'ownership' => $ownership,
    'tabs' => [
        [
            'id' => 'general',
            'title' => __('General'),
            'icon' => 'fas fa-info-circle',
            'left' => [
                'SharingGroups/View/sharingGroups_general',
                'SharingGroups/View/sharingGroups_members',
                'SharingGroups/View/sharingGroups_instances',
                'SharingGroups/View/sharingGroups_analyst_data',
            ],
            'right' => array_merge([
                'SharingGroups/View/sharingGroups_actions',
            ], $this->RailCard->rail($railCards, [
                'sg-inventory', 'sg-reach', 'sg-blueprint',
            ], 'general')),
        ],
    ],
]);
