<?php
$list = $warninglist['Warninglist'] ?? [];
$railCards = $railCards ?? [];
$warninglistId = (int)($list['id'] ?? 0);

$this->set('headerIdentity', $list);
$this->set('headerTitle', $list['name'] ?? '');
$this->set('headerDescription', '');

echo $this->element('genericElements/assetLoader', [
    'css' => ['warninglist-view'],
]);
echo $this->element('genericElementsBS5/Layout/view_layout', [
    'data' => $warninglist,
    'tabs' => [
        [
            'id' => 'general',
            'title' => __('General'),
            'icon' => 'fas fa-info-circle',
            'left' => array_merge([
                'Warninglists/View/warninglists_general',
            ], $this->RailCard->rail($railCards, ['warninglist-contents'], 'general')),
            'right' => [
                'Warninglists/View/warninglists_actions',
                'Warninglists/View/warninglists_test',
            ],
        ],
        [
            'id' => 'entries',
            'title' => __('Entries'),
            'icon' => 'fas fa-list',
            'left' => [
                ['ajax' => sprintf('%s/warninglists/entries/%s', $baseurl, $warninglistId)],
            ],
        ],
    ],
]);
