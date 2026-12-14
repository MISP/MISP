<?php
$noticelist = $data['Noticelist'] ?? [];
$railCards = $railCards ?? [];
$noticelistId = (int)($noticelist['id'] ?? 0);
$ruleCount = count($noticelistRules['rules'] ?? []);

$this->set('headerIdentity', $noticelist);
$this->set('headerTitle', $noticelist['name'] ?? '');
$this->set('headerDescription', '');

echo $this->element('genericElements/assetLoader', [
    'css' => ['noticelist-view'],
]);
echo $this->element('genericElementsBS5/Layout/view_layout', [
    'data' => $data,
    'tabs' => [
        [
            'id' => 'general',
            'title' => __('General'),
            'icon' => 'fas fa-info-circle',
            'left' => array_merge([
                'Noticelists/View/noticelists_general',
            ], $this->RailCard->rail($railCards, ['noticelist-coverage'], 'general')),
            'right' => array_merge([
                'Noticelists/View/noticelists_actions',
            ], $this->RailCard->rail($railCards, ['noticelist-tags'], 'general')),
        ],
        [
            'id' => 'notices',
            'title' => __('Notices'),
            'icon' => 'fas fa-bullhorn',
            'count' => $ruleCount,
            'left' => [
                ['ajax' => sprintf('%s/noticelists/notices/%s', $baseurl, $noticelistId)],
            ],
        ],
    ],
]);
