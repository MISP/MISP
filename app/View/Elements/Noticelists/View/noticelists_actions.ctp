<?php
$noticelistId = (int)$data['Noticelist']['id'];
$enabled = !empty($data['Noticelist']['enabled']);

$actions = [];

if ($this->Acl->canAccess('noticelists', $enabled ? 'massDisable' : 'massEnable')) {
    $toggleUrl = $baseurl . '/noticelists/' . ($enabled ? 'massDisable' : 'massEnable') . '/' . $noticelistId;
    $actions[] = [
        'url' => $toggleUrl,
        'onclick' => "event.preventDefault(); openModal('" . h($toggleUrl) . "', 'md');",
        'icon' => $enabled ? 'fas fa-stop' : 'fas fa-play',
        'label' => $enabled ? __('Disable Noticelist') : __('Enable Noticelist'),
        'short' => $enabled ? __('Disable') : __('Enable'),
        'warning' => $enabled,
        'success' => !$enabled,
    ];
}

$actions[] = [
    'url' => "$baseurl/noticelists/view/$noticelistId.json",
    'icon' => 'fas fa-download',
    'label' => __('Download as JSON'),
    'short' => __('Download'),
];

if ($isSiteAdmin) {
    $actions[] = [
        'url' => "$baseurl/noticelists/deleteSelection/$noticelistId",
        'onclick' => "event.preventDefault(); openModal('$baseurl/noticelists/deleteSelection/$noticelistId', 'md');",
        'icon' => 'fas fa-trash',
        'label' => __('Delete Noticelist'),
        'danger' => true,
    ];
}

echo $this->element('genericElementsBS5/Cards/card_launch_bar', [
    'actions' => $actions,
]);
