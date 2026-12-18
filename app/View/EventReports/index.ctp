<?php
// Title of the index displayed in the header section, leaving it empty will fallback to controller name
$headerTitle = __('Event Reports');

// Description displayed under the title in the header section, leave empty if not needed
$headerDescription = __('');

// Actions displayed as buttons in the header section, leave empty if not needed
$headerActions = [];
if ($isSiteAdmin) {
    $headerActions[] = [
        'type' => 'navigate',
        'label' => __('Managed Imported Pictures'),
        'icon' => 'images',
        'url' => $baseurl . '/eventReports/managedImportedPictures',
    ];
}

$this->set('headerTitle', $headerTitle);
$this->set('headerDescription', $headerDescription);
$this->set('headerActions', $headerActions);
$this->set('headerBreadcrumb', array(
    array('label' => __('Event Reports'),
        'url' => array('action' => 'index')),
    __('Index'),
));

echo $this->element('EventReports/index', [
    'reports' => $reports,
]);