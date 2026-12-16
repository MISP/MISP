<?php
// Title of the index displayed in the header section, leaving it empty will fallback to controller name
$headerTitle = __('');

// Description displayed under the title in the header section, leave empty if not needed
$headerDescription = __('');

// Actions displayed as buttons in the header section, leave empty if not needed
$headerActions = [];
if ($this->Acl->canAccess('regexp', 'admin_clean')) {
    $headerActions[] = [
        'type' => 'action',
        'label' => __('Perform on existing'),
        'icon' => 'sync',
        'url' => $baseurl . '/admin/regexp/clean'
    ];
}

if ($this->Acl->canAccess('regexp', 'admin_add')) {
    $headerActions[] = [
        'type' => 'modal',
        'label' => __('Add Regexp'),
        'icon' => 'plus',
        'url' => $baseurl . '/admin/regexp/add'
    ];
}

$this->set('headerTitle', $headerTitle);
$this->set('headerDescription', $headerDescription);
$this->set('headerActions', $headerActions);

echo $this->element('Regexp/index_scaffold', ['admin' => true]);
