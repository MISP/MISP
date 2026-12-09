<?php
$message = count($idArray) > 1
    ? __('Are you sure you want to delete %s noticelists ?', count($idArray))
    : __('Are you sure you want to delete noticelist #%s ?', h($idArray[0]));

echo $this->element('genericElementsBS5/Modals/confirmation_form', [
    'title' => __('Noticelist Deletion'),
    'model' => 'Noticelist',
    'url' => $baseurl . '/noticelists/deleteSelection',
    'message' => $message,
    'warning' => __('A noticelist shipped with MISP comes back the next time the noticelists are updated.'),
    'accent' => 'danger',
    'submitLabel' => __('Delete'),
    'submitIcon' => 'trash',
]);
