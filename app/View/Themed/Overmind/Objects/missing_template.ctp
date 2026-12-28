<?php
echo $this->element('genericElementsBS5/Modals/confirmation_form', [
    'title' => __('Object cannot be edited'),
    'model' => 'Object',
    'url' => $baseurl . '/objects/edit/' . (int)$objectId,
    'hiddenField' => false,
    'eyebrow' => __('Object template'),
    'accent' => 'warning',
    'message' => __('No valid template was found for this object.'),
    'bodyHtml' => '<div><a class="btn btn-outline-warning" href="' . h($baseurl . '/objects/edit/' . (int)$objectId . '/1/0') . '">'
        . '<i class="fas fa-sync me-1"></i>' . h(__('Force update anyway')) . '</a></div>',
    'canProceed' => false,
]);
