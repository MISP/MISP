<?php
$templateName = $template['name'] ?? '';
$action = $enable ? 'enable' : 'disable';

echo $this->element('genericElementsBS5/Modals/confirmation_form', [
    'title' => $enable
        ? __('Enable Event Template')
        : __('Disable Event Template'),
    'model' => 'EventTemplate',
    'hiddenField' => false,
    'url' => $baseurl . '/event_templates/' . $action . '/'
        . (int)$template['id'],
    'message' => $enable
        ? __('Enable "%s"?', $templateName)
        : __('Disable "%s"?', $templateName),
    'warning' => $enable
        ? __('Users who can see it will be offered it when they create an event.')
        : __('It will no longer be offered when creating an event. Events already created from it are not affected.'),
    'accent' => $enable ? 'success' : 'secondary',
    'submitLabel' => $enable ? __('Enable') : __('Disable'),
    'submitIcon' => $enable ? 'toggle-on' : 'toggle-off',
]);
