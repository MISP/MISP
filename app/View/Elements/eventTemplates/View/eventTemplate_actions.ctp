<?php
$tpl = $data['EventTemplate'] ?? [];
$templateId = (int)($tpl['id'] ?? 0);
$isEnabled = (int)($tpl['active'] ?? 0) === 1;

// The template's own actions wear the event's colour, as Edit Event does.
$actions = [];

if ($this->Acl->canAccess('eventTemplates', 'add')) {
    $actions[] = [
        'url' => "$baseurl/event_templates/edit/$templateId",
        'onclick' => "event.preventDefault(); openModal('"
            . "$baseurl/event_templates/edit/$templateId', 'xl');",
        'icon' => 'fas fa-pen',
        'entity' => 'event',
        'label' => __('Edit this template'),
        'short' => __('Edit'),
    ];
}


if ($this->Acl->canAccess('eventTemplates', 'instantiate') && $isEnabled) {
    $actions[] = [
        'url' => "$baseurl/event_templates/instantiate/$templateId",
        'onclick' => "event.preventDefault(); openModal('"
            . "$baseurl/event_templates/instantiate/$templateId', 'xl');",
        'icon' => 'misp-icon misp-icon-event misp-simple',
        'entity' => 'event',
        'add' => true,
        'tour' => 'action-template-instantiate',
        'label' => __('Create event from template'),
        'short' => __('Create event'),
    ];
}

if ($this->Acl->canAccess('eventTemplates', 'preview')) {
    $actions[] = [
        'url' => "$baseurl/event_templates/preview/$templateId",
        'onclick' => "event.preventDefault(); openModal('"
            . "$baseurl/event_templates/preview/$templateId', 'xl');",
        'icon' => 'fas fa-eye',
        'entity' => 'success',
        'label' => __('Preview the user form'),
        'short' => __('Preview'),
    ];
}


if ($this->Acl->canAccess('eventTemplates', 'edit')) {
    $actions[] = [
        'url' => "$baseurl/event_templates/edit/$templateId",
        'onclick' => "event.preventDefault(); openModal('"
            . "$baseurl/event_templates/edit/$templateId', 'xl');",
        'icon' => 'fas fa-pen-ruler',
        'entity' => 'warning',
        'label' => __('Open in builder'),
        'short' => __('Builder'),
    ];
}


if ($this->Acl->canAccess('eventTemplates', 'duplicate')) {
    $actions[] = [
        'url' => "$baseurl/event_templates/duplicate/$templateId",
        'onclick' => "event.preventDefault(); openModal('"
            . "$baseurl/event_templates/duplicate/$templateId', 'md');",
        'icon' => 'fas fa-copy',
        'label' => __('Duplicate'),
        'short' => __('Duplicate'),
    ];
}

$actions[] = [
    'url' => "$baseurl/event_templates/export/$templateId",
    'icon' => 'fas fa-download',
    'label' => __('Export as JSON'),
    'short' => __('Export'),
];

$ownsTemplate = $isSiteAdmin
    || (int)($tpl['org_id'] ?? 0) === (int)$me['org_id'];
if ($ownsTemplate && $this->Acl->canAccess('eventTemplates', 'enable')) {
    $toggleUrl = $baseurl . '/event_templates/'
        . ($isEnabled ? 'disable' : 'enable') . '/' . $templateId;
    $actions[] = [
        'url' => $toggleUrl,
        'onclick' => "event.preventDefault(); openModal('$toggleUrl', 'md');",
        'icon' => $isEnabled ? 'fas fa-toggle-off' : 'fas fa-toggle-on',
        'label' => $isEnabled
            ? __('Disable template')
            : __('Enable template'),
        'short' => $isEnabled ? __('Disable') : __('Enable'),
        'warning' => $isEnabled,
        'success' => !$isEnabled,
    ];
}


if ($this->Acl->canAccess('eventTemplates', 'delete')) {
    $actions[] = [
        'url' => "$baseurl/event_templates/deleteSelection/$templateId",
        'onclick' => "event.preventDefault(); openModal('"
            . "$baseurl/event_templates/deleteSelection/$templateId', 'md');",
        'icon' => 'fas fa-trash',
        'label' => __('Delete template'),
        'danger' => true,
    ];
}

echo $this->element('genericElementsBS5/Cards/card_launch_bar', [
    'actions' => $actions,
]);

// A disabled template cannot be instantiated — say why the button is missing.
if (!$isEnabled && $this->Acl->canAccess('eventTemplates', 'instantiate')): ?>
    <div class="card shadow-sm mb-3 border-0">
        <div class="card-body p-3 d-flex align-items-start gap-2 text-muted"
             style="font-size:.8rem;">
            <i class="fas fa-circle-info mt-1 text-secondary"></i>
            <div>
                <?= __('This template is disabled, so it cannot be used to create an event.') ?>
            </div>
        </div>
    </div>
<?php endif; ?>
