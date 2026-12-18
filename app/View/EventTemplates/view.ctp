<?php
$this->set('headerIdentity', $data['EventTemplate'] ?? []);

$tpl = $data['EventTemplate'] ?? [];
$templateId = (int)($tpl['id'] ?? 0);

$definition = is_array($tpl['definition'] ?? null) ? $tpl['definition'] : [];
$structure = is_array($definition['structure'] ?? null)
    ? $definition['structure']
    : [];
$dependencies = $data['EventTemplateObjectDependency'] ?? [];

App::uses('EventTemplate', 'Model');
$shape = EventTemplate::shape($structure);
$sectionCount = $shape['sections'];
$fieldCount = $shape['fields'];
$mandatoryCount = $shape['mandatory'];

$this->set('headerTitle', $tpl['name'] ?? __('Event Template'));
$this->set('headerTimestamps', $tpl);
$this->set('headerCountText', '');
$this->set('templateShape', [
    'sections' => $sectionCount,
    'fields' => $fieldCount,
    'mandatory' => $mandatoryCount,
    'dependencies' => count($dependencies),
]);
$this->set('headerBreadcrumb', array(
    array('label' => __('Event Templates'),
            'url' => array('action' => 'index')),
        __('View'),
    ));

$tabs = [
    [
        'id' => 'general',
        'title' => __('General'),
        'icon' => 'fas fa-info-circle',
        'left' => [
            'eventTemplates/View/eventTemplate_general',
            'eventTemplates/View/eventTemplate_defaults',
        ],
        'right' => [
            'eventTemplates/View/eventTemplate_actions',
        ],
    ],
    [
        'id' => 'structure',
        'title' => __('Structure'),
        'icon' => 'fas fa-list-check',
        'count' => $fieldCount,
        'left' => [
            'eventTemplates/View/eventTemplate_structure',
        ],
    ],
    [
        'id' => 'dependencies',
        'title' => __('Dependencies'),
        'icon' => 'misp-icon misp-icon-object misp-simple',
        'count' => count($dependencies),
        'left' => [
            'eventTemplates/View/eventTemplate_dependencies',
        ],
    ],
];

echo $this->element('genericElementsBS5/Layout/view_layout', [
    'data' => $data,
    'ownership' => [
        'orgc' => $data['Organisation'] ?? [],
        'user' => $data['CreatorUser'] ?? [],
        'distribution' => $tpl['distribution'] ?? null,
    ],
    'tabs' => $tabs,
]);
