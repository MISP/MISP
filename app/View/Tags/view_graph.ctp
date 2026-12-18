<?php
/**
 * A tag's Pivot Explorer: the tag, and the events that carry it.
 * Behaviour lives in webroot/js/tag-pivot-explorer.js.
 *
 * @var array $tag
 * @var array|null $taxonomy as Taxonomy::getTaxonomyForTag() returns it
 * @var array $pivotLabels `plan`, `permitted`
 */
$predicate = $taxonomy['TaxonomyPredicate'][0] ?? [];
$entry = $predicate['TaxonomyEntry'][0] ?? [];
$meaning = $entry['expanded'] ?? $predicate['expanded'] ?? '';

$description = [];
if (!empty($taxonomy['Taxonomy'])) {
    $namespace = h($taxonomy['Taxonomy']['namespace']);
    $description[] = $this->Acl->canAccess('taxonomies', 'view')
        ? '<a class="text-decoration-none me-3" href="' . h($baseurl . '/taxonomies/view/' . (int)$taxonomy['Taxonomy']['id']) . '">'
            . '<span class="misp-icon misp-icon-taxonomy misp-simple me-1"></span>' . $namespace . '</a>'
        : '<span class="me-3"><span class="misp-icon misp-icon-taxonomy misp-simple me-1"></span>' . $namespace . '</span>';
}
if ($meaning !== '' && $meaning !== $tag['name']) {
    $description[] = '<span>' . h($meaning) . '</span>';
}

$this->set('headerTitleHtml', $this->element('genericElementsBS5/Badges/tag', [
    'tag' => $tag,
    'local' => !empty($tag['local_only']),
    'inline' => true,
]));
$this->set('headerDescriptionHtml', implode('', $description));
$this->set('headerIdentity', ['id' => $tag['id']]);
$this->set('headerBreadcrumb', [
    ['label' => __('Tags'), 'url' => '/tags/index'],
    __('Pivot Explorer'),
]);
if ($this->Acl->canAccess('tags', 'edit')) {
    $this->set('headerActions', [[
        'type' => 'modal',
        'label' => __('Edit'),
        'icon' => 'pen-to-square',
        'url' => $baseurl . '/tags/edit/' . (int)$tag['id'],
    ]]);
}

// Analyst relationships are gated on role alone, as analystData/add is.
$canAnalyst = !empty($me['Role']['perm_add'])
    && !empty($me['Role']['perm_analyst_data']);
$analystSharing = ['levels' => [], 'sharingGroups' => [], 'default' => 1];
if ($canAnalyst) {
    $levels = ClassRegistry::init('Event')->distributionLevels;
    foreach ([0, 1, 2, 3, 4] as $level) {
        if (isset($levels[$level])) {
            $analystSharing['levels'][] = [$level, $levels[$level]];
        }
    }
    $sgs = ClassRegistry::init('SharingGroup')->fetchAllAuthorised($me, 'name', 1);
    asort($sgs);
    foreach ($sgs as $sgId => $sgName) {
        $analystSharing['sharingGroups'][] = [(int)$sgId, $sgName];
    }
    $analystSharing['default'] = (int)(Configure::read('MISP.default_analyst_data_distribution')
        ?? Configure::read('MISP.default_event_distribution') ?? 1);
    $analystSharing['authors'] = $me['email'] ?? '';
}

$seedTag = [
    'id' => (int)$tag['id'],
    'name' => $tag['name'],
    'colour' => $tag['colour'],
    'local' => !empty($tag['local_only']),
];

echo $this->element('genericElements/assetLoader', [
    'js'  => ['pivotick.iife', 'misp-pivot-nodes', 'pivot-sidebar-model', 'pivot-sidebar-view',
              'pivot-explorer', 'tag-pivot-explorer'],
    'css' => ['pivotick', 'pivot-explorer', 'pivot-sidebar'],
]);
?>
<div class="container-fluid pb-3">
    <div class="card shadow-sm" id="tpe-card"
         data-tpe-tag="<?= h(json_encode($seedTag)) ?>"
         data-tpe-baseurl="<?= h($baseurl ?? '') ?>"
         data-tpe-can-analyst="<?= $canAnalyst ? '1' : '0' ?>"
         data-tpe-analyst-sharing="<?= h(json_encode($analystSharing)) ?>"
         data-tpe-label-plan="<?= h(json_encode($pivotLabels['plan'])) ?>"
         data-tpe-permitted="<?= h(json_encode($pivotLabels['permitted'])) ?>"
         data-tpe-org-uuid="<?= h($me['Organisation']['uuid'] ?? '') ?>"
         data-tpe-site-admin="<?= empty($me['Role']['perm_site_admin']) ? '0' : '1' ?>"
         data-tpe-value-card="<?= Configure::read('MISP.value_hover_card') ? '1' : '0' ?>"
         data-tpe-can-enrich="<?= $this->Acl->canAccess('values', 'enrichmentRun') ? '1' : '0' ?>"
         data-tpe-lib-missing="<?= h(__('Graph library failed to load.')) ?>"
         data-tpe-load-failed="<?= h(__('Failed to load the tag graph.')) ?>"
         data-tpe-empty-title="<?= h(__('No event carries this tag')) ?>"
         data-tpe-empty="<?= h(__('Neither an event you can see nor one of its attributes carries it.')) ?>"
         data-tpe-truncated-title="<?= h(__('Not every event is drawn')) ?>"
         data-tpe-truncated="<?= h(__('The newest %s of %s events are on the canvas.')) ?>">
        <div class="position-relative">
            <div id="tag-pivot-explorer-loader" class="text-center py-5 text-muted">
                <div class="misp-loader mb-2" role="status"></div>
                <?= h(__('Building graph…')) ?>
            </div>
            <div id="tag-pivot-explorer-graph"
                 style="width:100%;height:72vh;min-height:480px;display:none;"></div>
        </div>
    </div>
</div>
