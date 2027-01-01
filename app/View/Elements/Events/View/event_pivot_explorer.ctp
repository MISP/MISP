<?php
    $eventId  = $data['Event']['id'] ?? '';
    // Drawing references is only offered when the viewer may modify the
    // event (same ACL the ObjectReferences add endpoint enforces).
    $canEdit  = $this->Acl->canModifyEvent($data);
    // Analyst relationships are gated on role alone, as analystData/add is.
    $canAnalyst = !empty($me['Role']['perm_add'])
        && !empty($me['Role']['perm_analyst_data']);
    // Tagging is offered as the event page's tag card offers it; the
    // event's own attributes answer the same as the event.
    $canTag = $this->Acl->canModifyTag($data, true)
        && $this->Acl->canAccess('events', 'editEventTags')
        && $this->Acl->canAccess('attributes', 'editAttributeTags');
    $canCluster = $this->Acl->canModifyTag($data, true)
        && $this->Acl->canAccess('events', 'editEventGalaxies')
        && $this->Acl->canAccess('attributes', 'editAttributeGalaxies');
    $canGraph = $this->Acl->canAccess('analystData', 'add')
        && $this->Acl->canAccess('analystGraphs', 'save');

    // What a drawn analyst relationship or a saved graph can be shared with,
    // as analystData/add offers it: levels 0-4 (no inherit), the user's
    // usable sharing groups by name, and the instance's default.
    $analystSharing = ['levels' => [], 'sharingGroups' => [], 'default' => 1];
    $graphSharing = null;
    if ($canAnalyst || $canGraph) {
        App::uses('ClassRegistry', 'Utility');
        $levels = $distributionLevels ?? ClassRegistry::init('Event')->distributionLevels;
        $sharing = ['levels' => [], 'sharingGroups' => []];
        foreach ([0, 1, 2, 3, 4] as $level) {
            if (isset($levels[$level])) {
                $sharing['levels'][] = [$level, $levels[$level]];
            }
        }
        $sgs = ClassRegistry::init('SharingGroup')->fetchAllAuthorised($me, 'name', 1);
        asort($sgs);
        foreach ($sgs as $sgId => $sgName) {
            $sharing['sharingGroups'][] = [(int)$sgId, $sgName];
        }
        if ($canAnalyst) {
            $analystSharing = $sharing + [
                'default' => (int)(Configure::read('MISP.default_analyst_data_distribution')
                    ?? Configure::read('MISP.default_event_distribution') ?? 1),
                'authors' => $me['email'] ?? '',
            ];
        }
        if ($canGraph) {
            App::uses('AnalystGraphDocumentTool', 'Tools');
            // A saved graph starts shared as the event it hangs on
            $eventSharingGroup = (int)($data['Event']['distribution'] ?? 0) === 4
                ? (int)$data['Event']['sharing_group_id'] : null;
            $graphSharing = $sharing + [
                'default' => (int)($data['Event']['distribution'] ?? 0),
                'sharingGroup' => $eventSharingGroup,
                'target' => [
                    'type' => 'Event',
                    'distribution' => (int)($data['Event']['distribution'] ?? 0),
                    'sharing_group_id' => $eventSharingGroup,
                ],
                'limits' => AnalystGraphDocumentTool::limits(),
            ];
        }
    }

    // Which attribute an object node leads with, per template relation.
    $uiPriorities = $eventId === '' ? [] : ClassRegistry::init('ObjectTemplate')
        ->uiPrioritiesForEvent($me, $eventId);

    // The sidebar orders tags and clusters by the viewer's analyst profile,
    // as the event page does, and names a pin the node lacks only when the
    // instance has that taxonomy or galaxy enabled.
    // view2 does not run __eventViewCommon, which sets it for the other views.
    $pivotLabels = ClassRegistry::init('AnalystProfile')->pivotLabels($me, $labelPlan ?? null);
    $labelPlan = $pivotLabels['plan'];
    $permitted = $pivotLabels['permitted'];

    // A saved graph drawn here is edited as on its own page.
    $canModify = !empty($me['Role']['perm_site_admin']) || !empty($me['Role']['perm_modify']);
    $text = [
        'structure' => __('Structure'),
        'extend' => __('Extend card'),
        'collapse' => __('Collapse card'),
        'comment' => __('Comment'),
        'more' => __('+%s more'),
        'structureSub' => __('The event’s objects and how they reference each other'),
        'savedHead' => __('Saved graphs on this event'),
        'none' => __('None yet: Save as graph, on the canvas, keeps one.'),
        'loading' => __('Loading…'),
        'listFailed' => __('The saved graphs could not be listed.'),
        'unsaved' => __('Unsaved changes to “%s” are dropped if you switch.'),
        'dropUnsaved' => __('Drop the unsaved changes to “%s”?'),
        'nodeOne' => __('%s node'),
        'nodeMany' => __('%s nodes'),
        'readOnly' => __('Read-only: only %s can change it'),
        'openPage' => __('Open its page'),
        'openPageTitle' => __('Rename, share, fork or delete it on its own page'),
        'drawFailed' => __('The graph could not be drawn.'),
        'tryAgain' => __('Try again'),
    ];

    // A reader with no navbar slot has no IntelGraph from the layout, nor the
    // collection tab's head styles this tab's head shares.
    $css = ['pivotick', 'pivot-explorer', 'pivot-sidebar', 'intel-graph-bar'];
    if (empty($intelGraph)) {
        echo $this->element('intel_graph_boot', ['intelGraph' => ['active' => null], 'withDock' => false]);
        $css[] = 'intel-graph-working';
    }
    // Behaviour lives in webroot/js/event-pivot-explorer.js, which reads its
    // config from the data-pe-* attributes on #pe-card below.
    echo $this->element('genericElements/assetLoader', [
        'js'  => ['pivotick.iife', 'misp-pivot-nodes', 'pivot-sidebar-model', 'pivot-sidebar-view', 'pivot-explorer', 'pivot-attack-flow', 'intel-graph-bar', 'event-pivot-explorer'],
        'css' => $css,
    ]);
?>

<div class="card shadow-sm mb-3" id="pe-card" data-tour="event-pivot-explorer"
     data-pe-event-id="<?= h($eventId) ?>"
     data-pe-event-uuid="<?= h($data['Event']['uuid'] ?? '') ?>"
     data-pe-baseurl="<?= h($baseurl ?? '') ?>"
     data-pe-can-edit="<?= $canEdit ? '1' : '0' ?>"
     data-pe-can-modify="<?= $canModify ? '1' : '0' ?>"
     data-pe-can-analyst="<?= $canAnalyst ? '1' : '0' ?>"
     data-pe-can-tag="<?= $canTag ? '1' : '0' ?>"
     data-pe-can-cluster="<?= $canCluster ? '1' : '0' ?>"
     data-pe-analyst-sharing="<?= h(json_encode($analystSharing)) ?>"
     data-pe-graph-sharing="<?= h(json_encode($graphSharing)) ?>"
     data-pe-ui-priorities="<?= h(json_encode((object)$uiPriorities)) ?>"
     data-pe-label-plan="<?= h(json_encode($labelPlan)) ?>"
     data-pe-permitted="<?= h(json_encode($permitted)) ?>"
     data-pe-org-uuid="<?= h($me['Organisation']['uuid'] ?? '') ?>"
     data-pe-site-admin="<?= empty($me['Role']['perm_site_admin']) ? '0' : '1' ?>"
     data-pe-value-card="<?= Configure::read('MISP.value_hover_card') ? '1' : '0' ?>"
     data-pe-can-enrich="<?= $this->Acl->canAccess('values', 'enrichmentRun') ? '1' : '0' ?>"
     data-pe-lib-missing="<?= h(__('Graph library failed to load.')) ?>"
     data-pe-load-failed="<?= h(__('Failed to load event graph.')) ?>"
     data-pe-text="<?= h(json_encode($text)) ?>">

    <div class="igw-page-head pe-head" data-pe-head>
        <div class="igw-page-what">
            <i class="fas fa-circle-nodes" aria-hidden="true" data-pe-what-icon></i>
            <div class="dropdown igw-pick">
                <button type="button" class="btn btn-sm igw-pick-btn" data-bs-toggle="dropdown" aria-expanded="false"
                        data-pe-pick title="<?= h(__('Draw the event’s structure or a graph saved on it')) ?>">
                    <strong data-pe-pick-name><?= __('Structure') ?></strong><i class="fas fa-chevron-down" aria-hidden="true"></i>
                </button>
                <div class="dropdown-menu igw-pick-menu" data-pe-pick-menu></div>
            </div>
            <span class="igw-page-say" data-pe-say><?= h($text['structureSub']) ?></span>
        </div>
        <button type="button" class="btn btn-sm btn-outline-secondary pe-head-cards" data-pe-cards aria-pressed="false" disabled
                title="<?= h(__('Draw nodes as cards showing their values, and offer the Attack Path layout. Slower on large events.')) ?>">
            <i class="fas fa-id-card me-1" aria-hidden="true"></i><?= __('Cards') ?>
        </button>
        <div class="pe-head-bar" data-pe-bar hidden>
            <?= $this->element('AnalystGraphs/graph_bar', ['barClass' => 'is-head']) ?>
        </div>
    </div>

    <div class="position-relative" id="pe-stage">
        <div data-pe-structure>
            <div id="pivot-explorer-loader" class="text-center py-5 text-muted">
                <div class="misp-loader mb-2" role="status"></div>
                <?= h(__('Building graph…')) ?>
            </div>
            <div id="pivot-explorer-graph"
                 style="width:100%;height:72vh;min-height:480px;display:none;"></div>
        </div>
        <div data-pe-saved hidden>
            <div class="text-center py-5 text-muted" data-pe-saved-loader>
                <div class="misp-loader mb-2" role="status"></div>
                <span data-pe-saved-loader-text><?= h(__('Building graph…')) ?></span>
            </div>
            <div data-pe-saved-graph style="width:100%;min-height:480px;display:none;"></div>
        </div>
    </div>
</div>

