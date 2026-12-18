<?php
/**
 * The Enrichment tab, in three views: Summary (the answers drawn),
 * Findings (what came back, one list across modules) and Sources (every
 * module this value could be sent to, and one module's answer beside it).
 *
 * **The tab has a memory since phase 11.** `value_enrichment_runs`
 * records what a module last said about a value, per organisation, so
 * a row can read *Asked 2 hours ago* and its pane can show that answer
 * without asking anybody anything. The reuse window a profile always
 * declared finally governs something (`13-auto-run.md` §4–5, D25).
 *
 * It says when, never who (D27).
 *
 * The delta against a previous run and the dismissal are still gone —
 * those were phase 12's and `28-enrichment.md` §5 is the list of what
 * came out.
 *
 * What survives is the reason `E2` was chosen: the module is the
 * navigation, and every state the tab can be in is the same object — a
 * rail row. Not asked, asked before, being asked, asking, answered,
 * answered with nothing, refused and errored are eight rows and one
 * pane.
 *
 * **Selecting a row still runs nothing**, and every module's pane is
 * still rendered up front, which is what makes picking one to read
 * incapable of querying anything.
 *
 * **What can now happen on arrival is the profile's and the
 * administrator's, together.** A module a profile marked `auto` fires
 * when this panel loads, but only where
 * `Plugin.ValueIntelligence_enrichment_auto_run` allows it — off by
 * default, so this panel behaves exactly as it did until somebody
 * turns it on. The plan rides in on `data-vp-e-auto` and is empty
 * otherwise.
 *
 * Lazily loaded from ValuesController::viewEnrichment.
 *
 * @var array $valueIntelligence
 * @var string $valueB64
 */
App::uses('ModuleTopics', 'Tools');
$profile = $valueIntelligence;
$enrichment = $profile['enrichment'];
$service = $enrichment['service'];
$modules = $enrichment['modules'];
$types = $enrichment['types'];
$canRun = !empty($enrichment['can_run']);
/*
 * What the store already holds, drawn. A module with an entry here has
 * answered before and its answer draws something, so its pane opens on
 * the drawing rather than on *has not been asked* — the state this tab
 * used to be in while the Overview drew five widgets off the same rows.
 *
 * The rows behind it are still a press away: a held answer's object
 * table is up to 1.6 MB and the widget is the half that reads at a
 * glance.
 */
$held = isset($profile['held']) ? $profile['held'] : array();

/*
 * The CSRF token the run posts back. A fresh one per fragment: tokens
 * are use-once, and the reader may run several modules.
 */
$token = isset($this->request->params['_Token']['key'])
    ? $this->request->params['_Token']['key']
    : '';

$noRun = __(
    'Running a module requires the add permission — the same one MISP'
    . ' asks for on every other enrichment surface.'
);

/*
 * The sub-line names the types because eligibility is matched on one:
 * a value is several, and a reader has to know which of them put a
 * module on the rail.
 */
$typing = isset($enrichment['typing']) ? $enrichment['typing'] : null;
$typeView = null;
$notes = '';
$bits = array();
if ($typing !== null) {
    /*
     * No occurrence, so the type is read from the value or picked by the
     * reader, and the sub-line's type becomes the control that changes it.
     */
    $groupOf = $modulesOf = array();
    foreach ($typing['choices'] as $group => $choices) {
        foreach ($choices as $choice) {
            $groupOf[$choice['type']] = $group;
            $modulesOf[$choice['type']] = $choice['modules'];
        }
    }
    $lead = $heldTypes = $kept = array();
    foreach ($types as $row) {
        if ($row['basis'] === 'held') {
            $heldTypes[] = $row['type'];
        } else {
            $lead[] = $row['type'];
        }
        if (!empty($row['kept'])) {
            $kept[] = $row['type'];
        }
    }
    $failing = array_values(array_filter(
        $lead,
        function ($type) use ($groupOf) {
            return isset($groupOf[$type]) && $groupOf[$type] === 'fails';
        }
    ));
    $typeView = array(
        'uid' => 'vp-et-' . substr(sha1(uniqid('', true)), 0, 8),
        'source' => $typing['source'],
        'read' => $typing['read'],
        'lead' => $lead,
        'held' => $heldTypes,
        'kept' => $kept,
        'failing' => $failing,
        'choices' => $typing['choices'],
        'modulesOf' => $modulesOf,
        'workflow' => !empty($typing['workflow_blocks']),
        'canRun' => $canRun,
    );
    $mono = function (array $list) {
        return implode(', ', array_map(function ($type) {
            return '<span class="vp-et-mono">' . h($type) . '</span>';
        }, $list));
    };

    $bits[] = h(__('No occurrence you can see'));
    if (!empty($types)) {
        $bits[] = $this->element(
            'Values/View/value_enrichment_type_chip',
            array('typeView' => $typeView)
        );
        if ($typeView['source'] === 'picked' && !empty($typeView['read'])) {
            $bits[] = '<button type="button" class="vp-et-back"'
                . ' data-vp-et-back>'
                . '<i class="fas fa-rotate-left" aria-hidden="true"></i>'
                . '<span class="vp-et-back-text">' . h(__n(
                    'back to the type MISP read:',
                    'back to the types MISP read:',
                    count($typeView['read'])
                )) . ' ' . $mono($typeView['read']) . '</span></button>';
        }
    } else {
        $bits[] = h(__('no type read from the value'));
    }

    if (!empty($failing)) {
        $notes .= '<div class="vp-et-note" role="note">'
            . '<i class="fas fa-triangle-exclamation" aria-hidden="true"></i>'
            . '<span>' . sprintf(
                __n(
                    '<strong>This value fails MISP’s %s check.</strong> MISP'
                        . ' would not store it as one. You can still ask;'
                        . ' expect a module to refuse it or find nothing.',
                    '<strong>This value fails MISP’s check for %s.</strong>'
                        . ' MISP would not store it as these. You can still'
                        . ' ask; expect a module to refuse it or find nothing.',
                    count($failing)
                ),
                $mono($failing)
            ) . '</span></div>';
    }
    if ($typeView['workflow']) {
        $notes .= '<div class="vp-et-note" role="note">'
            . '<i class="fas fa-ban" aria-hidden="true"></i><span>'
            . __('<strong>Runs will be refused here.</strong> This instance'
                . ' checks every enrichment query against a workflow, and'
                . ' that check needs an attribute — you hold no occurrence'
                . ' of this value. You can still look at what each module'
                . ' would be asked.')
            . '</span></div>';
    }
} else {
    $names = array();
    foreach ($types as $row) {
        $names[] = '<span class="vp-e-type">' . h($row['type']) . '</span>';
    }
    $bits[] = implode(' ', $names);
}
if ($service['reachable']) {
    $bits[] = h(sprintf(
        __n('%d module can answer for this value', '%d modules can answer for this value', count($modules)),
        count($modules)
    ));
}

// Header: the profile and the modules service, as pills.
$profileId = 'vp-e-profile-' . substr(sha1(uniqid('', true)), 0, 8);
$headerExtra = $this->element('Values/View/value_enrichment_profile', array(
    'enrichment' => $enrichment,
    'part' => 'pill',
    'detailId' => $profileId,
));
$headerExtra .= $service['reachable']
    ? '<span class="vp-e-svcpill is-up" title="' . h(sprintf(__('Each module gives up after %d s.'), $service['timeout'])) . '">'
        . '<i aria-hidden="true"></i>' . h(sprintf(__('Modules service up · %d ms'), $service['took'])) . '</span>'
    : '<span class="vp-e-svcpill is-down"><i aria-hidden="true"></i>' . h(__('Modules service down')) . '</span>';
?>
<div class="card shadow-sm mb-3 vp-panel vp-e"
     style="--vp-panel-color: var(--vp-e-accent);"
     data-vp-enrich
     data-vp-e-value="<?= h($valueB64) ?>"
     data-vp-e-token="<?= h($token) ?>"
     data-vp-e-canrun="<?= $canRun ? '1' : '0' ?>"
     data-vp-e-n-one="<?= h(__('%s element')) ?>"
     data-vp-e-n-many="<?= h(__('%s elements')) ?>"
     data-vp-e-n-capped="<?= h(__('%1$s of %2$s')) ?>"
     data-vp-e-of="<?= h(__('%1$s of %2$s')) ?>"
     data-vp-e-running="<?= h(__('Running %1$s of %2$s…')) ?>"
     <?php
     /*
      * **The plan travels with the panel that acts on it** (phase 11
      * §9), so the browser can act without going back for a list it
      * was about to be handed anyway.
      *
      * **`fresh` is in it as well as `fire`**, because §9 defines
      * `fresh` as *render it, ask nothing* and a pane cannot render
      * what was never fetched. Both go out as `mode=auto` on the same
      * endpoint, which is the whole point of that mode: it serves a
      * kept answer when there is one and asks the module when there is
      * not, so the page never has to decide which of those it is
      * about to get. A `fresh` request asks no module and comes back
      * in about a tenth of a second.
      *
      * Without this the tab that the Overview has already filled would
      * open on *Nothing has been queried* while the store held every
      * answer — which is exactly the state the intended flow produces.
      *
      * `in_flight` is deliberately not here: somebody else's request
      * is about to write that row, and asking for it now would start a
      * second query rather than wait for the first.
      *
      * Empty on any instance that has not turned auto-run on, which is
      * every instance until an administrator does — and empty is how
      * the fan-out stays off, rather than by a second flag.
      *
      * The dispositions are advisory: `enrichmentRun()` decides again
      * when a request lands, because a row can turn fresh in between.
      */
     $autoFire = array();
     foreach ($enrichment['profile']['auto'] as $one) {
         if ($one['disposition'] !== 'fire'
             && $one['disposition'] !== 'fresh'
         ) {
             continue;
         }
         $autoFire[] = array(
             'module' => $one['module'],
             'type' => $one['type'],
         );
     }
     ?>
     data-vp-e-auto="<?= h(json_encode($autoFire)) ?>"
     data-vp-e-auto-max="5"
     <?php if ($typeView !== null): ?>
     data-vp-et
     data-vp-et-source="<?= h($typeView['source']) ?>"
     data-vp-et-read="<?= h(json_encode($typeView['read'])) ?>"
     data-vp-et-lead="<?= h(json_encode($typeView['lead'])) ?>"
     data-vp-et-failing="<?= empty($typeView['failing']) ? '0' : '1' ?>"
     <?php endif; ?>
     data-vp-e-url="<?= h($baseurl . '/values/viewEnrichmentRun/'
        . $valueB64) ?>">

    <?= $this->element('Values/View/value_panel_header', array(
        'panelTitle' => __('Enrichment'),
        'panelIcon' => 'fas fa-wand-magic-sparkles',
        'panelColor' => 'var(--vp-e-accent)',
        'panelSub' => implode(' &middot; ', $bits),
        'panelNotes' => $notes === '' ? null : $notes,
        'panelExtra' => $headerExtra,
    )) ?>

    <?php
    /*
     * Above the branch on purpose. A profile naming a module this
     * instance has turned off is precisely the case with no rail to
     * hang the condition on, and a reader told "no enabled module
     * accepts this value's types" while their own profile names one
     * has been quietly lied to.
     */
    ?>
    <?= $this->element('Values/View/value_enrichment_profile', array(
        'enrichment' => $enrichment,
        'part' => 'detail',
        'detailId' => $profileId,
        // Without a module list, the turned-off modules have no other place.
        'withDisabled' => !$service['reachable'] || empty($modules),
    )) ?>

    <?php if (!$service['reachable']): ?>

        <?php
        /*
         * The service, not the modules. A reader who is told "no
         * modules" when the truth is "nobody answered the door" will
         * conclude this instance enriches nothing, which is a
         * different and wrong fact about their own deployment.
         */
        ?>
        <div class="vp-empty p-4">
            <div class="fw-semibold mb-1">
                <?= h(__('The enrichment service did not answer.')) ?>
            </div>
            <div class="small text-muted">
                <?= h(__(
                    'This says nothing about which modules exist or'
                    . ' whether they would have anything to report —'
                    . ' the list itself is what could not be read.'
                )) ?>
            </div>
            <?php if (!empty($service['error'])): ?>
                <div class="small text-muted mt-2 font-monospace">
                    <?= h($service['error']) ?>
                </div>
            <?php endif; ?>
        </div>

    <?php elseif (empty($types) && $typeView !== null
        && array_filter($typeView['choices'])
    ): ?>

        <div class="vp-et-inline">
            <div class="vp-et-inline-title">
                <?= h(__('No type read from this value')) ?>
            </div>
            <div class="vp-et-inline-prose">
                <?= h(__(
                    'Modules are matched on an attribute type, and MISP could'
                    . ' not read one from this value. Pick the type you mean'
                    . ' to list the modules that take it.'
                )) ?>
            </div>
            <?= $this->element(
                'Values/View/value_enrichment_type_picker',
                array('typeView' => $typeView, 'inline' => true)
            ) ?>
        </div>

    <?php elseif (empty($types)): ?>

        <?php
        // No occurrence to take a type from, and the value's shape gave none.
        ?>
        <div class="vp-empty p-4">
            <div class="fw-semibold mb-1">
                <?= h(__('No type to match modules on.')) ?>
            </div>
            <div class="small text-muted">
                <?= h(__(
                    'Enrichment modules accept attribute types. You hold'
                    . ' no occurrence of this value to take one from, and'
                    . ' MISP could not read one from the value itself.'
                )) ?>
            </div>
        </div>

    <?php elseif (empty($modules)): ?>

        <div class="vp-empty p-4">
            <div class="fw-semibold mb-1">
                <?= h(__(
                    'No enabled module accepts any of this value\'s'
                    . ' types.'
                )) ?>
            </div>
            <div class="small text-muted">
                <?= h(sprintf(
                    __n(
                        'One module is enabled on this instance and it'
                        . ' does not take these types.',
                        '%d modules are enabled on this instance and'
                        . ' none of them takes these types.',
                        $enrichment['enabled']
                    ),
                    $enrichment['enabled']
                )) ?>
            </div>
        </div>

    <?php else: ?>

        <?php
        $findings = isset($profile['findings']) ? $profile['findings'] : array(
            'rows' => array(), 'topics' => array(), 'modules' => array(), 'total' => 0,
        );
        $timeline = isset($profile['timeline']) ? $profile['timeline'] : array(
            'today' => time(), 'range' => array('from' => time(), 'to' => time()),
            'lanes' => array(), 'asked' => array(), 'record' => null, 'pairs' => new stdClass(),
        );
        $summary = isset($profile['summary']) ? $profile['summary'] : array(
            'shapes' => array(), 'undrawn' => array(), 'textOnly' => array(), 'answered' => 0,
        );
        $readout = isset($profile['readout']) ? $profile['readout'] : null;
        $startView = empty($held) ? 'sources' : 'summary';
        $canPick = $this->Acl->canAccess('values', 'newEvent');
        $as = $this->request->query('as');
        $asQuery = is_string($as) && $as !== '' ? '?as=' . rawurlencode($as) : '';
        ?>
        <div class="vp-e-frame" data-vp-e-frame>
            <?php // The words of the header control, Findings and the timeline, read by their scripts. ?>
            <script type="application/json" data-vp-e-strings><?= json_encode(array(
                'control' => array(
                    'modules' => __('Modules'),
                    'modulesTitle' => __('Choose which modules to ask'),
                    'run' => __('Run'),
                    'runTitle' => __('Ask the %s selected modules, one after another'),
                    'runOneTitle' => __('Ask the selected module'),
                    'runNone' => __('Choose modules to run first'),
                    'noRun' => $noRun,
                    'popSelected' => __('%1$s of %2$s selected'),
                    'selectedElsewhere' => __('%s more selected on other subjects'),
                    'selectEvery' => __('Select every module'),
                    'selectListed' => __('Select those listed'),
                    'subject' => __('Subject'),
                    'anySubject' => __('Any subject'),
                    'subjects' => ModuleTopics::narrowing(array_map(function ($module) {
                        return $module['topics'] ?? array();
                    }, $enrichment['modules'])),
                    'profileChoice' => __('Your profile’s choice'),
                    'profileChoiceTitle' => __('Select the %s modules your Analyst Profile preselects'),
                    'profileTag' => __('profile'),
                    'profileTagTitle' => __('Preselected by your Analyst Profile. Nothing runs until you press Run.'),
                    'runTagNow' => __('this run'),
                    'runTagDone' => __('last run'),
                    'runTagTitle' => __('Asked by the run you started on this page'),
                    'groups' => array(
                        'run' => __('Being asked'),
                        'ok' => __('Answered'),
                        'fail' => __('Failed'),
                        'never' => __('Never asked'),
                        'other' => __('Other'),
                    ),
                    'notShown' => __('+%s not shown: every module is listed under Sources'),
                ),
                'findings' => array(
                    'filterPlaceholder' => __('Filter key and other values'),
                    'filterLabel' => __('Filter the rows by key value or other value'),
                    'clearText' => __('Clear the text filter'),
                    'module' => __('Module'),
                    'all' => __('All'),
                    'allModules' => __('All modules'),
                    'topics' => __('Topics'),
                    'topicOn' => __('Show only this topic'),
                    'topicOff' => __('Show every topic again'),
                    'rows' => __('%s rows'),
                    'rowsOne' => __('1 row'),
                    'match' => __('%1$s of %2$s rows match'),
                    'matchListed' => __('%1$s of %2$s listed rows match'),
                    'clearFilters' => __('Clear filters'),
                    'pickAll' => __('Pick all %s'),
                    'allPicked' => __('All %s picked'),
                    'pickAllTitle' => __('Pick the %s rows these filters match, shown or not'),
                    'pickSome' => __('%1$s; %2$s are already picked'),
                    'unpickAllTitle' => __('Unpick the %s rows these filters match'),
                    'pickAllWindow' => __('Pick the %1$s in %2$s – %3$s'),
                    'allPickedWindow' => __('All %1$s in %2$s – %3$s picked'),
                    'pickWindowTitle' => __('Pick the %1$s rows dated in %2$s – %3$s, shown or not'),
                    'pickWindowAlso' => __('Pick the %1$s rows dated in %2$s – %3$s that the other filters match too'),
                    'pickSuggested' => __('Pick suggested %s'),
                    'suggestedPicked' => __('%s suggested picked'),
                    'pickSuggestedTitle' => __('Pick what these answers state outright, whatever the filters show: %s'),
                    'unpickSuggestedTitle' => __('Unpick the %s suggested rows'),
                    'pickSuggestedCap' => __('One event takes at most %1$s findings: too few left for the %2$s suggested'),
                    'suggestKnown' => __('%s already in MISP'),
                    'suggestKnownOne' => __('1 already in MISP'),
                    'openValue' => __('Open value'),
                    'openValueTitle' => __('Open %s on its own page, in a new tab'),
                    'enrichIt' => __('Enrich it'),
                    'enrichItTitle' => __('Enrich %1$s next: its Enrichment tab, in a new tab, set to %2$s'),
                    'enrichItReadTitle' => __('Enrich %s next: its Enrichment tab, in a new tab, typed by what the value reads as'),
                    'pickCap' => __('Narrow to %s or fewer to pick all'),
                    'pickCapTitle' => __('One event takes at most %s findings'),
                    'colKey' => __('Key value'),
                    'colKind' => __('Kind'),
                    'colSources' => __('Sources'),
                    'colDates' => __('First → last'),
                    'colOthers' => __('Other values'),
                    'pick' => __('Pick'),
                    'listed' => __('%1$s of %2$s listed'),
                    'listedTitle' => __('This topic ships its first %1$s rows of %2$s; the others are not on this page'),
                    'shown' => __('%1$s of %2$s shown'),
                    'shownMatch' => __('%1$s of %2$s matching shown'),
                    'matchN' => __('%s match'),
                    'showing' => __('Showing %1$s of %2$s'),
                    'showingAll' => __('All %s shown'),
                    'showMore' => __('Show %s more'),
                    'showAll' => __('Show all %s'),
                    'showFewer' => __('Show fewer'),
                    'moreValues' => __('+%s more'),
                    'moreValuesTitle' => __('%s more values: open the row to read every one'),
                    'objects' => __('%s objects'),
                    'objectsTitle' => __('%s objects merged into this row: open it to see each'),
                    'weak' => __('not correlated'),
                    'weakTitle' => __('MISP does not correlate on this name: it labels the row but links it to nothing'),
                    'cut' => __('cut'),
                    'cutTitle' => __('Shipped cut: the value is longer than 512 bytes'),
                    'kindTemplate' => __('template'),
                    'kindTemplateTitle' => __('Objects of a template no Summary widget draws'),
                    'kindType' => __('attributes'),
                    'kindTypeTitle' => __('Attributes returned on their own, grouped by type'),
                    'kinds' => __('Kinds'),
                    'hideTopic' => __('Hide this topic’s rows'),
                    'showTopic' => __('Show this topic’s rows'),
                    'openRow' => __('Open the objects behind this row'),
                    'loading' => __('Loading…'),
                    'failed' => __('This finding could not be loaded.'),
                    'noMatch' => __('No row matches these filters.'),
                    'noneTitle' => __('Nothing to pick from yet'),
                    'noneBody' => __('No module has returned anything for this value. Choose modules and press Run: what they return lists here, one row per object.'),
                    'noneAction' => __('Choose modules'),
                    'window' => __('Dated %1$s – %2$s'),
                    'windowTitle' => __('Only the rows with a date in this window. Press to list every row again.'),
                ),
                'known' => array(
                    'hoverCard' => (bool)Configure::read('MISP.value_hover_card'),
                    'inMisp' => __('In MISP'),
                    'inCommon' => __('In common'),
                    'checking' => __('Checking what MISP already holds…'),
                    'notChecked' => __('Not checked'),
                    'checkAgain' => __('Check again'),
                    'checkAgainTitle' => __('Ask MISP again which of the returned values it holds'),
                    'viewInFindings' => __('View in Findings'),
                    'viewKnownTitle' => __('Show only the rows MISP holds a value of, in Findings'),
                    'event' => __('1 event'),
                    'events' => __('%s events'),
                    'common' => __('too common to count'),
                    'commonShort' => __('too common'),
                    'listedMore' => __('+%s'),
                    'markTitle' => __('%1$s · in MISP · %2$s — open its value page'),
                    'valueTitle' => __('Open the value page of %s'),
                    'eventsTitle' => __('Show the events that hold %s'),
                    'eventsHead' => __('Events holding %s'),
                    'eventsLoading' => __('Loading…'),
                    'eventsNone' => __('No event you can see holds it any more.'),
                    'eventsFailed' => __('These events could not be loaded.'),
                    'eventsAll' => __('All %s events, on its value page'),
                    'listTitle' => __('%1$s · on the warninglist “%2$s” — open its value page'),
                    'knownChip' => __('Known to MISP'),
                    'knownChipOn' => __('Show every row again'),
                    'knownChipOff' => __('Show only the rows MISP holds a value of, rarest first'),
                    'knownChipEmpty' => __('MISP holds none of the listed values'),
                    'knownChipFailed' => __('MISP not checked'),
                    'sharedOn' => __('Show only the rows it covers'),
                    'sharedOff' => __('Show every row again'),
                    'clusterTitle' => __('%1$s cluster %2$s'),
                    'eventTitle' => __('%1$s · %2$s · %3$s'),
                    'eventLabel' => __('Event #%1$s: %2$s'),
                ),
                'timeline' => array(
                    'title' => __('Dates in the answers'),
                    'none' => __('No answer holds a date MISP can place. Dates inside free text are not read.'),
                    'notable' => __('%1$s notable of %2$s'),
                    'drawnAll' => __('%1$s of %2$s'),
                    'undated' => __('%s undated'),
                    'cut' => __('list cut: %1$s of %2$s shipped'),
                    'lastSeen' => __('last seen %1$s, %2$s before it was asked'),
                    'noDate' => __('No date'),
                    'keyBand' => __('current each month'),
                    'keyUnknown' => __('unknown'),
                    'keyQuiet' => __('not seen'),
                    'keyMisp' => __('MISP record'),
                    'keyAsked' => __('asked'),
                    'expand' => __('Open this topic on its own lane'),
                    'collapse' => __('Close this topic’s lane'),
                    'today' => __('today'),
                    'mispFirst' => __('first in MISP'),
                    'mispLast' => __('last in MISP'),
                    'mispBoth' => __('first and last in MISP'),
                    'unknown' => __('unknown'),
                    'afterToday' => __('after today'),
                    'quietLabel' => __('not seen for %s'),
                    'hint' => __('Drag across the dates to set a window, or focus the axis and use the arrow keys.'),
                    'keysHint' => __('← → move · Shift+← → resize · PgUp PgDn a year · Home End · Enter opens Findings · Esc clears'),
                    'marksHint' => __('← → step through the marks · Enter opens one · Esc closes'),
                    'windowLabel' => __('Window'),
                    'windowRange' => __('%1$s → %2$s'),
                    'windowCount' => __('%1$s of %2$s findings touch it'),
                    'showInFindings' => __('Show them in Findings'),
                    'clearWindow' => __('Clear'),
                    'clearWindowTitle' => __('Clear the window (a click on the axis does too)'),
                    'wcIn' => __('%1$s of %2$s in window'),
                    'wcNone' => __('none of %s in window'),
                    'wcUndated' => __('undated: outside any window'),
                    'wcTitle' => __('Open Findings on this topic, within the window'),
                    'rcIn' => __('%s in window'),
                    'openInFindings' => __('Open in Findings'),
                    'openTitle' => __('Open this row in Findings'),
                    'close' => __('Close'),
                    'reasons' => array(
                        'current' => __('still current when asked'),
                        'newest' => __('newest to appear'),
                        'longest' => __('longest'),
                        'known' => __('already in MISP'),
                    ),
                    'strip' => __('Known to MISP'),
                    'stripLabel' => __('Returned values MISP holds, on the dates of the answers'),
                    'stripChecking' => __('checking…'),
                    'stripNotChecked' => __('not checked'),
                    'stripNoDates' => __('no known value has a date'),
                    'stripOpen' => __('Press to open its row in Findings'),
                    'stripCommon' => __('too common to count'),
                    'stripEvent' => __('1 event'),
                    'stripEvents' => __('%s events'),
                    'group' => __('%1$s · %2$s'),
                    'groupAbove' => __('%1$s · %2$s (+%3$s above)'),
                    'fromTo' => __('%1$s → %2$s'),
                    'days' => __('%s days'),
                    'day1' => __('1 day'),
                    'sameDay' => __('same day'),
                    'bandCurrent' => __('%s current'),
                    'bandDates' => __('%s dated'),
                    'bandNone' => __('Nothing in the band this month'),
                    'unknownTip' => __('Unknown after %1$s: the modules were last asked then, so nothing after it is known (%2$s to today).'),
                    'partlyTip' => __('Partly unknown: %s.'),
                    'partlyEach' => __('%1$s known up to %2$s'),
                    'quietTip' => __('%1$s: not seen for %2$s before it was asked. Last seen %3$s, asked %4$s.'),
                    'futureTip' => __('After today: dates still to come.'),
                    'mispFirstTip' => __('First seen in MISP: %s'),
                    'mispLastTip' => __('Last seen in MISP: %s'),
                    'observed' => __('observed'),
                    'recordDate' => __('record date, not observed'),
                    'askedHead' => __('Asked %s'),
                    'states' => array(
                        'ok' => __('answered'),
                        'silent' => __('answered with nothing'),
                        'error' => __('module error'),
                        'timeout' => __('timed out'),
                        'refused' => __('not sent'),
                        'unreachable' => __('no service'),
                    ),
                    'stripLabel' => __('Time window. Arrow keys move it, Shift with the arrow keys resizes it, Escape clears it.'),
                    'marksLabel' => __('Marks on the axis. Arrow keys step through them, Enter opens one.'),
                    'peak' => __('peak %1$s in %2$s'),
                    'viewInFindings' => __('View in Findings'),
                    'laneRows' => __('%s drawn here, oldest first'),
                    'here' => __('%s at this mark'),
                    'more' => __('+%s not shown'),
                    'months' => array(
                        __('Jan'), __('Feb'), __('Mar'), __('Apr'), __('May'), __('Jun'),
                        __('Jul'), __('Aug'), __('Sep'), __('Oct'), __('Nov'), __('Dec'),
                    ),
                ),
            ), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP) ?></script>
            <div class="vp-e-bar">
                <div class="vp-e-status" data-vp-e-status><?= $this->element(
                    'Values/View/value_enrichment_status',
                    array('modules' => $modules)
                ) ?></div>
                <div class="vp-seg vp-e-views" role="tablist" aria-label="<?= h(__('Enrichment views')) ?>">
                    <?php
                    $views = array(
                        'summary' => array(__('Summary'), null),
                        'findings' => array(__('Findings'), $findings['total']),
                        'sources' => array(__('Sources'), count($modules)),
                    );
                    ?>
                    <?php foreach ($views as $view => $spec): ?>
                        <button type="button" role="tab"
                                class="vp-seg-btn<?= $view === $startView ? ' active' : '' ?>"
                                aria-selected="<?= $view === $startView ? 'true' : 'false' ?>"
                                data-vp-e-view="<?= h($view) ?>">
                            <?= h($spec[0]) ?>
                            <?php if ($spec[1] !== null): ?>
                                <span class="vp-e-view-n"<?= $view === 'findings' ? ' data-vp-ef-count' : '' ?>><?= h(number_format($spec[1])) ?></span>
                            <?php endif; ?>
                        </button>
                    <?php endforeach; ?>
                </div>
                <?php // The module control and Run. ?>
                <div class="vp-e-control" data-vp-e-control></div>
            </div>

            <div class="vp-e-viewpane<?= $startView === 'summary' ? '' : ' d-none' ?>" data-vp-e-viewpane="summary" role="tabpanel">
                <div data-vp-e-pane="__all">
                    <div class="vp-e-detail">
                        <div class="vp-e-d-head">
                            <div>
                                <div class="vp-e-d-title" data-vp-e-allhead><?= h($summary['answered'] === 0
                                    ? __('No answers yet')
                                    : sprintf(
                                        __n('Answer from %s module', 'Answers from %s modules', $summary['answered']),
                                        number_format($summary['answered'])
                                    )) ?></div>
                                <div class="vp-e-d-desc"><?= h(__(
                                    'What every module returned for this value, one widget per topic. '
                                    . 'Open a module under Sources to see its own answer.'
                                )) ?></div>
                            </div>
                        </div>
                        <div data-vp-e-allbody><?= $this->element('Values/View/value_enrichment_summary', array(
                            'value' => $profile['value'],
                            'timeline' => $timeline,
                            'summary' => $summary,
                            'readout' => $readout,
                        )) ?></div>
                    </div>
                </div>
            </div>

            <div class="vp-e-viewpane d-none" data-vp-e-viewpane="findings" role="tabpanel"
                 data-vp-ef
                 data-vp-ef-url="<?= h($baseurl . '/values/viewEnrichmentFinding/' . $valueB64) ?>"
                 data-vp-ef-refresh="<?= h($baseurl . '/values/viewEnrichmentFindings/' . $valueB64 . $asQuery) ?>"
                 data-vp-ef-items="<?= h($baseurl . '/values/viewEnrichmentItems/' . $valueB64 . $asQuery) ?>"
                 data-vp-ef-known="<?= h($baseurl . '/values/viewEnrichmentKnown/' . $valueB64 . $asQuery) ?>"
                 data-vp-ef-offered="<?= h(json_encode($enrichment['offered'] ?? array())) ?>"
                 <?= $canPick ? 'data-vp-ef-pick' : '' ?>>
                <?= $this->element('Values/View/value_enrichment_findings', array(
                    'value' => $profile['value'],
                    'findings' => $findings,
                )) ?>
                <div class="vp-ef-root" data-vp-ef-root></div>
            </div>

            <div class="vp-e-viewpane<?= $startView === 'sources' ? '' : ' d-none' ?>" data-vp-e-viewpane="sources" role="tabpanel">
                <div class="vp-e-split">
                    <?= $this->element('Values/View/value_enrichment_rail', array(
                        'enrichment' => $enrichment,
                        'canRun' => $canRun,
                        'noRun' => $noRun,
                    )) ?>
                    <div class="vp-e-pane">
                        <div data-vp-e-pane="__none">
                            <div class="vp-e-detail">
                                <div class="vp-e-d-title"><?= h(__('Pick a module')) ?></div>
                                <div class="vp-e-d-desc"><?= h(__(
                                    'Pick a module on the left to run it or read its last answer. '
                                    . 'Answers are kept for your organisation, so coming back to this value does not ask the module again.'
                                )) ?></div>
                            </div>
                        </div>

                        <?php foreach ($modules as $module): ?>
                            <div class="d-none"<?= isset($held[$module['name']]) ? ' data-vp-e-held' : '' ?>
                                 data-vp-e-pane="<?= h($module['name']) ?>">
                                <div class="vp-e-detail">
                                    <div class="vp-e-d-head">
                                        <div>
                                            <div class="vp-e-d-title"><?= h($module['name']) ?></div>
                                            <?php if (!empty($module['description'])): ?>
                                                <div class="vp-e-d-desc"><?= h($module['description']) ?></div>
                                            <?php endif; ?>
                                        </div>
                                    </div>
                                    <div data-vp-e-slot>
                                        <?php if (!empty($held[$module['name']]['shapes'])): ?>
                                            <div class="vp-e-heldshapes" data-vp-e-heldshapes>
                                                <?php foreach ($held[$module['name']]['shapes'] as $shape): ?>
                                                    <?= $this->element('Values/View/value_enrichment_shape', array('shape' => $shape)) ?>
                                                <?php endforeach; ?>
                                            </div>
                                        <?php endif; ?>
                                        <?= $this->element('Values/View/value_enrichment_brief', array(
                                            'module' => $module,
                                            'service' => $service,
                                            'canRun' => $canRun,
                                            'noRun' => $noRun,
                                            'value' => $profile['value'],
                                        )) ?>
                                    </div>
                                </div>
                            </div>
                        <?php endforeach; ?>
                    </div>
                </div>
            </div>
        </div>
    <?php endif; ?>

</div>
