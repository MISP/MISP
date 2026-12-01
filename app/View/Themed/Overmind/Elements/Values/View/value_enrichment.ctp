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
     <?php // All answers' wording, handed over so it is translated once. ?>
     data-vp-e-a-none="<?= h(__('No answers yet')) ?>"
     data-vp-e-a-title-one="<?= h(__('Answer from %s module')) ?>"
     data-vp-e-a-title-many="<?= h(__('Answers from %s modules')) ?>"
     data-vp-e-a-rows="<?= h(__('No summary for this answer. Open the'
        . ' module to see what it returned.')) ?>"
     data-vp-e-a-open="<?= h(__('View findings')) ?>"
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
        /*
         * The status line: what answered, what failed, how old the oldest
         * answer is. Modules never asked are not failures.
         */
        $answered = $failed = 0;
        $oldest = null;
        foreach ($modules as $module) {
            $stored = isset($module['stored']) ? $module['stored'] : null;
            if ($stored === null || empty($stored['held'])) {
                continue;
            }
            if (in_array($stored['state'], array('ok', 'silent'), true)) {
                $answered++;
                $oldest = $oldest === null ? (int)$stored['age'] : max($oldest, (int)$stored['age']);
            } elseif (in_array($stored['state'], array('error', 'timeout', 'refused', 'unreachable'), true)) {
                $failed++;
            }
        }
        $findings = isset($profile['findings']) ? $profile['findings'] : array(
            'rows' => array(), 'topics' => array(), 'modules' => array(), 'total' => 0,
        );
        $topicNames = array();
        foreach ($findings['topics'] as $topic) {
            $topicNames[$topic['id']] = $topic['kind'] === 'type'
                ? $topic['name']
                : ucfirst(str_replace('-', ' ', $topic['name']));
        }
        $startView = empty($held) ? 'sources' : 'summary';
        ?>
        <div class="vp-e-frame" data-vp-e-frame>
            <div class="vp-e-bar">
                <div class="vp-e-status" data-vp-e-status>
                    <?php if ($answered === 0 && $failed === 0): ?>
                        <span><?= h(__('No answers yet')) ?></span>
                    <?php else: ?>
                        <span class="vp-e-status-main"><?= h(sprintf(
                            __('%1$s of %2$s answered'),
                            number_format($answered),
                            number_format(count($modules))
                        )) ?></span>
                        <?php if ($failed > 0): ?>
                            <span class="vp-e-status-bad"><?= h(sprintf(
                                __n('%s failed', '%s failed', $failed),
                                number_format($failed)
                            )) ?></span>
                        <?php endif; ?>
                        <?php if ($oldest !== null): ?>
                            <span><?= h(__('oldest answer')) ?>
                                <?= $this->element('Values/View/value_enrichment_age', array('askedAge' => $oldest)) ?></span>
                        <?php endif; ?>
                    <?php endif; ?>
                </div>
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
                                <div class="vp-e-d-title" data-vp-e-allhead><?= h(__('No answers yet')) ?></div>
                                <div class="vp-e-d-desc"><?= h(__(
                                    'A summary of what each module returned for this value. '
                                    . 'Open a module to see every attribute and object it found.'
                                )) ?></div>
                            </div>
                            <?php if ($this->Acl->canAccess('values', 'newEvent')): ?>
                                <?= $this->element('Values/View/value_new_event_pick_all') ?>
                            <?php endif; ?>
                        </div>
                        <div data-vp-e-allbody></div>
                    </div>
                </div>
            </div>

            <div class="vp-e-viewpane d-none" data-vp-e-viewpane="findings" role="tabpanel"
                 data-vp-ef
                 data-vp-ef-url="<?= h($baseurl . '/values/viewEnrichmentFinding/' . $valueB64) ?>"
                 data-vp-ef-none="<?= h(__('No findings yet. Run a module to see what it returns.')) ?>"
                 <?php if ($this->Acl->canAccess('values', 'newEvent')): ?>
                 data-vp-ef-pick="<?= h(__('Pick')) ?>"
                 <?php endif; ?>
                 data-vp-ef-show-all="<?= h(__('Show all %s')) ?>"
                 data-vp-ef-loading="<?= h(__('Loading…')) ?>"
                 data-vp-ef-failed="<?= h(__('This finding could not be loaded.')) ?>">
                <script type="application/json" data-vp-ef-data><?= json_encode(array(
                    'value' => $profile['value'],
                    'total' => $findings['total'],
                    'topics' => array_map(function ($topic) use ($topicNames) {
                        return $topic + array('label' => $topicNames[$topic['id']]);
                    }, $findings['topics']),
                    'modules' => $findings['modules'],
                    'rows' => $findings['rows'],
                ), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP) ?></script>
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
