<?php
/**
 * The event this template creates, drawn as a small event view: its title
 * (the event info pattern), its tabs, then the event view's own cards fed
 * with the event EventTemplate::previewEvent() builds from the definition,
 * the way a feed's event is previewed. Counts come from the form's fields.
 *
 * $templatePreview comes from EventTemplatesController::view().
 */
$tpl = $data['EventTemplate'] ?? [];
$definition = is_array($tpl['definition'] ?? null) ? $tpl['definition'] : [];
$defaults = is_array($definition['event_defaults'] ?? null) ? $definition['event_defaults'] : [];
$structure = is_array($definition['structure'] ?? null) ? $definition['structure'] : [];
if (empty($templatePreview)) {
    return;
}
$event = $templatePreview['Event'];
$overview = $templatePreview['overview'];
$eventData = ['Event' => $event];

// The event view's overview, report reader and graph (Pivotick).
echo $this->element('genericElements/assetLoader', [
    'js' => ['markdown-it', 'font-awesome-helper', 'misp-report-markdown', 'event-report-reader',
        'pivotick.iife', 'misp-pivot-nodes', 'pivot-sidebar-model', 'pivot-sidebar-view', 'pivot-explorer',
        'event-overview'],
    'css' => ['event-overview', 'event-reports-index', 'pivotick', 'pivot-explorer', 'pivot-sidebar',
        'event-templates-view'],
]);

$labels = [];
foreach ($structure as $el) {
    if (!empty($el['id']) && !empty($el['label'])) {
        $labels[$el['id']] = $el['label'];
    }
}
// The title: fixed text, and a chip per {{…}} named after what fills it.
$title = '';
foreach (preg_split('/(\{\{.*?\}\})/', (string)$event['info'], -1, PREG_SPLIT_DELIM_CAPTURE | PREG_SPLIT_NO_EMPTY) as $part) {
    if (!preg_match('/^\{\{(.*?)\}\}$/', $part, $m)) {
        $title .= h($part);
        continue;
    }
    $key = trim($m[1]);
    if (strpos($key, 'field:') === 0) {
        $name = $labels[substr($key, 6)] ?? substr($key, 6);
        $hint = __('Filled from the field "%s"', $name);
    } else {
        $name = $key === 'date' ? __('Event date') : $key;
        $hint = $key === 'date' ? __('Filled with the event date') : $key;
    }
    $title .= '<span class="etv-ph" title="' . h($hint) . '">' . h($name) . '</span>';
}

$locked = [];
foreach ((array)($defaults['tags'] ?? []) as $tag) {
    if (!empty($tag['locked']) && !empty($tag['name'])) {
        $locked[] = $tag['name'];
    }
}
foreach ((array)($defaults['galaxy_clusters'] ?? []) as $cluster) {
    if (!empty($cluster['locked']) && !empty($cluster['value'])) {
        $locked[] = ($cluster['galaxy_type'] ?? '') . ' › ' . $cluster['value'];
    }
}

$attributeCount = count($event['Attribute']);
$objectCount = count($event['Object']);
$reports = $event['EventReport'];
$tabs = [
    ['fas fa-info-circle', __('General'), null],
    ['misp-icon misp-icon-object misp-simple', __('Objects'), $objectCount],
    ['misp-icon misp-icon-attribute misp-simple', __('Attributes'), $attributeCount],
    ['misp-icon misp-icon-report misp-simple', __('Reports'), count($reports)],
];

$org = $templatePreview['Orgc'];
// The reports as the event view lists them: the lead (the instantiation
// report, written last) then the others, ids the reader is seeded with.
$now = time();
$storyReports = [];
foreach ($reports as $i => $report) {
    $storyReports[] = $report + ['id' => -$i, 'event_id' => 0, 'timestamp' => $now];
}
?>
<div class="card mb-3 shadow-sm" data-tour="event-template-defaults">
    <div class="p-3 border-bottom">
        <div class="d-flex align-items-center gap-2">
            <div class="rounded-2 d-flex align-items-center justify-content-center flex-shrink-0"
                 style="width:36px;height:36px;background:rgba(var(--bs-event-rgb),.12);color:rgb(var(--bs-event-rgb));">
                <i class="misp-icon misp-icon-event misp-simple"></i>
            </div>
            <div class="min-w-0">
                <div class="fw-bold lh-1"><?= __('Event defaults') ?></div>
                <div class="small text-muted mt-1"><?= __('The event this template creates, before the reporter fills the form in') ?></div>
            </div>
        </div>
    </div>
    <div class="card-body">
        <div class="etv-mini" aria-label="<?= h(__('Preview of the event this template creates')) ?>">
            <div class="etv-mini-inner">
                <div class="etv-head">
                    <div class="etv-crumb"><?= __('Events') ?> › <?= __('View') ?></div>
                    <h3 class="etv-title"><?= $title === '' ? h(__('Instance default event info')) : $title ?></h3>
                    <div class="etv-meta">
                        <span class="etv-pill"><i class="fas fa-hashtag"></i><?= __('new') ?></span>
                        <span title="<?= h(__('The event date is the day the event is created')) ?>"><i class="fas fa-calendar"></i><?= $this->Time->date(time()) ?></span>
                        <span class="etv-unpub"><?= __('Unpublished') ?></span>
                        <?php if ($locked): ?>
                            <span title="<?= h(__('Locked by the template: %s', implode(', ', $locked))) ?>"><i class="fas fa-lock"></i><?= h(__n('%s locked label', '%s locked labels', count($locked), count($locked))) ?></span>
                        <?php endif; ?>
                    </div>
                </div>
                <ul class="etv-tabs" aria-hidden="true">
                    <?php foreach ($tabs as $i => list($icon, $name, $count)): ?>
                        <li class="<?= $i === 0 ? 'is-active' : '' ?>">
                            <i class="<?= $icon ?>"></i><?= h($name) ?>
                            <?php if ($count !== null): ?><span class="ov-tab-count"><?= (int)$count ?></span><?php endif; ?>
                        </li>
                    <?php endforeach; ?>
                </ul>

                <div class="etv-body">
                    <?= $this->element('genericElementsBS5/Cards/ownership_card', [
                        'orgc' => $org,
                        'orgNote' => __('The reporter\'s organisation'),
                        'distribution' => (int)$event['distribution'],
                        'markings' => $overview['markings'] ?? [],
                        'link' => false,
                    ]) ?>

                    <?= $this->element('Events/View/overview_story', [
                        'data' => [
                            'Event' => ['id' => 0, 'uuid' => ''] + $event,
                            'Orgc' => $org,
                            'EventReport' => $storyReports[0] ?? null,
                            'OtherEventReports' => array_slice($storyReports, 1),
                        ],
                        'report_count' => count($storyReports),
                        'object_count' => $objectCount,
                        'has_object_references' => !empty($templatePreview['graph']),
                        'graph' => $templatePreview['graph'],
                        'readOnly' => true,
                    ]) ?>

                    <?= $this->element('Events/View/overview_facts', [
                        'data' => $eventData,
                        'overview' => $overview,
                    ]) ?>
                    <?= $this->element('Events/View/overview_details', [
                        'data' => $eventData,
                        'activity' => false,
                        'open' => true,
                    ]) ?>
                </div>
            </div>
        </div>
        <div class="small text-body-secondary mt-2">
            <i class="fas fa-circle-info me-1 opacity-50"></i><?= __('Highlighted parts are filled from what the reporter enters; the counts are the form\'s fields, so optional ones may stay empty.') ?>
        </div>
    </div>
</div>
<?= $this->element('Events/View/report_reader', ['preview' => true]) ?>
<script>
(function () {
    // The other reports exist only here: the reader takes them as given.
    var reports = <?= json_encode(array_map(function ($r) {
        return ['id' => (string)$r['id'], 'eventId' => '0', 'name' => $r['name'], 'content' => $r['content']];
    }, array_slice($storyReports, 1)), JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>;
    function seed() {
        if (window.MispReportReader) reports.forEach(window.MispReportReader.seed);
    }
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', seed);
    else seed();
})();
</script>
