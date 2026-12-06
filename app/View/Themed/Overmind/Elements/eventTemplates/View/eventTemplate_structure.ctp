<?php
/*
 * The Structure tab: the form as the reporter walks it, step by step. A rail
 * numbers the sections; each step lists its fields with what each one
 * creates in the event. Elements belong to the section before them, as in
 * the user form; text blocks before the first section are shown above the
 * form, references between objects under the step that completes them.
 *
 * $objectFieldDetails and $attributeTypeIds come from
 * EventTemplatesController::view().
 */
$tpl = $data['EventTemplate'] ?? [];
$definition = is_array($tpl['definition'] ?? null) ? $tpl['definition'] : [];
$structure = is_array($definition['structure'] ?? null) ? $definition['structure'] : [];
$infoTemplate = (string)($definition['event_defaults']['info_template'] ?? '');
$typeIds = $attributeTypeIds ?? [];
$objectDetails = [];
foreach ($objectFieldDetails ?? [] as $detail) {
    $objectDetails[$detail['field']['id']] = $detail;
}

preg_match_all('/\{\{\s*field:([^}\s]+)\s*\}\}/', $infoTemplate, $m);
$inTitle = array_flip($m[1] ?? []);

$kinds = [
    'attribute_field' => ['misp-icon misp-icon-attribute misp-simple', 'attribute', __('Attribute')],
    'object_field' => ['misp-icon misp-icon-object misp-simple', 'object', __('Object')],
    'tag_field' => ['misp-icon misp-icon-tag misp-simple', 'tag', __('Tag')],
    'galaxy_field' => ['misp-icon misp-icon-galaxy misp-simple', 'galaxy', __('Galaxy')],
    'file_field' => ['fas fa-file-arrow-up', 'attribute', __('File')],
    'event_report' => ['misp-icon misp-icon-report misp-simple', 'report', __('Event report')],
];

// Steps in the order the form shows them; elements before the first
// section come first, the way the form lays them out.
$steps = [];
$labels = [];
foreach ($structure as $el) {
    if (!empty($el['id'])) {
        $labels[$el['id']] = (string)($el['label'] ?? $el['id']);
    }
    if (($el['type'] ?? '') === 'section' && !empty($el['id'])) {
        $steps[$el['id']] = ['section' => $el, 'items' => [], 'links' => []];
    }
}
$loose = ['section' => null, 'items' => [], 'links' => []];
$notesAbove = [];
$references = [];
$stepOf = [];
// By position, as the user form reads it: a section owns what follows it.
$current = '';
foreach ($structure as $el) {
    $type = $el['type'] ?? '';
    if ($type === 'section') {
        $current = isset($steps[$el['id'] ?? '']) ? $el['id'] : $current;
        continue;
    }
    if ($type === 'object_reference') {
        $references[] = $el;
        continue;
    }
    if ($current !== '') {
        $steps[$current]['items'][] = $el;
        $stepOf[$el['id'] ?? ''] = $current;
    } elseif ($type === 'text_block') {
        $notesAbove[] = $el;
    } else {
        $loose['items'][] = $el;
        $stepOf[$el['id'] ?? ''] = '';
    }
}
$order = array_keys($steps);
$unplaced = [];
foreach ($references as $ref) {
    // Under the later of the two steps holding its ends.
    $at = null;
    foreach ([$ref['from'] ?? '', $ref['to'] ?? ''] as $end) {
        if (!isset($stepOf[$end])) {
            continue;
        }
        $index = $stepOf[$end] === '' ? -1 : array_search($stepOf[$end], $order, true);
        $at = $at === null ? $index : max($at, $index);
    }
    if ($at === null) {
        $unplaced[] = $ref;
    } elseif ($at === -1) {
        $loose['links'][] = $ref;
    } else {
        $steps[$order[$at]]['links'][] = $ref;
    }
}
if ($unplaced && $steps) {
    $steps[end($order)]['links'] = array_merge($steps[end($order)]['links'], $unplaced);
} elseif ($unplaced) {
    $loose['links'] = array_merge($loose['links'], $unplaced);
}
$all = [];
if ($loose['items'] || $loose['links']) {
    $all[] = $loose;
}
foreach ($steps as $step) {
    $all[] = $step;
}

App::uses('EventTemplate', 'Model');
$isField = function (array $el) {
    return EventTemplate::isFormField($el);
};
$countText = function (array $items) use ($isField) {
    $fields = array_filter($items, $isField);
    $n = count($fields);
    $mandatory = count(array_filter($fields, function ($el) {
        return !empty($el['mandatory']);
    }));
    if ($n === 0) {
        return __('No field');
    }
    if ($mandatory === $n) {
        return $n === 1 ? __('1 field · mandatory') : __('%s fields · all mandatory', $n);
    }
    if ($mandatory === 0) {
        return __n('%s field · optional', '%s fields · optional', $n, $n);
    }
    return __('%s fields · %s mandatory', $n, $mandatory);
};

// What a field creates in the event: [lead, code, extras].
$makes = function (array $el) use ($typeIds, $objectDetails) {
    $type = $el['type'] ?? '';
    $multiple = !empty($el['multiple']);
    switch ($type) {
        case 'attribute_field':
            $misp = is_array($el['misp'] ?? null) ? $el['misp'] : [];
            $attrType = (string)($misp['type'] ?? '');
            $ids = array_key_exists('to_ids_default', $misp)
                ? !empty($misp['to_ids_default'])
                : !empty($typeIds[$attrType]);
            $extras = [];
            if ($ids) {
                $extras[] = __('Sent to IDS');
            }
            if (($misp['default_value'] ?? '') !== '') {
                $extras[] = __('Default: %s', $misp['default_value']);
            }
            return [empty($misp['category']) ? '' : $misp['category'] . ' ›', $attrType, $extras];
        case 'object_field':
            $detail = $objectDetails[$el['id'] ?? ''] ?? null;
            $name = (string)($el['object_template']['name'] ?? '');
            if ($detail === null || $detail['template'] === null) {
                return [__('Object'), $name, [__('Not installed here')]];
            }
            $total = count(array_unique(array_column($detail['elements'], 'object_relation')));
            $extra = $detail['offered'] === null
                ? __('Every attribute in the form')
                : __('%s of %s attributes in the form', count($detail['offered']), $total);
            return [__('Object'), $name . ' v' . $detail['template']['version'], [$extra]];
        case 'tag_field':
            $taxonomies = (array)($el['restrict_taxonomies'] ?? []);
            return [$multiple ? __('Tags from') : __('One tag from'),
                $taxonomies ? implode(', ', $taxonomies) : __('any taxonomy'), []];
        case 'galaxy_field':
            $galaxies = (array)($el['restrict_galaxy_types'] ?? []);
            return [$multiple ? __('Clusters from') : __('One cluster from'),
                $galaxies ? implode(', ', $galaxies) : __('any galaxy'), []];
        case 'file_field':
            return [__('Saved as'), (string)($el['as'] ?? 'attachment'), []];
        case 'event_report':
            return [__('Report'), 'markdown',
                ($el['default_content'] ?? '') === '' ? [] : [__('Starts from an outline')]];
    }
    return ['', $type, []];
};

$shape = EventTemplate::shape($structure);
$fieldCount = $shape['fields'];
$mandatoryCount = $shape['mandatory'];
$noteCount = count(array_filter($structure, function ($el) {
    return ($el['type'] ?? '') === 'text_block';
}));
?>
<?php if (empty($structure)): ?>
    <div class="card mb-3 shadow-sm">
        <div class="card-body p-4 text-muted fst-italic">
            <?= __('This template has no elements yet — open it in the builder to compose one.') ?>
        </div>
    </div>
<?php else: ?>
<div class="ets" data-tour="event-template-structure">

    <aside class="ets-rail">
        <div class="ets-rail-title"><?= __('The form, step by step') ?></div>
        <?php $n = 0; ?>
        <?php foreach ($all as $i => $step): ?>
            <?php $mark = $step['section'] === null ? '·' : (string)(++$n); ?>
            <a class="ets-rail-step" href="#ets-step-<?= $i ?>" data-ets-step="<?= $i ?>">
                <span class="ets-no<?= $step['section'] === null ? ' is-loose' : '' ?>"><?= h($mark) ?></span>
                <span class="min-w-0">
                    <span class="ets-rail-name"><?= h($step['section'] === null ? __('Outside any section') : ($step['section']['label'] ?? __('(untitled section)'))) ?></span>
                    <span class="ets-rail-count"><?= h($countText($step['items'])) ?></span>
                </span>
            </a>
        <?php endforeach; ?>
        <div class="ets-rail-sum">
            <span><?= __('%s fields · %s mandatory', '<b>' . $fieldCount . '</b>', '<b>' . $mandatoryCount . '</b>') ?></span>
            <?php if ($inTitle): ?>
                <span><?= __n('%s fills the event title', '%s fill the event title', count($inTitle), '<b>' . count($inTitle) . '</b>') ?></span>
            <?php endif; ?>
            <?php if ($noteCount || $references): ?>
                <span><?= h(implode(' · ', array_filter([
                    $noteCount ? __n('%s note', '%s notes', $noteCount, $noteCount) : '',
                    $references ? __n('%s link between objects', '%s links between objects', count($references), count($references)) : '',
                ]))) ?></span>
            <?php endif; ?>
        </div>
    </aside>

    <div class="ets-main">

        <?php if ($notesAbove): ?>
            <div class="ets-above">
                <i class="fas fa-circle-info" aria-hidden="true"></i>
                <div class="min-w-0">
                    <div class="ets-above-title"><?= __('Shown above the form') ?></div>
                    <?php foreach ($notesAbove as $note): ?>
                        <div class="ets-md"><?= $this->EventTemplateMarkdown->render((string)($note['content'] ?? '')) ?></div>
                    <?php endforeach; ?>
                </div>
            </div>
        <?php endif; ?>

        <?php $n = 0; ?>
        <?php foreach ($all as $i => $step): ?>
            <?php
            $section = $step['section'];
            $mark = $section === null ? '·' : (string)(++$n);
            ?>
            <section class="ets-step" id="ets-step-<?= $i ?>">
                <header class="ets-step-head">
                    <span class="ets-no is-lg<?= $section === null ? ' is-loose' : '' ?>"><?= h($mark) ?></span>
                    <div class="min-w-0 flex-grow-1">
                        <div class="d-flex align-items-baseline gap-2 flex-wrap">
                            <h3 class="ets-step-title" title="<?= h($section['id'] ?? '') ?>"><?= h($section === null ? __('Outside any section') : ($section['label'] ?? __('(untitled section)'))) ?></h3>
                            <span class="ets-count"><?= h($countText($step['items'])) ?></span>
                        </div>
                        <?php if (!empty($section['help'])): ?>
                            <div class="ets-desc ets-md"><?= $this->EventTemplateMarkdown->render($section['help']) ?></div>
                        <?php endif; ?>
                    </div>
                </header>

                <?php foreach ($step['items'] as $el): ?>
                    <?php if (($el['type'] ?? '') === 'text_block'): ?>
                        <div class="ets-note ets-md">
                            <i class="fas fa-align-left" aria-hidden="true"></i>
                            <div class="min-w-0"><?= $this->EventTemplateMarkdown->render((string)($el['content'] ?? '')) ?></div>
                        </div>
                        <?php continue; ?>
                    <?php endif; ?>
                    <?php
                    list($icon, $tone, $kindName) = $kinds[$el['type'] ?? ''] ?? ['fas fa-circle', 'other', (string)($el['type'] ?? '')];
                    list($lead, $code, $extras) = $makes($el);
                    $id = (string)($el['id'] ?? '');
                    ?>
                    <div class="ets-field ets-k-<?= h($tone) ?>">
                        <span class="ets-kind" title="<?= h($kindName) ?>"><i class="<?= h($icon) ?>" aria-hidden="true"></i></span>
                        <div class="ets-field-main">
                            <div class="ets-line">
                                <span class="ets-label" title="<?= h($id) ?>"><?= h($el['label'] ?? $id) ?></span>
                                <?php if (!empty($el['mandatory'])): ?>
                                    <span class="ets-req" title="<?= h(__('Mandatory')) ?>">*</span>
                                <?php endif; ?>
                                <?php if (isset($inTitle[$id])): ?>
                                    <span class="ets-chip is-title"><?= __('In the event title') ?></span>
                                <?php endif; ?>
                                <?php if (!empty($el['repeatable'])): ?>
                                    <span class="ets-chip"><?= __('Repeatable') ?></span>
                                <?php endif; ?>
                                <?php if (!empty($el['multiple'])): ?>
                                    <span class="ets-chip"><?= __('Several values') ?></span>
                                <?php endif; ?>
                            </div>
                            <?php if (($el['help'] ?? '') !== ''): ?>
                                <div class="ets-help ets-md"><?= $this->EventTemplateMarkdown->render($el['help']) ?></div>
                            <?php endif; ?>
                        </div>
                        <div class="ets-makes">
                            <span class="ets-kind-name"><?= h($kindName) ?></span>
                            <span class="ets-what">
                                <?php if ($lead !== ''): ?><span><?= h($lead) ?></span><?php endif; ?>
                                <code><?= h($code) ?></code>
                            </span>
                            <?php foreach ($extras as $extra): ?>
                                <span class="ets-extra"><?= h($extra) ?></span>
                            <?php endforeach; ?>
                        </div>
                    </div>
                <?php endforeach; ?>

                <?php foreach ($step['links'] as $ref): ?>
                    <div class="ets-link">
                        <i class="fas fa-link" aria-hidden="true"></i>
                        <b><?= h($labels[$ref['from'] ?? ''] ?? ($ref['from'] ?? '?')) ?></b>
                        <code><?= h($ref['relationship_type'] ?? 'related-to') ?></code>
                        <b><?= h($labels[$ref['to'] ?? ''] ?? ($ref['to'] ?? '?')) ?></b>
                        <span class="ets-link-note">· <?= __('linked automatically once both are filled') ?></span>
                    </div>
                <?php endforeach; ?>
            </section>
        <?php endforeach; ?>
    </div>
</div>
<script>
(function () {
    // The rail scrolls to a step without touching the address, which names the tab.
    document.querySelectorAll('[data-ets-step]:not([data-ets-bound])').forEach(function (link) {
        link.setAttribute('data-ets-bound', '');
        link.addEventListener('click', function (event) {
            var step = document.getElementById('ets-step-' + link.getAttribute('data-ets-step'));
            if (step) {
                event.preventDefault();
                step.scrollIntoView({ behavior: 'smooth', block: 'start' });
            }
        });
    });
})();
</script>
<?php endif; ?>
