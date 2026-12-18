<?php
/*
 * Each object field with the object template it builds, laid out as
 * objects/add lays an object out: the template bar, then its attributes by
 * requirement group. The relations the field offers in the form are laid
 * out as cards (eventTemplates/View/object_relation_card) and their palette
 * pick reads as used, as objects/add greys a relation it already holds;
 * the rest of the template stays in the palettes.
 *
 * $objectFieldDetails comes from EventTemplatesController::view().
 */
App::uses('MispAttribute', 'Model');
$details = $objectFieldDetails ?? [];
$groups = [
    'oneof' => ['fas fa-circle-half-stroke text-warning', __('At least one of these is required')],
    'other' => ['fas fa-plus text-object', __('Other attributes')],
];
?>
<?php if (empty($details)): ?>
    <div class="card mb-3 shadow-sm">
        <div class="card-body p-4 text-muted fst-italic">
            <?= __('None — this template does not reference any MISP object.') ?>
        </div>
    </div>
<?php endif; ?>

<?php foreach ($details as $detail): ?>
    <?php
    $field = $detail['field'];
    $template = $detail['template'];
    $offered = $detail['offered'];
    $elements = $detail['elements'] ?? [];
    $required = $template['requirements']['required'] ?? [];
    $oneOf = $template['requirements']['requiredOneOf'] ?? [];
    $groupOf = function ($relation) use ($required, $oneOf) {
        if (in_array($relation, $required, true)) {
            return 'required';
        }
        return in_array($relation, $oneOf, true) ? 'oneof' : 'other';
    };
    $offer = function ($relation) use ($offered) {
        if ($offered === null) {
            return ['label' => '', 'help' => '', 'mandatory' => false];
        }
        return $offered[$relation] ?? null;
    };
    // Every relation once: a multiple one is listed by its first element.
    $byGroup = ['required' => [], 'oneof' => [], 'other' => []];
    foreach ($elements as $element) {
        $byGroup[$groupOf($element['object_relation'])][$element['object_relation']] = $element;
    }
    $total = count($byGroup['required']) + count($byGroup['oneof']) + count($byGroup['other']);
    $inForm = $offered === null ? $total : count(array_intersect_key($offered, $byGroup['required'] + $byGroup['oneof'] + $byGroup['other']));
    ?>
    <div class="card mb-3 shadow-sm etd-object" id="dependency-<?= h($field['id']) ?>">
        <div class="card-body">

            <div class="d-flex align-items-start gap-2 mb-3 etd-field">
                <div class="misp-icon-tile eo-tile flex-shrink-0" style="--tile:var(--bs-object);--tile-bg:color-mix(in srgb, var(--bs-object) 12%, transparent);">
                    <i class="misp-icon misp-icon-object misp-simple"></i>
                </div>
                <div class="min-w-0 me-auto">
                    <div class="fw-semibold d-flex align-items-center gap-2 flex-wrap">
                        <?= h($field['label']) ?>
                        <?php if ($field['mandatory']): ?>
                            <span class="text-danger" title="<?= __('Mandatory') ?>">*</span>
                        <?php endif; ?>
                        <?php if ($field['repeatable']): ?>
                            <span class="badge rounded-pill text-bg-light border fw-normal" title="<?= __('The reporter can add several') ?>"><i class="fas fa-layer-group me-1"></i><?= __('repeatable') ?></span>
                        <?php endif; ?>
                    </div>
                    <?php if ($field['help'] !== ''): ?>
                        <div class="et-help text-muted small"><?= $this->EventTemplateMarkdown->render($field['help']) ?></div>
                    <?php endif; ?>
                </div>
                <?php if ($template !== null): ?>
                    <div class="eo-figure flex-shrink-0" title="<?= h(__('Attributes of the object template the form offers')) ?>">
                        <b><?= (int)$inForm ?></b>/<?= (int)$total ?> <?= h(__('in the form')) ?>
                    </div>
                <?php endif; ?>
            </div>

            <?php if ($template === null): ?>
                <div class="alert alert-danger mb-0">
                    <?= __('Object template %s is not installed on this instance at version %s or later (uuid %s).',
                        '<b>' . h($detail['name']) . '</b>', (int)$detail['minimum_version'], '<code>' . h($detail['uuid']) . '</code>') ?>
                </div>
            <?php else: ?>
                <div class="ov-obj-template-bar d-flex align-items-center gap-3 flex-wrap px-3 py-2 mb-4 rounded">
                    <span class="badge bg-object"><i class="misp-icon misp-icon-object misp-simple"></i></span>
                    <a class="fw-semibold link-body-emphasis text-decoration-none" href="<?= h($baseurl . '/objectTemplates/view/' . (int)$template['id']) ?>">
                        <?= h(Inflector::humanize($template['name'])) ?>
                    </a>
                    <span class="badge rounded-pill text-bg-light border text-secondary fw-normal"><?= h($template['meta-category']) ?></span>
                    <?= $this->element('genericElementsBS5/Badges/version', [
                        'version' => $template['version'],
                        'title' => __('Installed version; the template asks for %s or later', $detail['minimum_version']),
                    ]) ?>
                    <?php if (!empty($template['description'])): ?>
                        <span class="ov-obj-template-desc text-muted small text-truncate" title="<?= h($template['description']) ?>"><?= h($template['description']) ?></span>
                    <?php endif; ?>
                    <button type="button" class="btn btn-sm btn-light border-0 text-muted ms-auto"
                            data-uuid="<?= h($template['uuid']) ?>"
                            onclick="copyValueToClipboard(this.dataset.uuid, '<?= h(__('UUID copied to clipboard')) ?>')"
                            title="<?= h(__('Copy the object template UUID')) ?>">
                        <i class="fas fa-fingerprint me-1"></i><?= __('UUID') ?>
                    </button>
                </div>

                <?php foreach ($detail['warnings'] as $warning): ?>
                    <div class="alert alert-warning py-2 small"><?= h($warning) ?></div>
                <?php endforeach; ?>

                <?= $this->element('genericElementsBS5/Forms/section_label', [
                    'accent' => 'object',
                    'label' => __('Attributes'),
                ]) ?>

                <?php $unknown = $offered === null ? [] : array_diff_key($offered, $byGroup['required'] + $byGroup['oneof'] + $byGroup['other']); ?>
                <?php if ($unknown): ?>
                    <div class="alert alert-warning py-2 small">
                        <i class="fas fa-triangle-exclamation me-1"></i><?= h(__n(
                            'The form offers %2$s, which this version of the object template does not define.',
                            'The form offers %2$s, which this version of the object template does not define.',
                            count($unknown),
                            count($unknown),
                            implode(', ', array_keys($unknown))
                        )) ?>
                    </div>
                <?php endif; ?>
                <?php if ($offered === null): ?>
                    <p class="small text-muted mb-2">
                        <i class="fas fa-circle-info me-1"></i><?= __('The form offers every attribute of this object template.') ?>
                    </p>
                <?php endif; ?>

                <?php if (!empty($byGroup['required'])): ?>
                    <div class="ov-obj-group-label">
                        <i class="fas fa-asterisk text-danger me-1"></i><?= __('Required by this template') ?>
                    </div>
                    <div class="etd-cards mb-3">
                        <?php foreach ($byGroup['required'] as $relation => $element): ?>
                            <?= $this->element('eventTemplates/View/object_relation_card', [
                                'element' => $element,
                                'required' => true,
                                'offer' => $offer($relation),
                            ]) ?>
                        <?php endforeach; ?>
                    </div>
                <?php endif; ?>

                <?php foreach ($groups as $group => list($icon, $title)): ?>
                    <?php if (empty($byGroup[$group])) { continue; } ?>
                    <?php
                    // In the form's order.
                    $laidOut = [];
                    foreach ($offered ?? [] as $relation => $unused) {
                        if (isset($byGroup[$group][$relation])) {
                            $laidOut[$relation] = $byGroup[$group][$relation];
                        }
                    }
                    ?>
                    <div class="card ov-obj-palette mb-3<?= $group === 'oneof' && $laidOut ? ' is-satisfied' : '' ?>">
                        <div class="card-header ov-obj-palette-header">
                            <i class="<?= $icon ?> me-1"></i><?= h($title) ?>
                            <span class="text-muted fw-normal ms-1">
                                — <?= $offered === null
                                    ? h(__('all in the form'))
                                    : h(__('%s of %s in the form', count($laidOut), count($byGroup[$group]))) ?>
                            </span>
                        </div>
                        <div class="card-body d-flex flex-wrap gap-2 py-2">
                            <?php foreach ($byGroup[$group] as $relation => $element): ?>
                                <?php $in = $offered === null || isset($offered[$relation]); ?>
                                <span class="btn btn-sm ov-obj-pick etd-pick<?= $in ? ' is-in' : '' ?>"
                                      title="<?= h(($in ? __('In the form') . ' — ' : '') . ($element['description'] ?? $relation)) ?>">
                                    <i class="fas <?= $in ? 'fa-check' : 'fa-minus' ?>"></i>
                                    <span><?= h(Inflector::humanize($relation)) ?></span>
                                    <span class="ov-obj-pick-type"><?= h($element['type']) ?></span>
                                    <?php if (!empty($element['multiple'])): ?>
                                        <i class="fas fa-layer-group ov-obj-pick-multi" title="<?= __('Can be added more than once') ?>"></i>
                                    <?php endif; ?>
                                </span>
                            <?php endforeach; ?>
                        </div>
                    </div>
                    <?php if ($laidOut): ?>
                        <div class="etd-cards mb-3">
                            <?php foreach ($laidOut as $relation => $element): ?>
                                <?= $this->element('eventTemplates/View/object_relation_card', [
                                    'element' => $element,
                                    'required' => false,
                                    'offer' => $offer($relation),
                                ]) ?>
                            <?php endforeach; ?>
                        </div>
                    <?php endif; ?>
                <?php endforeach; ?>
            <?php endif; ?>

        </div>
    </div>
<?php endforeach; ?>
