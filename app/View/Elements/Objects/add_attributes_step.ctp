<?php
/*
 * The Attributes step of the object add/edit form, for one template.
 *
 * Objects/add renders it in place when the template is already known; a
 * template picked on the first step fetches it alone
 * (objects/add/{eventId}/{templateId}?attributes=1) and swaps it in.
 */
$groupSource = $groupSource ?? null;
$requiredRelations = $template['ObjectTemplate']['requirements']['required'] ?? [];
$oneOfRelations = $template['ObjectTemplate']['requirements']['requiredOneOf'] ?? [];

$groupOf = function ($relation) use ($requiredRelations, $oneOfRelations) {
    if (in_array($relation, $requiredRelations, true)) {
        return 'required';
    }
    return in_array($relation, $oneOfRelations, true) ? 'oneof' : 'other';
};

/*
 * Only the required relations are laid out up front, with any relation that
 * already holds a value. The others are picked from a palette: each relation
 * has a <template> to clone, so nothing it holds is submitted or tabbed into
 * until it is asked for.
 */
$upfront = ['required' => [], 'oneof' => [], 'other' => []];
$palette = ['oneof' => [], 'other' => []];
$sources = [];
$lastRow = -1;
foreach ($template['ObjectTemplateElement'] as $k => $element) {
    $lastRow = $k;
    $relation = $element['object_relation'];
    $group = $groupOf($relation);
    $hasValue = isset($element['value']) && $element['value'] !== '';
    if ($group === 'required' || $hasValue) {
        $upfront[$group][$k] = $element;
    }
    // Required relations get a source too: a repeatable one still grows when a
    // pasted list is split.
    if (!isset($sources[$relation])) {
        $sources[$relation] = ['k' => $k, 'element' => $element];
    }
    if ($group !== 'required' && !isset($palette[$group][$relation])) {
        $palette[$group][$relation] = $element;
    }
}

$renderCards = function ($group, $removable) use ($upfront, $action, $enabledRows) {
    $out = '';
    foreach ($upfront[$group] as $k => $element) {
        $out .= $this->element('Objects/object_add_attributes', [
            'element' => $element,
            'k' => $k,
            'action' => $action,
            'enabledRows' => $enabledRows,
            'removable' => $removable,
        ]);
    }
    return $out;
};

$renderPalette = function ($group) use ($palette, $upfront) {
    if (empty($palette[$group])) {
        return '';
    }
    $out = '';
    foreach ($palette[$group] as $relation => $element) {
        $multiple = !empty($element['multiple']);
        $used = !$multiple && !empty(array_filter($upfront[$group], function ($e) use ($relation) {
            return $e['object_relation'] === $relation;
        }));
        $out .= sprintf(
            '<button type="button" class="btn btn-sm ov-obj-pick" data-add-relation="%s" data-multiple="%s"'
            . ' data-target="%s" title="%s"%s><i class="fas fa-plus"></i><span>%s</span>'
            . '<span class="ov-obj-pick-type">%s</span>%s</button>',
            h($relation),
            $multiple ? '1' : '0',
            h($group),
            h($element['description'] ?? $relation),
            $used ? ' disabled' : '',
            h(Inflector::humanize($relation)),
            h($element['type']),
            $multiple
                ? '<i class="fas fa-layer-group ov-obj-pick-multi" title="' . h(__('Can be added more than once')) . '"></i>'
                : ''
        );
    }
    return $out;
};

$hasRequired = !empty($upfront['required']) || !empty($palette['oneof']) || !empty($upfront['oneof']);
$hasOptional = !empty($palette['other']) || !empty($upfront['other']);
?>
<div class="ov-obj-step-attrs" data-template-id="<?= h($template['ObjectTemplate']['id']) ?>">

    <?php if (!empty($template['warnings'])): ?>
        <div class="alert alert-warning small mb-3">
            <strong><?= __('Warning, issues found with the template') ?>:</strong>
            <?php foreach ($template['warnings'] as $warning): ?>
                <div><?= h($warning) ?></div>
            <?php endforeach; ?>
        </div>
    <?php endif; ?>

    <?php if (!empty($groupSource)):
        $placed = count($groupSource['ids']);
    ?>
        <div class="alert alert-info d-flex gap-2 small mb-3">
            <i class="fas fa-object-group mt-1"></i>
            <div>
                <div>
                    <?= __n(
                        'The selected attribute is filled in below.',
                        'The %s selected attributes are filled in below.',
                        $placed, $placed
                    ) ?>
                    <?= $groupSource['hardDelete']
                        ? __('Once the object is saved, each one kept as it is moves into it, tags and sightings included, and is deleted for good from the loose attributes (the event was never published).')
                        : __('Once the object is saved, each one kept as it is moves into it, tags and sightings included, and is soft-deleted from the loose attributes.') ?>
                    <?= __('One you remove or edit here stays where it is.') ?>
                </div>
                <?php if (!empty($groupSource['skipped'])): ?>
                    <div class="mt-1">
                        <?= __('Left out:') ?>
                        <?php foreach ($groupSource['skipped'] as $skipped): ?>
                            <span class="badge text-bg-light border font-monospace"
                                  title="<?= h($skipped['reason'] === 'attachment'
                                      ? __('An attachment cannot be carried into the form.')
                                      : __('This template has no free relation of this type.')) ?>">
                                <?= h($skipped['type']) ?>: <?= h(mb_strimwidth($skipped['value'], 0, 40, '…')) ?>
                            </span>
                        <?php endforeach; ?>
                    </div>
                <?php endif; ?>
            </div>
        </div>
    <?php endif; ?>

    <section class="ov-obj-attr-section">
        <div class="ov-obj-attr-section-head">
            <i class="fas fa-asterisk text-danger"></i>
            <span><?= __('Required') ?></span>
        </div>
        <?php if (!$hasRequired): ?>
            <div class="ov-obj-attr-none">
                <?= __('This template requires no attribute in particular: pick at least one below.') ?>
            </div>
        <?php endif; ?>

        <?php if (!empty($upfront['required'])): ?>
            <div class="ov-obj-cards" data-group="required"><?= $renderCards('required', false) ?></div>
        <?php endif; ?>

        <?php if (!empty($palette['oneof'])): ?>
            <div class="card ov-obj-palette mb-2" data-palette="oneof">
                <div class="card-header ov-obj-palette-header">
                    <i class="fas fa-circle-half-stroke text-warning me-1"></i>
                    <?= __('At least one of these') ?>
                    <span class="text-muted fw-normal ms-1"><?= __('— click to add') ?></span>
                </div>
                <div class="card-body d-flex flex-wrap gap-2 py-2"><?= $renderPalette('oneof') ?></div>
            </div>
        <?php endif; ?>
        <div class="ov-obj-cards" data-group="oneof"><?= $renderCards('oneof', true) ?></div>
    </section>

    <?php if ($hasOptional): ?>
        <section class="ov-obj-attr-section">
            <div class="ov-obj-attr-section-head">
                <i class="fas fa-plus text-object"></i>
                <span><?= __('Optional') ?></span>
            </div>
            <?php if (!empty($palette['other'])): ?>
                <div class="card ov-obj-palette mb-2" data-palette="other">
                    <div class="card-header ov-obj-palette-header">
                        <?= __('Other attributes of the template') ?>
                        <span class="text-muted fw-normal ms-1"><?= __('— click to add') ?></span>
                    </div>
                    <div class="card-body d-flex flex-wrap gap-2 py-2"><?= $renderPalette('other') ?></div>
                </div>
            <?php endif; ?>
            <div class="ov-obj-cards" data-group="other"><?= $renderCards('other', true) ?></div>
        </section>
    <?php endif; ?>

    <?php foreach ($sources as $relation => $source): ?>
        <template class="ov-obj-row-source" data-relation="<?= h($relation) ?>">
            <?= $this->element('Objects/object_add_attributes', [
                'element' => $source['element'],
                'k' => $source['k'],
                'action' => $action,
                'enabledRows' => [],
                'removable' => true,
                'blank' => true,
            ]) ?>
        </template>
    <?php endforeach; ?>

    <div id="last-row" class="d-none" data-last-row="<?= h($lastRow) ?>"></div>

    <script type="application/json" class="ov-obj-template-data"><?= json_encode([
        'id' => (string)$template['ObjectTemplate']['id'],
        'name' => $template['ObjectTemplate']['name'],
        'meta' => $template['ObjectTemplate']['meta-category'],
        'metaLabel' => $this->ObjectTemplateProfile->metaLabel($template['ObjectTemplate']['meta-category']),
        'icon' => $this->ObjectTemplateProfile->metaIcon($template['ObjectTemplate']['meta-category']),
        'glyph' => $this->Icon->objectGlyph($template['ObjectTemplate']['name']),
        'version' => (string)$template['ObjectTemplate']['version'],
        'required' => array_values($requiredRelations),
        'requiredOneOf' => array_values($oneOfRelations),
        'similarUrl' => $baseurl . '/objects/similar_objects/' . (int)$event['Event']['id']
            . '/' . $template['ObjectTemplate']['id'],
    ], JSON_UNESCAPED_SLASHES | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?></script>
</div>
