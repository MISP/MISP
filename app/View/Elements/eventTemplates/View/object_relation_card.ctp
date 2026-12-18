<?php
/*
 * One attribute of an object template, drawn as objects/add draws its row
 * (Objects/object_add_attributes) but read-only: the form's label and help
 * stand where the value field would be, the defaults where the controls are.
 *
 * $element   prepared ObjectTemplateElement (MispObject::prepareTemplate)
 * $required  required by the object template
 * $offer     the field's settings for this relation (label, help,
 *            mandatory), or null when the form leaves it out
 */
$relation = (string)$element['object_relation'];
$corrDis = in_array($element['type'], MispAttribute::NON_CORRELATING_TYPES, true);
$corrOn = empty($element['disable_correlation']) && !$corrDis;
$idsOn = !empty($element['to_ids']);
$help = $offer['help'] ?? '';
$description = (string)($element['description'] ?? '');
?>
<div class="ov-obj-row card mb-2 etd-row<?= $offer === null ? ' is-out' : '' ?>">
    <div class="card-header ov-obj-row-header">
        <div class="ov-obj-row-title">
            <?= $this->element('genericElementsBS5/Badges/category', ['category' => $element['default_category'] ?? '']) ?>
            <?= $this->element('genericElementsBS5/Badges/object_relation', ['relation' => $relation]) ?>
            <?php if ($required): ?>
                <i class="fas fa-asterisk ov-obj-required" title="<?= __('Required by the object template') ?>"></i>
            <?php endif; ?>
            <?= $this->element('genericElementsBS5/Badges/type', ['type' => $element['type']]) ?>
            <?php if (!empty($element['multiple'])): ?>
                <i class="fas fa-layer-group ov-obj-pick-multi" title="<?= __('Can be added more than once') ?>"></i>
            <?php endif; ?>
            <?php if ($description !== ''): ?>
                <span class="ov-obj-row-desc" title="<?= h($description) ?>"><?= h($description) ?></span>
            <?php endif; ?>
        </div>
    </div>
    <div class="card-body ov-obj-row-body etd-row-form">
        <?php if ($offer === null): ?>
            <span class="text-warning-emphasis"><i class="fas fa-triangle-exclamation me-1"></i><?= __('Not in the form: the reporter cannot fill it in.') ?></span>
        <?php else: ?>
            <div class="d-flex align-items-center gap-2 flex-wrap">
                <span class="etd-in-form"><i class="fas fa-i-cursor"></i><?= __('In the form') ?></span>
                <span class="fw-semibold"><?= h($offer['label'] !== '' ? $offer['label'] : Inflector::humanize($relation)) ?></span>
                <?php if ($offer['mandatory']): ?>
                    <span class="text-danger" title="<?= __('Mandatory in the form') ?>">*</span>
                <?php endif; ?>
            </div>
            <?php if ($help !== ''): ?>
                <div class="et-help text-muted small mt-1"><?= $this->EventTemplateMarkdown->render($help) ?></div>
            <?php endif; ?>
        <?php endif; ?>
    </div>
    <div class="card-footer ov-obj-row-footer">
        <span class="ov-obj-toggle ov-obj-toggle-ids<?= $idsOn ? ' is-on' : '' ?>" title="<?= h($idsOn ? __('Sent to IDS by default') : __('Not sent to IDS by default')) ?>">
            <i class="fas fa-shield-halved"></i><span><?= __('IDS') ?></span>
        </span>
        <span class="ov-obj-toggle ov-obj-toggle-corr<?= $corrOn ? ' is-on' : '' ?><?= $corrDis ? ' is-locked' : '' ?>"
              title="<?= h($corrDis ? __('This type never correlates') : ($corrOn ? __('Correlates by default') : __('Correlation disabled by default'))) ?>">
            <i class="fas fa-link ov-toggle-on-icon"></i>
            <i class="fas fa-link-slash ov-toggle-off-icon"></i>
            <span><?= __('Correlate') ?></span>
        </span>
    </div>
</div>
