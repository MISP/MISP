<?php
/*
 * One attribute row of the object add/edit form.
 *
 * The row is cloned client-side from a <template> by the palette, so every id
 * and name it carries has to stay derivable from $k — initObjectForm()
 * reindexes them.
 */
if (empty($enabledRows)) $enabledRows = [];
if (empty($action))      $action      = 'add';

// A clone source must start empty whatever the element it was built from carries.
if (!empty($blank)) {
    unset($element['value'], $element['comment'], $element['uuid']);
}
$removable = !isset($removable) || $removable;

$isRequired = !empty($template['ObjectTemplate']['requirements']['required'])
    && in_array(
        $element['object_relation'],
        $template['ObjectTemplate']['requirements']['required'],
        true
    );

$idsOn    = !empty($element['to_ids']);
$corrOff  = !empty($element['disable_correlation']);
$corrDis  = in_array($element['type'], MispAttribute::NON_CORRELATING_TYPES, true);
$corrOn   = !$corrOff && !$corrDis;
$initDist = isset($element['distribution']) && $element['distribution'] !== ''
    ? (int)$element['distribution']
    : (int)$distributionData['initial'];
$comment = empty($element['comment']) ? '' : (string)$element['comment'];
$categoryDefinitions = ClassRegistry::init('MispAttribute')->categoryDefinitions;
$categoryOptions = [];
foreach ($element['categories'] as $category) {
    $categoryOptions[] = [
        'value' => $category,
        'name' => $category,
        'title' => $categoryDefinitions[$category]['desc'] ?? '',
    ];
}
$categoryId = 'Attribute' . $k . 'Category';
$category = in_array($element['default_category'], $element['categories'], true)
    ? $element['default_category']
    : (string)reset($element['categories']);
?>

<div id="row_<?= h($k) ?>"
     class="attribute_row ov-obj-row card mb-2"
     data-row-index="<?= h($k) ?>"
     data-object-relation="<?= h($element['object_relation']) ?>"
     data-multiple="<?= empty($element['multiple']) ? '0' : '1' ?>">

    <div class="card-header ov-obj-row-header">
        <?= $this->Form->hidden('Attribute.' . $k . '.save', [
            'value' => 1,
            'id' => 'Attribute' . $k . 'Save',
        ]) ?>
        <?= $this->Form->input('Attribute.' . $k . '.object_relation', [
            'type' => 'hidden', 'value' => $element['object_relation'],
            'label' => false, 'div' => false,
        ]) ?>
        <?php if ($action === 'edit' && empty($blank)): ?>
        <?= $this->Form->input('Attribute.' . $k . '.uuid', [
            'type' => 'hidden',
            'value' => !empty($element['uuid']) ? $element['uuid'] : '',
            'label' => false, 'div' => false,
        ]) ?>
        <?php endif; ?>
        <?= $this->Form->input('Attribute.' . $k . '.type', [
            'type' => 'hidden', 'value' => $element['type'],
            'label' => false, 'div' => false,
        ]) ?>

        <div class="ov-obj-row-title">
            <?= $this->Form->select(
                'Attribute.' . $k . '.category',
                $categoryOptions,
                [
                    'default' => $category,
                    'empty' => false,
                    'id' => $categoryId,
                    'class' => 'd-none Attribute_category_select',
                    'tabindex' => -1,
                    'aria-hidden' => 'true',
                ]
            ) ?>
            <?= $this->element('genericElementsBS5/Badges/category', [
                'category' => $category,
                'select' => $categoryId,
                'context' => $element['type'],
            ]) ?>
            <span class="ov-obj-row-chips">
                <?= $this->element('genericElementsBS5/Badges/object_relation', [
                    'relation' => $element['object_relation'],
                ]) ?>
                <?php if ($isRequired): ?>
                    <i class="fas fa-asterisk ov-obj-required"
                       title="<?= __('Required') ?>"></i>
                <?php endif; ?>
                <?= $this->element('genericElementsBS5/Badges/type', [
                    'type' => $element['type'],
                ]) ?>
            </span>
        </div>

        <?php if ($removable): ?>
            <button type="button"
                    class="btn btn-sm ov-obj-row-remove"
                    aria-label="<?= __('Remove this attribute') ?>"
                    title="<?= __('Remove this attribute') ?>">
                <i class="fas fa-trash"></i>
            </button>
        <?php endif; ?>
    </div>

    <div class="card-body ov-obj-row-body">
        <?= $this->element('Objects/object_value_field', [
            'element' => $element,
            'k'       => $k,
            'action'  => $action,
        ]) ?>
    </div>

    <div class="card-footer ov-obj-row-footer">
        <label class="ov-obj-toggle ov-obj-toggle-ids<?= $idsOn ? ' is-on' : '' ?>"
               id="card-ids-<?= h($k) ?>"
               title="<?= __('Send to IDS') ?>">
            <?= $this->Form->input('Attribute.' . $k . '.to_ids', [
                'type'    => 'checkbox',
                'checked' => $idsOn,
                'label'   => false,
                'div'     => false,
                'class'   => 'ov-obj-toggle-input',
            ]) ?>
            <i class="fas fa-shield-halved"></i>
            <span><?= __('IDS') ?></span>
        </label>

        <!-- The checkbox is disable_correlation: the tile is lit unchecked. -->
        <label class="ov-obj-toggle ov-obj-toggle-corr<?= $corrOn ? ' is-on' : '' ?><?= $corrDis ? ' is-locked' : '' ?>"
               id="card-corr-<?= h($k) ?>"
               title="<?= $corrDis ? __('This type never correlates') : __('Enable correlation') ?>">
            <?= $this->Form->input('Attribute.' . $k . '.disable_correlation', [
                'type'     => 'checkbox',
                'checked'  => $corrOff,
                'disabled' => $corrDis,
                'label'    => false,
                'div'      => false,
                'class'    => 'ov-obj-toggle-input',
            ]) ?>
            <i class="fas fa-link ov-toggle-on-icon"></i>
            <i class="fas fa-link-slash ov-toggle-off-icon"></i>
            <span><?= __('Correlate') ?></span>
        </label>

        <button type="button"
                class="ov-obj-toggle ov-obj-comment-toggle"
                aria-controls="Attribute<?= h($k) ?>Comment"
                aria-expanded="<?= $comment === '' ? 'false' : 'true' ?>"<?= $comment === '' ? '' : ' hidden' ?>>
            <i class="far fa-comment"></i>
            <span><?= __('Comment') ?></span>
        </button>

        <div class="ov-obj-field ov-obj-field-dist">
            <span class="ov-obj-field-label"><?= __('Distribution') ?></span>
            <?= $this->Form->select(
                'Attribute.' . $k . '.distribution',
                $distributionData['levels'],
                [
                    'class'   => 'form-select form-select-sm ov-obj-row-select'
                        . ' Attribute_distribution_select',
                    'default' => $initDist,
                ]
            ) ?>
            <span class="ov-obj-sg-wrap<?= (int)$initDist === 4 ? '' : ' d-none' ?>">
                <?= $this->Form->select(
                    'Attribute.' . $k . '.sharing_group_id',
                    $distributionData['sgs'],
                    [
                        'class'  => 'form-select form-select-sm ov-obj-row-select'
                            . ' Attribute_sharing_group_id_select',
                        'default' => !empty($element['sharing_group_id'])
                            ? $element['sharing_group_id'] : false,
                    ]
                ) ?>
            </span>
        </div>

        <div class="ov-obj-row-note"<?= $comment === '' ? ' hidden' : '' ?>>
            <?= $this->Form->textarea('Attribute.' . $k . '.comment', [
                'class'       => 'form-control form-control-sm ov-obj-row-comment',
                'placeholder' => __('Comment'),
                'rows'        => 1,
                'required'    => false,
                'allowEmpty'  => true,
                'value'       => $comment,
                'label'       => false,
                'div'         => false,
            ]) ?>
        </div>
    </div>

</div>
