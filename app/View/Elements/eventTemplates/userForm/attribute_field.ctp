<?php
    $id = isset($element['id']) ? (string)$element['id'] : '';
    $label = isset($element['label']) ? (string)$element['label'] : $id;
    $help = isset($element['help']) ? (string)$element['help'] : '';
    $mandatory = !empty($element['mandatory']);
    $repeatable = !empty($element['repeatable']);
    $misp = isset($element['misp']) && is_array($element['misp']) ? $element['misp'] : [];
    $defaultValue = isset($misp['default_value']) ? (string)$misp['default_value'] : '';
    $type = isset($misp['type']) ? (string)$misp['type'] : 'text';
    $category = isset($misp['category']) ? (string)$misp['category'] : '';

    $domBase = 'et-in-' . preg_replace('/[^A-Za-z0-9_-]/', '-', $id);
    $isDate = in_array($type, ['datetime', 'date-of-birth', 'passport-expiration', 'issue-date-of-the-visa'], true);

    // One answer; a repeatable field clones the <template> copy, never a
    // control a script has already dressed.
    $entry = function ($n, $value) use ($type, $id, $domBase, $repeatable) {
        ob_start();
        ?>
        <div class="et-entry">
            <div class="et-entry-control">
                <?= $this->element('eventTemplates/userForm/value_input', [
                    'type' => $type,
                    'path' => $id,
                    'id' => $domBase . '-' . $n,
                    'value' => $value,
                    'accent' => 'attribute',
                ]) ?>
            </div>
            <?php if ($repeatable): ?>
                <button type="button" class="btn btn-sm btn-outline-danger et-remove-entry"
                        style="display:none;" title="<?= __('Remove this answer') ?>"
                        aria-label="<?= __('Remove this answer') ?>">
                    <i class="fas fa-xmark"></i>
                </button>
            <?php endif; ?>
        </div>
        <?php
        return ob_get_clean();
    };
?>
<div class="et-field et-attribute-field"
     data-et-element-id="<?= h($id) ?>"
     data-et-element-type="attribute_field"
     data-et-label="<?= h($label) ?>"
     data-et-mandatory="<?= $mandatory ? '1' : '0' ?>"
     data-et-repeatable="<?= $repeatable ? '1' : '0' ?>">
    <?= $this->element('eventTemplates/userForm/field_head', [
        'label' => $label,
        'accent' => 'attribute',
        'required' => $mandatory,
        'for' => $domBase . '-0' . ($isDate ? 'Display' : ''),
        'kind' => $type,
        'kindIcon' => 'misp-icon misp-icon-attribute misp-simple',
        'kindTitle' => __('Creates a %s attribute (%s)', $type, $category),
        'help' => $help,
    ]) ?>
    <div class="et-entries">
        <?= $entry(0, $defaultValue) ?>
    </div>
    <?php if ($repeatable): ?>
        <template class="et-entry-blank"><?= $entry('__N__', '') ?></template>
        <button type="button" class="btn btn-sm btn-outline-secondary et-add-entry">
            <i class="fas fa-plus me-1"></i><?= __('Add another') ?>
        </button>
    <?php endif; ?>
</div>
