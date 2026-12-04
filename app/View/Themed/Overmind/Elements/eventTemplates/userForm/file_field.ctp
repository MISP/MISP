<?php
    $id = isset($element['id']) ? (string)$element['id'] : '';
    $label = isset($element['label']) ? (string)$element['label'] : $id;
    $help = isset($element['help']) ? (string)$element['help'] : '';
    $mandatory = !empty($element['mandatory']);
    $repeatable = !empty($element['repeatable']);
    $as = isset($element['as']) ? (string)$element['as'] : 'attachment';
    $domId = 'et-in-' . preg_replace('/[^A-Za-z0-9_-]/', '-', $id);
?>
<div class="et-field et-file-field"
     data-et-element-id="<?= h($id) ?>"
     data-et-element-type="file_field"
     data-et-label="<?= h($label) ?>"
     data-et-mandatory="<?= $mandatory ? '1' : '0' ?>"
     data-et-repeatable="<?= $repeatable ? '1' : '0' ?>"
     data-et-file-as="<?= h($as) ?>">
    <?= $this->element('eventTemplates/userForm/field_head', [
        'label' => $label,
        'accent' => 'attribute',
        'required' => $mandatory,
        'for' => $domId,
        'kind' => $as,
        'kindIcon' => 'misp-icon misp-icon-attribute misp-simple',
        'kindTitle' => __('Each file becomes a %s attribute', $as),
        'help' => $help,
    ]) ?>
    <?= $this->element('eventTemplates/userForm/file_input', [
        'id' => $domId,
        'target' => $id,
        'multiple' => $repeatable,
        'accent' => 'attribute',
    ]) ?>
    <?php if ($as === 'malware-sample'): ?>
        <?= $this->element('genericElementsBS5/Forms/field_hint', [
            'text' => __('Files uploaded here are zipped and password-encrypted as MISP malware samples before they are stored.'),
            'icon' => 'fas fa-biohazard mt-1',
        ]) ?>
    <?php endif; ?>
</div>
