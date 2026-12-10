<?php
    $id = isset($element['id']) ? (string)$element['id'] : '';
    $label = isset($element['label']) ? (string)$element['label'] : $id;
    $help = isset($element['help']) ? (string)$element['help'] : '';
    $mandatory = !empty($element['mandatory']);
    $defaultContent = isset($element['default_content']) ? (string)$element['default_content'] : '';
    $domId = 'et-in-' . preg_replace('/[^A-Za-z0-9_-]/', '-', $id);
?>
<div class="et-field et-event-report-field"
     data-et-element-id="<?= h($id) ?>"
     data-et-element-type="event_report"
     data-et-label="<?= h($label) ?>"
     data-et-mandatory="<?= $mandatory ? '1' : '0' ?>">
    <?= $this->element('eventTemplates/userForm/field_head', [
        'label' => $label,
        'accent' => 'event',
        'required' => $mandatory,
        'for' => $domId,
        'kind' => __('event report'),
        'kindIcon' => 'fas fa-file-lines',
        'help' => $help,
    ]) ?>
    <?= $this->element('genericElementsBS5/Forms/input_field', [
        'field' => 'EtForm.' . preg_replace('/[^A-Za-z0-9_]/', '_', $domId),
        'type' => 'textarea',
        'id' => $domId,
        'accent' => 'event',
        'mono' => true,
        'rows' => 12,
        'value' => $defaultContent,
        'footHtml' => '<span><i class="fab fa-markdown me-1"></i>' . h(__('Markdown')) . '</span>'
            . '<span>' . h(__('Saved as an event report of the new event')) . '</span>',
        'inputAttrs' => ['class' => 'et-value', 'data-et-path' => $id],
    ]) ?>
</div>
