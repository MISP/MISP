<?php
$isEdit = $this->request->params['action'] === 'edit';

$variable = $this->request->data['EventReportTemplateVariable'] ?? [];
$variableId = $variable['id'] ?? ($this->request->params['pass'][0] ?? null);

echo $this->Form->create('EventReportTemplateVariable', [
    'id' => 'templateVariableForm',
    'novalidate' => true,
]);
?>

<?= $this->element('genericElementsBS5/Forms/modal_header', [
    'accent' => 'report',
    'eyebrow' => __('Event Report Templates'),
    'title' => $isEdit ? __('Edit Template Variable') : __('Add Template Variable'),
    'description' => __('The value replaces the variable\'s placeholder wherever it appears in an event report template.'),
    'icon' => 'misp-icon misp-icon-report misp-simple',
    'isEdit' => $isEdit,
]) ?>

<div class="container-fluid px-4 py-4">

    <div class="d-flex flex-column gap-4">

        <!-- ── NAME ────────────────────────────────────────────── -->
        <div class="w-100 px-2">
            <?= $this->element('genericElementsBS5/Forms/title_field', [
                'field' => 'name',
                'id' => 'TemplateVariableName',
                'label' => __('Variable Name'),
                'accent' => 'report',
                'placeholder' => __('e.g. incident_summary'),
                'requiredMsg' => __('Please provide a name for the variable.'),
            ]) ?>
            <div class="d-flex align-items-center gap-2 mt-2 text-muted"
                 style="font-size:.75rem;">
                <?= __('Placeholder') ?>:
                <!-- Same chip as the index, kept in sync by the script below -->
                <span class="d-inline-flex align-items-center bg-light rounded
                             border border-secondary-subtle p-1"
                      id="templateVariablePreview">
                    <span class="px-2 bg-dark text-white rounded-start small fw-bold">{{</span>
                    <code class="px-2 bg-transparent text-dark fw-semibold small"
                          id="templateVariablePreviewName"></code>
                    <span class="px-2 bg-dark text-white rounded-end small fw-bold">}}</span>
                </span>
            </div>
        </div>

        <!-- ── VALUE ───────────────────────────────────────────── -->
        <div class="w-100 px-2">
            <?= $this->element('genericElementsBS5/Forms/section_label', [
                'accent' => 'report',
                'label' => __('Value'),
            ]) ?>
            <?= $this->Form->textarea('value', [
                'id' => 'TemplateVariableValue',
                'class' => 'w-100 rounded-2 p-3',
                'style' => 'background:var(--bs-tertiary-bg, #f8f9fa);'
                    . ' border:1px solid var(--misp-field-line, #d8dde3); resize:vertical;'
                    . ' outline:none; font-size:.875rem; min-height:200px;'
                    . ' color:inherit; font-family:monospace;',
                'rows' => 10,
                'placeholder' => __('Write the content the placeholder expands to…'),
            ]) ?>
            <?= $this->element('genericElementsBS5/Forms/field_hint', [
                'text' => __('Inserted as-is into the report, so Markdown and MISP element references work here too.'),
            ]) ?>
        </div>

    </div>

    <?= $this->element('genericElementsBS5/Forms/modal_footer', [
        'accent' => 'report',
        'isEdit' => $isEdit,
        'meta' => $isEdit && !empty($variableId) ? [['label' => __('Variable'), 'id' => $variableId]] : [],
        'submit' => ['label' => $isEdit ? __('Save Changes') : __('Add Variable')],
    ]) ?>

</div>

<?= $this->Form->end() ?>

<script>
(function () {
    var NAME_EMPTY = <?= json_encode(__('variable_name')) ?>;

    var nameEl = document.getElementById('TemplateVariableName');
    var previewEl = document.getElementById('templateVariablePreviewName');
    var form = document.getElementById('templateVariableForm');

    if (nameEl && previewEl) {
        var refreshPreview = function () {
            var value = nameEl.value.trim();
            previewEl.textContent = value || NAME_EMPTY;
            previewEl.style.opacity = value ? '1' : '.5';
        };
        nameEl.addEventListener('input', refreshPreview);
        refreshPreview();
    }

    if (form && nameEl) {
        form.addEventListener('submit', function (e) {
            if (!nameEl.value.trim()) {
                e.preventDefault();
                e.stopPropagation();
                markFieldInvalid(nameEl);
                nameEl.focus();
            }
        });
    }
})();
</script>
