<?php
$isEdit = $action === 'edit';

$reportData = $this->request->data['EventReport'] ?? [];

$currentDist = isset($reportData['distribution'])
    ? (int)$reportData['distribution']
    : (int)$initialDistribution;

echo $this->Form->create('EventReport', ['novalidate' => true]);
?>

<?= $this->element('genericElementsBS5/Forms/modal_header', [
    'accent' => 'report',
    'eyebrow' => __('Event Reports'),
    'title' => $isEdit ? __('Edit Event Report') : __('Add Event Report'),
    'icon' => 'misp-icon misp-icon-report misp-simple',
    'isEdit' => $isEdit,
]) ?>

<div class="container-fluid px-4 py-4">

    <div class="d-flex flex-column gap-4 px-2">

        <div id="EventReportSaveError" class="alert alert-danger d-none mb-0" role="alert"></div>

        <!-- ── REPORT NAME ─────────────────────────────────────── -->
        <div class="w-100">
            <div class="d-flex align-items-center gap-2 text-report fw-bold
                        text-uppercase mb-2"
                 style="font-size:.65rem; letter-spacing:.1em;">
                <?= __('Report Name') ?>
                <span class="badge bg-report"
                      style="font-size:.55rem; opacity:.8; font-weight:700;">
                    <?= __('REQUIRED') ?>
                </span>
            </div>
            <?= $this->Form->text('name', [
                'id'          => 'EventReportName',
                'class'       => 'w-100 border-0 bg-transparent fs-5 py-1',
                'style'       => 'border-bottom:1px solid var(--misp-field-line, #d8dde3) !important;'
                    . ' outline:none;',
                'placeholder' => __('Enter a descriptive name for this report…'),
            ]) ?>
            <div class="invalid-feedback">
                <?= __('A report name is required.') ?>
            </div>
        </div>

        <!-- ── DISTRIBUTION / SHARING GROUP ───────────────────── -->
        <div class="w-100">
            <?= $this->element('genericElementsBS5/Forms/distribution_field', [
                'accent' => 'report',
                'value' => $currentDistribution ?? 5,
                'showSg' => true,
                'id' => 'EventReportDistribution',
                'sgId' => 'EventReportSharingGroupId',
                'sgEmpty' => __('Select a sharing group…'),
            ]) ?>
        </div>

        <!-- ── CONTENT ─────────────────────────────────────────── -->
        <div class="w-100">
            <?= $this->element('genericElementsBS5/Forms/section_label', [
                'accent' => 'report',
                'label' => __('Content'),
            ]) ?>
            <?= $this->Form->textarea('content', [
                'id'          => 'EventReportContent',
                'class'       => 'w-100 rounded-2 p-3',
                'style'       => 'background:var(--bs-tertiary-bg, #f8f9fa);'
                    . ' border:1px solid var(--misp-field-line, #d8dde3); resize:vertical;'
                    . ' outline:none; font-size:.875rem; min-height:200px;'
                    . ' color:inherit; font-family:monospace;',
                'rows'        => 10,
                'placeholder' => __('Write the report content in Markdown…'),
            ]) ?>
        </div>

        <?= $this->Form->hidden('event_id', ['value' => $event_id]) ?>

    </div>

    <?= $this->element('genericElementsBS5/Forms/modal_footer', [
        'accent' => 'report',
        'isEdit' => $isEdit,
        'meta' => [['label' => __('Event'), 'id' => $event_id]],
        // Add Report comes first so that Enter in the name field picks it.
        'secondary' => $isEdit ? [] : [[
            'label' => __('Add Report'),
            'icon' => 'fas fa-circle-plus',
            'class' => 'btn-secondary',
            'type' => 'submit',
            'attrs' => ['data-tour' => 'modal-submit'],
        ]],
        'submit' => $isEdit ? [] : [
            'id' => 'EventReportSaveAndEdit',
            'label' => __('Save & Edit'),
            'icon' => 'fas fa-pen',
            'attrs' => ['data-tour' => 'modal-submit-edit'],
        ],
    ]) ?>

</div>

<?= $this->Form->end() ?>

<script>
(function () {
    var sgContainer = document.getElementById('er-sg-container');

    function toggleSharingGroup(val) {
        if (sgContainer) {
            sgContainer.style.display = parseInt(val) === 4 ? '' : 'none';
        }
    }

    initDistributionSelect('EventReportDistribution', toggleSharingGroup);

    var name = document.getElementById('EventReportName');
    var saveError = document.getElementById('EventReportSaveError');
    var modalEl = name.closest('.modal');
    var snapshot = function () {
        var fields = [];
        new FormData(name.form).forEach(function (value, key) {
            if (key.indexOf('data[_Token]') !== 0) {
                fields.push(key + '=' + value);
            }
        });
        return fields.join('&');
    };
    var pristine = snapshot();
    var saving = false;
    if (modalEl) {
        var guardClose = function (e) {
            if (!name.isConnected) {
                modalEl.removeEventListener('hide.bs.modal', guardClose);
                return;
            }
            if (saving || snapshot() === pristine) {
                return;
            }
            if (!window.confirm(<?= json_encode(__('Discard the unsaved changes to this report?')) ?>)) {
                e.preventDefault();
            }
        };
        modalEl.addEventListener('hide.bs.modal', guardClose);
        modalEl.addEventListener('hidden.bs.modal', function () {
            modalEl.removeEventListener('hide.bs.modal', guardClose);
        }, { once: true });
        // Bootstrap moves focus to the modal itself once it is shown.
        modalEl.addEventListener('shown.bs.modal', function () {
            if (name.isConnected) {
                name.focus();
            }
        }, { once: true });
    }
    var flag = function (invalid) {
        name.classList.toggle('is-invalid', invalid);
        name.style.setProperty('border-bottom-color', invalid
            ? 'var(--bs-form-invalid-border-color)'
            : 'var(--misp-field-line, #d8dde3)', 'important');
    };
    name.addEventListener('input', function () {
        if (name.value.trim()) {
            flag(false);
        }
    });

    var dist = document.getElementById('EventReportDistribution');
    var sg = document.getElementById('EventReportSharingGroupId');
    var sgFeedback = document.createElement('div');
    sgFeedback.className = 'invalid-feedback';
    sgFeedback.textContent = <?= json_encode(__('Select a sharing group, or pick another distribution.')) ?>;
    var sgMissing = function () {
        return sg && dist && parseInt(dist.value, 10) === 4 && !sg.value;
    };
    var flagSg = function (invalid) {
        if (!sg) {
            return;
        }
        // TomSelect wraps the select after this script runs, so look it up late.
        var target = sg.tomselect ? sg.tomselect.wrapper : sg;
        if (target.nextElementSibling !== sgFeedback) {
            target.after(sgFeedback);
        }
        target.classList.toggle('is-invalid', invalid);
    };
    if (sg) {
        sg.addEventListener('change', function () {
            if (!sgMissing()) {
                flagSg(false);
            }
        });
    }
    if (dist) {
        dist.addEventListener('change', function () {
            if (!sgMissing()) {
                flagSg(false);
            }
        });
    }

    name.form.addEventListener('submit', function (e) {
        var thenEdit = !!e.submitter && e.submitter.id === 'EventReportSaveAndEdit';
        var firstInvalid = null;
        if (!name.value.trim()) {
            flag(true);
            firstInvalid = name;
        }
        if (sgMissing()) {
            flagSg(true);
            firstInvalid = firstInvalid || (sg.tomselect || sg);
        }
        e.preventDefault();
        if (firstInvalid) {
            e.stopPropagation();
            firstInvalid.focus();
            return;
        }
        saveError.classList.add('d-none');
        saving = true;
        submitFormInPlace(name.form, {
            renewFrom: name.form.action,
            success: false,
            failure: <?= json_encode(__('The report could not be saved.')) ?>,
            error: function (reason) {
                saving = false;
                saveError.textContent = reason;
                saveError.classList.remove('d-none');
                saveError.scrollIntoView({ block: 'nearest' });
            },
            done: function (data) {
                showToastAfterReload((data && data.message) || <?= json_encode(__('Report saved.')) ?>);
<?php if ($isEdit): ?>
                window.location.href = baseurl + '/event_reports/view/' + <?= json_encode((string)$id) ?>;
<?php else: ?>
                if (thenEdit && data && data.EventReport) {
                    window.location.href = baseurl + '/event_reports/view/'
                        + encodeURIComponent(data.EventReport.id) + '#tab-content';
                    return;
                }
                returnToEventView(<?= json_encode((string)$event_id) ?>);
<?php endif; ?>
            },
        });
    });
})();
</script>
