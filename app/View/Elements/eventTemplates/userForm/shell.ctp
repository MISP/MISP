<?php
    $tpl = $data['EventTemplate'] ?? [];
    $structure = isset($definition['structure']) && is_array($definition['structure'])
        ? $definition['structure']
        : [];
    $templateDescription = isset($tpl['description']) ? (string)$tpl['description'] : '';
    $templateName = isset($tpl['name']) ? (string)$tpl['name'] : '';
    $specs = isset($objectRelationSpecs) ? $objectRelationSpecs : [];
    $isPreview = !empty($isPreview);
    $templateId = (int)($tpl['id'] ?? 0);

    // object_reference elements never render into the user form — they
    // materialise at instantiation time based on the filled object_fields.
    $renderableTypes = [
        'section', 'text_block', 'attribute_field', 'object_field',
        'tag_field', 'galaxy_field', 'file_field', 'event_report',
    ];


    $groups = [];
    $current = ['section' => null, 'children' => []];
    foreach ($structure as $el) {
        if (!is_array($el) || empty($el['type'])) { continue; }
        if ($el['type'] === 'section') {
            if (!empty($current['children']) || $current['section'] !== null) {
                $groups[] = $current;
            }
            $current = ['section' => $el, 'children' => []];
            continue;
        }
        if (!in_array($el['type'], $renderableTypes, true)) { continue; }
        $current['children'][] = $el;
    }
    if (!empty($current['children']) || $current['section'] !== null) {
        $groups[] = $current;
    }
    $stepCount = count($groups);

    $isModal = !empty($ajax);
    $pageTitle = __('Create Event from Template');
    // What the template is about heads the form, where a modal says what it
    // is for; without one, the line on how the form works stands in.
    $fallbackAbout = $isPreview
        ? __('Preview — walk through the steps a reporter sees. Nothing is created.')
        : __('Answer each step — MISP builds the event, its attributes and its objects from your answers.');
    $aboutHtml = $templateDescription !== '' ? $this->EventTemplateMarkdown->render($templateDescription) : '';
    if (!$isModal) {
        $this->set('headerTitle', $templateName !== '' ? $templateName : $pageTitle);
        $this->set('headerDescription', $templateDescription !== ''
            ? trim(preg_replace('/\s+/', ' ', html_entity_decode(strip_tags($aboutHtml), ENT_QUOTES | ENT_HTML5, 'UTF-8')))
            : $fallbackAbout);
        $this->set('headerCountText', '');
    }

    // The tag and galaxy browsers of the filter bars and the event's pickers,
    // which a tag_field or galaxy_field opens (held to its restriction).
    App::uses('IndexPicker', 'Tools');
    $labelBrowsers = [
        'tag' => [
            'kind' => 'tag',
            'scopes' => $baseurl . '/tags/pickerScopes?attach=1',
            'source' => $baseurl . '/tags/pickerSearch?attach=1',
            'tree' => $baseurl . '/tags/pickerTree?attach=1',
            'label' => __('Tags'),
        ],
        'galaxy' => [
            'kind' => 'galaxy',
            'scopes' => $baseurl . '/galaxies/pickerScopes',
            'source' => $baseurl . '/galaxy_clusters/pickerSearch',
            'label' => __('Galaxy clusters'),
        ],
        'strings' => IndexPicker::browserStrings(),
    ];
    $texts = [
        'remove' => __('Remove'),
        'browserFailed' => __('The browser could not be loaded.'),
        'required' => __('This field is required.'),
        'reading' => __('Reading…'),
        'readFailed' => __('The file could not be read.'),
        'filled' => __('filled'),
        'empty' => __('empty'),
        'missing' => __('required — empty'),
        'missingCount' => __('%s mandatory field(s) left'),
        'ready' => __('Every mandatory field is filled'),
    ];
?>

<?= $this->element('genericElements/assetLoader', [
    'css' => ['event-templates-user-form'],
]) ?>

<?php if ($isModal): ?>
<?= $this->element('genericElementsBS5/Forms/modal_header', [
    'accent' => 'event',
    'eyebrow' => $isPreview ? __('Event Templates · Preview') : __('Event Templates'),
    'title' => $templateName !== '' ? $templateName : $pageTitle,
    'titleIcon' => 'fas fa-' . ($isPreview ? 'eye' : 'bolt'),
    'description' => $fallbackAbout,
    'descriptionHtml' => $aboutHtml,
    'icon' => 'fas fa-wand-magic-sparkles',
]) ?>
<?php endif; ?>

<div class="event-template-user-form et-uf <?= $isModal ? 'p-4' : 'container-fluid px-4 py-3' ?>">

    <?php if ($isPreview): ?>
        <div class="alert alert-warning et-preview-banner d-flex align-items-start gap-2" role="alert">
            <i class="fas fa-eye mt-1"></i>
            <div>
                <strong><?= __('Preview mode') ?>.</strong>
                <?= __('This is what a template user will see. Nothing is created.') ?>
            </div>
        </div>
    <?php endif; ?>

    <div class="et-errors-panel" id="et-user-form-errors"></div>

    <form id="et-user-form"
          data-et-template-id="<?= (int)$templateId ?>"
          data-et-instantiate-url="<?= h($baseurl . '/event_templates/instantiate/' . $templateId) ?>">

        <?php if ($stepCount === 0): ?>
            <div class="text-muted fst-italic">
                <?= __('This template has no fields yet — nothing to fill in.') ?>
            </div>
        <?php endif; ?>

        <!-- ── STEPS ──────────────────────────────────────────── -->
        <div class="accordion" id="etStepAccordion">
            <?php foreach ($groups as $index => $group): ?>
                <?php
                $stepNumber = $index + 1;
                $isFirst = $index === 0;
                $isLast = $stepNumber === $stepCount;
                $collapseId = 'etStepCollapse' . $stepNumber;
                $headingId = 'etStepHeading' . $stepNumber;
                $section = $group['section'];
                $stepLabel = ($section !== null && !empty($section['label']))
                    ? (string)$section['label']
                    : __('Details');
                $stepHelp = ($section !== null && !empty($section['help']))
                    ? (string)$section['help']
                    : '';
                // How much of this step the reporter cannot skip.
                $mandatoryCount = 0;
                foreach ($group['children'] as $child) {
                    if (!empty($child['mandatory'])) {
                        $mandatoryCount++;
                    }
                }
                ?>
                <div class="accordion-item et-step-item et-section-group border mb-2 rounded shadow-sm"
                     data-et-step="<?= $stepNumber ?>">
                    <h2 class="accordion-header" id="<?= $headingId ?>">
                        <button class="accordion-button rounded<?= $isFirst ? '' : ' collapsed' ?>"
                                type="button"
                                data-bs-toggle="collapse"
                                data-bs-target="#<?= $collapseId ?>"
                                aria-expanded="<?= $isFirst ? 'true' : 'false' ?>"
                                aria-controls="<?= $collapseId ?>">
                            <span class="badge bg-primary me-2"><?= $stepNumber ?></span>
                            <span class="fw-semibold"><?= h($stepLabel) ?></span>
                            <?php if ($mandatoryCount > 0): ?>
                                <span class="badge bg-warning-subtle text-warning-emphasis
                                             border border-warning-subtle ms-2"
                                      title="<?= h(__('Mandatory fields in this step')) ?>"
                                      style="font-size:.6rem;">
                                    <i class="fas fa-asterisk me-1"></i><?= $mandatoryCount ?>
                                </span>
                            <?php endif; ?>
                            <i class="fas fa-circle-check text-success ms-2 et-step-done-icon"
                               title="<?= h(__('Every mandatory field in this step is filled')) ?>"></i>
                        </button>
                    </h2>
                    <div id="<?= $collapseId ?>"
                         class="accordion-collapse collapse<?= $isFirst ? ' show' : '' ?>"
                         aria-labelledby="<?= $headingId ?>"
                         data-bs-parent="#etStepAccordion">
                        <div class="accordion-body et-section-body">

                            <?php if ($stepHelp !== ''): ?>
                                <div class="et-section-help">
                                    <?= $this->EventTemplateMarkdown->render($stepHelp) ?>
                                </div>
                            <?php endif; ?>

                            <?php foreach ($group['children'] as $child): ?>
                                <?= $this->element('eventTemplates/userForm/' . $child['type'], [
                                    'element' => $child,
                                    'objectRelationSpecs' => $specs,
                                ]) ?>
                            <?php endforeach; ?>

                            <!-- Step navigation, SharingGroups/add style -->
                            <div class="et-step-nav">
                                <?php if ($isFirst): ?>
                                    <span class="text-muted" style="font-size:.75rem;">
                                        <?= __('Step %1$s of %2$s', $stepNumber, $stepCount) ?>
                                    </span>
                                <?php else: ?>
                                    <button type="button" class="btn btn-outline-secondary btn-sm et-step-prev"
                                            data-et-target="#etStepCollapse<?= $stepNumber - 1 ?>">
                                        <i class="fas fa-chevron-up me-1"></i><?= __('Previous') ?>
                                    </button>
                                <?php endif; ?>

                                <?php if (!$isLast): ?>
                                    <button type="button" class="btn btn-primary btn-sm et-step-next"
                                            data-et-target="#etStepCollapse<?= $stepNumber + 1 ?>">
                                        <?= __('Next') ?><i class="fas fa-chevron-down ms-1"></i>
                                    </button>
                                <?php else: ?>
                                    <span class="text-muted" style="font-size:.75rem;">
                                        <?= __('Last step — create the event below.') ?>
                                    </span>
                                <?php endif; ?>
                            </div>

                        </div>
                    </div>
                </div>
            <?php endforeach; ?>
        </div>

        <?php
        /* The step counter and the status line are both filled in by the user-form
         * script, so they are handed over raw. */
        $footerMeta = sprintf(
            '<span id="et-step-progress" data-et-label="%s" data-et-total="%d">%s</span>'
                . '<span id="et-user-form-status" class="ms-2"></span>',
            h(__('Step %1$s of %2$s')),
            $stepCount,
            $stepCount > 0 ? h(__('Step %1$s of %2$s', 1, $stepCount)) : ''
        );
        echo $this->element('genericElementsBS5/Forms/modal_footer', [
            'metaHtml' => $footerMeta,
            'cancel' => $isModal ? [] : [
                'label' => $isPreview ? __('Back to template') : __('Cancel'),
                'href' => $isPreview
                    ? $baseurl . '/event_templates/view/' . $templateId
                    : $baseurl . '/event_templates/index',
                'attrs' => [],
            ],
            'submit' => $isPreview ? [
                'label' => __('Create event (disabled in preview)'),
                'icon' => 'fas fa-bolt',
                'type' => 'button',
                'class' => 'btn-secondary',
                'disabled' => true,
            ] : [
                'label' => __('Create event'),
                'icon' => 'fas fa-bolt',
                'id' => 'et-user-form-submit',
                'type' => 'button',
                'class' => 'btn-primary',
            ],
        ]);
        ?>
    </form>
</div>

<?php
    // JSON_HEX_TAG / AMP / APOS / QUOT harden against HTML5 script-data
    // state-machine quirks for any DB-sourced strings landing here.
    $jsonScriptFlags = JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT;
?>


<script>

    window.ET_USER_FORM_CONFIG = {
        baseurl:    <?= json_encode($baseurl, $jsonScriptFlags) ?>,
        templateId: <?= (int)$templateId ?>,
        isPreview:  <?= $isPreview ? 'true' : 'false' ?>,
        eventViewUrl: <?= json_encode($baseurl . '/events/view/', $jsonScriptFlags) ?>,
        labels: <?= json_encode($labelBrowsers, $jsonScriptFlags | JSON_UNESCAPED_UNICODE) ?>,
        browserAssets: <?= $this->element('genericElementsBS5/Modals/index_filter_browser_assets') ?>,
        texts: <?= json_encode($texts, $jsonScriptFlags) ?>
    };
</script>



<?php
    echo $this->element('genericElements/assetLoader', [
        'js' => [
            'event-templates/user_form',
            'event-templates/user_form_overmind',
        ],
    ]);
?>



<script>
/*
 * Step navigation + progress. Bootstrap's accordion already keeps a single step
 * open (data-bs-parent); this only adds the Previous/Next buttons and the
 * footer counter. The green tick on a step whose mandatory fields are answered
 * is user_form_overmind.js's, with the rest of what is missing.
 */
(function () {
    var root = document.querySelector('.event-template-user-form');
    var accordion = document.getElementById('etStepAccordion');
    if (!root || !accordion) { return; }

    var items = Array.prototype.slice.call(
        accordion.querySelectorAll('.et-step-item')
    );
    var progress = document.getElementById('et-step-progress');
    var total = items.length;

    function show(selector) {
        var target = accordion.querySelector(selector);
        if (target && window.bootstrap) {
            bootstrap.Collapse.getOrCreateInstance(target, {toggle: false}).show();
        }
    }

    accordion.addEventListener('click', function (e) {
        var btn = e.target.closest('.et-step-next, .et-step-prev');
        if (!btn) { return; }
        show(btn.getAttribute('data-et-target'));
    });

    function currentStep() {
        for (var i = 0; i < items.length; i++) {
            if (items[i].querySelector('.accordion-collapse.show')) { return i + 1; }
        }
        return 0;
    }

    function renderProgress() {
        if (!progress || !total) { return; }
        var step = currentStep() || 1;
        var label = progress.getAttribute('data-et-label') || 'Step %1$s of %2$s';
        progress.textContent = label
            .replace('%1$s', step)
            .replace('%2$s', total);
    }

    accordion.addEventListener('shown.bs.collapse', renderProgress);
    accordion.addEventListener('hidden.bs.collapse', renderProgress);

    renderProgress();
}());
</script>
