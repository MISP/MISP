<?php
/*
 * Add or edit an object, in four steps over one form: the template and the
 * object's own fields, its attributes, its relationships, a review.
 *
 * The Attributes step depends on the template, so it is rendered here only
 * when the template is known (edit, a template in the URL, a rejected save);
 * one picked on the first step fetches it (Objects/add_attributes_step).
 */
$templateList = $templateList ?? [];
$hasTemplate = !empty($template);
$eventId = (int)$event['Event']['id'];
$action = $action ?? 'add';
$isEdit = $action === 'edit';
$isModal = $this->request->is('ajax');
$groupSource = $groupSource ?? null;

// The add form posts to a template-free URL: the field hash seals the URL, and
// the template can still change on the first step.
if ($isEdit && !empty($object['Object']['id'])) {
    $formUrl = $baseurl . '/objects/edit/' . (int)$object['Object']['id'];
    if (!empty($update_template_available)) {
        $formUrl .= '/1';
    }
} else {
    $formUrl = $baseurl . '/objects/add/' . $eventId;
}

$steps = [
    'template' => [__('Template'), __('Sharing, dates, comment')],
    'attributes' => [__('Attributes'), __('Required and optional')],
    'relationships' => [__('Relationships'), __('Optional')],
    'review' => [__('Review'), __('The object as saved')],
];

// The Review step draws the object as the event's Objects tab does; an
// attribute's category is picked from the list its inline edit opens.
echo $this->element('genericElements/assetLoader', [
    'css' => ['index-cards', 'events-index-table', 'objects-index', 'attributes-index'],
    'js' => ['attribute-inline-edit'],
]);

echo $this->Form->create('Object', [
    'id' => 'objectAddForm',
    'url' => $formUrl,
    'enctype' => 'multipart/form-data',
    'novalidate' => true,
]);

// Rows are added client-side and the Attributes step can be swapped whole, so
// none of its fields can be in the token hash.
$this->Form->unlockField('Attribute');
if (!$isEdit) {
    $this->Form->unlockField('Object.template_id');
    echo $this->Form->hidden('Object.template_id', [
        'id' => 'ObjectTemplateId',
        'value' => $hasTemplate ? $template['ObjectTemplate']['id'] : '',
    ]);
}
if (!empty($groupSource)) {
    echo $this->Form->hidden('Object.group_attribute_ids', [
        'value' => json_encode($groupSource['ids']),
    ]);
}
?>
<div class="ov-wiz is-object<?= $isModal ? ' is-modal' : '' ?>" id="objWizard" data-modal-static>

    <?= $this->element('genericElementsBS5/Forms/modal_header', [
        'accent' => 'object',
        'eyebrow' => __('Objects'),
        'title' => $isEdit ? __('Edit Object') : __('Add Object'),
        'titleBadge' => '<span class="ov-wiz-title-name" id="objTitleName">'
            . ($hasTemplate ? '· ' . h($template['ObjectTemplate']['name']) : '')
            . '</span>',
        'description' => __('An object groups related attributes under a template that describes what they mean together.'),
        'icon' => 'misp-icon misp-icon-object misp-simple',
        'isEdit' => $isEdit,
    ]) ?>

    <nav class="ov-wiz-steps" aria-label="<?= h(__('Steps')) ?>">
        <?php $n = 0; foreach ($steps as $key => list($label, $sub)): $n++; ?>
            <button type="button" class="ov-wiz-step<?= $n === 1 ? ' is-now' : '' ?>" data-wiz-step="<?= h($key) ?>">
                <span class="ov-wiz-step-dot"><?= $n ?></span>
                <span class="min-w-0">
                    <span class="ov-wiz-step-name"><?= h($label) ?></span>
                    <span class="ov-wiz-step-sub" data-wiz-sub="<?= h($key) ?>"><?= h($sub) ?></span>
                </span>
            </button>
        <?php endforeach; ?>
    </nav>

    <div class="ov-wiz-body is-sheet" id="objWizardBody">

        <?php /* The chosen template heads every step but the Review; a new
               object's is drawn by the script once one is picked. */ ?>
        <div id="objTemplateCard" class="ov-obj-template-card"<?= $isEdit ? '' : ' hidden' ?>>
            <?php if ($isEdit): ?>
                <?= $this->element('Objects/object_header', [
                    'object' => $template['ObjectTemplate'],
                    'ctx' => [
                        'count' => 0,
                        'deleted' => false,
                        'firstValue' => '',
                        'firstRelation' => '',
                        'distribution' => false,
                        'icon' => true,
                        'version' => $template['ObjectTemplate']['version'],
                        'description' => (string)($template['ObjectTemplate']['description'] ?? ''),
                    ],
                ]) ?>
            <?php endif; ?>
        </div>

        <!-- ═══ 1 · TEMPLATE ═══ -->
        <section class="ov-wiz-pane" data-wiz-pane="template">
            <?php if ($isEdit): ?>
                <div>
                    <?= $this->element('genericElementsBS5/Forms/field_hint', [
                        'text' => __('An object keeps the template it was created with.'),
                        'class' => 'mt-0',
                    ]) ?>
                    <?php if (!empty($newer_template_version)): ?>
                        <div class="small mt-1 text-warning-emphasis">
                            <i class="fas fa-circle-up me-1"></i>
                            <?= __('Version %s of this template is available.', h($newer_template_version)) ?>
                        </div>
                    <?php endif; ?>
                </div>
            <?php else:
                $profile = $this->ObjectTemplateProfile;
                $templateByUuid = [];
                foreach ($templateList as $t) {
                    $templateByUuid[$t['ObjectTemplate']['uuid']] = $t['ObjectTemplate'];
                }
                $popular = [];
                foreach (array_keys($templateUsage ?? []) as $uuid) {
                    if (isset($templateByUuid[$uuid])) {
                        $popular[] = $templateByUuid[$uuid];
                    }
                    if (count($popular) === 8) {
                        break;
                    }
                }
            ?>
                <div>
                    <div class="d-flex align-items-center justify-content-between gap-2">
                        <?= $this->element('genericElementsBS5/Forms/section_label', [
                            'accent' => 'object',
                            'label' => __('Template'),
                            'required' => true,
                            'for' => 'objTemplateSearch',
                        ]) ?>
                        <?php if (!empty($groupSource)): ?>
                            <button type="button" class="btn btn-link btn-sm p-0 mb-2" id="objFitTemplatesBtn"
                                    data-url="<?= h($baseurl . '/objects/proposeObjectsFromAttributes/' . $eventId . '/' . json_encode($groupSource['ids'])) ?>">
                                <i class="fas fa-object-group me-1"></i><?= __('Templates the selection fits') ?>
                            </button>
                        <?php endif; ?>
                    </div>
                    <div class="ov-tpl-search">
                        <i class="fas fa-magnifying-glass" aria-hidden="true"></i>
                        <input type="search" id="objTemplateSearch" class="ov-tpl-search-input"
                               placeholder="<?= h(__('Search %s templates by name, meta-category or description…', count($templateList))) ?>"
                               autocomplete="off" spellcheck="false"
                               role="combobox" aria-autocomplete="list" aria-expanded="false"
                               aria-controls="objTemplateResults">
                        <kbd class="ov-tpl-search-kbd" title="<?= h(__('Press / to search')) ?>">/</kbd>
                        <button type="button" class="ov-clear ov-tpl-search-clear" id="objTemplateSearchClear"
                                title="<?= h(__('Clear')) ?>" aria-label="<?= h(__('Clear')) ?>">
                            <i class="fas fa-xmark" aria-hidden="true"></i>
                        </button>
                    </div>
                    <div id="objTemplateResults" class="ov-tpl-results" role="listbox"
                         aria-label="<?= h(__('Templates')) ?>" hidden></div>
                    <?php if (!empty($popular)): ?>
                        <div class="ov-tpl-popular" id="objTemplatePopular">
                            <span class="ov-tpl-popular-label"><?= __('Most used') ?></span>
                            <?php foreach ($popular as $t): ?>
                                <?php $glyph = $this->Icon->objectGlyph($t['name']); ?>
                                <button type="button" class="ov-tpl-chip" data-template-id="<?= h($t['id']) ?>"
                                        title="<?= h($t['description']) ?>">
                                    <?php if ($glyph !== null): ?>
                                        <span class="ov-obj-icon" style="--ov-obj-glyph:<?= h('"\\' . $glyph . '"') ?>;" aria-hidden="true"></span>
                                    <?php else: ?>
                                        <i class="<?= h($profile->metaIcon($t['meta-category'])) ?>" aria-hidden="true"></i>
                                    <?php endif; ?>
                                    <?= h($t['name']) ?>
                                </button>
                            <?php endforeach; ?>
                        </div>
                    <?php endif; ?>
                    <div id="objTemplateSwap" class="ov-wiz-warning mt-2 d-none" role="alert">
                        <i class="fas fa-triangle-exclamation"></i>
                        <span class="flex-grow-1" data-swap-text></span>
                        <button type="button" class="btn btn-sm btn-warning" data-swap="confirm"></button>
                        <button type="button" class="btn btn-sm btn-outline-secondary" data-swap="cancel"></button>
                    </div>
                    <?php /* The pieces the JS draws a template with, from the shared elements; __V__ is the value. */ ?>
                    <template id="objPickerPieces">
                        <span data-piece="version"><?= $this->element('genericElementsBS5/Badges/version', ['version' => '__V__']) ?></span>
                    </template>
                </div>
            <?php endif; ?>

            <?= $this->element('genericElementsBS5/Forms/distribution_field', [
                'accent' => 'object',
                'field' => 'Object.distribution',
                'id' => 'ObjectDistribution',
                'value' => $object['Object']['distribution'] ?? $distributionData['initial'],
                'selectAttrs' => ['class' => 'Object_distribution_select'],
                'sgId' => 'ObjectSharingGroup',
                'showSg' => true,
            ]) ?>

            <div class="row g-3">
                <div class="col-md-6">
                    <?= $this->element('genericElementsBS5/Forms/section_label', [
                        'accent' => 'object',
                        'label' => __('First Seen (UTC)'),
                        'for' => 'ObjectFirstSeenDisplay',
                    ]) ?>
                    <?= $this->element('genericElementsBS5/Forms/date_field', [
                        'field' => 'first_seen',
                        'id' => 'ObjectFirstSeen',
                        'mode' => 'datetime',
                        'accent' => 'object',
                        'before' => '#ObjectLastSeen',
                        'rangeMsg' => __('First seen cannot be later than last seen.'),
                    ]) ?>
                </div>
                <div class="col-md-6">
                    <?= $this->element('genericElementsBS5/Forms/section_label', [
                        'accent' => 'object',
                        'label' => __('Last Seen (UTC)'),
                        'for' => 'ObjectLastSeenDisplay',
                    ]) ?>
                    <?= $this->element('genericElementsBS5/Forms/date_field', [
                        'field' => 'last_seen',
                        'id' => 'ObjectLastSeen',
                        'mode' => 'datetime',
                        'accent' => 'object',
                        'after' => '#ObjectFirstSeen',
                        'rangeMsg' => __('Last seen cannot be earlier than first seen.'),
                    ]) ?>
                </div>
            </div>

            <div>
                <?= $this->element('genericElementsBS5/Forms/section_label', [
                    'accent' => 'object',
                    'label' => __('Comment'),
                    'for' => 'ObjectComment',
                ]) ?>
                <?= $this->Form->textarea('Object.comment', [
                    'class' => 'form-control',
                    'rows' => 2,
                    'required' => false,
                    'allowEmpty' => true,
                    'placeholder' => __('Optional comment…'),
                    'label' => false,
                    'div' => false,
                ]) ?>
            </div>
        </section>

        <!-- ═══ 2 · ATTRIBUTES ═══ -->
        <section class="ov-wiz-pane" data-wiz-pane="attributes" hidden>
            <?php
            $noTemplate = '<div class="ov-wiz-empty">'
                . '<i class="fas fa-shapes" aria-hidden="true"></i>'
                . '<div>' . h(__('Choose a template first: it decides which attributes the object holds.')) . '</div>'
                . '<button type="button" class="btn btn-sm btn-outline-object" data-wiz-go="template">'
                . h(__('Choose a template')) . '</button>'
                . '</div>';
            ?>
            <div id="objAttributesPane">
                <?= $hasTemplate ? $this->element('Objects/add_attributes_step') : $noTemplate ?>
            </div>
            <?php /* What the pane goes back to once the template is unpicked. */ ?>
            <template id="objAttributesNone"><?= $noTemplate ?></template>
        </section>

        <!-- ═══ 3 · RELATIONSHIPS ═══ -->
        <section class="ov-wiz-pane" data-wiz-pane="relationships" hidden>
            <div class="ov-wiz-card ov-rel-composer">
                <div class="ov-wiz-card-title"><?= __('New relationship') ?></div>
                <p class="ov-rel-intro">
                    <?= __('Point this object at another object or attribute of the event. It is created once the object itself is saved.') ?>
                </p>
                <div class="ov-rel-sentence">
                    <div class="ov-rel-slot is-source">
                        <?= $this->element('genericElementsBS5/Forms/section_label', [
                            'accent' => 'object',
                            'label' => __('This object'),
                        ]) ?>
                        <div class="ov-rel-source" id="objRelSource"></div>
                    </div>
                    <i class="fas fa-arrow-right-long ov-rel-arrow" aria-hidden="true"></i>
                    <div class="ov-rel-slot is-type">
                        <?= $this->element('genericElementsBS5/Forms/section_label', [
                            'accent' => 'object',
                            'label' => __('Relationship'),
                            'required' => true,
                            'for' => 'objRelType',
                        ]) ?>
                        <select id="objRelType" aria-describedby="objRelTypeDesc"></select>
                        <div class="ov-rel-help" id="objRelTypeDesc"></div>
                    </div>
                    <i class="fas fa-arrow-right-long ov-rel-arrow" aria-hidden="true"></i>
                    <div class="ov-rel-slot is-target">
                        <?= $this->element('genericElementsBS5/Forms/section_label', [
                            'accent' => 'object',
                            'label' => __('Target'),
                            'required' => true,
                            'for' => 'objRelTarget',
                        ]) ?>
                        <select id="objRelTarget" aria-describedby="objRelTargetHint"></select>
                        <div class="ov-rel-help" id="objRelTargetHint"></div>
                    </div>
                </div>
                <div class="ov-tpl-popular ov-rel-suggested" id="objRelSuggested" hidden>
                    <span class="ov-tpl-popular-label"><?= __('Suggested') ?></span>
                </div>
                <div class="ov-rel-foot">
                    <input type="text" id="objRelComment" class="form-control form-control-sm"
                           placeholder="<?= h(__('Comment (optional)')) ?>"
                           aria-label="<?= h(__('Comment')) ?>">
                    <button type="button" class="btn btn-sm btn-object text-white" id="objRelAddBtn" disabled>
                        <i class="fas fa-plus me-1"></i><?= __('Add relationship') ?>
                    </button>
                </div>
            </div>

            <div>
                <div class="d-flex align-items-center gap-2 mb-2">
                    <?= $this->element('genericElementsBS5/Forms/section_label', [
                        'accent' => 'object',
                        'label' => __('Relationships of the object'),
                        'class' => 'mb-0',
                    ]) ?>
                    <span class="ov-rel-count" id="objRelCount" hidden></span>
                </div>
                <ul id="objRelList" class="ov-rel-list" hidden></ul>
                <div id="objRelEmpty" class="ov-wiz-empty ov-rel-empty">
                    <i class="fas fa-diagram-project" aria-hidden="true"></i>
                    <div><?= __('None yet: the object will point at nothing. This step can be skipped.') ?></div>
                </div>
            </div>
        </section>

        <!-- ═══ 4 · REVIEW ═══ -->
        <section class="ov-wiz-pane" data-wiz-pane="review" hidden>
            <h3 class="ov-wiz-subtitle"><?= __('The object as the event will show it once saved.') ?></h3>
            <div id="objReviewProblem" class="ov-wiz-warning d-none" role="alert">
                <i class="fas fa-triangle-exclamation" aria-hidden="true"></i>
                <span class="flex-grow-1" data-problem-text></span>
                <button type="button" class="btn btn-sm btn-warning" data-wiz-go="attributes"><?= __('Fix it') ?></button>
            </div>
            <div id="objSimilarObjects" class="ov-obj-similar-slot"></div>
            <div id="objReviewBody" class="ov-obj-review" aria-live="polite"></div>
        </section>
    </div>

    <div id="objFormError" class="alert alert-danger mx-4 mt-3 mb-0 d-none" role="alert"></div>

    <?php
    $footerMeta = '<span class="ov-wiz-note" id="objStepNote"></span>'
        . '<span id="objWarningMessage" class="ov-wiz-classified text-danger fw-bold d-none">'
        . '<i class="fas fa-triangle-exclamation me-1"></i>'
        . h(__('You are about to share data of a classified nature. Make sure that you are authorised to.'))
        . '</span>';
    echo $this->element('genericElementsBS5/Forms/modal_footer', [
        'accent' => 'object',
        'isEdit' => $isEdit,
        'bleed' => true,
        'metaHtml' => $footerMeta,
        'cancel' => $isModal ? [] : [
            'label' => __('Discard'),
            'icon' => 'fas fa-times',
            'href' => $baseurl . '/events/view/' . $eventId . '#tab-objects',
            'attrs' => [],
        ],
        'secondary' => [
            [
                'labelHtml' => '<span data-wiz-label></span>',
                'icon' => '',
                'class' => 'btn-outline-object',
                'id' => 'objPrevBtn',
            ],
            [
                'labelHtml' => '<span data-wiz-label></span>',
                'icon' => '',
                'class' => 'btn-object text-white',
                'id' => 'objNextBtn',
            ],
        ],
        // Short of the last step it leads to the Review, where it saves.
        'submit' => [
            'labelHtml' => '<i class="fas fa-check me-1 d-none" data-wiz-icon></i>'
                . '<span data-wiz-label>' . h(__('Review')) . '</span>',
            'icon' => '',
            'class' => 'btn-outline-object',
            'id' => 'submitButton',
            'type' => 'submit',
            'disabled' => !$hasTemplate,
        ],
    ]);
    ?>
</div>

<?php
$referenceTargets = $referenceTargets ?? [];
$usageRank = array_flip(array_keys($templateUsage ?? []));
?>
<script type="application/json" id="objectFormData"><?= json_encode([
    'eventId' => $eventId,
    'isEdit' => $isEdit,
    'attributesUrl' => $baseurl . '/objects/add/' . $eventId,
    'groupIds' => !empty($groupSource) ? array_values($groupSource['ids']) : [],
    'templates' => array_map(function ($t) use ($usageRank) {
        $t = $t['ObjectTemplate'];
        return [
            'id' => (string)$t['id'],
            'name' => $t['name'],
            'meta' => $t['meta-category'],
            'metaLabel' => $this->ObjectTemplateProfile->metaLabel($t['meta-category']),
            'icon' => $this->ObjectTemplateProfile->metaIcon($t['meta-category']),
            'glyph' => $this->Icon->objectGlyph($t['name']),
            'desc' => (string)$t['description'],
            'version' => (string)$t['version'],
            'rank' => $usageRank[$t['uuid']] ?? null,
        ];
    }, $isEdit ? [] : array_values($templateList)),
    'previewUrl' => $baseurl . '/objects/preview/' . $eventId,
    'objectId' => $isEdit ? (int)$object['Object']['id'] : null,
    'objectUuid' => $isEdit ? (string)$object['Object']['uuid'] : '',
    'relationshipTargetsUrl' => $baseurl . '/objectReferences/targets/' . $eventId,
    'relationshipAddUrl' => $baseurl . '/objectReferences/add/',
    'relationshipDeleteUrl' => $baseurl . '/objectReferences/delete/',
    'existingRelationships' => array_map(function ($row) use ($referenceTargets) {
        $reference = $row['ObjectReference'];
        return [
            'id' => $reference['id'],
            'type' => $reference['relationship_type'],
            'uuid' => $reference['referenced_uuid'],
            'kind' => (int)$reference['referenced_type'] === 1 ? 'object' : 'attribute',
            'label' => $referenceTargets[$reference['referenced_uuid']]['label']
                ?? substr((string)$reference['referenced_uuid'], 0, 8),
            'context' => $referenceTargets[$reference['referenced_uuid']]['context'] ?? '',
            'comment' => $reference['comment'],
        ];
    }, array_values($existingReferences ?? [])),
    'distributionLevels' => (object)$distributionData['levels'],
    'texts' => [
        'steps' => array_values(array_map(function ($step) {
            return $step[0];
        }, $steps)),
        'stepOf' => __('Step %s of 4 · your changes are kept between steps'),
        'readyToSave' => __('Ready to save'),
        'metaTitle' => __('Meta-category: %s'),
        'review' => __('Review'),
        'save' => $isEdit ? __('Save Changes') : __('Add Object'),
        'missingRequired' => __('This attribute needs a value.'),
        'missingOneOf' => __('Add at least one of these attributes and give it a value.'),
        'missingAny' => __('Add at least one attribute and give it a value.'),
        'chooseTemplate' => __('Choose a template first.'),
        'loadingTemplate' => __('Loading the attributes of the template…'),
        'templateFailed' => __('The attributes of this template could not be loaded.'),
        'swapLoses' => __('Changing the template drops the %s value(s) entered on the Attributes step.'),
        'swapKeep' => __('Keep %s'),
        'swapConfirm' => __('Change the template'),
        'dropLoses' => __('Removing the template drops the %s value(s) entered on the Attributes step.'),
        'dropConfirm' => __('Remove the template'),
        'clear' => __('Clear'),
        'searchCount' => __('%s template(s) match'),
        'searchFirst' => __('%s templates match, the first 50 are shown'),
        'searchNone' => __('No template matches this search.'),
        'picked' => __('Selected'),
        'requirementsMissing' => __('Required attributes are missing'),
        'valuesBad' => __('%s value(s) refused by the server'),
        'checking' => __('Checking the values…'),
        'previewLoading' => __('Drawing the object…'),
        'previewFailed' => __('The preview of the object could not be drawn.'),
        'attributesSub' => __('%s with a value'),
        'relationshipsSub' => __('%s to create'),
        'relationshipsSubRemove' => __('%s to remove'),
        'noRelationship' => __('Optional'),
        'relTypePlaceholder' => __('Pick or type a relationship…'),
        'relTypeCustom' => __('Use “%s”'),
        'relTypeOwn' => __('Not in the vocabulary: it is saved as typed.'),
        'relHighlighted' => __('Highlighted by an administrator'),
        'relTargetPlaceholder' => __('Search an object or attribute, or paste a UUID'),
        'relTargetHint' => __('Type at least 3 characters, or paste a UUID.'),
        'relTargetWindowed' => __('Only the newest objects and attributes of the event were searched: paste the UUID of an older one.'),
        'relUseUuid' => __('Use this UUID'),
        'relDuplicate' => __('This relationship is already listed.'),
        'relNew' => __('New'),
        'relNewTitle' => __('Created once the object is saved'),
        'relRemove' => __('Remove this relationship'),
        'relRemoved' => __('Removed'),
        'relRemovedTitle' => __('Deleted once the object is saved'),
        'relRestore' => __('Keep this relationship'),
        'relKind' => ['object' => __('Object'), 'attribute' => __('Attribute'), 'uuid' => __('UUID')],
        'relChoicesFailed' => __('Could not load the relationship choices.'),
    ],
], JSON_UNESCAPED_SLASHES | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?></script>

<?= $this->Form->end() ?>
