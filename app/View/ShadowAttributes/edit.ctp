<?php
/**
 * Proposal modal.
 *
 * Served by ShadowAttributesController::edit($attributeId) (GET) and posted
 * back to the same action.
 * The edit action returns JSON for Overmind AJAX submits.
 */
$saData      = $this->request->data['ShadowAttribute'] ?? [];
$attrId      = $attribute_id;
$eventId     = $event['Event']['id'] ?? '';
$currentCat  = $saData['category'] ?? '';
$currentType = $saData['type']     ?? '';
$toIdsChecked = !empty($saData['to_ids']);

/* What the controller keeps from the attribute, whatever is posted: an
 * attachment's category and type, an object attribute's type. */
$lockedMessage = !empty($attachment)
    ? __('The category and type of an attachment cannot be changed.')
    : __('The type comes from the object template and cannot be changed on an attribute that belongs to an object.');
$categoryLocked = !empty($attachment);
$typeLocked = !empty($attachment) || !empty($objectAttribute);


$this->Form->unlockField('ShadowAttribute.proposal_to_delete');

echo $this->Form->create('ShadowAttribute', [
    'url' => ['controller' => 'shadow_attributes', 'action' => 'edit', $attrId],
    'id'  => 'proposalForm',
    'novalidate' => true,
]);
?>

<?= $this->element('genericElementsBS5/Forms/modal_header', [
    'accent' => 'attribute',
    'eyebrow' => __('Proposal'),
    'title' => __('Propose a change'),
    'titleIcon' => 'fas fa-comment-dots',
    'icon' => 'misp-icon misp-icon-attribute misp-simple',
]) ?>

<div class="container-fluid px-4 py-4">
    <div class="d-flex flex-column gap-4">

        <!-- ── DELETION TOGGLE ──────────────────────────────────── -->
        <label id="proposeDeleteCard"
               class="d-flex align-items-center gap-3 rounded-2 p-3 user-select-none mb-0"
               style="cursor:pointer; border:1px solid var(--misp-check-off-line, #dee2e6);">
            <input type="checkbox" id="proposeDeleteToggle"
                   class="form-check-input flex-shrink-0" style="margin-top:0;">
            <div class="flex-fill">
                <div class="fw-bold text-uppercase"
                     style="font-size:.72rem; letter-spacing:.06em; line-height:1.2;">
                    <?= __('Propose deletion of this attribute') ?>
                </div>
                <div class="text-muted" style="font-size:.76rem; margin-top:.2rem; line-height:1.3;">
                    <?= __('Submit a proposal to remove this attribute instead of editing it.') ?>
                </div>
            </div>
            <i id="proposeDeleteIcon" class="fas fa-trash"
               style="font-size:.95rem; color:var(--misp-check-off-icon, #adb5bd); opacity:.7; transition:color .15s;"></i>
        </label>

        <!-- ── EDIT FIELDS (greyed when proposing deletion) ─────── -->
        <fieldset id="proposalEditFields" class="border-0 p-0 m-0 d-flex flex-column gap-4">

            <div class="row g-3">
                <div class="col-md-6">
                    <?= $this->element('genericElementsBS5/Forms/section_label', [
                        'accent' => 'attribute',
                        'label' => __('Category'),
                        'required' => true,
                        'for' => 'ShadowAttributeCategory',
                    ]) ?>
                    <?= $this->element('genericElementsBS5/Forms/input_field', [
                        'type' => 'select',
                        'field' => 'category',
                        'id' => 'ShadowAttributeCategory',
                        'accent' => 'attribute',
                        'icon' => 'fas fa-layer-group',
                        'options' => $categories,
                        'value' => $currentCat,
                        'empty' => __('Choose a category'),
                        'locked' => $categoryLocked,
                        'lockedTitle' => $lockedMessage,
                    ]) ?>
                </div>
                <div class="col-md-6">
                    <?= $this->element('genericElementsBS5/Forms/section_label', [
                        'accent' => 'attribute',
                        'label' => __('Type'),
                        'required' => true,
                        'for' => 'ShadowAttributeType',
                    ]) ?>
                    <?= $this->element('genericElementsBS5/Forms/input_field', [
                        'type' => 'select',
                        'field' => 'type',
                        'id' => 'ShadowAttributeType',
                        'accent' => 'attribute',
                        'icon' => 'fas fa-shapes',
                        'options' => $types,
                        'value' => $currentType,
                        'empty' => __('Choose a category first'),
                        'locked' => $typeLocked,
                        'lockedTitle' => $lockedMessage,
                        'inputAttrs' => [
                            'data-placeholder-first' => __('Choose a category first'),
                            'data-placeholder-pick' => __('Choose a type'),
                        ],
                    ]) ?>
                </div>
            </div>

            <div class="w-100">
                <?= $this->element('genericElementsBS5/Forms/section_label', [
                    'accent' => 'attribute',
                    'label' => __('Value'),
                    'required' => true,
                    'for' => 'ShadowAttributeValue',
                ]) ?>
                <?= $this->element('genericElementsBS5/Forms/input_field', [
                    'type' => 'textarea',
                    'field' => 'value',
                    'id' => 'ShadowAttributeValue',
                    'accent' => 'attribute',
                    'mono' => true,
                    'rows' => 3,
                    'placeholder' => __('Enter the indicator value, hash, IP, domain, or raw observable…'),
                    /* initAttributeForm() fills both halves as the value and
                     * the type change. */
                    'footHtml' => sprintf(
                        '<span data-value-check></span><span data-value-count></span>'
                            . '<script type="application/json" data-value-labels>%s</script>',
                        json_encode([
                            'checked' => __('Checked as'),
                            'pick' => __('Pick a type to check the value'),
                            'char' => __('1 character'),
                            'chars' => __('%s characters'),
                        ], JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT)
                    ),
                ]) ?>
            </div>

            <div class="w-100">
                <?= $this->element('genericElementsBS5/Forms/section_label', [
                    'accent' => 'attribute',
                    'label' => __('Comment'),
                    'for' => 'ShadowAttributeComment',
                ]) ?>
                <?= $this->element('genericElementsBS5/Forms/input_field', [
                    'type' => 'textarea',
                    'field' => 'comment',
                    'id' => 'ShadowAttributeComment',
                    'accent' => 'attribute',
                    'icon' => 'fas fa-comment',
                    'rows' => 2,
                    'placeholder' => __('Add a contextual comment…'),
                ]) ?>
            </div>

            <div class="w-100">
                <?= $this->element('genericElementsBS5/Forms/section_label', [
                    'accent' => 'attribute',
                    'label' => __('Settings'),
                ]) ?>
                <label id="card-ids"
                       class="d-flex align-items-center gap-3 rounded-2 p-3 user-select-none mb-3"
                       style="cursor:pointer; border:1px solid <?= $toIdsChecked ? 'var(--misp-tone-yellow-solid, #ffc107)' : 'var(--misp-check-off-line, #dee2e6)' ?>; transition:border-color .15s;">
                    <?= $this->Form->checkbox('to_ids', [
                        'id'    => 'ShadowAttributeToIds',
                        'class' => 'form-check-input flex-shrink-0',
                        'style' => 'margin-top:0;',
                        'checked' => $toIdsChecked,
                    ]) ?>
                    <div class="flex-fill">
                        <div class="fw-bold text-uppercase"
                             style="font-size:.72rem; letter-spacing:.06em; line-height:1.2;">
                            <?= __('For IDS') ?>
                        </div>
                        <div class="text-muted" style="font-size:.76rem; margin-top:.2rem; line-height:1.3;">
                            <?= __('Send to Intrusion Detection System') ?>
                        </div>
                    </div>
                    <i id="icon-ids" class="fas fa-shield-halved"
                       style="font-size:.95rem; color:<?= $toIdsChecked ? 'var(--misp-tone-yellow-solid, #ffc107)' : 'var(--misp-check-off-icon, #adb5bd)' ?>; transition:color .15s;"></i>
                </label>

                <div class="d-flex align-items-start gap-2 rounded-2 p-2 small"
                     style="background:rgba(162, 177, 24, 0.05);
                            border:1px solid rgba(174, 177, 24, 0.25);">
                    <i class="fas fa-triangle-exclamation text-warning mt-1"></i>
                    <div>
                        <strong><?= __('FOR IDS') ?></strong>
                        <?= __('means that this attribute should trigger detection rules and is not for contextual reference.') ?>
                    </div>
                </div>
            </div>

        </fieldset>

        <?= $this->Form->hidden('proposal_to_delete', [
            'id'    => 'ProposalToDelete',
            'value' => 0,
        ]) ?>
    </div>

    <?= $this->element('genericElementsBS5/Forms/modal_footer', [
        'accent' => 'attribute',
        'meta' => [
            ['label' => __('Event'), 'id' => $eventId],
            ['label' => __('Attribute'), 'id' => $attrId],
        ],
        'cancel' => ['label' => __('Cancel')],
        /* The label is a span of its own: the deletion toggle below rewrites it. */
        'submit' => [
            'labelHtml' => '<span id="proposalSubmitLabel">' . h(__('Submit proposal')) . '</span>',
            'icon' => 'fas fa-comment-dots',
            'id' => 'proposalSubmitBtn',
        ],
    ]) ?>

</div>

<?= $this->Form->end() ?>

<script>
window.category_type_mapping = <?= json_encode(array_map(function (array $v) {
    return $v['types'];
}, $categoryDefinitions)) ?>;
window.category_descriptions = <?= json_encode(array_map(function (array $v) {
    return $v['desc'] ?? '';
}, $categoryDefinitions), JSON_HEX_TAG | JSON_HEX_AMP) ?>;
window.type_descriptions = <?= json_encode(array_map(function (array $v) {
    return $v['desc'] ?? '';
}, $typeDefinitions), JSON_HEX_TAG | JSON_HEX_AMP) ?>;

(function () {
    var form        = document.getElementById('proposalForm');
    if (!form) { return; }
    var toggle      = document.getElementById('proposeDeleteToggle');
    var deleteFlag  = document.getElementById('ProposalToDelete');
    var fields      = document.getElementById('proposalEditFields');
    var card        = document.getElementById('proposeDeleteCard');
    var icon        = document.getElementById('proposeDeleteIcon');
    var submitLabel = document.getElementById('proposalSubmitLabel');
    var msgFail     = <?= json_encode(__('Could not submit the proposal.')) ?>;
    var lblEdit     = <?= json_encode(__('Submit proposal')) ?>;
    var lblDelete   = <?= json_encode(__('Submit deletion proposal')) ?>;

    function syncDeletion() {
        var on = toggle.checked;
        deleteFlag.value = on ? 1 : 0;
        // Grey out via CSS only — never `disabled`, or the fields would be dropped from the POST and break the form-tampering token.
        if (fields) {
            fields.style.opacity = on ? '0.45' : '';
            fields.style.pointerEvents = on ? 'none' : '';
        }
        if (card) { card.style.borderColor = on ? 'var(--misp-tone-red-solid, #dc3545)' : 'var(--misp-check-off-line, #dee2e6)'; }
        if (icon) { icon.style.color = on ? 'var(--misp-tone-red-solid, #dc3545)' : 'var(--misp-check-off-icon, #adb5bd)'; icon.style.opacity = on ? '1' : '.7'; }
        if (submitLabel) { submitLabel.textContent = on ? lblDelete : lblEdit; }
    }

    toggle.addEventListener('change', syncDeletion);
    syncDeletion();

    // The attribute modal's fields: category and type lists, value check, IDS card.
    initAttributeForm(5, true, 'ShadowAttribute');
}());
</script>
