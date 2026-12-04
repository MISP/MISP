<?php
$isEdit = $this->request->params['action'] === 'edit';

$data = $this->request->data['Collection'] ?? [];

/* edit() does not set initialDistribution — fall back to the stored value */
$currentDistribution = isset($data['distribution'])
    ? (int)$data['distribution']
    : (int)($initialDistribution ?? 0);

$types = $dropdownData['types'] ?? [];
App::uses('CollectionType', 'Tools');
$typeIcons = CollectionType::icons();
$typeOptions = [];
foreach ($types as $value => $label) {
    $typeOptions[$value] = CollectionType::label($label);
}


/* Embedded in the collection picker's modal: that modal already carries the
 * header strip and the attach-target banner, so this view drops both and
 * contributes only its fields and its own footer. */
$embedded = !empty($embedded);

$attachElementUuids = !empty($attachElementUuids)
    ? array_values(array_filter((array)$attachElementUuids))
    : (!empty($attachElementUuid) ? [$attachElementUuid] : []);
$hasAttachTarget = !empty($attachElementType) && !empty($attachElementUuids);

echo $this->Form->create('Collection', [
    'id' => 'collectionForm',
    'novalidate' => true,
]);
?>

<?php if (!$embedded): ?>
<?= $this->element('genericElementsBS5/Forms/modal_header', [
    'eyebrow' => __('Collections'),
    'title' => $isEdit ? __('Edit Collection') : __('Add Collection'),
    'description' => __('Organise shared data into buckets based on commonalities or as part of your research process. Collections follow the same sharing rules as events do.'),
    'icon' => 'fas fa-folder-open',
    'isEdit' => $isEdit,
]) ?>
<?php endif; ?>


<div class="container-fluid px-4 py-4">

    <div class="d-flex flex-column gap-4 px-2">


        <!-- ── NAME ────────────────────────────────────────────── -->
        <div class="w-100 ">
            <div class="d-flex align-items-center justify-content-between mb-2">
                <div class="d-flex align-items-center gap-2 text-accent fw-bold
                            text-uppercase"
                     style="font-size:.65rem; letter-spacing:.1em;">
                    <?= __('Collection Name') ?>
                    <span class="badge bg-primary"
                          style="font-size:.55rem; opacity:.8; font-weight:700;">
                        <?= __('REQUIRED') ?>
                    </span>
                </div>
                <span class="text-muted" id="collectionNameCounter"
                      style="font-size:.7rem;">0/60</span>
            </div>
            <?= $this->Form->text('name', [
                'id' => 'CollectionName',
                'class' => 'w-100 border-0 bg-transparent fs-5 py-1',
                'style' => 'border-bottom:1px solid var(--misp-field-line, #d8dde3) !important;'
                    . ' outline:none;',
                'maxlength' => 60,
                'placeholder' => __('e.g. APTX phishing campaign assets'),
                'autocomplete' => 'off',
            ]) ?>
            <?= $this->element('genericElementsBS5/Forms/field_hint', [
                'text' => __('Keep it short but descriptive — 60 characters at most.'),
            ]) ?>
        </div>

        <!-- ── TYPE ────────────────────────────────────────────── -->
        <div class="w-100 ">
            <?= $this->element('genericElementsBS5/Forms/section_label', [
                'accent' => 'primary',
                'label' => __('Collection Type'),
                'required' => true,
            ]) ?>
            <?= $this->Form->select('type', $typeOptions, [
                'id' => 'collection-type-select',
                'class' => 'form-select',
                'empty' => __('Select a type…'),
            ]) ?>
            <?= $this->element('genericElementsBS5/Forms/field_hint', [
                'text' => __('What the collection groups together — a campaign, an intrusion set, a named threat, or your own research.'),
            ]) ?>
        </div>

        <?php if ($isEdit): ?>
        <!-- ── ANALYSIS ────────────────────────────────────────── -->
        <div class="w-100">
            <?= $this->element('genericElementsBS5/Forms/section_label', [
                'accent' => 'primary',
                'label' => __('Analysis Level'),
            ]) ?>
            <?= $this->element('genericElementsBS5/Forms/choice_slider', [
                'field' => 'analysis',
                'id' => 'CollectionAnalysisInput',
                'value' => (int)($data['analysis'] ?? 0),
                'class' => 'mw-100',
                'ariaLabel' => __('Analysis level'),
                'options' => [
                    ['value' => 0, 'title' => __('Initial'), 'tone' => 'var(--misp-tone-blue-solid, #0d6efd)', 'sub' => __('Raw intelligence')],
                    ['value' => 1, 'title' => __('Ongoing'), 'tone' => 'var(--misp-tone-orange-solid, #fd7e14)', 'sub' => __('Under investigation')],
                    ['value' => 2, 'title' => __('Completed'), 'tone' => 'var(--misp-tone-green-solid, #198754)', 'sub' => __('Verified & closed')],
                ],
            ]) ?>
            <?= $this->element('genericElementsBS5/Forms/field_hint', [
                'text' => __('How far the investigation went.'),
            ]) ?>
        </div>
        <?php endif; ?>

        <!-- ── DISTRIBUTION / SHARING GROUP ───────────────────── -->
        <div class="w-100">
            <?= $this->element('genericElementsBS5/Forms/distribution_field', [
                'accent' => 'primary',
                'levels' => $dropdownData['distributionLevels'] ?? [],
                'sharingGroups' => $dropdownData['sgs'] ?? [],
                'value' => $currentDistribution,
                'showSg' => true,
                'id' => 'distribution-select',
                'sgId' => 'sharing-group-select',
                'sgEmpty' => __('Select a sharing group…'),
            ]) ?>
        </div>

        <?php if ($isEdit && !empty($id)): ?>
            <?= $this->element('Collections/share_along_field', [
                'collectionId' => $id,
                'stored' => $data,
                'accent' => 'primary',
            ]) ?>
        <?php endif; ?>

        <!-- ── DESCRIPTION ─────────────────────────────────────── -->
        <div class="w-100 ">
            <?= $this->element('genericElementsBS5/Forms/section_label', [
                'accent' => 'primary',
                'label' => __('Description'),
            ]) ?>
            <?= $this->Form->textarea('description', [
                'class' => 'form-control',
                'rows' => 3,
                'style' => 'border-color:var(--misp-field-line, #d8dde3);',
                'placeholder' => __('Briefly describe what this collection is for and what kind of assets it contains…'),
            ]) ?>
        </div>

        <?php if ($hasAttachTarget): ?>
            <!-- ── ATTACH TARGET ───────────────────────────────── -->
            <div class="alert alert-light border d-flex align-items-center gap-3 mb-0"
                 role="alert" style="border-color:var(--primary) !important;">
                <i class="fas fa-link text-accent"></i>
                <div class="flex-grow-1">
                    <div class="fw-semibold" style="font-size:.85rem;">
                        <?= __('%s element(s) will be attached', count($attachElementUuids)) ?>
                    </div>
                    <div class="text-muted" style="font-size:.75rem; margin-top:.15rem;">
                        <?= h($attachElementType) ?> ·
                        <code class="text-break"><?= h(implode(', ', $attachElementLabels ?? $attachElementUuids)) ?></code>
                    </div>
                </div>
            </div>
            <?php
            echo $this->Form->hidden('_attach_element_type', [
                'value' => $attachElementType,
            ]);
            foreach ($attachElementUuids as $i => $attachElementUuidValue) {
                echo $this->Form->text('Collection._attach_element_uuid.' . $i, [
                    'value' => $attachElementUuidValue,
                    'style' => 'display:none;',
                    'tabindex' => -1,
                    'aria-hidden' => 'true',
                ]);
            }
            ?>

            <div class="w-100">
                <?= $this->element('genericElementsBS5/Forms/section_label', [
                    'accent' => 'primary',
                    'label' => __('Element description'),
                ]) ?>
                <?= $this->Form->textarea('Collection._attach_element_description', [
                    'class' => 'form-control',
                    'rows' => 2,
                    'value' => $attachElementDescription ?? '',
                    'placeholder' => __('Why this element belongs in the collection — optional.'),
                ]) ?>
                <?= $this->element('genericElementsBS5/Forms/field_hint', [
                    'text' => __('Describes the link, not the collection — shown next to the element inside it.'),
                ]) ?>
            </div>
        <?php endif; ?>
    </div>

    <?php
    /* On add there is no id to show yet, so the bar carries who is about to own
     * the collection instead. */
    $footerMeta = [];
    if ($isEdit && !empty($id)) {
        $footerMeta[] = ['label' => __('Collection'), 'id' => $id];
    } elseif (!empty($me['email'])) {
        $footerMeta[] = ['label' => __('Analyst'), 'value' => $me['email']];
        if (!empty($me['Organisation']['name'])) {
            $footerMeta[] = ['label' => __('Org'), 'value' => $me['Organisation']['name']];
        }
    }
    echo $this->element('genericElementsBS5/Forms/modal_footer', [
        'isEdit' => $isEdit,
        'meta' => $footerMeta,
        'submit' => ['label' => $isEdit ? __('Save Changes') : __('Create Collection')],
    ]);
    ?>

</div>

<?= $this->Form->end() ?>

<script>
(function () {
    var TYPE_ICONS = <?= json_encode($typeIcons, JSON_FORCE_OBJECT
        | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>;
    var NAME_REQUIRED = <?= json_encode(__('Please provide a name for the collection.')) ?>;
    var TYPE_REQUIRED = <?= json_encode(__('Please choose a type for the collection.')) ?>;

    function renderType(data, escape, compact) {
        if (!data.value) {
            return '<div class="text-muted py-1">' + escape(data.text) + '</div>';
        }
        var icon = TYPE_ICONS[data.value] || 'fas fa-folder';
        return '<div class="d-flex align-items-center gap-2' + (compact ? '' : ' py-1') + '">'
            + '<span class="badge d-inline-flex align-items-center'
                + (compact ? ' px-1' : '  py-1') + '" style="'
                + 'background:rgba(24,146,177,.12); color:var(--primary);'
                + 'border:1px solid rgba(24,146,177,.25);'
                + (compact ? 'font-size:.65rem;' : '') + '">'
            + '<i class="' + icon + '"></i>'
            + '</span>'
            + '<span>' + escape(data.text) + '</span>'
            + '</div>';
    }

    var typeEl = document.getElementById('collection-type-select');
    if (typeEl && !typeEl.tomselect && typeof TomSelect !== 'undefined') {
        new TomSelect(typeEl, {
            create: false,
            persist: false,
            render: {
                option: function (data, escape) { return renderType(data, escape, false); },
                item: function (data, escape) { return renderType(data, escape, true); }
            }
        });
    }


    /* The distribution field reveals its own sharing group — initChoiceFields()
       binds it. Nothing to do here: #sg-container was the old hand-built markup
       and #distribution-select is now the cards' hidden mirror, not a control. */

    /* Live character counter on the name */
    var nameEl = document.getElementById('CollectionName');
    var counterEl = document.getElementById('collectionNameCounter');
    if (nameEl && counterEl) {
        var refreshCounter = function () {
            counterEl.textContent = nameEl.value.length + '/60';
        };
        nameEl.addEventListener('input', refreshCounter);
        refreshCounter();
    }

    /* Block the submit while the name or the type is empty: the model refuses
       both, and a refused save leaves the modal. */
    var form = document.getElementById('collectionForm');
    // The field's own edge turns red; `restore` is its colour once filled.
    var showError = function (id, edge, prop, anchor, text) {
        edge.style.setProperty(prop, 'var(--misp-tone-red-solid, #dc3545)', 'important');
        if (document.getElementById(id)) {
            return;
        }
        var msg = document.createElement('div');
        msg.id = id;
        msg.className = 'text-danger d-flex align-items-center gap-1';
        msg.style.fontSize = '.75rem';
        msg.style.marginTop = '.35rem';
        var icon = document.createElement('i');
        icon.className = 'fas fa-circle-exclamation';
        msg.appendChild(icon);
        msg.appendChild(document.createTextNode(text));
        anchor.parentNode.insertBefore(msg, anchor.nextSibling);
    };
    var clearError = function (id, edge, prop, restore) {
        if (restore) {
            edge.style.setProperty(prop, restore, 'important');
        } else {
            edge.style.removeProperty(prop);
        }
        var msg = document.getElementById(id);
        if (msg) { msg.remove(); }
    };
    var typeEdge = function () {
        return typeEl.tomselect ? typeEl.tomselect.control : typeEl;
    };
    var typeAnchor = function () {
        return typeEl.tomselect ? typeEl.tomselect.wrapper : typeEl;
    };

    if (form && nameEl) {
        form.addEventListener('submit', function (e) {
            var firstEmpty = null;
            if (!nameEl.value.trim()) {
                showError('collectionNameError', nameEl, 'border-bottom-color', nameEl, NAME_REQUIRED);
                firstEmpty = nameEl;
            }
            if (typeEl && !typeEl.value) {
                showError('collectionTypeError', typeEdge(), 'border-color', typeAnchor(), TYPE_REQUIRED);
                firstEmpty = firstEmpty || (typeEl.tomselect ? typeEl.tomselect.control_input : typeEl);
            }
            if (firstEmpty) {
                e.preventDefault();
                e.stopPropagation();
                firstEmpty.focus();
            }
        });

        nameEl.addEventListener('input', function () {
            if (nameEl.value.trim()) { clearError('collectionNameError', nameEl, 'border-bottom-color', 'var(--misp-field-line, #d8dde3)'); }
        });
        if (typeEl) {
            typeEl.addEventListener('change', function () {
                if (typeEl.value) { clearError('collectionTypeError', typeEdge(), 'border-color'); }
            });
        }
    }
})();
</script>
