<?php
/*
 * One element of a step in the template editor, inside an Alpine x-for over
 * `el`: a line when closed, the editor when open. A note edits its text; a
 * field its question, help and flags, then what it creates in the event.
 * Only one editor is open at a time, so its controls keep fixed ids.
 */
$label = function ($text, $for = null, array $opts = []) {
    return $this->element('genericElementsBS5/Forms/section_label', $opts + [
        'accent' => 'event',
        'label' => $text,
        'for' => $for,
    ]);
};
$attributeColour = $this->ModalAccent->get('attribute')['colour'];
$objectColour = $this->ModalAccent->get('object')['colour'];
$tagColour = $this->ModalAccent->get('tag')['colour'];
$galaxyColour = $this->ModalAccent->get('galaxy')['colour'];
?>
<div class="etb-item" :data-id="el.id"
     :class="{'is-open': openId === el.id, 'has-error': errorsFor(el.id).length, 'is-note': el.type === 'text_block'}">

    <div class="etb-line" x-show="openId !== el.id">
        <span class="etb-handle" title="<?= h(__('Drag to move')) ?>"><i class="fas fa-grip-vertical"></i></span>
        <span class="etb-kind" :class="'etb-k-' + kindTone(el)" :title="kindName(el)"><i :class="kindIcon(el)" aria-hidden="true"></i></span>
        <template x-if="el.type === 'text_block'">
            <span class="etb-line-name is-note" x-text="(el.content || txt.emptyNote).split('\n')[0]"></span>
        </template>
        <template x-if="el.type !== 'text_block'">
            <span class="etb-line-name">
                <b x-text="el.label || el.id"></b>
                <span class="etb-req" x-show="el.mandatory" title="<?= h(__('Mandatory')) ?>">*</span>
                <span class="etb-chip is-title" x-show="inTitle(el.id)"><?= __('In the event title') ?></span>
                <span class="etb-chip is-error" x-show="errorsFor(el.id).length" x-text="errorsFor(el.id).length + ' !'"></span>
            </span>
        </template>
        <template x-if="el.type !== 'text_block'">
            <span class="etb-makes" :class="'etb-k-' + kindTone(el)">
                <span x-text="makes(el).lead"></span>
                <code x-text="makes(el).code"></code>
            </span>
        </template>
        <button type="button" class="btn btn-sm etb-ghost-btn" @click="open(el.id)"><?= __('Edit') ?></button>
    </div>

    <template x-if="openId === el.id">
        <div class="etb-editor">
            <div class="etb-editor-head">
                <span class="etb-kind" :class="'etb-k-' + kindTone(el)"><i :class="kindIcon(el)" aria-hidden="true"></i></span>
                <b x-text="el.type === 'text_block' ? kindName(el) : (el.label || el.id)"></b>
                <span class="etb-chip is-title" x-show="inTitle(el.id)"><?= __('In the event title') ?></span>
                <span class="flex-grow-1"></span>
                <span class="etb-muted" x-text="kindName(el)"></span>
            </div>

            <div class="etb-editor-errors" x-show="errorsFor(el.id).length">
                <template x-for="err in errorsFor(el.id)" :key="err"><div x-text="err"></div></template>
            </div>

            <template x-if="el.type === 'text_block'">
                <div class="ov-form-group">
                    <?= $label(__('Text shown in the form'), 'etb-f-note', ['badge' => __('MARKDOWN')]) ?>
                    <?= $this->element('genericElementsBS5/Forms/input_field', [
                        'field' => 'Etb.note',
                        'type' => 'textarea',
                        'id' => 'etb-f-note',
                        'accent' => 'event',
                        'rows' => 4,
                        'inputAttrs' => [':value' => 'el.content', '@input' => "set(el.id, 'content', \$event.target.value)"],
                    ]) ?>
                </div>
            </template>

            <template x-if="el.type !== 'text_block'">
                <div class="etb-editor-grid">
                    <div class="etb-editor-left">
                        <div class="ov-form-group">
                            <?= $label(__('Question shown to the reporter'), 'etb-f-label', ['required' => true]) ?>
                            <?= $this->element('genericElementsBS5/Forms/input_field', [
                                'field' => 'Etb.label',
                                'id' => 'etb-f-label',
                                'accent' => 'event',
                                'inputAttrs' => [':value' => 'el.label', '@input' => "set(el.id, 'label', \$event.target.value)", 'autocomplete' => 'off'],
                            ]) ?>
                        </div>
                        <div class="ov-form-group">
                            <?= $label(__('Help'), 'etb-f-help', ['badge' => __('MARKDOWN')]) ?>
                            <?= $this->element('genericElementsBS5/Forms/input_field', [
                                'field' => 'Etb.help',
                                'type' => 'textarea',
                                'id' => 'etb-f-help',
                                'accent' => 'event',
                                'rows' => 3,
                                'placeholder' => __('A line under the question, to say what to give'),
                                'inputAttrs' => [':value' => "el.help || ''", '@input' => "set(el.id, 'help', \$event.target.value)"],
                            ]) ?>
                        </div>
                        <div>
                            <?= $label(__('Options')) ?>
                            <div class="row g-2">
                                <div class="col-12">
                                    <?= $this->element('genericElementsBS5/Forms/option_card', [
                                        'accent' => 'event',
                                        'label' => __('Mandatory'),
                                        'hint' => __('The reporter must answer'),
                                        'icon' => 'fas fa-asterisk',
                                        'inputAttrs' => [':checked' => '!!el.mandatory', '@change' => "set(el.id, 'mandatory', \$event.target.checked)"],
                                    ]) ?>
                                </div>
                                <template x-if="['attribute_field', 'object_field', 'file_field'].includes(el.type)">
                                    <div class="col-12">
                                        <?= $this->element('genericElementsBS5/Forms/option_card', [
                                            'accent' => 'event',
                                            'label' => __('Repeatable'),
                                            'hint' => __('The reporter can give several'),
                                            'icon' => 'fas fa-clone',
                                            'inputAttrs' => [':checked' => '!!el.repeatable', '@change' => "set(el.id, 'repeatable', \$event.target.checked)"],
                                        ]) ?>
                                    </div>
                                </template>
                                <template x-if="['tag_field', 'galaxy_field'].includes(el.type)">
                                    <div class="col-12">
                                        <?= $this->element('genericElementsBS5/Forms/option_card', [
                                            'accent' => 'event',
                                            'label' => __('Several values'),
                                            'hint' => __('The reporter can pick more than one'),
                                            'icon' => 'fas fa-list-check',
                                            'inputAttrs' => [':checked' => '!!el.multiple', '@change' => "set(el.id, 'multiple', \$event.target.checked)"],
                                        ]) ?>
                                    </div>
                                </template>
                            </div>
                        </div>
                    </div>

                    <div class="etb-creates">
                        <div class="etb-card-title"><?= __('What it creates in the event') ?></div>

                        <template x-if="el.type === 'attribute_field'">
                            <div class="etb-creates-body">
                                <div class="etb-two">
                                    <div class="ov-form-group">
                                        <?= $label(__('Category'), 'etb-f-category', ['accent' => 'attribute']) ?>
                                        <?= $this->element('genericElementsBS5/Forms/input_field', [
                                            'field' => 'Etb.category',
                                            'type' => 'select',
                                            'id' => 'etb-f-category',
                                            'accent' => 'attribute',
                                            'options' => array_combine(array_keys($attrCategories ?? []), array_keys($attrCategories ?? [])),
                                            'empty' => __('— choose —'),
                                            'inputAttrs' => [
                                                'x-effect' => "\$el.value = get(el.id, 'misp.category') || ''",
                                                '@change' => "set(el.id, 'misp.category', \$event.target.value)",
                                            ],
                                        ]) ?>
                                    </div>
                                    <div class="ov-form-group">
                                        <?= $label(__('Type'), 'etb-f-type', ['accent' => 'attribute']) ?>
                                        <div class="ov-form-field is-select" style="--ov-form-accent:<?= h($attributeColour) ?>;">
                                            <select class="ov-form-select" id="etb-f-type" @change="set(el.id, 'misp.type', $event.target.value)">
                                                <option value="" x-text="get(el.id, 'misp.category') ? txt.chooseOne : txt.categoryFirst"></option>
                                                <template x-for="type in typesFor(el.id)" :key="type">
                                                    <option :value="type" x-text="type" :selected="get(el.id, 'misp.type') === type"></option>
                                                </template>
                                            </select>
                                            <i class="fas fa-chevron-down ov-form-chev" aria-hidden="true"></i>
                                        </div>
                                    </div>
                                </div>
                                <?= $this->element('genericElementsBS5/Forms/option_card', [
                                    'accent' => 'attribute',
                                    'label' => __('For IDS'),
                                    'hint' => __('The attribute is created with the IDS flag set'),
                                    'icon' => 'fas fa-shield-halved',
                                    'tone' => 'var(--misp-tone-yellow-solid, #ffc107)',
                                    'inputAttrs' => [':checked' => "!!get(el.id, 'misp.to_ids_default')", '@change' => "set(el.id, 'misp.to_ids_default', \$event.target.checked)"],
                                ]) ?>
                                <div class="ov-form-group">
                                    <?= $label(__('Pre-filled value'), 'etb-f-default', ['accent' => 'attribute']) ?>
                                    <?= $this->element('genericElementsBS5/Forms/input_field', [
                                        'field' => 'Etb.default_value',
                                        'id' => 'etb-f-default',
                                        'accent' => 'attribute',
                                        'placeholder' => __('None'),
                                        'inputAttrs' => [':value' => "get(el.id, 'misp.default_value') || ''", '@input' => "set(el.id, 'misp.default_value', \$event.target.value)", 'autocomplete' => 'off'],
                                    ]) ?>
                                </div>
                                <div class="ov-form-group">
                                    <?= $label(__('Comment on the attribute'), 'etb-f-comment', ['accent' => 'attribute']) ?>
                                    <?= $this->element('genericElementsBS5/Forms/input_field', [
                                        'field' => 'Etb.comment_template',
                                        'id' => 'etb-f-comment',
                                        'accent' => 'attribute',
                                        'icon' => 'fas fa-comment',
                                        'placeholder' => __('None'),
                                        'inputAttrs' => [':value' => "get(el.id, 'misp.comment_template') || ''", '@input' => "set(el.id, 'misp.comment_template', \$event.target.value)", 'autocomplete' => 'off'],
                                    ]) ?>
                                </div>
                            </div>
                        </template>

                        <template x-if="el.type === 'object_field'">
                            <div class="etb-creates-body">
                                <div class="ov-form-group">
                                    <?= $label(__('Object template'), null, ['accent' => 'object']) ?>
                                    <div class="ov-form-field is-select" style="--ov-form-accent:<?= h($objectColour) ?>;">
                                        <select class="ov-form-select" x-init="initObjectTemplateSelect($el, el.id)" aria-label="<?= h(__('Object template')) ?>"></select>
                                        <i class="fas fa-chevron-down ov-form-chev" aria-hidden="true"></i>
                                    </div>
                                </div>
                                <div x-show="get(el.id, 'object_template.uuid')">
                                    <div class="d-flex align-items-baseline justify-content-between gap-2">
                                        <?= $label(__('Attributes in the form'), null, ['accent' => 'object']) ?>
                                        <span class="etb-muted" x-text="(el.relations || []).length + ' / ' + relationTotal(el.id)"></span>
                                    </div>
                                    <div class="d-flex gap-2 align-items-center mb-2">
                                        <?= $this->element('genericElementsBS5/Forms/input_field', [
                                            'field' => 'Etb.relation_filter',
                                            'id' => 'etb-f-relations',
                                            'accent' => 'object',
                                            'icon' => 'fas fa-magnifying-glass',
                                            'placeholder' => __('Filter attributes…'),
                                            'class' => 'flex-grow-1',
                                            'inputAttrs' => ['type' => 'search', 'x-model' => 'relationFilter', 'aria-label' => __('Filter attributes'), 'autocomplete' => 'off'],
                                        ]) ?>
                                        <button type="button" class="btn btn-sm btn-outline-secondary" @click="setAllRelations(el.id, true)"><?= __('All') ?></button>
                                        <button type="button" class="btn btn-sm btn-outline-secondary" @click="setAllRelations(el.id, false)"><?= __('None') ?></button>
                                    </div>
                                    <div class="etb-rels">
                                        <template x-for="rel in relationsOf(el.id)" :key="rel.object_relation">
                                            <button type="button" class="etb-rel" :class="{'is-on': isOffered(el.id, rel.object_relation)}"
                                                    :title="rel.description" @click="toggleRelation(el.id, rel.object_relation)">
                                                <i class="fas" :class="isOffered(el.id, rel.object_relation) ? 'fa-check' : 'fa-plus'" aria-hidden="true"></i>
                                                <span x-text="rel.object_relation"></span>
                                                <small x-text="rel.type"></small>
                                            </button>
                                        </template>
                                    </div>
                                    <?= $this->element('genericElementsBS5/Forms/field_hint', ['text' => __('None picked: the form offers every attribute.')]) ?>
                                </div>
                                <div class="etb-links">
                                    <?= $label(__('Links to other objects'), null, ['accent' => 'object', 'class' => 'mb-1']) ?>
                                    <template x-for="ref in linksFrom(el.id)" :key="ref.id">
                                        <div class="etb-link">
                                            <i class="fas fa-arrow-right" aria-hidden="true"></i>
                                            <div class="ov-form-field etb-link-rel" style="--ov-form-accent:<?= h($objectColour) ?>;">
                                                <input type="text" class="ov-form-bare" :value="ref.relationship_type" autocomplete="off"
                                                       @input="set(ref.id, 'relationship_type', $event.target.value)" aria-label="<?= h(__('Relationship')) ?>">
                                            </div>
                                            <div class="ov-form-field is-select etb-link-to" style="--ov-form-accent:<?= h($objectColour) ?>;">
                                                <select class="ov-form-select" @change="set(ref.id, 'to', $event.target.value)" aria-label="<?= h(__('Linked object field')) ?>">
                                                    <option value=""><?= __('— object field —') ?></option>
                                                    <template x-for="other in objectFields.filter(o => o.id !== el.id)" :key="other.id">
                                                        <option :value="other.id" x-text="other.label || other.id" :selected="ref.to === other.id"></option>
                                                    </template>
                                                </select>
                                                <i class="fas fa-chevron-down ov-form-chev" aria-hidden="true"></i>
                                            </div>
                                            <button type="button" class="btn btn-sm btn-outline-danger" @click="remove(ref.id)" aria-label="<?= h(__('Remove the link')) ?>"><i class="fas fa-xmark"></i></button>
                                        </div>
                                    </template>
                                    <template x-for="ref in linksTo(el.id)" :key="ref.id">
                                        <div class="etb-muted"><i class="fas fa-arrow-left me-1"></i><span x-text="labelOf(ref.from) + ' (' + ref.relationship_type + ')'"></span></div>
                                    </template>
                                    <button type="button" class="btn btn-sm btn-outline-secondary align-self-start" @click="addLink(el.id)" :disabled="objectFields.length < 2">
                                        <i class="fas fa-plus me-1"></i><?= __('Add a link') ?>
                                    </button>
                                </div>
                            </div>
                        </template>

                        <template x-if="el.type === 'tag_field'">
                            <div class="etb-creates-body">
                                <div class="ov-form-group">
                                    <?= $label(__('Taxonomies offered'), null, ['accent' => 'tag']) ?>
                                    <div class="ov-form-field is-select" style="--ov-form-accent:<?= h($tagColour) ?>;">
                                        <select multiple class="ov-form-select" x-init="initMultipicker($el, el.id, 'taxonomies', 'restrict_taxonomies')" aria-label="<?= h(__('Taxonomies offered')) ?>"></select>
                                        <i class="fas fa-chevron-down ov-form-chev" aria-hidden="true"></i>
                                    </div>
                                    <?= $this->element('genericElementsBS5/Forms/field_hint', ['text' => __('None picked: any tag.')]) ?>
                                </div>
                            </div>
                        </template>

                        <template x-if="el.type === 'galaxy_field'">
                            <div class="etb-creates-body">
                                <div class="ov-form-group">
                                    <?= $label(__('Galaxies offered'), null, ['accent' => 'galaxy']) ?>
                                    <div class="ov-form-field is-select" style="--ov-form-accent:<?= h($galaxyColour) ?>;">
                                        <select multiple class="ov-form-select" x-init="initMultipicker($el, el.id, 'galaxyTypes', 'restrict_galaxy_types')" aria-label="<?= h(__('Galaxies offered')) ?>"></select>
                                        <i class="fas fa-chevron-down ov-form-chev" aria-hidden="true"></i>
                                    </div>
                                    <?= $this->element('genericElementsBS5/Forms/field_hint', ['text' => __('None picked: any galaxy cluster.')]) ?>
                                </div>
                            </div>
                        </template>

                        <template x-if="el.type === 'file_field'">
                            <div class="etb-creates-body">
                                <div class="ov-form-group">
                                    <?= $label(__('Store the files as'), 'etb-f-as', ['accent' => 'attribute']) ?>
                                    <?= $this->element('genericElementsBS5/Forms/input_field', [
                                        'field' => 'Etb.as',
                                        'type' => 'select',
                                        'id' => 'etb-f-as',
                                        'accent' => 'attribute',
                                        'icon' => 'fas fa-file-arrow-up',
                                        'options' => [
                                            'attachment' => __('attachment — a general-purpose file'),
                                            'malware-sample' => __('malware-sample — encrypted, quarantined'),
                                        ],
                                        'inputAttrs' => [
                                            'x-effect' => "\$el.value = el.as === 'malware-sample' ? 'malware-sample' : 'attachment'",
                                            '@change' => "set(el.id, 'as', \$event.target.value)",
                                        ],
                                    ]) ?>
                                </div>
                            </div>
                        </template>

                        <template x-if="el.type === 'event_report'">
                            <div class="etb-creates-body">
                                <div class="ov-form-group">
                                    <?= $label(__('Outline the reporter starts from'), 'etb-f-outline', ['accent' => 'report', 'badge' => __('MARKDOWN')]) ?>
                                    <?= $this->element('genericElementsBS5/Forms/input_field', [
                                        'field' => 'Etb.default_content',
                                        'type' => 'textarea',
                                        'id' => 'etb-f-outline',
                                        'accent' => 'report',
                                        'mono' => true,
                                        'rows' => 6,
                                        'inputAttrs' => [':value' => "el.default_content || ''", '@input' => "set(el.id, 'default_content', \$event.target.value)"],
                                    ]) ?>
                                </div>
                            </div>
                        </template>
                    </div>
                </div>
            </template>

            <div class="etb-editor-foot" x-show="confirmId !== el.id">
                <span class="etb-muted"><?= __('Stable id') ?> <code x-text="el.id"></code><span x-show="usedBy(el.id)" x-text="' · ' + txt.usedBy + ' ' + usedBy(el.id)"></span></span>
                <span class="flex-grow-1"></span>
                <button type="button" class="btn btn-sm btn-outline-danger" :data-ask-remove="el.id" @click="askRemove(el.id)">
                    <i class="fas fa-trash-can me-1" aria-hidden="true"></i><?= __('Remove') ?>
                </button>
                <button type="button" class="btn btn-sm etb-done" @click="open(el.id)"><?= __('Done') ?></button>
            </div>
            <?= $this->element('eventTemplates/builder/confirm_remove', ['target' => 'el.id']) ?>
        </div>
    </template>
</div>
