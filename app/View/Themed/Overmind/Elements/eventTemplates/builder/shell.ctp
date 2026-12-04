<?php
    /*
     * The event template editor, in the add/edit modal: four steps over one
     * Alpine component (js/event-templates/builder-overmind.js), which loads
     * Alpine itself once the component is registered.
     */
    echo $this->element('genericElements/assetLoader', [
        'js' => [
            'vendor/sortablejs/Sortable.min',
            'event-templates/builder-overmind',
        ],
        'css' => ['event-templates-builder'],
    ]);

    $existing = isset($data['EventTemplate']) ? $data['EventTemplate'] : null;
    $builderMode = $existing ? 'edit' : 'add';
    $submitUrl = $existing
        ? $baseurl . '/event_templates/edit/' . (int)$existing['id']
        : $baseurl . '/event_templates/add';
    $envelope = [
        'name'         => $existing['name'] ?? '',
        'description'  => $existing['description'] ?? '',
        'distribution' => (int)($existing['distribution'] ?? 0),
        'misp_default' => !empty($existing['misp_default']) ? 1 : 0,
        'exposed'      => !empty($existing['exposed']) ? 1 : 0,
    ];
    $initialDefinition = ($existing && is_array($existing['definition'] ?? null))
        ? $existing['definition']
        : [
            'schema_version' => 1,
            'uuid'           => '',
            'name'           => '',
            'event_defaults' => ['distribution' => 0],
            'structure'      => [],
        ];
    $pageTitle = $builderMode === 'edit' ? __('Edit Event Template') : __('Add Event Template');
    $pageDescription = __('Build the guided form step by step. Reporters only see the fields you define.');

    $isModal = !empty($ajax);
    if (!$isModal) {
        $this->set('headerTitle', $pageTitle);
        $this->set('headerDescription', $pageDescription);
        $this->set('headerCountText', '');
    }

    $distributionLevels = (isset($distributionLevels) && is_array($distributionLevels))
        ? $distributionLevels
        : [
            0 => $this->DistributionLevel->get(0)['label'],
            1 => $this->DistributionLevel->get(1)['label'],
        ];
    $eventDistributions = [];
    foreach ([0, 1, 2, 3] as $level) {
        $eventDistributions[$level] = $this->DistributionLevel->get($level)['label'];
    }

    // The tag and galaxy browsers of the filter bars and the event's tag and
    // galaxy pickers, mounted in the Event defaults step.
    App::uses('IndexPicker', 'Tools');
    $labelBrowsers = [
        'tag' => [
            'kind' => 'tag',
            'scopes' => $baseurl . '/tags/pickerScopes?attach=1',
            'source' => $baseurl . '/tags/pickerSearch?attach=1',
            'tree' => $baseurl . '/tags/pickerTree?attach=1',
            'label' => __('Tags'),
            'collections' => $tagCollections ?? [],
        ],
        'galaxy' => [
            'kind' => 'galaxy',
            'scopes' => $baseurl . '/galaxies/pickerScopes',
            'source' => $baseurl . '/galaxy_clusters/pickerSearch',
            'label' => __('Galaxy clusters'),
        ],
        'strings' => IndexPicker::browserStrings(),
        'details' => $defaultLabelDetails ?? ['tags' => [], 'clusters' => []],
    ];
    $eventDefaults = is_array($initialDefinition['event_defaults'] ?? null) ? $initialDefinition['event_defaults'] : [];
    // Analysis and threat level as the event form's sliders, "Instance default" first.
    $instanceStop = [
        'value' => 'default',
        'title' => __('Instance default'),
        'sub' => __('The level the instance sets'),
        'tone' => 'var(--misp-tone-gray-solid, #6c757d)',
    ];
    $eventScales = [
        'analysis' => ['label' => __('Analysis Level'), 'options' => [
            $instanceStop,
            ['value' => 0, 'title' => __('Initial'), 'sub' => __('Raw intelligence'), 'tone' => 'var(--misp-tone-blue-solid, #0d6efd)'],
            ['value' => 1, 'title' => __('Ongoing'), 'sub' => __('Under investigation'), 'tone' => 'var(--misp-tone-orange-solid, #fd7e14)'],
            ['value' => 2, 'title' => __('Completed'), 'sub' => __('Verified & closed'), 'tone' => 'var(--misp-tone-green-solid, #198754)'],
        ]],
        'threat_level_id' => ['label' => __('Threat Level'), 'options' => [
            $instanceStop,
            ['value' => 4, 'title' => __('Undefined'), 'sub' => __('No risk'), 'tone' => 'var(--misp-tone-gray-solid, #41464b)'],
            ['value' => 3, 'title' => __('Low'), 'sub' => __('Opportunistic'), 'tone' => 'var(--misp-tone-yellow-solid, #ffc107)'],
            ['value' => 2, 'title' => __('Medium'), 'sub' => __('Targeted campaign'), 'tone' => 'var(--misp-tone-orange-solid, #fd7e14)'],
            ['value' => 1, 'title' => __('High'), 'sub' => __('Active exploitation'), 'tone' => 'var(--misp-tone-red-solid, #dc3545)'],
        ]],
    ];

    $attrCategories = $attributeCategoryDefinitions ?? [];
    $objectTemplates = $objectTemplatesAvailable ?? [];
    $multipickerSources = [
        'taxonomies' => $taxonomiesAvailable ?? [],
        'galaxyTypes' => $galaxyTypesAvailable ?? [],
    ];

    // Kind of element => [name, tone, icon], the Structure tab's vocabulary.
    $kinds = [
        'attribute_field' => [__('Attribute field'), 'attribute', 'misp-icon misp-icon-attribute misp-simple'],
        'object_field' => [__('Object field'), 'object', 'misp-icon misp-icon-object misp-simple'],
        'tag_field' => [__('Tag field'), 'tag', 'misp-icon misp-icon-tag misp-simple'],
        'galaxy_field' => [__('Galaxy field'), 'galaxy', 'misp-icon misp-icon-galaxy misp-simple'],
        'file_field' => [__('File field'), 'attribute', 'fas fa-file-arrow-up'],
        'event_report' => [__('Event report'), 'report', 'misp-icon misp-icon-report misp-simple'],
        'text_block' => [__('Note'), 'note', 'fas fa-align-left'],
    ];
    $adders = [
        'attribute_field' => __('Attribute'),
        'object_field' => __('Object'),
        'tag_field' => __('Tag'),
        'galaxy_field' => __('Galaxy'),
        'file_field' => __('File'),
        'event_report' => __('Report'),
        'text_block' => __('Note'),
    ];
    $steps = [
        'identity' => [__('Identity'), __('Name, description, sharing')],
        'form' => [__('Form'), null],
        'event' => [__('Event defaults'), __('Title, analysis, labels')],
        'review' => [__('Review'), __('Checks and save')],
    ];
    $texts = [
        'noField' => __('No field'), 'oneField' => __('1 field'), 'fields' => __('%s fields'),
        'optional' => __('optional'), 'mandatory' => __('mandatory'), 'nMandatory' => __('%s mandatory'),
        'noType' => __('no type yet'), 'object' => __('Object'), 'noTemplate' => __('no template yet'),
        'tagsFrom' => __('Tags from'), 'oneTagFrom' => __('One tag from'), 'anyTaxonomy' => __('any taxonomy'),
        'clustersFrom' => __('Clusters from'), 'oneClusterFrom' => __('One cluster from'), 'anyGalaxy' => __('any galaxy'),
        'savedAs' => __('Saved as'), 'report' => __('Report'),
        'nInForm' => __('%s in the form'), 'allInForm' => __('every attribute in the form'),
        'nOfM' => __('%1$s of %2$s attributes in the form'),
        'theTitle' => __('the event title'), 'oneLink' => __('1 link'), 'nLinks' => __('%s links'),
        'askRemoveField' => __('Remove the field %s?'),
        'askRemoveNote' => __('Remove this note?'),
        'askRemoveSection' => __('Remove the section %s?'),
        'askRemoveSectionN' => __('Remove the section %1$s and its %2$s elements?'),
        'leavesTitle' => __('The event title still names it: edit the title in Event defaults.'),
        'linkGoes' => __('Its link to another object goes with it.'),
        'linksGo' => __('Its %s links to other objects go with it.'),
        'chooseTemplate' => __('Choose an object template…'),
        'checkName' => __('The template has a name'), 'checkNoName' => __('The template needs a name'),
        'checkFields' => __('The form asks for something'), 'checkNoFields' => __('The form has no field yet'),
        'checkTitle' => __('Every field in the event title exists'),
        'checkTitleMissing' => __('The event title names a field that does not exist'),
        'checkAttr' => __('Every attribute field has a category and a type'),
        'checkAttrMissing' => __('%s attribute field(s) without a category and a type'),
        'checkObj' => __('Every object field has an object template'),
        'checkObjMissing' => __('%s object field(s) without an object template'),
        'checkLinks' => __('Every link joins two object fields'),
        'checkLinksBad' => __('%s link(s) between objects are incomplete'),
        'untitled' => __('(untitled section)'), 'emptyNote' => __('Empty note'),
        'chooseOne' => __('— choose —'), 'categoryFirst' => __('Category first'), 'usedBy' => __('used by'),
        'done' => __('Done'), 'edit' => __('Edit'), 'noName' => __('(no name yet)'),
        'instanceDefault' => __('Instance default'), 'sharingGroup' => __('Sharing group'),
        'sectionsShort' => __('%1$s sections · %2$s fields'),
        'stepOf' => __('Step %s of 4 · your changes are kept between steps'),
        'problems' => __('%s problem(s) to fix'),
        'locked' => __('Locked: the reporter cannot remove it. Click to unlock.'),
        'unlocked' => __('The reporter can remove it. Click to lock.'),
        'remove' => __('Remove'),
        'showWhere' => __('Show where it lives'),
        'browserFailed' => __('The browser could not be loaded.'),
        'steps' => array_values(array_map(function ($step) {
            return $step[0];
        }, $steps)),
    ];
    $jsonScriptFlags = JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT;
?>
<script>
    window.ET_BUILDER_CONFIG = {
        mode:       <?= json_encode($builderMode, $jsonScriptFlags) ?>,
        submitUrl:  <?= json_encode($submitUrl, $jsonScriptFlags) ?>,
        baseurl:    <?= json_encode($baseurl, $jsonScriptFlags) ?>,
        envelope:   <?= json_encode($envelope, $jsonScriptFlags) ?>,
        definition: <?= json_encode($initialDefinition, $jsonScriptFlags) ?>,
        attrCategories: <?= json_encode($attrCategories, $jsonScriptFlags) ?>,
        objectTemplates: <?= json_encode($objectTemplates, $jsonScriptFlags) ?>,
        multipickerSources: <?= json_encode($multipickerSources, $jsonScriptFlags) ?>,
        kindNames: <?= json_encode(array_map(function ($k) { return $k[0]; }, $kinds), $jsonScriptFlags) ?>,
        kindTones: <?= json_encode(array_map(function ($k) { return $k[1]; }, $kinds), $jsonScriptFlags) ?>,
        kindIcons: <?= json_encode(array_map(function ($k) { return $k[2]; }, $kinds), $jsonScriptFlags) ?>,
        titleVariables: <?= json_encode(['date' => __('Event date'), 'now' => __('Now'), 'user' => __('Reporter')], $jsonScriptFlags) ?>,
        labels: <?= json_encode($labelBrowsers, $jsonScriptFlags | JSON_UNESCAPED_UNICODE) ?>,
        browserAssets: <?= $this->element('genericElementsBS5/Modals/index_filter_browser_assets') ?>,
        texts: <?= json_encode($texts, $jsonScriptFlags) ?>
    };
</script>

<div class="etb<?= $isModal ? ' is-modal' : '' ?>" x-data="etBuilder" x-cloak>

<?php if ($isModal): ?>
<?= $this->element('genericElementsBS5/Forms/modal_header', [
    'accent' => 'event',
    'eyebrow' => __('Event Templates'),
    'title' => $pageTitle,
    'titleIcon' => 'fas fa-' . ($builderMode === 'edit' ? 'pen-to-square' : 'circle-plus'),
    'titleBadge' => '<span class="etb-title-name" x-show="envelope.name" x-text="\'· \' + envelope.name"></span>',
    'description' => $pageDescription,
    'icon' => 'fas fa-wand-magic-sparkles',
]) ?>
<?php endif; ?>

    <nav class="etb-steps" aria-label="<?= h(__('Steps')) ?>">
        <?php foreach ($steps as $key => list($label, $sub)): ?>
            <button type="button" class="etb-step" :class="'is-' + stepState('<?= $key ?>')"
                    @click="go('<?= $key ?>')" :aria-current="step === '<?= $key ?>' ? 'step' : null">
                <span class="etb-step-dot" x-text="stepMark('<?= $key ?>')"></span>
                <span class="min-w-0">
                    <span class="etb-step-name"><?= h($label) ?></span>
                    <?php if ($sub === null): ?>
                        <span class="etb-step-sub" x-text="txt.sectionsShort.replace('%1$s', sections.length).replace('%2$s', fieldCount)"></span>
                    <?php else: ?>
                        <span class="etb-step-sub"><?= h($sub) ?></span>
                    <?php endif; ?>
                </span>
            </button>
        <?php endforeach; ?>
    </nav>

    <div class="etb-body" :class="{'is-sheet': step === 'identity' || step === 'event'}">

        <div class="etb-banner" x-show="envelope.misp_default">
            <i class="fas fa-cube" aria-hidden="true"></i>
            <span class="flex-grow-1"><?= __('From the library: the next <b>Update from library</b> replaces your edits.') ?></span>
            <button type="button" class="btn btn-sm etb-banner-btn" @click="envelope.misp_default = 0"><?= __('Make it my own copy') ?></button>
        </div>
        <div class="etb-banner is-done" x-show="!envelope.misp_default && <?= empty($envelope['misp_default']) ? 'false' : 'true' ?>">
            <i class="fas fa-code-fork" aria-hidden="true"></i>
            <span class="flex-grow-1"><?= __('Your own copy once saved: library updates will leave it alone.') ?></span>
            <button type="button" class="btn btn-sm etb-banner-btn" @click="envelope.misp_default = 1"><?= __('Undo') ?></button>
        </div>

        <!-- ═══ 1 · IDENTITY ═══ -->
        <section class="etb-pane etb-sheet" x-show="step === 'identity'">
            <div class="ov-form-group">
                <?= $this->element('genericElementsBS5/Forms/section_label', [
                    'accent' => 'event',
                    'label' => __('Template name'),
                    'required' => true,
                    'for' => 'etb-name',
                ]) ?>
                <?= $this->Form->text('Etb.name', [
                    'id' => 'etb-name',
                    'class' => 'ov-form-line fs-5',
                    'placeholder' => __('e.g. Spearphishing email triage'),
                    'autocomplete' => 'off',
                    'x-model' => 'envelope.name',
                ]) ?>
            </div>
            <div class="ov-form-group">
                <?= $this->element('genericElementsBS5/Forms/section_label', [
                    'accent' => 'event',
                    'label' => __('Description'),
                    'badge' => __('MARKDOWN'),
                    'for' => 'etb-description',
                ]) ?>
                <?= $this->element('genericElementsBS5/Forms/input_field', [
                    'field' => 'Etb.description',
                    'type' => 'textarea',
                    'id' => 'etb-description',
                    'accent' => 'event',
                    'rows' => 4,
                    'placeholder' => __('What this template is for, and when to use it…'),
                    'inputAttrs' => ['x-model' => 'envelope.description'],
                ]) ?>
            </div>
            <?= $this->element('genericElementsBS5/Forms/distribution_field', [
                'field' => 'Etb.distribution',
                'accent' => 'event',
                'label' => __('Who can use the template'),
                'levels' => $distributionLevels,
                'value' => $envelope['distribution'],
                'id' => 'et-envelope-distribution',
                'selectAttrs' => ['@change' => 'envelope.distribution = parseInt($event.target.value, 10)'],
            ]) ?>
            <div>
                <?= $this->element('genericElementsBS5/Forms/section_label', [
                    'accent' => 'event',
                    'label' => __('Options'),
                ]) ?>
                <div class="row g-2">
                    <div class="col-md-6">
                        <?= $this->element('genericElementsBS5/Forms/option_card', [
                            'accent' => 'event',
                            'label' => __('Library-managed'),
                            'hint' => __('An update from the misp-event-templates library overwrites it. Off: your own copy, left alone.'),
                            'icon' => 'fas fa-cube',
                            'id' => 'etb-misp-default',
                            'inputAttrs' => [
                                ':checked' => '!!envelope.misp_default',
                                '@change' => 'envelope.misp_default = $event.target.checked ? 1 : 0',
                            ],
                        ]) ?>
                    </div>
                    <div class="col-md-6">
                        <?= $this->element('genericElementsBS5/Forms/option_card', [
                            'accent' => 'event',
                            'label' => __('Expose to Draugnet'),
                            'hint' => __('Offered to anonymous community reporters when the CSIRT runs Draugnet with the MISP template source.'),
                            'icon' => 'fas fa-satellite-dish',
                            'id' => 'etb-exposed',
                            'inputAttrs' => [
                                ':checked' => '!!envelope.exposed',
                                '@change' => 'envelope.exposed = $event.target.checked ? 1 : 0',
                            ],
                        ]) ?>
                    </div>
                </div>
            </div>
        </section>

        <!-- ═══ 2 · FORM ═══ -->
        <section class="etb-pane etb-form" x-show="step === 'form'">
            <div class="etb-main">

                <template x-for="note in leadingNotes" :key="note.id">
                  <div>
                    <div class="etb-above" :data-id="note.id" :class="{'has-error': errorsFor(note.id).length}">
                        <div class="min-w-0 flex-grow-1">
                            <div class="etb-above-title"><?= __('Note above the form') ?></div>
                            <div class="etb-above-text" x-show="openId !== note.id" x-text="note.content || txt.emptyNote"></div>
                            <div class="ov-form-field is-area mt-1" x-show="openId === note.id" style="--ov-form-accent:<?= h($this->ModalAccent->get('event')['colour']) ?>;">
                                <div class="ov-form-row">
                                    <textarea class="ov-form-bare" rows="4" :value="note.content" @input="set(note.id, 'content', $event.target.value)"
                                              aria-label="<?= h(__('Note (Markdown)')) ?>"></textarea>
                                </div>
                            </div>
                        </div>
                        <div class="d-flex flex-column gap-1">
                            <button type="button" class="btn btn-sm etb-ghost-btn" @click="open(note.id)" x-text="openId === note.id ? txt.done : txt.edit"></button>
                            <button type="button" class="btn btn-sm btn-outline-danger" x-show="openId === note.id && confirmId !== note.id"
                                    :data-ask-remove="note.id" @click="askRemove(note.id)"><?= __('Remove') ?></button>
                        </div>
                    </div>
                    <?= $this->element('eventTemplates/builder/confirm_remove', ['target' => 'note.id']) ?>
                  </div>
                </template>

                <template x-if="leadingFields.length">
                    <section class="etb-section is-open is-loose">
                        <header class="etb-section-head">
                            <span class="etb-no is-loose">·</span>
                            <div class="min-w-0 flex-grow-1">
                                <div class="etb-section-static"><?= __('Before the first section') ?></div>
                                <div class="etb-section-hint"><?= __('Shown before the first step. Drag them into a section to group them.') ?></div>
                            </div>
                            <span class="etb-count" x-text="countText(leadingFields)"></span>
                        </header>
                        <div class="etb-items" data-group="" x-init="bindItems($el)">
                            <template x-for="el in leadingFields" :key="el.id">
                                <?= $this->element('eventTemplates/builder/item', ['kinds' => $kinds, 'attrCategories' => $attrCategories]) ?>
                            </template>
                        </div>
                    </section>
                </template>

                <div class="etb-sections" x-init="bindSections($el)">
                    <template x-for="(g, gi) in sections" :key="g.key">
                        <section class="etb-section" :class="{'is-open': isExpanded(g.key)}" :data-etb-section="g.key">

                            <template x-if="isExpanded(g.key)">
                                <div>
                                    <header class="etb-section-head">
                                        <span class="etb-section-handle" title="<?= h(__('Drag to move the section')) ?>"><i class="fas fa-grip-vertical"></i></span>
                                        <span class="etb-no" x-text="gi + 1"></span>
                                        <div class="min-w-0 flex-grow-1">
                                            <input class="etb-section-title" :value="g.section.label" @input="set(g.key, 'label', $event.target.value)"
                                                   aria-label="<?= h(__('Section title')) ?>">
                                            <input class="etb-section-desc" :value="g.section.help || ''" @input="set(g.key, 'help', $event.target.value)"
                                                   placeholder="<?= h(__('Add a description for this step…')) ?>" aria-label="<?= h(__('Section description')) ?>">
                                        </div>
                                        <span class="etb-count" x-text="countText(g.items)"></span>
                                        <div class="dropdown">
                                            <button type="button" class="btn btn-sm etb-more" data-bs-toggle="dropdown" aria-expanded="false" :data-ask-remove="g.key" aria-label="<?= h(__('Section actions')) ?>">
                                                <i class="fas fa-ellipsis"></i>
                                            </button>
                                            <ul class="dropdown-menu dropdown-menu-end">
                                                <li><button type="button" class="dropdown-item" @click="toggleSection(g.key)"><i class="fas fa-compress me-2"></i><?= __('Collapse') ?></button></li>
                                                <li><button type="button" class="dropdown-item" @click="moveSection(g.key, -1)" :disabled="gi === 0"><i class="fas fa-arrow-up me-2"></i><?= __('Move up') ?></button></li>
                                                <li><button type="button" class="dropdown-item" @click="moveSection(g.key, 1)" :disabled="gi === sections.length - 1"><i class="fas fa-arrow-down me-2"></i><?= __('Move down') ?></button></li>
                                                <li><hr class="dropdown-divider"></li>
                                                <li><button type="button" class="dropdown-item text-danger" @click="askRemove(g.key)"><i class="fas fa-trash-can me-2"></i><?= __('Remove the section') ?></button></li>
                                            </ul>
                                        </div>
                                    </header>
                                    <?= $this->element('eventTemplates/builder/confirm_remove', ['target' => 'g.key', 'remove' => 'removeSection']) ?>
                                    <div class="etb-items" :data-group="g.key" x-init="bindItems($el)">
                                        <template x-for="el in g.items" :key="el.id">
                                            <?= $this->element('eventTemplates/builder/item', ['kinds' => $kinds, 'attrCategories' => $attrCategories]) ?>
                                        </template>
                                    </div>
                                    <div class="etb-adders">
                                        <span class="etb-adders-label"><?= __('Add') ?></span>
                                        <?php foreach ($adders as $type => $label): ?>
                                            <button type="button" class="etb-adder etb-k-<?= h($kinds[$type][1]) ?>" @click="add('<?= $type ?>', g.key)">
                                                <i class="<?= h($kinds[$type][2]) ?>" aria-hidden="true"></i><?= h($label) ?>
                                            </button>
                                        <?php endforeach; ?>
                                    </div>
                                </div>
                            </template>

                            <template x-if="!isExpanded(g.key)">
                                <div class="etb-collapsed">
                                    <span class="etb-section-handle" title="<?= h(__('Drag to move the section')) ?>"><i class="fas fa-grip-vertical"></i></span>
                                    <span class="etb-no" x-text="gi + 1"></span>
                                    <div class="min-w-0 flex-grow-1">
                                        <div class="d-flex align-items-baseline gap-2"><b x-text="g.section.label || txt.untitled"></b><span class="etb-count" x-text="countText(g.items)"></span></div>
                                        <div class="etb-collapsed-sum" x-text="fieldsSummary(g.items)"></div>
                                    </div>
                                    <button type="button" class="btn btn-sm etb-ghost-btn" @click="toggleSection(g.key)"><?= __('Open') ?></button>
                                </div>
                            </template>
                        </section>
                    </template>
                </div>

                <div class="etb-empty-form" x-show="!sections.length && !leadingFields.length">
                    <i class="fas fa-layer-group" aria-hidden="true"></i>
                    <div><?= __('The form has no step yet. Start with a section, then add the questions it asks.') ?></div>
                    <button type="button" class="btn btn-sm btn-primary" @click="add('section', '')"><i class="fas fa-plus me-1"></i><?= __('Add a section') ?></button>
                </div>
            </div>

            <aside class="etb-aside">
                <div class="etb-card">
                    <div class="etb-card-title"><?= __('This form') ?></div>
                    <template x-for="(g, gi) in sections" :key="g.key">
                        <button type="button" class="etb-outline" :class="{'is-on': isExpanded(g.key)}" @click="showSection(g.key)">
                            <span class="etb-no is-sm" x-text="gi + 1"></span>
                            <span class="etb-outline-name" x-text="g.section.label || txt.untitled"></span>
                            <span class="etb-outline-count" x-text="g.items.filter(el => isField(el)).length"></span>
                        </button>
                    </template>
                    <button type="button" class="etb-add-section" @click="add('section', '')"><i class="fas fa-plus me-1"></i><?= __('Section') ?></button>
                </div>
                <div class="etb-card">
                    <div class="etb-card-title"><?= __('Checks') ?></div>
                    <template x-for="check in checks" :key="check.text">
                        <div class="etb-check" :class="{'is-bad': !check.ok}">
                            <i :class="check.ok ? 'fas fa-check' : 'fas fa-triangle-exclamation'" aria-hidden="true"></i>
                            <span x-text="check.text"></span>
                        </div>
                    </template>
                </div>
            </aside>
        </section>

        <!-- ═══ 3 · EVENT DEFAULTS ═══ -->
        <section class="etb-pane etb-sheet" x-show="step === 'event'">
            <div class="ov-form-group">
                <?= $this->element('genericElementsBS5/Forms/section_label', [
                    'accent' => 'event',
                    'label' => __('Event title'),
                    'for' => 'etb-title-pattern',
                ]) ?>
                <?= $this->element('genericElementsBS5/Forms/input_field', [
                    'field' => 'Etb.info_template',
                    'id' => 'etb-title-pattern',
                    'accent' => 'event',
                    'icon' => 'fas fa-heading',
                    'mono' => true,
                    'placeholder' => __('e.g. Phishing — {{date}} — {{field:sender}}'),
                    'inputAttrs' => [
                        ':value' => "defaults.info_template || ''",
                        '@input' => "setDefault('info_template', \$event.target.value)",
                        'autocomplete' => 'off',
                    ],
                ]) ?>
                <div class="etb-insert">
                    <span class="etb-muted"><?= __('Insert') ?></span>
                    <button type="button" class="etb-insert-btn" @click="insertToken('date')"><?= __('Event date') ?></button>
                    <button type="button" class="etb-insert-btn" @click="insertToken('user')"><?= __('Reporter') ?></button>
                    <template x-for="f in titleFields" :key="f.id">
                        <button type="button" class="etb-insert-btn is-field" @click="insertToken('field:' + f.id)" x-text="f.label || f.id"></button>
                    </template>
                </div>
                <div class="etb-title-preview">
                    <span class="etb-title-preview-label"><?= __('Reads as') ?></span>
                    <template x-for="(part, pi) in titleParts" :key="pi">
                        <span>
                            <span x-show="part.text !== undefined" x-text="part.text"></span>
                            <span x-show="part.token !== undefined" class="etb-token" :class="{'is-unknown': !part.known}"
                                  :title="part.token" x-text="part.name"></span>
                        </span>
                    </template>
                    <span class="etb-muted" x-show="!titleParts.length"><?= __('Instance default: the reporter types the event info') ?></span>
                </div>
            </div>

            <?php
            $eventDistributionLevels = $eventDistributions;
            if ((int)($eventDefaults['distribution'] ?? -1) === 4) {
                $eventDistributionLevels[4] = __('Sharing group #%s', (int)($eventDefaults['sharing_group_id'] ?? 0));
            }
            ?>
            <?= $this->element('genericElementsBS5/Forms/distribution_field', [
                'field' => 'Etb.event_distribution',
                'accent' => 'event',
                'label' => __('Distribution of the event'),
                'levels' => $eventDistributionLevels,
                'keep' => 'default',
                'keepTitle' => __('Instance default'),
                'keepSub' => __('The level the instance sets'),
                'keepIcon' => 'fas fa-server',
                'value' => isset($eventDefaults['distribution']) ? (int)$eventDefaults['distribution'] : 'default',
                'id' => 'etb-event-dist',
                'showSg' => false,
                'selectAttrs' => [
                    '@change' => "setDefault('distribution', \$event.target.value === 'default' ? null : parseInt(\$event.target.value, 10))",
                ],
            ]) ?>

            <div class="row g-4 mx-0">
                <?php foreach ($eventScales as $scaleKey => $scale): ?>
                    <div class="col-md-6 <?= $scaleKey === 'analysis' ? 'ps-0' : 'pe-0' ?>">
                        <?= $this->element('genericElementsBS5/Forms/section_label', [
                            'accent' => 'event',
                            'label' => $scale['label'],
                        ]) ?>
                        <?= $this->element('genericElementsBS5/Forms/choice_slider', [
                            'field' => 'Etb.' . $scaleKey,
                            'id' => 'etb-' . str_replace('_', '-', $scaleKey),
                            'accent' => 'event',
                            'ariaLabel' => $scale['label'],
                            'options' => $scale['options'],
                            'value' => isset($eventDefaults[$scaleKey]) ? (int)$eventDefaults[$scaleKey] : 'default',
                            'selectAttrs' => [
                                '@change' => sprintf(
                                    "setDefault('%s', \$event.target.value === 'default' ? null : parseInt(\$event.target.value, 10))",
                                    $scaleKey
                                ),
                            ],
                        ]) ?>
                    </div>
                <?php endforeach; ?>
            </div>

            <div class="etb-labels">
                <?= $this->element('genericElementsBS5/Forms/section_label', [
                    'accent' => 'event',
                    'label' => __('Labels put on the event'),
                ]) ?>
                <ul class="nav ov-view-tabs is-inline etb-label-tabs" role="tablist"
                    :style="'--ov-view-tab-accent: var(--bs-' + labelKind + '); --ov-view-tab-accent-bg: color-mix(in srgb, var(--bs-' + labelKind + ') 12%, transparent);'">
                    <li class="nav-item" role="presentation">
                        <button type="button" role="tab" class="nav-view nav-link" :class="{'active': labelKind === 'tag'}"
                                :aria-selected="labelKind === 'tag'" @click="showLabels('tag')">
                            <i class="misp-icon misp-icon-tag misp-simple" aria-hidden="true"></i><span><?= __('Tags') ?></span>
                            <span class="ov-tab-count" x-text="defaultTags.length"></span>
                        </button>
                    </li>
                    <li class="nav-item" role="presentation">
                        <button type="button" role="tab" class="nav-view nav-link" :class="{'active': labelKind === 'galaxy'}"
                                :aria-selected="labelKind === 'galaxy'" @click="showLabels('galaxy')">
                            <i class="misp-icon misp-icon-galaxy misp-simple" aria-hidden="true"></i><span><?= __('Galaxy clusters') ?></span>
                            <span class="ov-tab-count" x-text="defaultClusters.length"></span>
                        </button>
                    </li>
                </ul>
                <div class="ifb-accented etb-label-browser" x-ref="labelHost"
                     :style="'--ifb-accent: var(--bs-' + labelKind + ');'">
                    <div class="text-center py-5 text-body-secondary">
                        <div class="misp-loader misp-loader-sm" role="status"></div>
                    </div>
                </div>
                <div class="etb-picked">
                    <div>
                        <div class="etb-picked-head d-flex align-items-center gap-2 fw-bold text-uppercase mb-2 text-tag" style="font-size:.65rem; letter-spacing:.1em;">
                            <i class="misp-icon misp-icon-tag misp-simple" aria-hidden="true"></i><?= __('Tags') ?>
                            <span class="fw-normal text-body-secondary" x-text="defaultTags.length ? '(' + defaultTags.length + ')' : ''"></span>
                        </div>
                        <div class="d-flex flex-wrap" x-effect="drawTagChips($el)"></div>
                        <div class="text-muted small fst-italic" x-show="!defaultTags.length"><?= __('No tags: the event starts without any.') ?></div>
                    </div>
                    <div>
                        <div class="etb-picked-head d-flex align-items-center gap-2 fw-bold text-uppercase mb-2 text-galaxy" style="font-size:.65rem; letter-spacing:.1em;">
                            <i class="misp-icon misp-icon-galaxy misp-simple" aria-hidden="true"></i><?= __('Galaxy clusters') ?>
                            <span class="fw-normal text-body-secondary" x-text="defaultClusters.length ? '(' + defaultClusters.length + ')' : ''"></span>
                        </div>
                        <div class="d-flex flex-wrap gap-2" x-effect="drawClusterChips($el)"></div>
                        <div class="text-muted small fst-italic" x-show="!defaultClusters.length"><?= __('No clusters: the event starts without any.') ?></div>
                    </div>
                    <?= $this->element('genericElementsBS5/Forms/field_hint', [
                        'text' => __('A locked label stays on the event: the reporter cannot take it off.'),
                        'icon' => 'fas fa-lock mt-1',
                    ]) ?>
                </div>
            </div>
        </section>

        <!-- ═══ 4 · REVIEW ═══ -->
        <section class="etb-pane etb-review" x-show="step === 'review'">
            <div class="etb-card">
                <div class="etb-card-title"><?= __('The template') ?></div>
                <div class="etb-review-name" x-text="envelope.name || txt.noName"></div>
                <div class="etb-muted" x-text="(envelope.description || '').slice(0, 220)"></div>
                <div class="etb-review-title">
                    <span class="etb-muted"><?= __('Event title') ?></span>
                    <template x-for="(part, pi) in titleParts" :key="pi">
                        <span>
                            <span x-show="part.text !== undefined" x-text="part.text"></span>
                            <span x-show="part.token !== undefined" class="etb-token" :class="{'is-unknown': !part.known}" x-text="part.name"></span>
                        </span>
                    </template>
                    <span class="etb-muted" x-show="!titleParts.length"><?= __('Instance default') ?></span>
                </div>
                <div class="etb-review-steps">
                    <template x-for="(g, gi) in sections" :key="g.key">
                        <button type="button" class="etb-outline" @click="showSection(g.key)">
                            <span class="etb-no is-sm" x-text="gi + 1"></span>
                            <span class="etb-outline-name" x-text="g.section.label || txt.untitled"></span>
                            <span class="etb-outline-count" x-text="countText(g.items)"></span>
                        </button>
                    </template>
                </div>
            </div>
            <div class="etb-card">
                <div class="etb-card-title"><?= __('Checks') ?></div>
                <template x-for="check in checks" :key="check.text">
                    <div class="etb-check" :class="{'is-bad': !check.ok}">
                        <i :class="check.ok ? 'fas fa-check' : 'fas fa-triangle-exclamation'" aria-hidden="true"></i>
                        <span x-text="check.text"></span>
                    </div>
                </template>
                <div class="etb-server">
                    <div x-show="validating" class="etb-muted"><span class="misp-loader misp-loader-sm me-2" role="status"></span><?= __('Checking the definition…') ?></div>
                    <div x-show="!validating && validated === true" class="etb-check"><i class="fas fa-circle-check"></i><span><?= __('The server accepts the definition') ?></span></div>
                    <div x-show="!validating && errors.length" class="etb-errors">
                        <div class="etb-errors-title"><i class="fas fa-circle-exclamation me-1"></i><?= __('To fix before saving') ?></div>
                        <template x-for="err in errors" :key="err">
                            <div class="etb-error">
                                <span x-text="err"></span>
                                <template x-for="eid in errorIds(err, definition.structure.map(el => el.id))" :key="eid">
                                    <button type="button" class="btn btn-sm etb-ghost-btn" @click="showElement(eid)"><?= __('Show') ?></button>
                                </template>
                            </div>
                        </template>
                    </div>
                    <button type="button" class="btn btn-sm btn-outline-primary mt-2" @click="validate()" x-show="!validating">
                        <i class="fas fa-rotate me-1"></i><?= __('Check again') ?>
                    </button>
                </div>
                <?php if ($existing): ?>
                    <a class="etb-preview-link" target="_blank" rel="noopener"
                       href="<?= h($baseurl . '/event_templates/preview/' . (int)$existing['id']) ?>">
                        <i class="fas fa-eye me-1"></i><?= __('Preview the saved form in a new tab') ?>
                    </a>
                <?php endif; ?>
            </div>
        </section>
    </div>

    <?php
    $footerMeta = '<span class="etb-foot-note" x-show="step !== \'review\'" x-text="txt.stepOf.replace(\'%s\', stepIndex + 1)"></span>'
        . '<span class="etb-foot-note text-danger" x-show="step === \'review\' && errors.length" x-text="txt.problems.replace(\'%s\', errors.length)"></span>'
        . '<span class="etb-foot-note text-success" x-show="step === \'review\' && !errors.length && validated === true">'
        . h(__('Ready to save')) . '</span>';
    echo $this->element('genericElementsBS5/Forms/modal_footer', [
        'accent' => 'event',
        'bleed' => true,
        'metaHtml' => $footerMeta,
        'cancel' => $isModal ? ['label' => __('Cancel')] : [
            'label' => __('Cancel'),
            'href' => $existing
                ? $baseurl . '/event_templates/view/' . (int)$existing['id']
                : $baseurl . '/event_templates/index',
            'attrs' => [],
        ],
        'secondary' => [
            [
                'labelHtml' => '<span x-text="\'← \' + txt.steps[stepIndex - 1]"></span>',
                'icon' => '',
                'class' => 'btn-outline-primary',
                'attrs' => ['@click' => 'back()', 'x-show' => 'stepIndex > 0'],
            ],
            [
                'labelHtml' => '<span x-text="txt.steps[stepIndex + 1] + \' →\'"></span>',
                'icon' => '',
                'class' => 'btn-outline-primary',
                'attrs' => ['@click' => 'next()', 'x-show' => 'stepIndex < 3'],
            ],
        ],
        'submit' => [
            'labelHtml' => sprintf('<span x-text="saving ? \'%s\' : \'%s\'"></span>', h(__('Saving…')), h(__('Save'))),
            'icon' => 'fas fa-check',
            'id' => 'et-save-button',
            'type' => 'button',
            'class' => 'btn-primary',
            'attrs' => [':disabled' => 'saving', '@click' => 'save()'],
        ],
    ]);
    ?>
</div>
