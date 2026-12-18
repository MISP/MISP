<?php
/**
 * One relationship from an object, read as a sentence: the object, the
 * relationship, picked from the vocabulary or typed, and the target, searched
 * in the event. The suggested relationships under it, a comment at the foot.
 * Driven by initRelationshipComposer() (mispOvermind.js); shared by the object
 * form's Relationships step and the Add a relationship modal.
 *
 * Parameters:
 *   idPrefix   string  prefix of the parts' ids: Source, Type, TypeDesc,
 *                      Target, TargetHint, Suggested, Comment, AddBtn
 *   title      string  optional; with one the composer is a card
 *   intro      string  optional line under the title
 *   source     string  optional name of the object, drawn as the sentence's
 *                      subject; without one the script draws it
 *   addButton  bool    an Add button at the foot, for a composer that adds to
 *                      a list rather than submits its form (default false)
 */
$p = $idPrefix;
$title = $title ?? '';
$intro = $intro ?? '';
$source = $source ?? '';
$card = $title !== '' ? ' ov-wiz-card' : '';
$texts = [
    'typePlaceholder' => __('Pick or type a relationship…'),
    'typeCustom' => __('Use “%s”'),
    'typeOwn' => __('Not in the vocabulary: it is saved as typed.'),
    'highlighted' => __('Highlighted by an administrator'),
    'targetPlaceholder' => __('Search an object or attribute, or paste a UUID'),
    'targetHint' => __('Type at least 3 characters, or paste a UUID.'),
    'targetWindowed' => __('Only the newest objects and attributes of the event were searched: paste the UUID of an older one.'),
    'useUuid' => __('Use this UUID'),
    'kind' => [
        'object' => __('Object'),
        'attribute' => __('Attribute'),
        'uuid' => __('UUID'),
    ],
    'choicesFailed' => __('Could not load the relationship choices.'),
    'clear' => __('Clear'),
];
?>
<div class="ov-rel-composer<?= $card ?>" data-rel-composer>
    <?php if ($title !== ''): ?>
        <div class="ov-wiz-card-title"><?= h($title) ?></div>
    <?php endif; ?>
    <?php if ($intro !== ''): ?>
        <p class="ov-rel-intro"><?= h($intro) ?></p>
    <?php endif; ?>
    <div class="ov-rel-sentence">
        <div class="ov-rel-slot is-source">
            <?= $this->element('genericElementsBS5/Forms/section_label', [
                'accent' => 'object',
                'label' => __('This object'),
            ]) ?>
            <div class="ov-rel-source" id="<?= h($p) ?>Source">
                <?php if ($source !== ''):
                    $glyph = $this->Icon->objectGlyph($source);
                    $glyphStyle = '--ov-obj-glyph:"\\' . $glyph . '";';
                    $generic = 'misp-icon misp-icon-object misp-simple';
                ?>
                    <?php if ($glyph !== null): ?>
                        <span class="ov-obj-icon" aria-hidden="true"
                              style="<?= h($glyphStyle) ?>"></span>
                    <?php else: ?>
                        <span class="ov-obj-icon is-generic" aria-hidden="true">
                            <span class="<?= $generic ?>"></span>
                        </span>
                    <?php endif; ?>
                    <span class="text-truncate"><?= h($source) ?></span>
                <?php endif; ?>
            </div>
        </div>
        <i class="fas fa-arrow-right-long ov-rel-arrow" aria-hidden="true"></i>
        <div class="ov-rel-slot is-type">
            <?= $this->element('genericElementsBS5/Forms/section_label', [
                'accent' => 'object',
                'label' => __('Relationship'),
                'required' => true,
                'for' => $p . 'Type',
            ]) ?>
            <select id="<?= h($p) ?>Type" data-rel-part="type"
                    aria-describedby="<?= h($p) ?>TypeDesc"></select>
            <div class="ov-rel-help" id="<?= h($p) ?>TypeDesc"
                 data-rel-part="type-help"></div>
        </div>
        <i class="fas fa-arrow-right-long ov-rel-arrow" aria-hidden="true"></i>
        <div class="ov-rel-slot is-target">
            <?= $this->element('genericElementsBS5/Forms/section_label', [
                'accent' => 'object',
                'label' => __('Target'),
                'required' => true,
                'for' => $p . 'Target',
            ]) ?>
            <select id="<?= h($p) ?>Target" data-rel-part="target"
                    aria-describedby="<?= h($p) ?>TargetHint"></select>
            <div class="ov-rel-help" id="<?= h($p) ?>TargetHint"
                 data-rel-part="target-help"></div>
        </div>
    </div>
    <div class="ov-tpl-popular ov-rel-suggested" id="<?= h($p) ?>Suggested"
         data-rel-part="suggested" hidden>
        <span class="ov-tpl-popular-label"><?= __('Suggested') ?></span>
    </div>
    <div class="ov-rel-foot">
        <input type="text" id="<?= h($p) ?>Comment" data-rel-part="comment"
               class="form-control form-control-sm"
               placeholder="<?= h(__('Comment (optional)')) ?>"
               aria-label="<?= h(__('Comment')) ?>">
        <?php if (!empty($addButton)): ?>
            <button type="button" class="btn btn-sm btn-object text-white"
                    id="<?= h($p) ?>AddBtn" disabled>
                <i class="fas fa-plus me-1"></i><?= __('Add relationship') ?>
            </button>
        <?php endif; ?>
    </div>
    <script type="application/json" data-rel-texts><?= json_encode(
        $texts,
        JSON_UNESCAPED_SLASHES | JSON_HEX_TAG | JSON_HEX_AMP
            | JSON_HEX_APOS | JSON_HEX_QUOT
    ) ?></script>
</div>
