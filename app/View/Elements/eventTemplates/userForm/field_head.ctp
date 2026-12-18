<?php
/*
 * The head of a user-form field: its label as the modals' section label,
 * REQUIRED when the reporter cannot skip it, what the field creates on the
 * right, and the template creator's help under it.
 *
 * Params:
 *   $label     string  the field's label
 *   $accent    string  accent key, see ModalAccent
 *   $required  bool
 *   $for       string  id of the control the label points at
 *   $kind      string  what the field creates, e.g. "datetime"
 *   $kindIcon  string  full class attribute of its glyph
 *   $kindTitle string  tooltip of that chip
 *   $help      string  markdown
 */
$help = (string)($help ?? '');
?>
<div class="et-field-head">
    <div class="et-field-title">
        <?= $this->element('genericElementsBS5/Forms/section_label', [
            'label' => $label,
            'accent' => $accent ?? 'primary',
            'required' => !empty($required),
            'for' => $for ?? null,
            'class' => 'mb-0',
        ]) ?>
        <?php if (!empty($kind)): ?>
            <span class="et-field-kind"<?= empty($kindTitle) ? '' : ' title="' . h($kindTitle) . '"' ?>>
                <?php if (!empty($kindIcon)): ?><i class="<?= h($kindIcon) ?>" aria-hidden="true"></i><?php endif; ?>
                <?= h($kind) ?>
            </span>
        <?php endif; ?>
    </div>
    <?php if ($help !== ''): ?>
        <div class="et-field-help"><?= $this->EventTemplateMarkdown->render($help) ?></div>
    <?php endif; ?>
</div>
