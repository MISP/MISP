<?php
/*
 * What a record is called, at title size: its label and the box it is typed in.
 * While a required one is empty its edge takes the accent and the box says
 * "Required"; a check mark takes over once it is filled. That is CSS alone
 * (`.ov-title-field` in mainOvermind.css), so a script may fill it too.
 *
 * A refused one goes through markFieldInvalid() in mispOvermind.js, and an
 * empty one takes the cursor when its modal opens.
 *
 * Required params:
 *   $field        string  form field name, e.g. 'name'
 *   $id           string  id of the control
 *   $label        string  the label text
 *
 * Optional params:
 *   $type         string  'text' (default), or 'textarea' to grow with its text
 *   $accent       string  accent key, see ModalAccent (default 'primary')
 *   $placeholder  string
 *   $required     bool    default true
 *   $requiredMsg  string  what an empty one is told
 *   $mono         bool    monospaced text, for values and patterns
 *   $value        mixed   the value, when it is not the request's own
 *   $aside        string  raw HTML across from the label — escape it yourself
 *   $inputAttrs   array   merged into the control's options (maxlength, data-*, …)
 */
$accentMeta = $this->ModalAccent->get($accent ?? 'primary');
$required = $required ?? true;

$attrs = array_merge([
    'id' => $id,
    'class' => 'ov-form-bare ov-title-input' . (!empty($mono) ? ' font-monospace' : ''),
    // `:placeholder-shown` is what tells an empty field from a filled one.
    'placeholder' => $placeholder ?? ' ',
    'autocomplete' => 'off',
    'required' => $required,
    'data-required-msg' => $requiredMsg ?? null,
], $inputAttrs ?? []);
if (isset($value)) {
    $attrs['value'] = $value;
}

$boxClass = 'ov-form-field ov-title-field'
    . ($required ? ' is-required' : '')
    . ($this->Form->isFieldError($field) ? ' is-invalid-field' : '');

$labelHtml = $this->element('genericElementsBS5/Forms/section_label', [
    'accent' => $accent ?? 'primary',
    'label' => $label,
    'for' => $id,
    'class' => empty($aside) ? 'd-block mb-2' : '',
]);
?>
<?php if (empty($aside)): ?>
<?= $labelHtml ?>
<?php else: ?>
<div class="d-flex align-items-center justify-content-between mb-2">
    <?= $labelHtml ?>
    <?= $aside ?>
</div>
<?php endif; ?>
<label class="<?= $boxClass ?>" for="<?= h($id) ?>" style="--ov-form-accent:<?= h($accentMeta['colour']) ?>;">
    <?php if (($type ?? 'text') === 'textarea'): ?>
        <?= $this->Form->textarea($field, $attrs + ['rows' => 1]) ?>
    <?php else: ?>
        <?= $this->Form->text($field, $attrs) ?>
    <?php endif; ?>
    <?php if ($required): ?>
        <span class="ov-title-flag is-todo" aria-hidden="true"><i class="fas fa-asterisk"></i><?= __('Required') ?></span>
        <span class="ov-title-flag is-done" aria-hidden="true"><i class="fas fa-check"></i></span>
    <?php endif; ?>
</label>
