<?php
/*
 * An on/off option drawn as the card the attribute and tag modals use: a
 * checkbox, an uppercase title, a muted line and a glyph that takes the
 * option's tone once ticked. The ticked look is CSS (`.ov-option-card` in
 * mainOvermind.css), so a script that ticks the box needs nothing else.
 *
 * Required params:
 *   $label        string  the option's title
 *
 * Optional params:
 *   $hint         string  the muted line under it
 *   $icon         string  full class attribute of the glyph
 *   $tone         string  CSS colour of the ticked border and glyph
 *                         (default: the accent's)
 *   $accent       string  accent key, see ModalAccent (default 'primary')
 *   $field        string  form field name; without it a bare checkbox, for a
 *                         script-driven form
 *   $id           string  id of the checkbox
 *   $checked      bool
 *   $inputAttrs   array   merged into the checkbox's attributes (data-*, …)
 *   $class        string  extra classes on the card
 */
$accentMeta = $this->ModalAccent->get($accent ?? 'primary');
$tone = $tone ?? $accentMeta['colour'];

$attrs = array_merge(array_filter([
    'id' => $id ?? null,
    'class' => 'form-check-input flex-shrink-0',
], function ($v) {
    return $v !== null;
}), $inputAttrs ?? []);

if (!empty($field)) {
    $box = $this->Form->checkbox($field, $attrs + ['checked' => !empty($checked)]);
} else {
    $html = '';
    foreach ($attrs as $name => $value) {
        $html .= ' ' . h($name) . '="' . h($value) . '"';
    }
    $box = '<input type="checkbox"' . $html . (!empty($checked) ? ' checked' : '') . '>';
}
?>
<label class="<?= h(trim('ov-option-card ' . ($class ?? ''))) ?>" style="--ov-option-tone:<?= h($tone) ?>;">
    <?= $box ?>
    <span class="ov-option-text">
        <span class="ov-option-title"><?= h($label ?? '') ?></span>
        <?php if (!empty($hint)): ?>
            <span class="ov-option-hint"><?= h($hint) ?></span>
        <?php endif; ?>
    </span>
    <?php if (!empty($icon)): ?>
        <i class="<?= h($icon) ?> ov-option-icon" aria-hidden="true"></i>
    <?php endif; ?>
</label>
