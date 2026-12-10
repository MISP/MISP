<?php
/**
 * An on/off setting drawn as a bordered tile: its glyph, its name, a muted
 * line under it and a switch at the end, the whole tile toggling it. The
 * notification and account switches of the profile forms.
 *
 * Required params:
 *   $field     string  form field name, e.g. 'autoalert'
 *   $label     string  the setting's name
 *
 * Optional params:
 *   $note      string  the muted line under the name
 *   $icon      string  full class attribute of the glyph (default a toggle)
 *   $col       string  grid column classes of the tile (default 'col-md-6')
 *   $id        string  id of the checkbox (default 'sw_<field>')
 *   $checked   bool    forces the state; the request's own value otherwise
 *   $disabled  bool
 *   $accent    string  accent key, see ModalAccent (default 'primary')
 */
$disabled = !empty($disabled);
$accentMeta = $this->ModalAccent->get($accent ?? 'primary');
$checkbox = [
    'class' => 'form-check-input ms-0',
    'id' => $id ?? ('sw_' . $field),
    'role' => 'switch',
    'hiddenField' => true,
    'disabled' => $disabled,
    'style' => 'width:2.4rem; height:1.2rem; cursor:' . ($disabled ? 'not-allowed' : 'pointer') . ';',
];
if (isset($checked)) {
    $checkbox['checked'] = (bool)$checked;
}
?>
<div class="<?= h($col ?? 'col-md-6') ?>"><label class="d-flex align-items-center justify-content-between gap-3 h-100 w-100 border rounded-3 px-3 py-2 bg-light<?= $disabled ? ' opacity-75' : '' ?>" style="cursor:<?= $disabled ? 'not-allowed' : 'pointer' ?>;"><span class="d-flex align-items-center gap-2" style="min-width:0;"><i class="<?= h($icon ?? 'fas fa-toggle-on') ?> <?= h($accentMeta['textClass']) ?> flex-shrink-0" style="width:1rem; font-size:.8rem; <?= $accentMeta['textStyle'] ?>"></i><span style="min-width:0;"><span class="fw-semibold d-block" style="font-size:.85rem; line-height:1.25;"><?= h($label) ?></span><?php if (!empty($note)): ?><span class="text-muted d-block" style="font-size:.7rem; line-height:1.3;"><?= h($note) ?></span><?php endif; ?></span></span><span class="form-check form-switch m-0 ps-0 flex-shrink-0"><?= $this->Form->checkbox($field, $checkbox) ?></span></label></div>
