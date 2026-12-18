<?php
/*
 * A file picked in the user form, in the box of the modals' fields: the
 * browser's picker is hidden behind it, so the whole box opens it.
 *
 * For an object's attachment relation, $path is given: a hidden et-value
 * holds the file names (what the form checks for) and the files themselves
 * ride on it once read (user_form_overmind.js). For a file_field, $target is
 * given instead and user_form.js stages the files under that element id.
 *
 * Params:
 *   $id        string  id of the file input
 *   $path      string  data-et-path of an object relation
 *   $target    string  element id of a file_field
 *   $multiple  bool
 *   $accent    string  accent key, see ModalAccent (default 'attribute')
 */
$accentMeta = $this->ModalAccent->get($accent ?? 'attribute');
$multiple = !empty($multiple);
?>
<div class="et-file">
    <label class="ov-form-field has-glyph et-file-box" style="--ov-form-accent:<?= h($accentMeta['colour']) ?>;">
        <i class="fas fa-paperclip ov-form-glyph" aria-hidden="true"></i>
        <span class="et-file-names" data-et-file-names
              data-empty="<?= h($multiple ? __('Choose files…') : __('Choose a file…')) ?>"><?= $multiple ? __('Choose files…') : __('Choose a file…') ?></span>
        <span class="btn btn-sm btn-outline-secondary et-file-pick"><?= __('Browse') ?></span>
        <input type="file" id="<?= h($id) ?>" class="visually-hidden<?= empty($target) ? ' et-rel-file' : ' et-file-input' ?>"
               <?= empty($target) ? '' : 'data-et-file-target="' . h($target) . '"' ?>
               <?= $multiple ? 'multiple' : '' ?>>
    </label>
    <?php if (!empty($target)): ?>
        <div class="et-file-list" data-et-file-list-for="<?= h($target) ?>"></div>
    <?php else: ?>
        <input type="hidden" class="et-value" data-et-path="<?= h($path) ?>" value="">
        <div class="et-file-list" data-et-rel-file-list></div>
    <?php endif; ?>
</div>
