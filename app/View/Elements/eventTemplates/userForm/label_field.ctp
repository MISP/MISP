<?php
/*
 * A tag_field or a galaxy_field: the picked labels drawn as the event draws
 * them, in the box of the modals' fields, and the column browser of the
 * filter bars and the event's tag and galaxy pickers opening under it, held
 * to the taxonomies or galaxy types the field allows. The browser is one per
 * page, so it moves to whichever field the reporter opens
 * (user_form_overmind.js). Each picked label is one hidden et-value.
 *
 * Params:
 *   $element  array   the template element
 *   $kind     string  'tag' or 'galaxy'
 */
$kind = $kind === 'galaxy' ? 'galaxy' : 'tag';
$id = isset($element['id']) ? (string)$element['id'] : '';
$label = isset($element['label']) ? (string)$element['label'] : $id;
$help = isset($element['help']) ? (string)$element['help'] : '';
$mandatory = !empty($element['mandatory']);
$multiple = !empty($element['multiple']);
$restrictKey = $kind === 'tag' ? 'restrict_taxonomies' : 'restrict_galaxy_types';
$only = isset($element[$restrictKey]) && is_array($element[$restrictKey])
    ? array_values(array_filter(array_map('strval', $element[$restrictKey]), 'strlen'))
    : [];
$domId = 'et-in-' . preg_replace('/[^A-Za-z0-9_-]/', '-', $id);
$accentMeta = $this->ModalAccent->get($kind);

if ($kind === 'tag') {
    $kindText = $multiple ? __('tags') : __('one tag');
    $placeholder = $multiple ? __('Pick tags…') : __('Pick a tag…');
    $hint = empty($only) ? '' : __n('From the %s taxonomy.', 'From the %s taxonomies.', count($only), implode(', ', $only));
} else {
    $kindText = $multiple ? __('clusters') : __('one cluster');
    $placeholder = $multiple ? __('Pick galaxy clusters…') : __('Pick a galaxy cluster…');
    $hint = empty($only) ? '' : __n('From the %s galaxy.', 'From the %s galaxies.', count($only), implode(', ', $only));
}
?>
<div class="et-field et-<?= $kind ?>-field et-label-field"
     data-et-element-id="<?= h($id) ?>"
     data-et-element-type="<?= $kind ?>_field"
     data-et-label="<?= h($label) ?>"
     data-et-kind="<?= $kind ?>"
     data-et-mandatory="<?= $mandatory ? '1' : '0' ?>"
     data-et-multiple="<?= $multiple ? '1' : '0' ?>"
     data-et-repeatable="<?= $multiple ? '1' : '0' ?>"
     data-et-only="<?= h(implode(',', $only)) ?>">
    <?= $this->element('eventTemplates/userForm/field_head', [
        'label' => $label,
        'accent' => $kind,
        'required' => $mandatory,
        'for' => $domId,
        'kind' => $kindText,
        'kindIcon' => $kind === 'tag' ? 'fas fa-tag' : 'fas fa-earth-europe',
        'help' => $help,
    ]) ?>
    <div class="ov-form-field has-glyph et-label-box" id="<?= h($domId) ?>"
         role="button" tabindex="0" aria-expanded="false"
         style="--ov-form-accent:<?= h($accentMeta['colour']) ?>;">
        <i class="fas fa-<?= $kind === 'tag' ? 'tag' : 'earth-europe' ?> ov-form-glyph" aria-hidden="true"></i>
        <div class="et-label-chips" data-et-label-chips></div>
        <span class="et-label-placeholder" data-et-label-placeholder><?= h($placeholder) ?></span>
        <i class="fas fa-chevron-down ov-form-chev" aria-hidden="true"></i>
    </div>
    <div class="et-label-host ifb-accented" data-et-label-host hidden
         style="--ifb-accent:<?= h($accentMeta['colour']) ?>;"></div>
    <div class="et-label-values" data-et-label-values hidden></div>
    <?php if ($hint !== ''): ?>
        <?= $this->element('genericElementsBS5/Forms/field_hint', ['text' => $hint]) ?>
    <?php endif; ?>
</div>
