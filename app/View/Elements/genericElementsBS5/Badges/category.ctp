<?php
/*
 * Expected:
 * $category (string)
 * $full (bool) → Print label or just icon
 * $edit (int) → an attribute's id: the category is changed in place
 *               (js/attribute-inline-edit.js)
 * $select (string) → instead of $edit, the id of a form's category <select>:
 *                    the same list sets that select and saves nothing; the
 *                    pen stays shown
 * $context (string) → with $select, the attribute's type, named under the list
 */

$category = isset($category) ? $category : null;
$full = $full ?? true;
$edit = (int)($edit ?? 0);
$select = (string)($select ?? '');
$editable = $edit || $select !== '';
?>


<div class="d-flex align-items-center text-nowrap<?= $editable ? ' ai-edit' : '' ?><?= $select !== '' ? ' is-local' : '' ?>"<?php if ($editable): ?>
     data-ai-field="category"<?php if ($edit): ?> data-ai-id="<?= $edit ?>"<?php else: ?>
     data-ai-select="<?= h($select) ?>" data-ai-context="<?= h($context ?? '') ?>"<?php endif; ?>
     role="button" tabindex="0"
     aria-haspopup="listbox" aria-expanded="false"
     title="<?= h(__('Change the category')) ?>"<?php endif; ?>>
    <p class="om-category mb-0"><?= h($category) ?></p>
    <?php if ($editable): ?>
        <i class="fas fa-pen ai-edit-hint" aria-hidden="true"></i>
    <?php endif; ?>
    <?php if ($full): ?>
        <i class="fa-solid fa-chevron-right ms-1"></i>
    <?php endif; ?>
</div>
