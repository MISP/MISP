<?php
/*
 * Expected:
 * $category (string)
 * $full (bool) → Print label or just icon
 * $edit (int) → an attribute's id: the category is changed in place
 *               (js/attribute-inline-edit.js)
 */

$category = isset($category) ? $category : null;
$full = $full ?? true;
$edit = (int)($edit ?? 0);
?>


<div class="d-flex align-items-center text-nowrap<?= $edit ? ' ai-edit' : '' ?>"<?php if ($edit): ?>
     data-ai-field="category" data-ai-id="<?= $edit ?>" role="button" tabindex="0"
     aria-haspopup="listbox" aria-expanded="false"
     title="<?= h(__('Change the category')) ?>"<?php endif; ?>>
    <p class="om-category mb-0"><?= h($category) ?></p>
    <?php if ($edit): ?>
        <i class="fas fa-pen ai-edit-hint" aria-hidden="true"></i>
    <?php endif; ?>
    <?php if ($full): ?>
        <i class="fa-solid fa-chevron-right ms-1"></i>
    <?php endif; ?>
</div>
