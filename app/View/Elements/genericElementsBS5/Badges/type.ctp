<?php
/*
 * Expected:
 * $type (string)
 * $full (bool) → Print label or just icon
 * $edit (int) → an attribute's id: the type is changed in place
 *               (js/attribute-inline-edit.js)
 */

$type = isset($type) ? $type : null;
$edit = (int)($edit ?? 0);
?>

<div class="d-flex align-items-center<?= $edit ? ' ai-edit' : '' ?>"<?php if ($edit): ?>
     data-ai-field="type" data-ai-id="<?= $edit ?>" role="button" tabindex="0"
     aria-haspopup="listbox" aria-expanded="false"
     title="<?= h(__('Change the type')) ?>"<?php endif; ?>>
    <p class="om-type mb-0"><?= h($type) ?></p>
    <?php if ($edit): ?>
        <i class="fas fa-pen ai-edit-hint" aria-hidden="true"></i>
    <?php endif; ?>
</div>
