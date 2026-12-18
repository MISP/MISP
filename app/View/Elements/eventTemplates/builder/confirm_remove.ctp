<?php
/*
 * The editor's remove confirmation, in place of the Remove button that asked
 * for it: what goes, what it leaves behind, Keep / Remove. Escape keeps.
 *
 * Required params:
 *   $target  string  JS expression of the element id, e.g. 'el.id'
 */
?>
<div class="etb-confirm" role="alertdialog" x-show="confirmId === <?= h($target) ?>" x-cloak
     @keydown.escape.stop.prevent="cancelRemove(<?= h($target) ?>)">
    <i class="fas fa-trash-can etb-confirm-icon" aria-hidden="true"></i>
    <div class="etb-confirm-text">
        <b x-text="removeQuestion(<?= h($target) ?>)"></b>
        <span x-show="removeConsequence(<?= h($target) ?>)" x-text="removeConsequence(<?= h($target) ?>)"></span>
    </div>
    <button type="button" class="btn btn-sm btn-outline-secondary" @click="cancelRemove(<?= h($target) ?>)"><?= __('Keep it') ?></button>
    <button type="button" class="btn btn-sm btn-danger" :data-confirm-remove="<?= h($target) ?>"
            @click="<?= h($remove ?? 'remove') ?>(<?= h($target) ?>)">
        <i class="fas fa-trash-can me-1" aria-hidden="true"></i><?= __('Remove') ?>
    </button>
</div>
