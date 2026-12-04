<?php
/**
 * Picks every finding shown in the answer or pane it sits in; hidden by
 * value-new-event.js until there is one to pick.
 */
?>
<button type="button" class="btn btn-sm btn-outline-primary vp-ne-pickall d-none"
        data-vp-ne-pick-all aria-pressed="false">
    <i class="fas fa-plus" aria-hidden="true"></i>
    <span data-vp-ne-pick-all-label><?= h(__('Pick all')) ?></span>
</button>
