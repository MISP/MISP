<?php
/**
 * The bar over a saved graph's canvas, driven by intel-graph-bar.js: what is
 * not saved yet, what a save would weigh, pivoted-in nodes to keep, hidden
 * links, Discard and Save, and the way out of a conflicting save.
 *
 * @var string $barClass extra classes on the bar
 * @var string|null $tour the onboarding tour's anchor on the bar's row
 */
?>
<div class="ig-bar <?= h($barClass ?? '') ?>" data-ig-bar>
    <div class="ig-bar-row"<?= empty($tour) ? '' : ' data-tour="' . h($tour) . '"' ?>>
        <div class="ig-bar-status small" data-ig-bar-status role="status" aria-live="polite"></div>
        <div class="dropdown" data-ig-bar-size-wrap hidden>
            <button type="button" class="btn btn-sm btn-outline-secondary dropdown-toggle" data-bs-toggle="dropdown"
                    data-bs-auto-close="outside" aria-expanded="false" data-ig-bar-size-toggle
                    title="<?= __('The size of the graph you would save, against what a save can carry') ?>">
                <i class="fas fa-weight-hanging me-1" aria-hidden="true"></i><span data-ig-bar-size-label></span>
            </button>
            <div class="dropdown-menu dropdown-menu-end ig-bar-size-menu" data-ig-bar-size-menu></div>
        </div>
        <button type="button" class="btn btn-sm btn-outline-secondary" data-ig-bar-keep hidden
                title="<?= __('Nodes a pivot brought onto the canvas stay out of the graph until kept') ?>">
            <i class="fas fa-thumbtack me-1" aria-hidden="true"></i><span data-ig-bar-keep-label></span>
        </button>
        <div class="dropdown" data-ig-bar-hidden-wrap hidden>
            <button type="button" class="btn btn-sm btn-outline-secondary dropdown-toggle" data-bs-toggle="dropdown"
                    data-bs-auto-close="outside" aria-expanded="false" data-ig-bar-hidden-toggle>
                <i class="fas fa-eye-slash me-1" aria-hidden="true"></i><span data-ig-bar-hidden-label></span>
            </button>
            <div class="dropdown-menu dropdown-menu-end ig-bar-hidden-menu" data-ig-bar-hidden-menu></div>
        </div>
        <button type="button" class="btn btn-sm btn-outline-secondary" data-ig-bar-discard hidden>
            <?= __('Discard') ?>
        </button>
        <button type="button" class="btn btn-sm btn-primary" data-ig-bar-save hidden disabled>
            <i class="fas fa-floppy-disk me-1" aria-hidden="true"></i><?= __('Save') ?>
        </button>
    </div>
    <div class="alert alert-danger py-2 mb-0" data-ig-bar-conflict hidden role="alert"></div>
</div>
