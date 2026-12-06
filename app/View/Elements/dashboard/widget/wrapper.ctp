<?php
/**
 * Dashboard JS relies on every `data-misp-*`, `data-widget-*`,
 * `data-drag-handle`, `data-resize-handle` and `data-position-*`
 * attribute below. Styled by `css/dashboard/overmind.css`.
 */
?>
<div class="card misp-widget--overmind"
     data-misp-widget
     data-widget-name="<?= h($widget['widget']) ?>"
     data-widget-instance-id="<?= h($widget['instance_id']) ?>"
     data-widget-config='<?= h(json_encode($widget['config'], JSON_UNESCAPED_SLASHES)) ?>'
     data-widget-schema='<?= h(json_encode(isset($widget['schema']) && is_array($widget['schema']) ? $widget['schema'] : array(), JSON_UNESCAPED_SLASHES)) ?>'
     data-widget-placeholder="<?= h(isset($widget['placeholder']) && is_string($widget['placeholder']) ? $widget['placeholder'] : '') ?>"
     data-widget-title="<?= h(!empty($widget['title']) ? $widget['title'] : $widget['widget']) ?>"
     <?php if (!empty($widget['autoRefreshDelay']) && (int)$widget['autoRefreshDelay'] > 0): ?>data-widget-refresh-delay="<?= (int)$widget['autoRefreshDelay'] ?>"<?php endif; ?>
     data-position-x="<?= h($widget['position']['x']) ?>"
     data-position-y="<?= h($widget['position']['y']) ?>"
     data-position-w="<?= h($widget['position']['w']) ?>"
     data-position-h="<?= h($widget['position']['h']) ?>">
    <div class="card-header d-flex align-items-center" data-drag-handle>
<?php
    // Label precedence (DD-18): config.alias → class $title → class name.
    $__alias = isset($widget['config']['alias']) && is_string($widget['config']['alias'])
        ? trim($widget['config']['alias']) : '';
    $__label = $__alias !== ''
        ? $__alias
        : (!empty($widget['title']) ? $widget['title'] : $widget['widget']);
?>
        <span class="card-title flex-grow-1 fw-medium mb-0" data-misp-widget-title>
            <?= h($__label) ?>
        </span>
        <span class="misp-widget-refresh-indicator misp-widget--overmind__refresh-indicator text-muted small me-2"
              data-misp-widget-refresh-indicator
              aria-live="polite"
              aria-atomic="true"></span>
        <div class="btn-group btn-group-sm ms-2" role="group" aria-label="<?= __('Widget actions') ?>">
            <button type="button" class="btn btn-link btn-sm misp-widget--overmind__iconbtn"
                    data-misp-widget-action="refresh"
                    title="<?= __('Refresh') ?>" aria-label="<?= __('Refresh') ?>">↻</button>
            <button type="button" class="btn btn-link btn-sm misp-widget--overmind__iconbtn"
                    data-misp-widget-action="configure"
                    title="<?= __('Configure') ?>" aria-label="<?= __('Configure') ?>">⚙</button>
            <span class="misp-widget-export misp-widget--overmind__export" data-misp-menubutton>
                <button type="button" class="btn btn-link btn-sm misp-widget--overmind__iconbtn"
                        data-misp-menubutton-trigger aria-haspopup="menu" aria-expanded="false"
                        title="<?= __('Export raw data') ?>" aria-label="<?= __('Export raw data') ?>">⬇</button>
                <span class="misp-widget-menu misp-widget--overmind__menu" role="menu" data-misp-menubutton-menu hidden>
                    <button type="button" class="misp-widget-menuitem misp-widget--overmind__menuitem" role="menuitem" data-misp-widget-action="export-json"><?= __('Export as JSON') ?></button>
                    <button type="button" class="misp-widget-menuitem misp-widget--overmind__menuitem" role="menuitem" data-misp-widget-action="export-csv"><?= __('Export as CSV') ?></button>
                </span>
            </span>
            <button type="button" class="btn btn-link btn-sm misp-widget--overmind__iconbtn misp-widget-iconbtn-edit-only"
                    data-misp-widget-action="remove"
                    title="<?= __('Remove') ?>" aria-label="<?= __('Remove') ?>">✕</button>
        </div>
    </div>
    <div class="card-body misp-widget--overmind__body" data-misp-widget-content>
        <div class="text-muted fst-italic text-center py-3"><?= __('Loading…') ?></div>
    </div>
    <span class="misp-widget--overmind__resize" data-resize-handle aria-hidden="true"></span>
</div>
