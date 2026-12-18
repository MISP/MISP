<?php
/*
 * The cached sources holding a value, as the cache search modal shows them.
 *
 * Required params: $hits, $cacheValue, $cacheAvailable (FeedsController)
 */
if (!$cacheAvailable) {
    echo '<div class="alert alert-warning mb-0" role="alert">'
        . __('The feed cache is currently unavailable.') . '</div>';
    return;
}
if (empty($hits)): ?>
    <div class="text-center text-body-secondary py-4">
        <i class="fas fa-magnifying-glass fs-3 d-block mx-auto mb-2 opacity-50" aria-hidden="true"></i>
        <?= __('No cached feed or server holds %s.', '<span class="font-monospace text-break">' . h($cacheValue) . '</span>') ?>
    </div>
    <?php return;
endif;
?>
<p class="small text-body-secondary mb-2">
    <?= __n(
        '%s cached source holds %s.',
        '%s cached sources hold %s.',
        count($hits),
        '<strong class="text-body">' . number_format(count($hits)) . '</strong>',
        '<span class="font-monospace text-body text-break">' . h($cacheValue) . '</span>'
    ) ?>
</p>
<div class="card shadow-sm ov-modal-index">
    <div class="card-body p-0">
        <?= $this->element('genericElementsBS5/IndexTable/index_table', [
            'scaffold_data' => [
                'data' => [
                    'data' => $hits,
                    'scroll_region_label' => __('Feed cache search results'),
                    'fields' => [
                        ['name' => __('ID'), 'data_path' => 'id', 'class' => 'short'],
                        ['name' => __('Type'), 'data_path' => 'type', 'class' => 'text-nowrap'],
                        ['name' => __('Name'), 'data_path' => 'name', 'class' => 'text-break'],
                        ['name' => __('Source URL'), 'data_path' => 'url', 'class' => 'text-break'],
                        [
                            'name' => __('Correlations'),
                            'data_path' => 'direct_urls.{n}',
                            'element' => 'links',
                        ],
                    ],
                ],
            ],
        ]) ?>
    </div>
</div>
