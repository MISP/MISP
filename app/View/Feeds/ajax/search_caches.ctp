<?php
/*
 * The feed cache search, opened from the feeds index header. The form stays
 * up; feed-cache-search.js fetches the hits of each search beneath it
 * (ajax/search_caches_results).
 */
$searchUrl = $baseurl . '/feeds/searchCaches';
?>
<?= $this->element('genericElementsBS5/Forms/modal_header', [
    'eyebrow' => __('Feeds'),
    'title' => __('Search feed caches'),
    'titleIcon' => 'fas fa-magnifying-glass',
    'description' => __('Find the cached feeds and MISP servers holding an exact value.'),
    'close' => true,
]) ?>

<div class="px-4 py-4" data-feed-cache-search
     data-failed="<?= h(__('The search could not be run.')) ?>">
    <?php if (!$cacheAvailable): ?>
        <div class="alert alert-warning mb-0" role="alert">
            <?= __('The feed cache is currently unavailable.') ?>
        </div>
    <?php else: ?>
        <form action="<?= h($searchUrl) ?>" method="get" role="search"
              aria-label="<?= h(__('Search feed caches')) ?>">
            <?= $this->element('genericElementsBS5/Forms/section_label', [
                'label' => __('Indicator value'),
                'for' => 'cache-search-value',
            ]) ?>
            <div class="d-flex gap-2 align-items-stretch">
                <?= $this->element('genericElementsBS5/Forms/input_field', [
                    'field' => 'value',
                    'id' => 'cache-search-value',
                    'icon' => 'fas fa-magnifying-glass',
                    'mono' => true,
                    'value' => $cacheValue,
                    'placeholder' => __('Enter an IP address, domain, hash or URL'),
                    'class' => 'flex-grow-1',
                    'inputAttrs' => [
                        'name' => 'value',
                        'type' => 'search',
                        'required' => true,
                        'autocomplete' => 'off',
                        'spellcheck' => 'false',
                    ],
                ]) ?>
                <button class="btn btn-primary text-nowrap" type="submit">
                    <i class="fas fa-magnifying-glass me-1" aria-hidden="true"></i><?= __('Search') ?>
                </button>
            </div>
        </form>

        <template data-cache-search-loading>
            <?= $this->element('genericElementsBS5/loader', ['label' => __('Searching the caches…')]) ?>
        </template>
        <div class="mt-4" data-cache-search-results aria-live="polite">
            <?php if ($cacheValue !== ''): ?>
                <?= $this->element('Feeds/cache_search_results') ?>
            <?php else: ?>
                <div class="text-center text-body-secondary py-4">
                    <i class="fas fa-database fs-3 d-block mx-auto mb-2 opacity-50" aria-hidden="true"></i>
                    <?= __('Enter a value to see which cached feeds and servers hold it.') ?>
                </div>
            <?php endif; ?>
        </div>
    <?php endif; ?>
</div>

<?= $this->element('genericElementsBS5/Forms/modal_footer', [
    'hint' => __('Exact matches only, in the values the feeds and servers last cached.'),
    'cancel' => ['label' => __('Close'), 'icon' => ''],
    'submit' => false,
    'bleed' => true,
]) ?>
<?= $this->element('genericElements/assetLoader', ['js' => ['feed-cache-search']]) ?>
