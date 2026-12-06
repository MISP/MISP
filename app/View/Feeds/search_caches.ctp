<?php
$title = __('Feed Cache Search');
$searchUrl = $this->Html->url(['action' => 'searchCaches']);
$description = __('Search for an exact value in cached feeds and MISP servers.');
$this->set('headerTitle', $title);
$this->set('headerDescription', h($description));
$this->set('headerBreadcrumb', [
    ['label' => __('Feeds'), 'url' => ['action' => 'index']],
    $title,
]);

$paging = $this->Paginator->params();
$showPagination = $paging['pageCount'] > 1;
if ($cacheAvailable) {
    $this->set('headerCount', $paging['count']);
}
?>
<div class="container-fluid">
    <div class="card shadow-sm mb-4">
        <div class="card-body">
            <form action="<?= h($searchUrl) ?>" method="get" role="search"
                  aria-label="<?= h($title) ?>">
                <label for="cache-search-value" class="form-label fw-semibold">
                    <?= __('Indicator value') ?>
                </label>
                <div class="row g-2">
                    <div class="col-sm-8 col-lg-6">
                        <input type="search" class="form-control" id="cache-search-value"
                               name="value" value="<?= h($cacheValue) ?>"
                               placeholder="<?= h(__('Enter an IP address, domain, hash or URL')) ?>"
                               autocomplete="off" spellcheck="false">
                    </div>
                    <div class="col-auto d-flex gap-2">
                        <button class="btn btn-primary" type="submit">
                            <i class="fas fa-search me-1" aria-hidden="true"></i><?= __('Search') ?>
                        </button>
                        <?php if ($cacheValue !== ''): ?>
                            <a class="btn btn-outline-secondary" href="<?= h($searchUrl) ?>"><?= __('Clear') ?></a>
                        <?php endif; ?>
                    </div>
                </div>
            </form>
        </div>
    </div>

    <?php if (!$cacheAvailable): ?>
        <div class="alert alert-warning" role="alert">
            <?= __('The feed cache is currently unavailable.') ?>
        </div>
    <?php endif; ?>
</div>

<?php if ($cacheAvailable): ?>
    <style>
        #feedCacheSearch_content .table-scroll {
            height: auto;
            max-height: 65vh;
        }

        #feedCacheSearch_content .ix-table {
            min-width: 46rem;
        }
    </style>
    <?php if ($hits): ?>
        <p class="container-fluid d-lg-none text-body-secondary small">
            <?= __('Scroll the table to see all columns.') ?>
        </p>
    <?php endif; ?>
    <?= $this->element('genericElementsBS5/IndexTable/scaffold', [
        'item_url' => $searchUrl,
        'scaffold_data' => [
            'containerId' => 'feedCacheSearch',
            'data' => [
                'data' => $hits,
                'card_view' => false,
                'scroll_region_label' => __('Feed cache search results'),
                'skip_pagination' => true,
                'paginatorOptions' => [
                    'url' => ['?' => $cacheValue === '' ? [] : ['value' => $cacheValue]],
                ],
                'empty_message' => $cacheValue === ''
                    ? __('There are no feed or server caches available to search.')
                    : __('No cached sources matched this value.'),
                'fields' => [
                    ['name' => __('ID'), 'sort' => 'id', 'data_path' => 'id', 'class' => 'short'],
                    ['name' => __('Type'), 'sort' => 'type', 'data_path' => 'type', 'class' => 'text-nowrap'],
                    ['name' => __('Name'), 'sort' => 'name', 'data_path' => 'name', 'class' => 'text-break'],
                    ['name' => __('Source URL'), 'sort' => 'url', 'data_path' => 'url', 'class' => 'text-break'],
                    [
                        'name' => __('Correlations'),
                        'data_path' => 'direct_urls.{n}',
                        'element' => 'links',
                    ],
                ],
            ],
        ],
    ]) ?>
    <?php if ($showPagination): ?>
        <div class="container-fluid pb-3">
            <div class="card shadow-sm">
                <div class="card-body">
                    <?= $this->element('genericElementsBS5/IndexTable/pagination') ?>
                </div>
            </div>
        </div>
    <?php endif; ?>
<?php endif; ?>
