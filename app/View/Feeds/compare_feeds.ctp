<?php
App::uses('FeedOverlap', 'Tools');

$this->set('headerTitle', __('Feed overlap analysis'));
$this->set('headerDescription', __('Compare the cached indicator values across feeds and MISP servers.'));
$this->set('headerActions', [[
    'type' => 'navigate',
    'label' => __('Back to feeds'),
    'icon' => 'arrow-left',
    'url' => $baseurl . '/feeds/index',
]]);

if ($comparison === null): ?>
    <div class="container-fluid px-3 px-md-4 pb-4">
        <div class="alert alert-warning" role="alert">
            <?= __('The feed cache is currently unavailable.') ?>
        </div>
    </div>
    <?php return;
endif;

echo $this->element('genericElements/assetLoader', ['css' => ['feed-overlap']]);

$sources = $comparison['sources'];
$sourceCount = count($sources);
$serverCount = $comparison['serverCount'];
$feedCount = $sourceCount - $serverCount;
$canViewFeed = (!empty($isSiteAdmin) || !empty($hostOrgUser))
    && $this->Acl->canAccess('feeds', 'view');
$sourceLinks = [];
$matrixSources = [];
foreach ($sources as $key => $source) {
    $sourceLinks[$key] = $canViewFeed && !$source['isServer']
        ? $baseurl . '/feeds/view/' . $source['id']
        : null;
    $matrixSources[] = [
        'key' => $key,
        'name' => $source['name'],
        'size' => $source['size'],
        'url' => $sourceLinks[$key],
    ];
}
$sourceName = function ($key) use ($sources, $sourceLinks) {
    $name = h($sources[$key]['name']);
    if ($sourceLinks[$key] !== null) {
        $name = '<a class="link-primary text-decoration-underline" href="'
            . h($sourceLinks[$key]) . '">' . $name . '</a>';
    }
    return $name . ' <span class="text-body-secondary small">(' . h($key) . ')</span>';
};
$matrixAxes = [
    'row' => [__('Filter rows'), __('Row range')],
    'column' => [__('Filter columns'), __('Column range')],
];
$stats = [
    [
        'label' => __('Cached sources'),
        'value' => number_format($sourceCount),
        'detail' => __('%s · %s',
            __n('%s feed', '%s feeds', $feedCount, number_format($feedCount)),
            __n('%s server', '%s servers', $serverCount, number_format($serverCount))
        ),
    ],
    [
        'label' => __('Pairs with shared values'),
        'value' => number_format($comparison['overlappingPairs']),
        'detail' => __('Out of %s compared pairs', number_format($comparison['comparedPairs'])),
    ],
    [
        'label' => __('Largest pair overlap'),
        'value' => $comparison['comparedPairs']
            ? number_format($comparison['topPairs'][0]['shared'] ?? 0)
            : '—',
        'detail' => __('Shared values in a single pair'),
    ],
];
$tabs = [
    'matrix' => __('Matrix'),
    'sources' => __('By source'),
    'pairs' => __('Top pairs'),
];
$rankedSources = $sources;
uasort($rankedSources, function ($a, $b) {
    return $b['size'] <=> $a['size'];
});
?>
<div class="container-fluid px-3 px-md-4 pb-4 feed-overlap">
    <div class="row g-3 mb-4">
        <?php foreach ($stats as $stat): ?>
            <div class="col-sm-4">
                <dl class="card h-100 shadow-sm mb-0">
                    <div class="card-body">
                        <dt class="text-body-secondary fw-semibold"><?= h($stat['label']) ?></dt>
                        <dd class="fs-3 fw-semibold mb-0"><?= h($stat['value']) ?></dd>
                        <dd class="text-body-secondary small mb-0"><?= h($stat['detail']) ?></dd>
                    </div>
                </dl>
            </div>
        <?php endforeach; ?>
    </div>

    <?php if ($sourceCount < 2): ?>
        <div class="alert alert-info">
            <?= __('At least two sources with cached values are needed for a comparison.') ?>
        </div>
    <?php elseif (!$comparison['comparedPairs']): ?>
        <div class="alert alert-info">
            <?= __('No comparisons are available. Refresh the page after the source caches are ready.') ?>
        </div>
    <?php endif; ?>

    <?php if ($sourceCount > 0): ?>
        <section class="card shadow-sm">
            <div class="card-header">
                <div class="nav nav-tabs card-header-tabs" role="tablist"
                     aria-label="<?= h(__('Feed comparison views')) ?>">
                    <?php foreach ($tabs as $tab => $label): ?>
                        <button class="nav-link<?= $tab === 'matrix' ? ' active' : '' ?>"
                                id="feed-overlap-tab-<?= h($tab) ?>" type="button" role="tab"
                                data-bs-toggle="tab" data-bs-target="#feed-overlap-<?= h($tab) ?>"
                                aria-controls="feed-overlap-<?= h($tab) ?>"
                                aria-selected="<?= $tab === 'matrix' ? 'true' : 'false' ?>">
                            <?= h($label) ?>
                        </button>
                    <?php endforeach; ?>
                </div>
            </div>
            <div class="card-body tab-content">
                <div class="tab-pane active" id="feed-overlap-matrix" role="tabpanel"
                     aria-labelledby="feed-overlap-tab-matrix" tabindex="0">
                    <p class="text-body-secondary" id="feed-overlap-matrix-description">
                        <?= __('Each cell shows the share of the row source’s cached values found in the column source, followed by the shared count. A dash means no comparison is available.') ?>
                    </p>
                    <div class="row g-3 mb-3" id="feed-overlap-controls" hidden>
                        <?php foreach ($matrixAxes as $axis => [$filterLabel, $rangeLabel]): ?>
                            <div class="col-md-6">
                                <div class="row g-2 align-items-end">
                                    <div class="col-7">
                                        <label for="feed-overlap-<?= $axis ?>-filter" class="form-label">
                                            <?= h($filterLabel) ?>
                                        </label>
                                        <input type="search" class="form-control"
                                               id="feed-overlap-<?= $axis ?>-filter"
                                               placeholder="<?= h(__('Name or source ID')) ?>"
                                               aria-describedby="feed-overlap-<?= $axis ?>-total"
                                               aria-controls="feed-overlap-table">
                                    </div>
                                    <div class="col-5">
                                        <label for="feed-overlap-<?= $axis ?>-range" class="form-label">
                                            <?= h($rangeLabel) ?>
                                        </label>
                                        <select class="form-select" id="feed-overlap-<?= $axis ?>-range"
                                                aria-describedby="feed-overlap-<?= $axis ?>-total"
                                                aria-controls="feed-overlap-table"></select>
                                    </div>
                                </div>
                                <span class="d-block small text-body-secondary mt-1"
                                      id="feed-overlap-<?= $axis ?>-total" aria-live="polite"></span>
                            </div>
                        <?php endforeach; ?>
                    </div>
                    <p class="text-body-secondary small" id="feed-overlap-scroll-hint" hidden>
                        <?= __('Scroll within the matrix to see more of the selected range.') ?>
                    </p>
                    <p class="mb-0" id="feed-overlap-no-results" role="status"></p>
                    <div class="feed-overlap-scroll border rounded" tabindex="0" role="region" hidden
                         aria-label="<?= h(__('Feed overlap matrix')) ?>">
                        <table class="table table-sm align-middle mb-0" id="feed-overlap-table"
                               aria-describedby="feed-overlap-matrix-description">
                            <thead><tr><th scope="col"><?= __('Row source') ?></th></tr></thead>
                            <tbody></tbody>
                        </table>
                    </div>
                    <noscript>
                        <p><?= __('JavaScript is required to navigate the feed overlap matrix.') ?></p>
                    </noscript>
                    <script type="application/json" id="feed-overlap-matrix-data"><?=
                        json_encode([
                            'sources' => $matrixSources,
                            'counts' => $comparison['matrix'],
                            'range' => __('%s–%s', '{start}', '{end}'),
                            'total' => __('Matching sources (%s)', '{total}'),
                            'noRows' => __('No sources match the row filter.'),
                            'noColumns' => __('No sources match the column filter.'),
                            'noComparison' => __('No comparison'),
                            'tinyOverlap' => __('<0.1%'),
                            'nearTotalOverlap' => __('>99.9%'),
                        ], JSON_HEX_TAG | JSON_INVALID_UTF8_SUBSTITUTE)
                    ?></script>
                </div>

                <div class="tab-pane" id="feed-overlap-sources" role="tabpanel"
                     aria-labelledby="feed-overlap-tab-sources" tabindex="0">
                    <p class="text-body-secondary">
                        <?= __('Sources ranked by cache size. The last column counts other sources that share at least one cached value.') ?>
                    </p>
                    <div class="table-responsive">
                        <table class="table align-middle mb-0">
                            <thead>
                                <tr>
                                    <th scope="col"><?= __('Source') ?></th>
                                    <th scope="col"><?= __('Cached values') ?></th>
                                    <th scope="col" class="text-end"><?= __('Overlapping sources') ?></th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php $largest = reset($rankedSources)['size']; ?>
                                <?php foreach ($rankedSources as $key => $source): ?>
                                    <tr>
                                        <th scope="row">
                                            <?= $sourceName($key) ?>
                                            <span class="d-block text-body-secondary small fw-normal">
                                                <?= h($source['provider']) ?>
                                            </span>
                                            <span class="d-block text-body-secondary text-break small fw-normal">
                                                <?= h($source['url']) ?>
                                            </span>
                                        </th>
                                        <td class="feed-overlap-bar-cell">
                                            <?= number_format($source['size']) ?>
                                            <svg class="feed-overlap-bar" viewBox="0 0 100 8" preserveAspectRatio="none"
                                                 aria-hidden="true" focusable="false">
                                                <rect width="100" height="8" fill="currentColor" opacity=".14"/>
                                                <rect width="<?= 100 * $source['size'] / $largest ?>" height="8" fill="currentColor"/>
                                            </svg>
                                        </td>
                                        <td class="text-end"><?= number_format($source['overlappingPeers']) ?></td>
                                    </tr>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>
                </div>

                <div class="tab-pane" id="feed-overlap-pairs" role="tabpanel"
                     aria-labelledby="feed-overlap-tab-pairs" tabindex="0">
                    <?php if (empty($comparison['topPairs'])): ?>
                        <p class="text-body-secondary mb-0">
                            <?= $comparison['comparedPairs']
                                ? __('The compared sources do not share any cached values.')
                                : __('No pairs could be compared.') ?>
                        </p>
                    <?php else: ?>
                        <p class="text-body-secondary">
                            <?= __('Up to 10 pairs ranked by shared values. Each bar shows the share of that source’s cache found in the other source.') ?>
                        </p>
                        <div class="table-responsive">
                            <table class="table align-middle mb-0">
                                <thead>
                                    <tr>
                                        <th scope="col"><?= __('First source') ?></th>
                                        <th scope="col"><?= __('Second source') ?></th>
                                        <th scope="col" class="text-end"><?= __('Shared values') ?></th>
                                    </tr>
                                </thead>
                                <tbody>
                                    <?php foreach ($comparison['topPairs'] as $pair): ?>
                                        <tr>
                                            <?php foreach ([$pair['left'], $pair['right']] as $key): ?>
                                                <?php $size = $sources[$key]['size']; ?>
                                                <td class="feed-overlap-bar-cell">
                                                    <?= $sourceName($key) ?>
                                                    <div><?= h(FeedOverlap::percentageLabel($pair['shared'], $size)) ?></div>
                                                    <svg class="feed-overlap-bar" viewBox="0 0 100 8" preserveAspectRatio="none"
                                                         aria-hidden="true" focusable="false">
                                                        <rect width="100" height="8" fill="currentColor" opacity=".14"/>
                                                        <rect width="<?= 100 * $pair['shared'] / $size ?>" height="8"
                                                              fill="currentColor"/>
                                                    </svg>
                                                </td>
                                            <?php endforeach; ?>
                                            <td class="text-end"><?= number_format($pair['shared']) ?></td>
                                        </tr>
                                    <?php endforeach; ?>
                                </tbody>
                            </table>
                        </div>
                    <?php endif; ?>
                </div>
            </div>
        </section>
        <?= $this->element('genericElements/assetLoader', ['js' => ['feed-overlap']]) ?>
    <?php endif; ?>
</div>
