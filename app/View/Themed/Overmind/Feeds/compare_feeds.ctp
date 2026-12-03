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
echo $this->Html->css('feed-overlap');

$comparison = FeedOverlap::summarise($feeds);
$sources = $comparison['sources'];
$matrix = $comparison['matrix'];
$sourceKeys = array_keys($sources);
$sourceCount = count($sources);
$serverCount = $comparison['serverCount'];
$feedCount = $sourceCount - $serverCount;
$canViewFeed = (!empty($isSiteAdmin) || !empty($hostOrgUser))
    && $this->Acl->canAccess('feeds', 'view');
$sourceName = function ($key) use ($sources, $baseurl, $canViewFeed) {
    $source = $sources[$key];
    $name = h($source['name']);
    if ($canViewFeed && !$source['isServer']) {
        $name = '<a class="link-primary text-decoration-underline" href="'
            . h($baseurl . '/feeds/view/' . $source['id']) . '">' . $name . '</a>';
    }
    return $name . ' <span class="text-body-secondary small">(' . h($key) . ')</span>';
};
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
                    <div class="mb-3" id="feed-overlap-filter-controls" hidden>
                        <label for="feed-overlap-filter" class="form-label"><?= __('Filter rows') ?></label>
                        <input type="search" class="form-control feed-overlap-filter" id="feed-overlap-filter"
                               placeholder="<?= h(__('Name or source ID')) ?>" aria-controls="feed-overlap-table">
                    </div>
                    <p id="feed-overlap-no-results" role="status" hidden>
                        <?= __('No source rows match your filter.') ?>
                    </p>
                    <div class="feed-overlap-scroll border rounded" tabindex="0" role="region"
                         aria-label="<?= h(__('Feed overlap matrix')) ?>">
                        <table class="table table-sm align-middle mb-0" id="feed-overlap-table"
                               aria-describedby="feed-overlap-matrix-description">
                            <thead>
                                <tr>
                                    <th scope="col"><?= __('Row source') ?></th>
                                    <?php foreach ($sources as $key => $source): ?>
                                        <th scope="col" class="text-center">
                                            <span class="d-block feed-overlap-column-name"><?= h($source['name']) ?></span>
                                            <span class="text-body-secondary small"><?= h($key) ?></span>
                                        </th>
                                    <?php endforeach; ?>
                                </tr>
                            </thead>
                            <tbody>
                                <?php foreach ($sources as $key => $source): ?>
                                    <tr>
                                        <th scope="row"><?= $sourceName($key) ?></th>
                                        <?php foreach ($sourceKeys as $peer): ?>
                                            <?php $shared = $matrix[$key][$peer] ?? null; ?>
                                            <td class="text-center">
                                                <?php if ($shared === null): ?>
                                                    <span aria-hidden="true">—</span>
                                                    <span class="visually-hidden"><?= __('No comparison') ?></span>
                                                <?php else: ?>
                                                    <div class="feed-overlap-cell">
                                                        <?php if ($shared > 0): ?>
                                                            <svg viewBox="0 0 100 40" preserveAspectRatio="none"
                                                                 aria-hidden="true" focusable="false">
                                                                <rect width="100" height="40" rx="4" fill="currentColor"
                                                                      opacity="<?= 0.08 + 0.24 * $shared / $source['size'] ?>"/>
                                                            </svg>
                                                        <?php endif; ?>
                                                        <span class="d-block fw-semibold">
                                                            <?= h(FeedOverlap::percentageLabel($shared, $source['size'])) ?>
                                                        </span>
                                                        <span class="d-block small"><?= number_format($shared) ?></span>
                                                    </div>
                                                <?php endif; ?>
                                            </td>
                                        <?php endforeach; ?>
                                    </tr>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>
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
        <?= $this->Html->script('feed-overlap') ?>
    <?php endif; ?>
</div>
