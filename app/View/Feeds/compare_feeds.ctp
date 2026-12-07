<?php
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

$sources = $comparison['sources'];
$sourceCount = count($sources);
$serverCount = $comparison['serverCount'];
$feedCount = $sourceCount - $serverCount;
$canViewFeed = (!empty($isSiteAdmin) || !empty($hostOrgUser))
    && $this->Acl->canAccess('feeds', 'view');
$links = [];
foreach ($sources as $key => $source) {
    if ($canViewFeed && !$source['isServer']) {
        $links[$key] = $baseurl . '/feeds/view/' . $source['id'];
    }
}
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
?>
<div class="container-fluid px-3 px-md-4 pb-4 feed-overlap">
    <?= $this->element('genericElementsBS5/Overlap/comparison', [
        'comparison' => $comparison,
        'stats' => $stats,
        'links' => $links,
    ]) ?>
</div>
