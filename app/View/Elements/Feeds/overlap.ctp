<?php
/*
 * The feed caches' overlap (Feed::feedOverlapSummary()), for the
 * compareFeeds page and its modal.
 *
 * Required params:
 *   $comparison  array|null  null when the feed cache is unavailable
 */
if ($comparison === null) {
    echo '<div class="alert alert-warning mb-0" role="alert">'
        . __('The feed cache is currently unavailable.') . '</div>';
    return;
}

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

echo $this->element('genericElementsBS5/Overlap/comparison', [
    'comparison' => $comparison,
    'stats' => $stats,
    'links' => $links,
]);
