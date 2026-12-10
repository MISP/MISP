<?php
/*
 * The comparison of the event indexes the overlap modal fetched
 * (Server::overlapSummary()), drawn like the feed overlap page.
 */
$sources = $comparison['sources'];
$serverCount = $comparison['serverCount'];
$serverLabel = __n('%s server', '%s servers', $serverCount, number_format($serverCount));
$links = [];
foreach ($sources as $key => $source) {
    if ($source['isServer']) {
        $links[$key] = $baseurl . '/servers/previewIndex/' . $source['id'];
    }
}
$stats = [
    [
        'label' => __('Compared sources'),
        'value' => number_format(count($sources)),
        'detail' => isset($sources['local'])
            ? __('%s · this instance', $serverLabel)
            : $serverLabel,
    ],
    [
        'label' => __('Pairs with shared events'),
        'value' => number_format($comparison['overlappingPairs']),
        'detail' => __('Out of %s compared pairs', number_format($comparison['comparedPairs'])),
    ],
    [
        'label' => __('Largest pair overlap'),
        'value' => $comparison['comparedPairs']
            ? number_format($comparison['topPairs'][0]['shared'] ?? 0)
            : '—',
        'detail' => __('Shared events in a single pair'),
    ],
];

echo $this->element('genericElementsBS5/Overlap/comparison', [
    'comparison' => $comparison,
    'stats' => $stats,
    'links' => $links,
    'labels' => [
        'views' => __('Server comparison views'),
        'matrixHelp' => __('Read across: the share of the %1$s source’s events also found in the %2$s source.'),
        'matrixRegion' => __('Server overlap matrix'),
        'noscript' => __('JavaScript is required to navigate the server overlap matrix.'),
        'sizeLine' => __('{key} · {size} events'),
        'selfUnit' => __('events'),
        'tipText' => __('{share} of {row}’s {size} events are also on {column}.'),
        'tipDetail' => __('{shared} shared · {missing} not on {column}'),
        'sourcesHelp' => __('Sources ranked by published events, with what they hold that no other source has.'),
        'sizeColumn' => __('Published events'),
        'pairsHelp' => __('Up to 10 pairs ranked by shared events. Similarity is the shared part of everything the two hold.'),
        'noShared' => __('The compared sources do not share any event.'),
        'tooFew' => __('At least two sources with published events are needed for a comparison.'),
        'noComparison' => __('No comparisons are available.'),
    ],
]);
