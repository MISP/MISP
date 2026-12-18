<?php
/*
 * The body of the galaxy's Most used rail card (GalaxyRailCards::usage()):
 * the shared ranking of its clusters carried by the most events, each with
 * its id and the last event that carried it.
 *
 *   $card['data']  ['clusters', 'inUse', 'events', 'rows', 'galaxyName']
 */
$data = $card['data'];
$clusters = (int)$data['clusters'];
$rows = [];
foreach ($data['rows'] as $row) {
    $rows[] = [
        'label' => $row['label'],
        'title' => $row['value'],
        'href' => $baseurl . '/galaxy_clusters/view/' . $row['id'],
        'count' => $row['count'],
        'countHref' => $baseurl . '/events/index/searchtag:' . $row['tag_id'],
        'countTitle' => __n('%s event carries it — list them', '%s events carry it — list them', $row['count'], number_format($row['count'])),
        'code' => $row['external_id'],
        'last' => $row['last'],
    ];
}
$palette = $this->GalaxyColour->palette($data['galaxyName']);
echo $this->element('genericElementsBS5/Rail/ranking', [
    'inUse' => $data['inUse'],
    'total' => $clusters,
    'figure' => __n('of %s cluster tags an event', 'of %s clusters tag an event', $clusters, number_format($clusters)),
    'scope' => __n('on %s event you can see', 'on %s events you can see', $data['events'], number_format($data['events'])),
    'colours' => [
        'bg' => $palette['tintBg'],
        'fg' => $palette['tintIcon'],
        'solid' => $palette['solidBg'],
        'solidText' => $palette['solidText'],
    ],
    'rows' => $rows,
    'all' => $data['inUse'] > count($rows)
        ? ['label' => __('%s more clusters in use', number_format($data['inUse'] - count($rows))), 'href' => '#tab-clusters']
        : null,
]);
