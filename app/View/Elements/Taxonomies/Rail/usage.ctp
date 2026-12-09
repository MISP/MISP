<?php
/*
 * The body of the taxonomy's Most used rail card (TaxonomyRailCards::usage()):
 * the shared ranking of its tags carried by the most events, each in its
 * colour, with its predicate and the last event that carried it.
 *
 *   $card['data']  ['namespace', 'tags', 'inUse', 'events', 'rows']
 */
App::uses('GalaxyColour', 'Tools');
App::uses('TagChipTool', 'Tools');

$data = $card['data'];
$tags = (int)$data['tags'];
$rows = [];
foreach ($data['rows'] as $row) {
    $rows[] = [
        'label' => $row['label'],
        'title' => $row['name'] . ($row['expanded'] !== '' ? "\n" . $row['expanded'] : ''),
        'href' => $baseurl . '/tags/view/' . $row['tag_id'],
        'count' => $row['count'],
        'countHref' => $baseurl . '/events/index/searchtag:' . $row['tag_id'],
        'countTitle' => __n('%s event carries it — list them', '%s events carry it — list them', $row['count'], number_format($row['count'])),
        'swatch' => $row['colour'],
        'code' => $row['predicate'],
        'last' => $row['last'],
    ];
}
$palette = GalaxyColour::paletteFromHue(TagChipTool::hue((string)$data['namespace']));
echo $this->element('genericElementsBS5/Rail/ranking', [
    'inUse' => $data['inUse'],
    'total' => $tags,
    'figure' => __n('of %s tag is on an event', 'of %s tags are on an event', $tags, number_format($tags)),
    'scope' => __n('on %s event you can see', 'on %s events you can see', $data['events'], number_format($data['events'])),
    'colours' => [
        'bg' => $palette['tintBg'],
        'fg' => $palette['tintIcon'],
        'solid' => $palette['solidBg'],
        'solidText' => $palette['solidText'],
    ],
    'rows' => $rows,
    'all' => $data['inUse'] > count($rows)
        ? ['label' => __('%s more tags in use', number_format($data['inUse'] - count($rows))), 'href' => '#tab-tags']
        : null,
]);
