<?php
// Overmind galaxy clusters index: one count, as the events index draws one
// (`count`: events or attributes carrying the cluster, or its relations to
// and from other clusters).
App::uses('EventCardTool', 'Tools/EventOverview');
$cluster = $row['GalaxyCluster'] ?? [];
$tagId = (int)($cluster['tag_id'] ?? 0);
switch ($field['count']) {
    case 'relations':
        if (!isset($cluster['relation_out_count'])) {
            return;
        }
        $out = (int)$cluster['relation_out_count'];
        $in = (int)$cluster['relation_in_count'];
        $n = $out + $in;
        $title = __('%s to other clusters, %s from them', number_format($out), number_format($in));
        $url = $baseurl . '/galaxy_clusters/view/' . (int)$cluster['id'] . '#cluster-relations';
        break;
    case 'events':
    case 'attributes':
        $counts = [
            'events' => ['event_count', '%s event carries it', '%s events carry it', '/events/index/searchtag:%s'],
            'attributes' => ['attribute_count', '%s attribute carries it', '%s attributes carry it', '/attributes/index?tags=%s'],
        ];
        [$key, $one, $many, $path] = $counts[$field['count']];
        if (!isset($cluster[$key])) {
            return;
        }
        $n = (int)$cluster[$key];
        $title = __n($one, $many, $n, number_format($n));
        $url = $tagId ? $baseurl . sprintf($path, $tagId) : '';
        break;
    default:
        return;
}
if (!$n) {
    printf('<span title="%s"><span class="te-zero">0</span></span>', h($title));
    return;
}
if ($url === '') {
    printf('<span title="%s">%s</span>', h($title), h(EventCardTool::compactCount($n)));
    return;
}
printf(
    '<a class="te-count" href="%s" title="%s">%s</a>',
    h($url),
    h($title),
    h(EventCardTool::compactCount($n))
);
