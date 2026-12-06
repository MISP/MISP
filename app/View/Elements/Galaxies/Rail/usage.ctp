<?php
/*
 * The body of the galaxy's Most used rail card (GalaxyRailCards::usage()):
 * how much of the galaxy is in use, then its clusters carried by the most
 * events, ranked, each with its id and the last event that carried it.
 * Styled by galaxy-view.css (.gxu-*).
 *
 *   $card['data']  ['clusters', 'inUse', 'events', 'rows', 'galaxyName']
 */
App::uses('EventCardTool', 'Tools/EventOverview');

$data = $card['data'];
$rows = $data['rows'];
$clusters = (int)$data['clusters'];
$inUse = (int)$data['inUse'];
$max = empty($rows) ? 0 : $rows[0]['count'];
$coverage = $clusters ? $inUse / $clusters * 100 : 0;
$palette = $this->GalaxyColour->palette($data['galaxyName']);
$now = time();
?>
<div class="gxu" style="--gxu-bg:<?= h($palette['tintBg']) ?>;--gxu-fg:<?= h($palette['tintIcon']) ?>;--gxu-solid:<?= h($palette['solidBg']) ?>;--gxu-solid-text:<?= h($palette['solidText']) ?>;">
    <div class="gxu-lede">
        <div class="gxu-figure">
            <span class="gxu-num"><?= h(number_format($inUse)) ?></span>
            <span class="gxu-num-label"><?= h(__n('of %s cluster tags an event', 'of %s clusters tag an event', $clusters, number_format($clusters))) ?></span>
        </div>
        <div class="gxu-cov" role="img" aria-label="<?= h(__('%s%% of its clusters in use', round($coverage))) ?>">
            <i style="width: <?= $inUse ? max(1, round($coverage, 1)) : 0 ?>%;"></i>
        </div>
        <div class="gxu-sub">
            <span><b><?= $coverage > 0 && $coverage < 1 ? '&lt;1' : h(round($coverage)) ?>%</b> <?= __('in use') ?></span>
            <span><?= h(__n('on %s event you can see', 'on %s events you can see', $data['events'], number_format($data['events']))) ?></span>
        </div>
    </div>

    <ol class="gxu-rank">
        <?php foreach ($rows as $i => $row): ?>
            <?php
            $width = $max ? max(3, round($row['count'] / $max * 100)) : 0;
            $last = $row['last'];
            ?>
            <li class="gxu-row<?= $i < 3 ? ' is-top' : '' ?>">
                <span class="gxu-r" aria-hidden="true"><?= $i + 1 ?></span>
                <div class="gxu-main">
                    <div class="gxu-line">
                        <span class="gxu-bar" style="width: <?= $width ?>%;" aria-hidden="true"></span>
                        <a class="gxu-name" href="<?= h($baseurl . '/galaxy_clusters/view/' . $row['id']) ?>" title="<?= h($row['value']) ?>"><?= h($row['label']) ?></a>
                        <a class="gxu-n" href="<?= h($baseurl . '/events/index/searchtag:' . $row['tag_id']) ?>"
                           title="<?= h(__n('%s event carries it — list them', '%s events carry it — list them', $row['count'], number_format($row['count']))) ?>"><?= h(number_format($row['count'])) ?></a>
                    </div>
                    <div class="gxu-meta">
                        <?php if ($row['external_id'] !== ''): ?>
                            <span class="gxu-id"><?= h($row['external_id']) ?></span>
                        <?php endif; ?>
                        <?php if ($last): ?>
                            <span title="<?= h(__('Its latest event is dated %s', date('Y-m-d', $last))) ?>"><i class="fa-regular fa-calendar" aria-hidden="true"></i><?= h(EventCardTool::ago($last, $now)) ?></span>
                        <?php endif; ?>
                    </div>
                </div>
            </li>
        <?php endforeach; ?>
    </ol>
    <?php if ($inUse > count($rows)): ?>
        <a class="gxu-all" href="#tab-clusters" data-hide-on-own-tab><?= h(__('%s more clusters in use', number_format($inUse - count($rows)))) ?> <i class="fas fa-chevron-right" aria-hidden="true"></i></a>
    <?php endif; ?>
</div>
