<?php
/*
 * The overlap of a set of sources — feed caches, servers' event indexes —
 * as figures, then a tabbed card: the matrix on a colour scale, each cell
 * spelled out on hover (feed-overlap.js); each source split into what it
 * shares and what only it holds; the pairs that share the most, split in
 * three.
 *
 * Required params:
 *   $comparison  array  as FeedOverlap::summarise() returns it
 *   $stats       array  the figures, each ['label' =>, 'value' =>, 'detail' =>]
 *
 * Optional params:
 *   $links   array  source key => URL of its page; a source left out is not linked
 *   $labels  array  the wording that names what is compared, over the keys
 *                   of $defaultLabels (the feed cache's by default)
 */
App::uses('FeedOverlap', 'Tools');

echo $this->element('genericElements/assetLoader', ['css' => ['feed-overlap']]);

$defaultLabels = [
    'views' => __('Feed comparison views'),
    'sourcesTab' => __('By source'),
    // %1$s and %2$s are the emphasised words "row" and "column".
    'matrixHelp' => __('Read across: the share of the %1$s source’s cached values also found in the %2$s source.'),
    'matrixRegion' => __('Feed overlap matrix'),
    'noscript' => __('JavaScript is required to navigate the feed overlap matrix.'),
    'sizeLine' => __('{key} · {size} values'),
    'selfUnit' => __('values'),
    'tipText' => __('{share} of {row}’s {size} cached values are also in {column}.'),
    'tipDetail' => __('{shared} shared · {missing} not in {column}'),
    'sourcesHelp' => __('Sources ranked by cached values, with what they hold that no other source has.'),
    'sizeColumn' => __('Cached values'),
    'pairsHelp' => __('Up to 10 pairs ranked by shared values. Similarity is the shared part of everything the two hold.'),
    'noShared' => __('The compared sources do not share any cached values.'),
    'tooFew' => __('At least two sources with cached values are needed for a comparison.'),
    'noComparison' => __('No comparisons are available. Refresh the page after the source caches are ready.'),
];
$labels = ($labels ?? []) + $defaultLabels;
$links = $links ?? [];

$sources = $comparison['sources'];
$sourceCount = count($sources);
$keys = array_keys($sources);
$sourceIndex = array_flip($keys);
$maxSize = $sources ? max(array_column($sources, 'size')) : 0;

$tile = function (array $source) {
    $org = $source['org'] ?: ['name' => $source['provider'] ?: $source['name']];
    return $this->EventIndex->orgTile($org, 22);
};
$sourceName = function ($key) use ($sources, $links) {
    $name = h($sources[$key]['name']);
    return empty($links[$key])
        ? '<strong>' . $name . '</strong>'
        : '<a href="' . h($links[$key]) . '">' . $name . '</a>';
};
$width = function ($part, $whole) {
    return $whole > 0 ? round(100 * $part / $whole, 2) : 0;
};
$percent = function ($part, $whole) {
    return $whole > 0 ? FeedOverlap::percentageLabel($part, $whole) : '—';
};
$shared = function ($row, $column) use ($comparison) {
    $first = min($row, $column);
    $second = max($row, $column);
    return $comparison['matrix'][$first][$second - $first - 1] ?? null;
};
$segment = function ($class, $part, $whole) use ($width) {
    return '<span class="' . $class . ($part > 0 ? ' is-some' : '') . '" style="width:'
        . $width($part, $whole) . '%;"></span>';
};

$matrixSources = [];
foreach ($sources as $key => $source) {
    $matrixSources[] = [
        'key' => $key,
        'name' => $source['name'],
        'size' => $source['size'],
        'url' => $links[$key] ?? null,
        'tile' => $tile($source),
    ];
}
$matrixAxes = [
    'row' => [__('Filter rows'), __('Row range')],
    'column' => [__('Filter columns'), __('Column range')],
];
$tabs = [
    'matrix' => __('Matrix'),
    'sources' => $labels['sourcesTab'],
    'pairs' => __('Top pairs'),
];

// By source: the largest first, each with the sources holding most of it.
$rows = $sources;
uasort($rows, function ($a, $b) {
    return $b['size'] <=> $a['size'];
});
$peersOf = function ($key) use ($keys, $sourceIndex, $shared) {
    $peers = [];
    foreach ($keys as $index => $peer) {
        $count = $peer === $key ? null : $shared($sourceIndex[$key], $index);
        if ($count) {
            $peers[$peer] = $count;
        }
    }
    arsort($peers);
    return $peers;
};
$chips = function (array $source) {
    if ($source['isLocal']) {
        return [['is-local', __('This instance')]];
    }
    if ($source['sync'] === null) {
        return [];
    }
    $on = array_keys(array_filter(['Pull' => $source['sync']['pull'], 'Push' => $source['sync']['push']]));
    if (empty($on)) {
        return [['is-off', __('Sync off')]];
    }
    return array_map(function ($label) {
        return ['is-on', __($label)];
    }, $on);
};
$peerLimit = 3;
?>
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
        <?= h($labels['tooFew']) ?>
    </div>
<?php elseif (!$comparison['comparedPairs']): ?>
    <div class="alert alert-info">
        <?= h($labels['noComparison']) ?>
    </div>
<?php endif; ?>

<?php if ($sourceCount > 0): ?>
    <section class="card shadow-sm feed-overlap">
        <div class="card-header">
            <div class="nav nav-tabs card-header-tabs" role="tablist"
                 aria-label="<?= h($labels['views']) ?>">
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
                <div class="feed-overlap-head">
                    <p id="feed-overlap-matrix-description"><?= sprintf(
                        h($labels['matrixHelp']),
                        '<strong>' . __('row') . '</strong>',
                        '<strong>' . __('column') . '</strong>'
                    ) ?></p>
                    <div class="feed-overlap-scale" aria-hidden="true">
                        <span>0%</span>
                        <?php foreach (range(1, 6) as $step): ?>
                            <i class="is-step-<?= $step ?>"></i>
                        <?php endforeach; ?>
                        <span>100%</span>
                        <i class="is-self"></i>
                        <span><?= __('same source') ?></span>
                    </div>
                </div>
                <div class="row g-3" id="feed-overlap-controls" hidden>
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
                <p class="feed-overlap-hint" id="feed-overlap-scroll-hint" hidden>
                    <?= __('Scroll within the matrix to see more of the selected range.') ?>
                </p>
                <p class="mb-0" id="feed-overlap-no-results" role="status"></p>
                <div class="feed-overlap-stage">
                    <div class="feed-overlap-scroll" role="region" hidden
                         aria-label="<?= h($labels['matrixRegion']) ?>">
                        <table class="feed-overlap-table" id="feed-overlap-table"
                               aria-describedby="feed-overlap-matrix-description">
                            <thead><tr><th scope="col" class="feed-overlap-corner"><?= __('Row → column') ?></th></tr></thead>
                            <tbody></tbody>
                        </table>
                    </div>
                    <div class="feed-overlap-tip" id="feed-overlap-tip" aria-hidden="true" hidden></div>
                </div>
                <noscript>
                    <p><?= h($labels['noscript']) ?></p>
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
                        'sizeLine' => $labels['sizeLine'],
                        'selfUnit' => $labels['selfUnit'],
                        'sharedUnit' => __('{shared} shared'),
                        'tipTitle' => __('{row} → {column}'),
                        'tipText' => $labels['tipText'],
                        'tipDetail' => $labels['tipDetail'],
                    ], JSON_HEX_TAG | JSON_INVALID_UTF8_SUBSTITUTE)
                ?></script>
            </div>

            <div class="tab-pane" id="feed-overlap-sources" role="tabpanel"
                 aria-labelledby="feed-overlap-tab-sources" tabindex="0">
                <div class="feed-overlap-head">
                    <p><?= h($labels['sourcesHelp']) ?></p>
                    <div class="feed-overlap-legend">
                        <span><i class="is-shared"></i><?= __('Shared with other sources') ?></span>
                        <span><i class="is-unique"></i><?= __('Only in this source') ?></span>
                    </div>
                </div>
                <div class="table-responsive">
                    <table class="feed-overlap-list">
                        <thead>
                            <tr>
                                <th scope="col"><?= __('Source') ?></th>
                                <th scope="col" class="is-size"><?= h($labels['sizeColumn']) ?></th>
                                <th scope="col" class="is-split"><?= __('Shared · unique') ?></th>
                                <th scope="col" class="is-peers"><?= __('Also found in') ?></th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($rows as $key => $source):
                                $size = $source['size'];
                                $unique = $source['unique'];
                                $peers = $peersOf($key);
                                $subline = implode(' · ', array_filter([$source['provider'], $source['url']]));
                            ?>
                                <tr>
                                    <td>
                                        <div class="feed-overlap-who">
                                            <?= $tile($source) ?>
                                            <?= $sourceName($key) ?>
                                            <span class="feed-overlap-key"><?= h($key) ?></span>
                                        </div>
                                        <?php if ($subline !== ''): ?>
                                            <div class="feed-overlap-who-sub"><?= h($subline) ?></div>
                                        <?php endif; ?>
                                        <?php $sourceChips = $chips($source); ?>
                                        <?php if ($sourceChips): ?>
                                            <div class="feed-overlap-chips">
                                                <?php foreach ($sourceChips as [$class, $label]): ?>
                                                    <span class="feed-overlap-chip <?= $class ?>"><?= h($label) ?></span>
                                                <?php endforeach; ?>
                                            </div>
                                        <?php endif; ?>
                                    </td>
                                    <td>
                                        <div class="feed-overlap-size"><?= number_format($size) ?></div>
                                        <div class="feed-overlap-meter"><span style="width:<?= $width($size, $maxSize) ?>%;"></span></div>
                                    </td>
                                    <td>
                                        <?php if ($unique === null): ?>
                                            <span class="feed-overlap-soft">—</span>
                                        <?php else: ?>
                                            <div class="feed-overlap-split is-thin">
                                                <?= $segment('is-shared', $size - $unique, $size) ?>
                                                <?= $segment('is-unique', $unique, $size) ?>
                                            </div>
                                            <div class="feed-overlap-split-text">
                                                <?= __(
                                                    '%s shared · %s unique',
                                                    '<strong>' . number_format($size - $unique) . '</strong>',
                                                    '<strong class="is-unique-text">' . number_format($unique) . '</strong>'
                                                ) ?>
                                            </div>
                                        <?php endif; ?>
                                    </td>
                                    <td>
                                        <?php if (empty($peers)): ?>
                                            <span class="feed-overlap-soft"><?= __('No other source') ?></span>
                                        <?php endif; ?>
                                        <?php foreach (array_slice($peers, 0, $peerLimit, true) as $peer => $count): ?>
                                            <div class="feed-overlap-peer" title="<?= h($sources[$peer]['name']) ?>">
                                                <span class="feed-overlap-peer-key"><?= h($peer) ?></span>
                                                <span class="feed-overlap-meter is-peer"><span style="width:<?= $width($count, $size) ?>%;"></span></span>
                                                <span class="feed-overlap-peer-share"><?= h($percent($count, $size)) ?></span>
                                            </div>
                                        <?php endforeach; ?>
                                        <?php if (count($peers) > $peerLimit): ?>
                                            <span class="feed-overlap-soft small">
                                                <?= __n('and %s more source', 'and %s more sources', count($peers) - $peerLimit, number_format(count($peers) - $peerLimit)) ?>
                                            </span>
                                        <?php endif; ?>
                                    </td>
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
                            ? h($labels['noShared'])
                            : __('No pairs could be compared.') ?>
                    </p>
                <?php else: ?>
                    <div class="feed-overlap-head">
                        <p><?= h($labels['pairsHelp']) ?></p>
                        <div class="feed-overlap-legend">
                            <span><i class="is-first"></i><?= __('Only in the first') ?></span>
                            <span><i class="is-shared"></i><?= __('Shared') ?></span>
                            <span><i class="is-second"></i><?= __('Only in the second') ?></span>
                        </div>
                    </div>
                    <div class="table-responsive">
                        <table class="feed-overlap-list is-pairs">
                            <thead>
                                <tr>
                                    <th scope="col" class="is-rank">#</th>
                                    <th scope="col"><?= __('Pair') ?></th>
                                    <th scope="col" class="is-split"><?= __('Split') ?></th>
                                    <th scope="col" class="is-shared"><?= __('Shared') ?></th>
                                    <th scope="col" class="is-similarity"><?= __('Similarity') ?></th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php foreach ($comparison['topPairs'] as $rank => $pair):
                                    $left = $pair['left'];
                                    $right = $pair['right'];
                                    $count = $pair['shared'];
                                    $leftOnly = $sources[$left]['size'] - $count;
                                    $rightOnly = $sources[$right]['size'] - $count;
                                    $union = $leftOnly + $count + $rightOnly;
                                    [, $verdict] = FeedOverlap::verdict($count, $union);
                                ?>
                                    <tr>
                                        <td class="is-rank"><?= $rank + 1 ?></td>
                                        <td>
                                            <?php foreach ([$left, $right] as $key): ?>
                                                <div class="feed-overlap-who">
                                                    <?= $tile($sources[$key]) ?>
                                                    <?= $sourceName($key) ?>
                                                    <span class="feed-overlap-key"><?= h($key) ?></span>
                                                </div>
                                            <?php endforeach; ?>
                                        </td>
                                        <td>
                                            <div class="feed-overlap-split">
                                                <?= $segment('is-first', $leftOnly, $union) ?>
                                                <?= $segment('is-shared', $count, $union) ?>
                                                <?= $segment('is-second', $rightOnly, $union) ?>
                                            </div>
                                            <div class="feed-overlap-split-legend">
                                                <span><?= __('%s only %s', number_format($leftOnly), h($left)) ?></span>
                                                <span class="is-shared-text"><?= __('%s shared', number_format($count)) ?></span>
                                                <span><?= __('%s only %s', number_format($rightOnly), h($right)) ?></span>
                                            </div>
                                        </td>
                                        <td class="is-shared feed-overlap-figure"><?= number_format($count) ?></td>
                                        <td class="is-similarity">
                                            <div class="feed-overlap-figure"><?= h($percent($count, $union)) ?></div>
                                            <span class="feed-overlap-verdict"><?= h($verdict) ?></span>
                                        </td>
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
