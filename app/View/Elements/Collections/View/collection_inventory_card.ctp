<?php
/*
 * The General tab's Inventory: what the collection holds by kind, next to
 * the events it comes from, each event split by the kinds it gave. Drawn
 * with the event overview's inventory pieces (event-overview.css): hovering
 * a kind marks its share everywhere in the card, clicking it opens the
 * Elements tab on that kind.
 */
App::uses('CollectionInventory', 'Tools');

$contents = $collectionContents ?? ['total' => 0, 'hidden' => 0, 'kinds' => [], 'sources' => [], 'outside' => ['count' => 0, 'kinds' => []]];
$total = (int)$contents['total'];
$kinds = $contents['kinds'];
$sources = $contents['sources'];
$outside = $contents['outside'];
$fromEvents = $total - (int)$outside['count'];
$sourceLimit = 6;
$shownSources = array_slice($sources, 0, $sourceLimit);
$moreSources = count($sources) - count($shownSources);
$widest = max(1, (int)$outside['count'], ...array_map(function ($source) {
    return (int)$source['count'];
}, $sources ?: [['count' => 0]]));

$toneOf = function ($kind) {
    $colour = [
        'Event' => 'event',
        'Attribute' => 'attribute',
        'Object' => 'object',
        'StandaloneObject' => 'object',
        'GalaxyCluster' => 'galaxy',
        'AttributeValue' => 'valueIntelligence',
    ][$kind] ?? 'secondary';
    return 'var(--bs-' . $colour . ')';
};
$labels = array_column($kinds, 'label', 'key');
$n = function ($value) {
    return number_format((int)$value);
};
// One row's split by kind, as segments of a track as long as its share of the widest row
$split = function (array $counts, $rowTotal) use ($toneOf, $labels, $widest) {
    $html = '';
    foreach (CollectionInventory::KIND_ORDER as $kind) {
        if (empty($counts[$kind])) {
            continue;
        }
        $html .= sprintf(
            '<span class="eo-bar-seg%s" data-eo-group="%s" style="flex:%d;--eo-tone:%s;" title="%s"></span>',
            $kind === 'StandaloneObject' ? ' is-loose' : '',
            h($kind),
            (int)$counts[$kind],
            $toneOf($kind),
            h(sprintf('%s: %s', $labels[$kind] ?? $kind, $counts[$kind]))
        );
    }
    return sprintf(
        '<span class="cv-src-track"><span class="cv-src-bar" style="width:%s%%;">%s</span></span>',
        round(100 * $rowTotal / $widest, 1),
        $html
    );
};
?>
<div class="card shadow-sm eo-card mb-3" id="collection-inventory-card">
    <div class="eo-inventory">
        <div class="eo-card-head">
            <div class="misp-icon-tile eo-tile" style="--tile:var(--bs-primary);--tile-bg:color-mix(in srgb, var(--bs-primary) 12%, transparent);">
                <i class="fas fa-boxes-stacked"></i>
            </div>
            <div class="min-w-0 me-auto">
                <div class="eo-card-title"><?= __('Inventory') ?></div>
                <div class="eo-card-sub">
                    <?= h(__n('%s element', '%s elements', $total, $n($total))) ?>
                    <?php if (!empty($sources)): ?>
                        · <?= h(__n('%1$s from %2$s event', '%1$s from %2$s events', count($sources), $n($fromEvents), $n(count($sources)))) ?>
                    <?php endif; ?>
                    <?php if ($outside['count'] > 0 && !empty($sources)): ?>
                        · <?= h(__('%s outside events', $n($outside['count']))) ?>
                    <?php endif; ?>
                </div>
            </div>
            <a href="#tab-elements" class="btn btn-sm btn-outline-primary flex-shrink-0 d-inline-flex align-items-center gap-1"
               data-cv-kind="" title="<?= h(__('Open the Elements tab')) ?>">
                <?= __('Elements') ?><i class="fas fa-arrow-right"></i>
            </a>
        </div>

        <?php if ($total === 0): ?>
            <div class="eo-empty"><?= __('This collection has no elements yet.') ?></div>
        <?php else: ?>
            <div class="cv-inv">
                <div class="cv-inv-kinds">
                    <div class="eo-band-label eo-section-label"><?= __('By kind') ?></div>
                    <div class="eo-bar" role="img" aria-label="<?= h(implode(', ', array_map(function ($kind) {
                        return $kind['label'] . ' ' . $kind['count'];
                    }, $kinds))) ?>">
                        <?php foreach ($kinds as $kind): ?>
                            <span class="eo-bar-seg<?= $kind['key'] === 'StandaloneObject' ? ' is-loose' : '' ?>"
                                  data-eo-group="<?= h($kind['key']) ?>"
                                  style="flex:<?= (int)$kind['count'] ?>;--eo-tone:<?= $toneOf($kind['key']) ?>;"
                                  title="<?= h(sprintf('%s: %s', $kind['label'], $kind['count'])) ?>"></span>
                        <?php endforeach; ?>
                    </div>
                    <div class="eo-groups">
                        <?php foreach ($kinds as $kind): ?>
                            <div class="eo-group cv-kind" data-eo-group="<?= h($kind['key']) ?>" data-cv-kind="<?= h($kind['key']) ?>"
                                 style="--eo-tone:<?= $toneOf($kind['key']) ?>;">
                                <button type="button" class="eo-group-name" title="<?= h(__('Show the %s in the Elements tab', mb_strtolower($kind['label']))) ?>">
                                    <i class="<?= h($kind['icon']) ?> cv-kind-icon"></i><?= h($kind['label']) ?>
                                </button>
                                <div class="eo-group-count">
                                    <b><?= $n($kind['count']) ?></b>
                                    <span class="eo-meter"><i style="width:<?= round(100 * $kind['count'] / $total, 1) ?>%"></i></span>
                                </div>
                                <div class="eo-types">
                                    <?php foreach ($kind['facets'] as $facet): ?>
                                        <span class="eo-type"><?= h($facet['label']) ?> <b><?= $n($facet['count']) ?></b></span>
                                    <?php endforeach; ?>
                                    <?php if ($kind['more'] > 0): ?>
                                        <span class="eo-type cv-more"><?= h(__('+%s more', $n($kind['more']))) ?></span>
                                    <?php endif; ?>
                                </div>
                            </div>
                        <?php endforeach; ?>
                    </div>
                </div>

                <div class="cv-inv-sources">
                    <div class="eo-band-label eo-section-label"><?= __('Source events') ?></div>
                    <?php if (empty($sources)): ?>
                        <div class="eo-empty"><?= __('No element comes from an event.') ?></div>
                    <?php else: ?>
                        <ul class="cv-srcs">
                            <?php foreach ($shownSources as $source): ?>
                                <li class="cv-src">
                                    <a class="cv-src-title" href="<?= h($baseurl . '/events/view/' . $source['id']) ?>" title="<?= h($source['info']) ?>">
                                        <i class="misp-icon misp-icon-event misp-simple"></i><span><?= h($source['info']) ?></span>
                                    </a>
                                    <span class="cv-src-count"><?= $n($source['count']) ?></span>
                                    <span class="cv-src-line">
                                        <span class="cv-src-meta">#<?= (int)$source['id'] ?></span>
                                        <?= $split($source['kinds'], $source['count']) ?>
                                    </span>
                                </li>
                            <?php endforeach; ?>
                            <?php if ($moreSources > 0): ?>
                                <li class="cv-src cv-src-more">
                                    <a href="#tab-elements"><?= h(__n('%s more event', '%s more events', $moreSources, $n($moreSources))) ?></a>
                                </li>
                            <?php endif; ?>
                        </ul>
                    <?php endif; ?>
                    <?php if ($outside['count'] > 0): ?>
                        <ul class="cv-srcs cv-srcs-outside">
                            <li class="cv-src">
                                <span class="cv-src-title"><i class="fas fa-circle-nodes"></i><span><?= __('Not from an event') ?></span></span>
                                <span class="cv-src-count"><?= $n($outside['count']) ?></span>
                                <span class="cv-src-line">
                                <span class="cv-src-meta"><?= h(implode(' · ', array_map(function ($kind) use ($outside, $labels, $n) {
                                    return $n($outside['kinds'][$kind]) . ' ' . mb_strtolower($labels[$kind] ?? $kind);
                                }, array_values(array_intersect(CollectionInventory::KIND_ORDER, array_keys($outside['kinds'])))))) ?></span>
                                <?= $split($outside['kinds'], $outside['count']) ?>
                                </span>
                            </li>
                        </ul>
                    <?php endif; ?>
                </div>
            </div>
        <?php endif; ?>

        <?php if ($contents['hidden'] > 0): ?>
            <div class="eo-card-foot">
                <span class="eo-legend"><i class="fas fa-eye-slash"></i><?= h(__n('%s element you cannot see is left out', '%s elements you cannot see are left out', $contents['hidden'], $n($contents['hidden']))) ?></span>
            </div>
        <?php endif; ?>
    </div>
</div>
<script>
// A kind opens the Elements tab on that kind; the head's button on all of them
if (!window.collectionInventoryBound) {
    window.collectionInventoryBound = true;
    document.addEventListener('click', function (e) {
        var row = e.target.closest && e.target.closest('#collection-inventory-card [data-cv-kind]');
        var overview = window.MispEventOverview;
        if (!row || !overview || e.target.closest('a:not([data-cv-kind])')) return;
        e.preventDefault();
        var kind = row.getAttribute('data-cv-kind');
        overview.openFiltered('elements', kind ? { element_type: kind } : {});
    });
}
</script>
