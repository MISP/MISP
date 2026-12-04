<?php
/*
 * One galaxy in the card view of the galaxies index, wired in through
 * `card_element` (see genericElementsBS5/IndexTable/index_card). Built on the
 * events index's card (events-index-cards.css); the state, the scope and the
 * version use the table's own elements.
 *
 * $galaxyFacts (cluster counts and a sample by name) comes from
 * GalaxiesController::index().
 */
App::uses('EventCardTool', 'Tools/EventOverview');
App::uses('EventMatrixTool', 'Tools/EventOverview');
App::uses('GalaxyMatrixLayout', 'Tools');

$g = $row['Galaxy'] ?? [];
if (empty($g['id'])) {
    return;
}
$ei = $this->EventIndex;
$id = (int)$g['id'];
$viewUrl = $baseurl . '/galaxies/view/' . $id;
$facts = ($galaxyFacts ?? [])[$id] ?? ['shipped' => 0, 'local' => 0, 'sample' => []];
$clusters = $facts['shipped'] + $facts['local'];
$palette = $this->GalaxyColour->palette($g['name'] ?? '');
$glyph = !empty($g['icon']) ? $this->FontAwesome->getClass($g['icon']) : 'fas fa-shapes';
$field = function ($element, $path) use ($row) {
    return $this->element('genericElementsBS5/IndexTable/Fields/' . $element, [
        'row' => $row,
        'field' => ['data_path' => $path],
        'viewMode' => 'card',
    ]);
};
$line = function ($icon, $label, $content, $empty) {
    return '<dt class="dk-rl"><i class="' . $icon . '" aria-hidden="true"></i>' . h($label) . '</dt>'
        . '<dd class="dk-ctx">'
        . ($content === '' ? '<span class="dk-none">' . h($empty) . '</span>' : $content) . '</dd>';
};

// What the galaxy is about
$category = '';
if (!empty($g['category'])) {
    $category = '<span class="dk-chip gxk-cat"><span>' . h($g['category']) . '</span></span>';
    if (!empty($g['sub_category'])) {
        $category .= '<span class="gxk-sub">' . h($g['sub_category']) . '</span>';
    }
}

// Its first clusters by name; the foot counts them all
$sample = '';
foreach ($facts['sample'] as $cluster) {
    $sample .= sprintf(
        '<a class="dk-chip is-gx" href="%s" title="%s"><i class="misp-icon misp-icon-galaxy misp-simple" aria-hidden="true"></i><span>%s</span></a>',
        h($baseurl . '/galaxy_clusters/view/' . (int)$cluster['id']),
        h($cluster['value']),
        h($cluster['value'])
    );
}
if ($sample !== '') {
    $sample = '<span class="gxk-lane">' . $sample . '</span>';
}

// The kill chain its matrix is drawn on: the first chain's tactics as steps
$chains = [];
foreach (is_array($g['kill_chain_order'] ?? null) ? $g['kill_chain_order'] : [] as $chain => $phases) {
    $phases = array_values(array_filter((array)$phases, function ($phase) {
        return is_string($phase) && trim($phase) !== '';
    }));
    if (!empty($phases)) {
        $chains[$chain] = $phases;
    }
}
$isMatrix = !empty($chains);
$tactics = 0;
$killChain = '';
if ($isMatrix) {
    $phases = reset($chains);
    $tactics = count($phases);
    $labels = array_map(['GalaxyMatrixLayout', 'formatTactic'], $phases);
    $steps = '';
    foreach ($labels as $i => $label) {
        $tone = $this->GalaxyColour->stepPalette($i, $tactics);
        $steps .= sprintf(
            '<li style="--kc:%s" title="%s"></li>',
            h($tone['tintIcon']),
            h(sprintf('%02d %s', $i + 1, $label))
        );
    }
    $chainName = EventMatrixTool::tabLabel(key($chains), $g['type'] ?? '');
    $killChain = sprintf(
        '<a class="gxk-kc" href="%s#tab-matrix" title="%s"><ol style="--n:%d">%s</ol><span class="gxk-kc-ends">%s<i class="fas fa-arrow-right" aria-hidden="true"></i>%s</span></a>',
        h($viewUrl),
        h(__('%s: %s', $chainName, implode(' → ', $labels))),
        $tactics,
        $steps,
        h(reset($labels)),
        h(end($labels))
    );
    if (count($chains) > 1) {
        $others = array_map(function ($chain) use ($g) {
            return EventMatrixTool::tabLabel($chain, $g['type'] ?? '');
        }, array_slice(array_keys($chains), 1));
        $killChain .= sprintf(
            '<span class="gxk-more" title="%s">+%d</span>',
            h($ei->plural(count($others), '%s more kill chain', '%s more kill chains') . ': ' . implode(', ', $others)),
            count($others)
        );
    }
}

// Who made it: the galaxy library, or the organisation that wrote it
$isLibrary = !empty($g['default']);
$created = strtotime((string)($g['created'] ?? '')) ?: 0;
$modified = strtotime((string)($g['modified'] ?? '')) ?: $created;
$connector = 'misp-galaxy:' . ($g['type'] ?? '') . '=';

// Clusters made here on top of what the library ships
$addedHere = $facts['shipped'] && $facts['local'];
$clustersTitle = $ei->plural($clusters, '%s cluster', '%s clusters');
if ($facts['shipped'] && $facts['local']) {
    $clustersTitle .= ': ' . __('%s shipped, %s made here', number_format($facts['shipped']), number_format($facts['local']));
}

// A count above zero opens the view on the tab that lists it
$count = function ($n, $tab, $icon, $title) use ($viewUrl) {
    $inner = '<i class="' . $icon . '" aria-hidden="true"></i><b>' . h(number_format((int)$n)) . '</b>';
    return $n && $tab
        ? sprintf('<a class="dk-n" href="%s#tab-%s" title="%s">%s</a>', h($viewUrl), $tab, h($title), $inner)
        : sprintf('<span class="dk-n%s" title="%s">%s</span>', $n ? '' : ' is-zero', h($title), $inner);
};
?>
<article class="dk-card gxk-card<?= empty($g['enabled']) ? ' is-off' : '' ?>" data-galaxy-id="<?= $id ?>">
    <div class="dk-kick">
        <span class="dk-lead">
            <i class="misp-icon misp-icon-galaxy misp-simple" aria-hidden="true"></i>
            <?php if (!empty($sections['selector'])): ?>
                <span class="dk-sel"><?= implode('', $sections['selector']) ?></span>
            <?php endif; ?>
        </span>
        <span class="dk-id">#<?= $id ?></span>
        <span class="gxk-state">
            <?= $field('enabled', 'Galaxy.enabled') ?>
            <?= empty($g['local_only']) ? '' : $field('local', 'Galaxy.local_only') ?>
        </span>
        <?php if (!empty($sections['extra'])): ?>
            <div class="dk-menu"><?= implode('', $sections['extra']) ?></div>
        <?php endif; ?>
    </div>

    <div class="gxk-head">
        <span class="gxk-tile" style="--gt-bg:<?= h($palette['tintBg']) ?>;--gt-fg:<?= h($palette['tintIcon']) ?>"><i class="<?= h($glyph) ?>" aria-hidden="true"></i></span>
        <div class="gxk-name">
            <h3 class="dk-title">
                <a href="<?= h($viewUrl) ?>" title="<?= h($g['name'] ?? '') ?>"><?= h($g['name'] ?? '') ?></a>
            </h3>
            <span class="gxk-type" title="<?= h(__('Its clusters are attached as tags of this form')) ?>"><i class="fas fa-tag" aria-hidden="true"></i><?= h($connector) ?><span>"&hellip;"</span></span>
        </div>
    </div>
    <p class="gxk-desc" title="<?= h($g['description'] ?? '') ?>">
        <?= ($g['description'] ?? '') === '' ? '<span class="dk-none">' . h(__('No description')) . '</span>' : h($g['description']) ?>
    </p>

    <div class="dk-org">
        <?php if ($isLibrary): ?>
            <span class="org-id gxk-lib" title="<?= h(__('Shipped with MISP, updated from the galaxy library')) ?>">
                <span class="org-id-mark"><span class="gxk-lib-mark"><i class="fas fa-box" aria-hidden="true"></i></span></span>
                <span class="org-id-text"><span class="org-id-name"><?= h(__('MISP galaxy library')) ?></span></span>
            </span>
        <?php else: ?>
            <?= $this->element('genericElementsBS5/Badges/organisation', [
                'org' => $row['Orgc'] ?? [],
                'orgTitle' => __('Created by %s', $row['Orgc']['name'] ?? ''),
            ]) ?>
        <?php endif; ?>
        <span class="dk-marks">
            <?php if (!empty($g['namespace'])): ?>
                <span class="dk-mk gxk-ns" title="<?= h(__('Namespace')) ?>"><i class="fas fa-folder-tree" aria-hidden="true"></i><?= h($g['namespace']) ?></span>
            <?php endif; ?>
            <?= $field('version', 'Galaxy.version') ?>
        </span>
    </div>

    <div class="dk-meta">
        <?php if ($created): ?>
            <span title="<?= h(($isLibrary ? __('Loaded %s', $ei->utc($created)) : __('Created %s', $ei->utc($created)))) ?>"><i class="fa-regular fa-calendar"></i><?= h(date('j M Y', $created)) ?></span>
        <?php endif; ?>
        <?php if ($modified): ?>
            <span class="dk-when" title="<?= h(__('Last change %s', $ei->utc($modified))) ?>"><i class="fas fa-pen"></i><?= h(EventCardTool::ago($modified, time())) ?></span>
        <?php endif; ?>
        <?php if (!$isLibrary && !empty($row['Org']['name']) && (int)($g['org_id'] ?? 0) !== (int)($g['orgc_id'] ?? 0)): ?>
            <span class="dk-ext">
                <span title="<?= h(__('Held by %s', $row['Org']['name'])) ?>"><i class="fas fa-building"></i><?= h($row['Org']['name']) ?></span>
            </span>
        <?php endif; ?>
    </div>

    <dl class="dk-rows gxk-rows">
        <?= $line('fas fa-shapes', __('Category'), $category, __('Not classified')) ?>
        <?= $line('misp-icon misp-icon-galaxy misp-simple', __('Clusters'), $sample, __('No cluster')) ?>
        <?= $line('fas fa-table-cells', __('Kill chain'), $killChain, __('No kill chain')) ?>
    </dl>

    <div class="dk-foot">
        <?= $count($clusters, 'clusters', 'misp-icon misp-icon-galaxy misp-simple text-galaxy', $clustersTitle) ?>
        <?php if ($isMatrix): ?>
            <?= $count($tactics, 'matrix', 'fas fa-table-cells', $ei->plural($tactics, '%s tactic in the matrix', '%s tactics in the matrix')) ?>
        <?php endif; ?>
        <?php if ($addedHere || !empty($g['local_only'])): ?>
            <span class="dk-xtra">
                <?php if ($addedHere): ?>
                    <span class="gxk-added" title="<?= h($ei->plural($facts['local'], '%s cluster made on this instance', '%s clusters made on this instance')) ?>"><i class="fas fa-pen-ruler"></i> <?= h(__('+%s made here', number_format($facts['local']))) ?></span>
                <?php endif; ?>
                <?php if (!empty($g['local_only'])): ?>
                    <span class="gxk-local" title="<?= h(__('Never leaves this instance, whatever its distribution')) ?>"><i class="fas fa-house-lock"></i> <?= h(__('Local only')) ?></span>
                <?php endif; ?>
            </span>
        <?php endif; ?>
        <?= $ei->distribution(EventCardTool::distribution((int)($g['distribution'] ?? 0))) ?>
    </div>
</article>
