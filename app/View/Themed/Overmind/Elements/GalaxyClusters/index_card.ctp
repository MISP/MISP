<?php
/*
 * One cluster in the card view of a galaxy's clusters index, wired in through
 * `card_element` (see genericElementsBS5/IndexTable/index_card). Built on the
 * events index's card (events-index-cards.css) and the galaxies index's rows
 * (galaxies-index.css); its own parts are .gck-* in galaxy-clusters-index.css.
 *
 * $clusterFacts (external ids, kill chain phases, relations) comes from
 * GalaxyClustersController::index().
 */
App::uses('EventCardTool', 'Tools/EventOverview');
App::uses('GalaxyMatrixLayout', 'Tools');

$c = $row['GalaxyCluster'] ?? [];
if (empty($c['id'])) {
    return;
}
$ei = $this->EventIndex;
$id = (int)$c['id'];
$viewUrl = $baseurl . '/galaxy_clusters/view/' . $id;
$facts = ($clusterFacts ?? [])[$id] ?? [];
$facts += ['external_id' => [], 'kill_chain' => [], 'out' => [], 'out_count' => 0, 'in_count' => 0];
$isLibrary = !empty($c['default']);
$externalId = $facts['external_id'][0] ?? '';
$label = GalaxyMatrixLayout::cellLabel($c['value'] ?? '', $externalId);
// Library descriptions carry markup (<code>…</code>); the card shows the text
$description = trim(html_entity_decode(strip_tags((string)($c['description'] ?? '')), ENT_QUOTES | ENT_HTML5, 'UTF-8'));
$line = function ($icon, $label, $count, $content, $empty, $title = '') {
    return '<dt class="dk-rl"><i class="' . $icon . '" aria-hidden="true"></i>' . h($label)
        . ($count ? ' <small>' . h(number_format($count)) . '</small>' : '') . '</dt>'
        . '<dd class="dk-ctx"' . ($title === '' ? '' : ' title="' . h($title) . '"') . '>'
        . ($content === '' ? '<span class="dk-none">' . h($empty) . '</span>' : $content) . '</dd>';
};

// Synonyms, as many as the line holds
$synonyms = array_values(array_filter((array)($c['synonyms'] ?? []), 'strlen'));
$synonymChips = '';
foreach (array_slice($synonyms, 0, 8) as $synonym) {
    $synonymChips .= '<span class="dk-chip"><span>' . h($synonym) . '</span></span>';
}
if ($synonymChips !== '') {
    $synonymChips = '<span class="gxk-lane">' . $synonymChips . '</span>';
}

// Kill chain phases, each in the colour of its column in the galaxy's matrix
$order = $row['Galaxy']['kill_chain_order'] ?? [];
if (is_string($order)) {
    $order = json_decode($order, true) ?: [];
}
$phaseTone = [];
foreach ((array)$order as $chain => $phases) {
    $phases = array_values((array)$phases);
    foreach ($phases as $i => $phase) {
        if (is_string($phase)) {
            $phaseTone[$chain . ':' . $phase] = $this->GalaxyColour->stepPalette($i, count($phases))['tintIcon'];
        }
    }
}
$tactics = [];
foreach ($facts['kill_chain'] as $value) {
    $parts = explode(':', $value, 2);
    $phase = $parts[1] ?? $parts[0];
    $name = GalaxyMatrixLayout::formatTactic($phase);
    if (!isset($tactics[$name])) {
        $tactics[$name] = ['tone' => $phaseTone[$value] ?? null, 'chains' => []];
    }
    if (isset($parts[1])) {
        $tactics[$name]['chains'][] = $parts[0];
    }
}
$tacticChips = '';
foreach ($tactics as $name => $tactic) {
    $tacticChips .= sprintf(
        '<span class="dk-chip gck-tac"%s title="%s"><span>%s</span></span>',
        $tactic['tone'] ? ' style="--kc:' . h($tactic['tone']) . '"' : '',
        h($tactic['chains'] ? __('%s, in %s', $name, implode(', ', array_unique($tactic['chains']))) : $name),
        h($name)
    );
}
if ($tacticChips !== '') {
    $tacticChips = '<span class="gxk-lane">' . $tacticChips . '</span>';
}

// The clusters it points to, its relation's kind before each
$relationChips = '';
foreach ($facts['out'] as $relation) {
    $relationChips .= sprintf(
        '<a class="dk-chip is-gx gck-rel" href="%s" title="%s"><small>%s</small><span>%s</span></a>',
        h($baseurl . '/galaxy_clusters/view/' . $relation['id']),
        h($relation['type'] . ' ' . $relation['value']),
        h($relation['type']),
        h($relation['value'])
    );
}
if ($relationChips !== '') {
    $relationChips = '<span class="gxk-lane">' . $relationChips . '</span>';
} elseif ($facts['in_count']) {
    $relationChips = '<span class="gck-in"><i class="fas fa-arrow-left" aria-hidden="true"></i>'
        . h($ei->plural($facts['in_count'], '%s cluster points to it', '%s clusters point to it')) . '</span>';
}

// Who wrote it, and from where
$authors = $c['authors'] ?? [];
if (is_string($authors)) {
    $authors = json_decode($authors, true) ?: [];
}
$authors = array_values(array_filter((array)$authors, 'is_string'));
$source = trim((string)($c['source'] ?? ''));
$sourceLabel = preg_replace('#^[a-z]+://(www\.)?#i', '', rtrim($source, '/'));
$version = (int)($c['version'] ?? 0);
$changed = $version > 1000000000 ? $version : 0;
$parent = $c['extended_from']['GalaxyCluster'] ?? null;
$forks = count($c['extended_by'] ?? []);

// A count above zero opens the list behind it
$count = function ($n, $url, $icon, $title) {
    $inner = '<i class="' . $icon . '" aria-hidden="true"></i><b>' . h(EventCardTool::compactCount((int)$n)) . '</b>';
    return $n && $url
        ? sprintf('<a class="dk-n" href="%s" title="%s">%s</a>', h($url), h($title), $inner)
        : sprintf('<span class="dk-n%s" title="%s">%s</span>', $n ? '' : ' is-zero', h($title), $inner);
};
$tagId = (int)($c['tag_id'] ?? 0);
$events = (int)($c['event_count'] ?? 0);
$attributes = (int)($c['attribute_count'] ?? 0);
$relations = $facts['out_count'] + $facts['in_count'];
$relationsTitle = __('%s to other clusters, %s from them', number_format($facts['out_count']), number_format($facts['in_count']));
?>
<article class="dk-card gck-card<?= empty($c['deleted']) ? '' : ' is-deleted' ?>" data-cluster-id="<?= $id ?>">
    <div class="dk-kick">
        <span class="dk-lead">
            <i class="misp-icon misp-icon-galaxy misp-simple" aria-hidden="true"></i>
            <?php if (!empty($sections['selector'])): ?>
                <span class="dk-sel"><?= implode('', $sections['selector']) ?></span>
            <?php endif; ?>
        </span>
        <span class="dk-id">#<?= $id ?></span>
        <?php if (!$isLibrary): ?>
            <?= $this->element('genericElementsBS5/IndexTable/Fields/cluster_state', ['row' => $row, 'field' => []]) ?>
        <?php endif; ?>
        <?php if ($externalId !== ''): ?>
            <span class="gck-xid" title="<?= h(__('External id')) ?>"><?= h($externalId) ?></span>
        <?php endif; ?>
        <?php if (!empty($c['deleted'])): ?>
            <span class="gck-flag"><i class="fas fa-trash" aria-hidden="true"></i><?= __('Deleted') ?></span>
        <?php endif; ?>
        <?php if (!empty($sections['extra'])): ?>
            <div class="dk-menu"><?= implode('', $sections['extra']) ?></div>
        <?php endif; ?>
    </div>

    <h3 class="dk-title">
        <a href="<?= h($viewUrl) ?>" title="<?= h($c['value'] ?? '') ?>"><?= h($label) ?></a>
    </h3>
    <p class="gxk-desc gck-desc" title="<?= h($description) ?>">
        <?= $description === '' ? '<span class="dk-none">' . h(__('No description')) . '</span>' : h($description) ?>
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
        <?php if ($version && !$changed): ?>
            <span class="dk-marks">
                <span class="dk-mk is-clear" title="<?= h(__('Version %s', $version)) ?>"><small>v</small><?= h($version) ?></span>
            </span>
        <?php endif; ?>
    </div>

    <div class="dk-meta">
        <?php if (!empty($authors)): ?>
            <span class="gck-authors" title="<?= h(__('Authors: %s', implode(', ', $authors))) ?>"><i class="fas fa-feather" aria-hidden="true"></i><?= h($authors[0]) ?><?= count($authors) > 1 ? ' <small>+' . (count($authors) - 1) . '</small>' : '' ?></span>
        <?php endif; ?>
        <?php if ($changed): ?>
            <span class="dk-when" title="<?= h(__('Last change %s', $ei->utc($changed))) ?>"><i class="fas fa-pen"></i><?= h(EventCardTool::ago($changed, time())) ?></span>
        <?php endif; ?>
        <?php if (!empty($parent['id'])): ?>
            <a class="gck-fork" href="<?= h($baseurl . '/galaxy_clusters/view/' . (int)$parent['id']) ?>" title="<?= h(__('Forked from %s', $parent['value'] ?? '')) ?>"><i class="fas fa-code-branch" aria-hidden="true"></i><?= h($parent['value'] ?? '') ?></a>
        <?php endif; ?>
        <?php if ($forks): ?>
            <span title="<?= h($ei->plural($forks, '%s cluster forks it', '%s clusters fork it')) ?>"><i class="fas fa-code-fork" aria-hidden="true"></i><?= h(__n('%s fork', '%s forks', $forks, $forks)) ?></span>
        <?php endif; ?>
        <span class="dk-ext">
            <?php if (!$isLibrary && !empty($row['Org']['name']) && (int)($c['org_id'] ?? 0) !== (int)($c['orgc_id'] ?? 0)): ?>
                <span title="<?= h(__('Held by %s', $row['Org']['name'])) ?>"><i class="fas fa-building"></i><?= h($row['Org']['name']) ?></span>
            <?php endif; ?>
            <?php if ($source !== ''): ?>
                <?php if (preg_match('#^https?://#i', $source)): ?>
                    <a href="<?= h($source) ?>" target="_blank" rel="noopener noreferrer" title="<?= h(__('Source: %s', $source)) ?>"><i class="fas fa-book"></i><?= h($sourceLabel) ?></a>
                <?php else: ?>
                    <span title="<?= h(__('Source: %s', $source)) ?>"><i class="fas fa-book"></i><?= h($sourceLabel) ?></span>
                <?php endif; ?>
            <?php endif; ?>
        </span>
    </div>

    <dl class="dk-rows gxk-rows gck-rows">
        <?= $line('fas fa-equals', __('Synonyms'), count($synonyms), $synonymChips, __('No synonym'), implode(', ', $synonyms)) ?>
        <?= $line('fas fa-table-cells', __('Kill chain'), 0, $tacticChips, __('No kill chain phase')) ?>
        <?= $line('fas fa-diagram-project', __('Relations'), $facts['out_count'], $relationChips, __('No relation')) ?>
    </dl>

    <div class="dk-foot">
        <?= $count($events, $tagId ? $baseurl . '/events/index/searchtag:' . $tagId : '', 'misp-icon misp-icon-event misp-simple text-event', $ei->plural($events, '%s event carries it', '%s events carry it')) ?>
        <?= $count($attributes, $tagId ? $baseurl . '/attributes/index?tags=' . $tagId : '', 'misp-icon misp-icon-attribute misp-simple text-attribute', $ei->plural($attributes, '%s attribute carries it', '%s attributes carry it')) ?>
        <?= $count($relations, $viewUrl . '#cluster-relations', 'fas fa-diagram-project text-galaxy', $relationsTitle) ?>
        <?= $ei->distribution(EventCardTool::distribution((int)($c['distribution'] ?? 0), $row['SharingGroup'] ?? null)) ?>
    </div>
</article>
