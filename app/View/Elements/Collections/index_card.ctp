<?php
/*
 * One collection in the card view of its index, wired in through
 * `card_element` (see genericElementsBS5/IndexTable/index_card). Built on
 * the index card (index-cards.css) and its shared parts; its own parts are
 * .cok-* in collections-index.css and come from the CollectionProfile
 * helper, whose publish state the table shares.
 */
App::uses('EventCardTool', 'Tools/EventOverview');

$collection = $row['Collection'] ?? [];
if (empty($collection['id'])) {
    return;
}
$cp = $this->CollectionProfile;
$ei = $this->EventIndex;
$id = (int)$collection['id'];
$url = $baseurl . '/collections/view/' . $id;
$name = (string)($collection['name'] ?? '');
$description = trim((string)($collection['description'] ?? ''));
$orgc = $row['Orgc'] ?? [];
$modified = strtotime((string)($collection['modified'] ?? '')) ?: 0;
$created = strtotime((string)($collection['created'] ?? '')) ?: 0;

$count = function ($n, $icon, $title) {
    $n = (int)$n;
    return sprintf(
        '<span class="dk-n%s" title="%s">%s<b>%s</b></span>',
        $n ? '' : ' is-zero',
        h($title),
        $icon,
        h(EventCardTool::compactCount($n))
    );
};
$members = (int)($collection['element_count'] ?? 0);
$graphs = (int)($collection['graph_count'] ?? 0);
?>
<article class="dk-card is-entry cok-card" data-collection-id="<?= $id ?>">
    <div class="dk-kick">
        <span class="dk-lead">
            <i class="fas fa-folder-open" aria-hidden="true"></i>
            <?php if (!empty($sections['selector'])): ?>
                <span class="dk-sel"><?= implode('', $sections['selector']) ?></span>
            <?php endif; ?>
        </span>
        <span class="dk-id">#<?= $id ?></span>
        <?= $cp->statePill($collection) ?>
        <?php if (!empty($sections['extra'])): ?>
            <div class="dk-menu"><?= implode('', $sections['extra']) ?></div>
        <?php endif; ?>
    </div>
    <h3 class="dk-title is-line"><a href="<?= h($url) ?>" title="<?= h($name) ?>"><?= h($name) ?></a></h3>
    <p class="dk-desc" title="<?= h($description) ?>">
        <?= $description === '' ? '<span class="dk-none">' . h(__('No description')) . '</span>' : h($description) ?>
    </p>
    <div class="dk-org">
        <?php if (!empty($orgc['name'])): ?>
            <?= $this->element('genericElementsBS5/Badges/organisation', ['org' => $orgc, 'orgTitle' => __('Created by %s', $orgc['name'])]) ?>
        <?php endif; ?>
    </div>
    <div class="dk-meta">
        <?= $cp->type($collection) ?>
        <?= $cp->analysis($collection) ?>
        <?php if ($modified): ?>
            <span class="dk-when" title="<?= h(__('Last change %s', $ei->utc($modified)) . ($created ? ' · ' . __('created %s', $ei->utc($created)) : '')) ?>"><i class="fas fa-pen"></i><?= h(EventCardTool::ago($modified, time())) ?></span>
        <?php endif; ?>
    </div>
    <div class="dk-rows">
        <div class="dk-rl"><i class="fas fa-box-open"></i><?= h(__('Holds')) ?></div>
        <div class="dk-ctx cok-kinds"><?= $cp->holds($collection) ?></div>
    </div>
    <div class="dk-foot">
        <?= $count($members, '<i class="fas fa-cubes"></i>', __n('%s member', '%s members', $members, number_format($members))) ?>
        <?= $count($graphs, '<i class="misp-icon misp-icon-analyst-graph misp-simple text-analystGraph"></i>', __n('%s saved graph', '%s saved graphs', $graphs, $graphs)) ?>
        <?= $ei->distribution(EventCardTool::distribution((int)($collection['distribution'] ?? 0), $row['SharingGroup'] ?? null)) ?>
    </div>
</article>
