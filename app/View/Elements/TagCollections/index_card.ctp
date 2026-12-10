<?php
/*
 * One tag collection in the card view of its index, wired in through
 * `card_element` (see genericElementsBS5/IndexTable/index_card). The events
 * index's card (events-index-cards.css): what the collection holds reads in
 * the same lanes and markings, from $row['EventCard']
 * (TagCollection::indexCards()). Its own parts are .tck-* in
 * tag-collections-index.css.
 */
App::uses('EventCardTool', 'Tools/EventOverview');

$collection = $row['TagCollection'] ?? [];
$card = $row['EventCard'] ?? null;
if (empty($collection['id']) || $card === null) {
    return;
}
$ei = $this->EventIndex;
$id = (int)$collection['id'];
$rows = $card['rows'];
$description = trim((string)($collection['description'] ?? ''));
$org = $row['Organisation'] ?? [];
$email = $row['User']['email'] ?? null;

$line = function ($lane, $count, array $chips, $empty) use ($ei) {
    $html = '<div class="dk-rl">' . $ei->laneIcon($lane) . h($ei->laneLabel($lane)) . ($count ? ' <small>' . (int)$count . '</small>' : '') . '</div>';
    if (empty($chips)) {
        return $html . '<div class="dk-ctx"><span class="dk-none">' . h($empty) . '</span></div>';
    }
    return $html . '<div class="dk-ctx" data-dk-lane="' . h($lane) . '">' . $ei->chips($lane, $chips) . '</div>';
};
$count = function ($n, $icon, $title) {
    return sprintf(
        '<span class="dk-n%s" title="%s">%s<b>%s</b></span>',
        $n ? '' : ' is-zero',
        h($title),
        $icon,
        h(EventCardTool::compactCount((int)$n))
    );
};
$galaxies = array_values($card['galaxies'] ?? []);
?>
<article class="dk-card tck-card" data-dk-root="1" data-collection-id="<?= $id ?>">
    <div class="dk-kick">
        <span class="dk-lead">
            <i class="fas fa-layer-group" aria-hidden="true"></i>
            <?php if (!empty($sections['selector'])): ?>
                <span class="dk-sel"><?= implode('', $sections['selector']) ?></span>
            <?php endif; ?>
        </span>
        <span class="dk-id">#<?= $id ?></span>
        <?php if (empty($card['tags']) && empty($card['clusters'])): ?>
            <span class="tck-state" title="<?= h(__('Attaching it adds nothing')) ?>"><?= h(__('Empty')) ?></span>
        <?php endif; ?>
        <?php if (!empty($sections['extra'])): ?>
            <div class="dk-menu"><?= implode('', $sections['extra']) ?></div>
        <?php endif; ?>
    </div>
    <h3 class="dk-title"><span title="<?= h($collection['name']) ?>"><?= h($collection['name']) ?></span></h3>
    <p class="tck-desc" title="<?= h($description) ?>">
        <?= $description === '' ? '<span class="dk-none">' . h(__('No description')) . '</span>' : h($description) ?>
    </p>
    <div class="dk-org">
        <?php if (!empty($org['name'])): ?>
            <?= $this->element('genericElementsBS5/Badges/organisation', ['org' => $org, 'orgTitle' => __('Created by %s', $org['name'])]) ?>
        <?php endif; ?>
        <span class="dk-marks"><?= $ei->markings($card['markings'], $markingFilter ?? null) ?></span>
    </div>
    <div class="dk-meta">
        <?php if ($email !== null): ?>
            <span title="<?= h(__('Created by %s', $email)) ?>"><i class="fas fa-user"></i><?= h($email) ?></span>
        <?php endif; ?>
        <?php if (!empty($galaxies)): ?>
            <span class="tck-gx" title="<?= h(implode("\n", $galaxies)) ?>"><i class="misp-icon misp-icon-galaxy misp-simple"></i><?= h(implode(', ', $galaxies)) ?></span>
        <?php endif; ?>
    </div>
    <div class="dk-rows">
        <?= $line('attribution', $rows['attribution_count'], $rows['attribution'], __('None')) ?>
        <?= $line('behaviour', $rows['technique_count'], $rows['behaviour'], '—') ?>
        <?= $line('classification', 0, $rows['classification'], '—') ?>
    </div>
    <?= $ei->contextTemplate($card['subject'], $rows) ?>
    <div class="dk-foot">
        <?= $count($card['tags'] ?? 0, '<i class="fas fa-tag tck-ic-tag"></i>', $ei->plural((int)($card['tags'] ?? 0), '%s tag', '%s tags')) ?>
        <?= $count($card['clusters'] ?? 0, '<i class="misp-icon misp-icon-galaxy misp-simple text-galaxy"></i>', $ei->plural((int)($card['clusters'] ?? 0), '%s galaxy cluster', '%s galaxy clusters')) ?>
        <?= $this->element('genericElementsBS5/IndexTable/Fields/tag_collection_shared', ['row' => $row, 'field' => [], 'viewMode' => 'card']) ?>
    </div>
</article>
