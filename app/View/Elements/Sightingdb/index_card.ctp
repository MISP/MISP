<?php
/*
 * One SightingDB connection in the card view of its index, wired in
 * through `card_element` (see genericElementsBS5/IndexTable/index_card).
 * Built on the index card (index-cards.css) and its shared parts; its own
 * parts are .sdk-* in sightingdb-index.css. Both come from the
 * SightingdbProfile helper, which the table shares. It has no page of its own: the title is
 * not a link, and the test and search sit on the card.
 */
$sightingdb = $row['Sightingdb'] ?? [];
if (empty($sightingdb['id'])) {
    return;
}
$sp = $this->SightingdbProfile;
$id = (int)$sightingdb['id'];
$name = (string)($sightingdb['name'] ?? '');
$description = trim((string)($sightingdb['description'] ?? ''));
?>
<article class="dk-card is-entry sdk-card<?= empty($sightingdb['enabled']) ? ' is-off' : '' ?>" data-sightingdb-id="<?= $id ?>">
    <div class="dk-kick">
        <span class="dk-lead">
            <i class="misp-icon misp-icon-sighting misp-simple" aria-hidden="true"></i>
            <?php if (!empty($sections['selector'])): ?>
                <span class="dk-sel"><?= implode('', $sections['selector']) ?></span>
            <?php endif; ?>
        </span>
        <span class="dk-id">#<?= $id ?></span>
        <?= $sp->state($sightingdb) ?>
        <?php if (!empty($sections['extra'])): ?>
            <div class="dk-menu"><?= implode('', $sections['extra']) ?></div>
        <?php endif; ?>
    </div>
    <h3 class="dk-title is-line"><span title="<?= h($name) ?>"><?= h($name) ?></span></h3>
    <p class="dk-desc" title="<?= h($description) ?>">
        <?= $description === '' ? '<span class="dk-none">' . h(__('No description')) . '</span>' : h($description) ?>
    </p>
    <div class="dk-org"><?= $sp->owner($sightingdb, $sightingdbOwners ?? []) ?></div>
    <div class="dk-rows">
        <div class="dk-rl"><i class="fas fa-folder-tree"></i><?= h(__('Namespace')) ?></div>
        <div class="dk-ctx"><?= $sp->namespaceName($sightingdb) ?></div>
        <div class="dk-rl"><i class="fas fa-users"></i><?= h(__('Open to')) ?></div>
        <div class="dk-ctx"><?= $sp->audience($sightingdb) ?></div>
    </div>
    <?= $sp->probe($row, $baseurl) ?>
    <div class="dk-foot">
        <?= $sp->endpoint($sightingdb) ?>
        <?php if (!empty($sightingdb['skip_proxy'])): ?>
            <span class="sdk-flag" role="img" title="<?= h(__('Reached directly, ignoring the configured proxy')) ?>" aria-label="<?= h(__('Proxy skipped')) ?>"><i class="fas fa-diagram-project"></i></span>
        <?php endif; ?>
    </div>
</article>
