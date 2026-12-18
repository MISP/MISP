<?php
/*
 * One linked TAXII server in the card view of its index, wired in through
 * `card_element` (see genericElementsBS5/IndexTable/index_card). Built on
 * the index card (index-cards.css) and its shared parts; its own parts are
 * .txs-* in taxii-servers-index.css. Both come from the TaxiiServerProfile
 * helper, which the table shares.
 */
$server = $row['TaxiiServer'] ?? [];
if (empty($server['id'])) {
    return;
}
$tp = $this->TaxiiServerProfile;
$id = (int)$server['id'];
$url = $baseurl . '/taxiiServers/view/' . $id;
$name = (string)($server['name'] ?? '');
$description = trim((string)($server['description'] ?? ''));
?>
<article class="dk-card is-entry txs-card<?= empty($server['enabled']) ? ' is-off' : '' ?>" data-taxii-server-id="<?= $id ?>">
    <div class="dk-kick">
        <span class="dk-lead">
            <i class="fas fa-cloud" aria-hidden="true"></i>
            <?php if (!empty($sections['selector'])): ?>
                <span class="dk-sel"><?= implode('', $sections['selector']) ?></span>
            <?php endif; ?>
        </span>
        <span class="dk-id">#<?= $id ?></span>
        <?= $tp->state($server) ?>
        <?php if (!empty($sections['extra'])): ?>
            <div class="dk-menu"><?= implode('', $sections['extra']) ?></div>
        <?php endif; ?>
    </div>
    <h3 class="dk-title is-line"><a href="<?= h($url) ?>" title="<?= h($name) ?>"><?= h($name) ?></a></h3>
    <p class="dk-desc" title="<?= h($description) ?>">
        <?= $description === '' ? '<span class="dk-none">' . h(__('No description')) . '</span>' : h($description) ?>
    </p>
    <div class="dk-org"><?= $tp->owner($server, $taxiiOwners ?? []) ?></div>
    <div class="dk-rows">
        <div class="dk-rl"><i class="fas fa-folder-open"></i><?= h(__('Collection')) ?></div>
        <div class="dk-ctx"><?= $tp->collection($server) ?></div>
        <div class="dk-rl"><i class="fas fa-filter"></i><?= h(__('Pushes')) ?></div>
        <div class="dk-ctx txs-filters"><?= $tp->filters($server) ?></div>
    </div>
    <div class="dk-foot">
        <?= $tp->endpoint($server) ?>
        <?= $tp->auth($server) ?>
    </div>
</article>
