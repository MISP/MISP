<?php
/*
 * One linked Cerebrate in the card view of its index, wired in through
 * `card_element` (see genericElementsBS5/IndexTable/index_card). Built on
 * the index card (index-cards.css) and its shared parts; its own parts are
 * .cbk-* in cerebrates-index.css. Both come from the CerebrateProfile
 * helper, which the table shares.
 */
$cerebrate = $row['Cerebrate'] ?? [];
if (empty($cerebrate['id'])) {
    return;
}
$cp = $this->CerebrateProfile;
$id = (int)$cerebrate['id'];
$url = $baseurl . '/cerebrates/view/' . $id;
$name = (string)($cerebrate['name'] ?? '');
$description = trim((string)($cerebrate['description'] ?? ''));
$owner = $row['Organisation'] ?? [];
?>
<article class="dk-card is-entry cbk-card<?= $cp->hasKey($cerebrate) ? '' : ' is-keyless' ?>" data-cerebrate-id="<?= $id ?>">
    <div class="dk-kick">
        <span class="dk-lead">
            <i class="fas fa-brain" aria-hidden="true"></i>
            <?php if (!empty($sections['selector'])): ?>
                <span class="dk-sel"><?= implode('', $sections['selector']) ?></span>
            <?php endif; ?>
        </span>
        <span class="dk-id">#<?= $id ?></span>
        <?php if (!empty($sections['extra'])): ?>
            <div class="dk-menu"><?= implode('', $sections['extra']) ?></div>
        <?php endif; ?>
    </div>
    <h3 class="dk-title is-line"><a href="<?= h($url) ?>" title="<?= h($name) ?>"><?= h($name) ?></a></h3>
    <p class="dk-desc" title="<?= h($description) ?>">
        <?= $description === '' ? '<span class="dk-none">' . h(__('No description')) . '</span>' : h($description) ?>
    </p>
    <div class="dk-org">
        <?php if (!empty($owner['id'])): ?>
            <?= $this->element('genericElementsBS5/Badges/organisation', ['org' => $owner, 'orgTitle' => __('Set up this connection')]) ?>
        <?php else: ?>
            <span class="dk-none"><?= h(__('System')) ?></span>
        <?php endif; ?>
    </div>
    <div class="dk-rows">
        <div class="dk-rl"><i class="fas fa-circle-arrow-down"></i><?= h(__('Pulls')) ?></div>
        <div class="dk-ctx"><?= $cp->pulls($cerebrate) ?></div>
        <div class="dk-rl"><i class="fas fa-diagram-project"></i><?= h(__('Route')) ?></div>
        <div class="dk-ctx"><?= $cp->route($cerebrate) ?></div>
    </div>
    <div class="dk-foot">
        <?= $cp->endpoint($cerebrate) ?>
        <?= $cp->keyState($cerebrate) ?>
    </div>
</article>
