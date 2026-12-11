<?php
/*
 * One object relationship in the card view of its index, wired in through
 * `card_element` (see genericElementsBS5/IndexTable/index_card). Built on the
 * events index's card (events-index-cards.css); its own parts are .ork-* in
 * object-relationships-index.css and come from the
 * ObjectRelationshipProfile helper.
 *
 * $relationshipLibrary (ObjectRelationship::library()) tells library
 * relationships from custom ones. A relationship has no page of its own.
 */
$r = $row ?? [];
if (empty($r['id'])) {
    return;
}
$rp = $this->ObjectRelationshipProfile;
$library = $relationshipLibrary ?? ['version' => null, 'names' => []];
$id = (int)$r['id'];
$name = (string)($r['name'] ?? '');
$description = trim((string)($r['description'] ?? ''));
$formats = $rp->formats($r);
$total = (int)($r['usage_all'] ?? 0);
?>
<article class="dk-card ork-card<?= empty($r['highlighted']) ? '' : ' is-hl' ?>" data-relationship-id="<?= $id ?>">
    <div class="dk-kick">
        <span class="dk-lead">
            <i class="fas fa-arrow-right-long" aria-hidden="true"></i>
            <?php if (!empty($sections['selector'])): ?>
                <span class="dk-sel"><?= implode('', $sections['selector']) ?></span>
            <?php endif; ?>
        </span>
        <span class="dk-id">#<?= $id ?></span>
        <?= $rp->highlighted($r) ?>
        <?= $rp->custom($r, $library) ?>
        <?php if (!empty($sections['extra'])): ?>
            <div class="dk-menu"><?= implode('', $sections['extra']) ?></div>
        <?php endif; ?>
    </div>

    <div class="ork-head">
        <span class="ork-tile" aria-hidden="true"><i class="fas fa-arrow-right-long"></i></span>
        <div class="ork-name">
            <h3 class="dk-title"><span title="<?= h($name) ?>"><?= h($name) ?></span></h3>
            <span class="ork-meta"><?= $rp->origin($r, $library) ?></span>
        </div>
    </div>
    <p class="ork-desc" title="<?= h($description) ?>">
        <?= $description === '' ? '<span class="dk-none">' . h(__('No description')) . '</span>' : h($description) ?>
    </p>

    <dl class="dk-rows ork-rows">
        <dt class="dk-rl"><i class="fas fa-file-code" aria-hidden="true"></i><?= h(__('Formats')) ?></dt>
        <dd class="dk-ctx"><?= $formats === '' ? '<span class="dk-none">' . h(__('None declared')) . '</span>' : $formats ?></dd>
    </dl>

    <div class="dk-foot">
        <?= $rp->usage($r, 'object_reference') ?>
        <?= $rp->usage($r, 'tag_relationship') ?>
        <?= $rp->usage($r, 'analyst_relationship') ?>
        <?php if (!$total): ?>
            <span class="dk-xtra"><span class="ork-unused" title="<?= h(__('No object reference, tag or analyst relationship uses it')) ?>"><?= h(__('Unused')) ?></span></span>
        <?php endif; ?>
    </div>
</article>
