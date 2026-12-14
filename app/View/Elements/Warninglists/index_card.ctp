<?php
/*
 * One warninglist in the card view of its index, wired in through
 * `card_element` (see genericElementsBS5/IndexTable/index_card). Built on the
 * events index's card (events-index-cards.css); its own parts are .wlk-* in
 * warninglists-index.css and come from the WarninglistProfile helper, which
 * the table and the list's own page share.
 *
 * $warninglistFacts (a sample of entries) comes from
 * WarninglistsController::index(); with a value search, $matchValues and
 * each row's value_matches say what hit.
 */
$w = $row['Warninglist'] ?? [];
if (empty($w['id'])) {
    return;
}
$wp = $this->WarninglistProfile;
$id = (int)$w['id'];
$viewUrl = $baseurl . '/warninglists/view/' . $id;
$fact = ($warninglistFacts ?? [])[$id] ?? ['sample' => []];
$description = trim((string)($w['description'] ?? ''));
$types = $wp->typesLane($w, 'dk-ctx', 'dd');
$sample = $wp->sample($fact['sample']);
$searched = !empty($matchValues);

$label = function ($icon, $text) {
    return '<dt class="dk-rl"><i class="' . $icon . '" aria-hidden="true"></i>' . h($text) . '</dt>';
};
?>
<article class="dk-card wlk-card<?= empty($w['enabled']) ? ' is-off' : '' ?>" data-warninglist-id="<?= $id ?>"
         data-dk-root="1" data-dk-label="<?= h(__('Attribute types of %s', $w['name'] ?? '')) ?>">
    <div class="dk-kick">
        <span class="dk-lead">
            <i class="fas fa-triangle-exclamation" aria-hidden="true"></i>
            <?php if (!empty($sections['selector'])): ?>
                <span class="dk-sel"><?= implode('', $sections['selector']) ?></span>
            <?php endif; ?>
        </span>
        <span class="dk-id">#<?= $id ?></span>
        <?= $wp->state($w) ?>
        <?= $wp->custom($w) ?>
        <?php if (!empty($sections['extra'])): ?>
            <div class="dk-menu"><?= implode('', $sections['extra']) ?></div>
        <?php endif; ?>
    </div>

    <div class="wlk-head">
        <?= $wp->tile($w) ?>
        <div class="wlk-name">
            <h3 class="dk-title">
                <a href="<?= h($viewUrl) ?>" title="<?= h($w['name'] ?? '') ?>"><?= h($w['name'] ?? '') ?></a>
            </h3>
            <span class="wlk-sub"><?= $wp->category($w) ?></span>
        </div>
    </div>
    <p class="wlk-desc" title="<?= h($description) ?>">
        <?= $description === '' ? '<span class="dk-none">' . h(__('No description')) . '</span>' : h($description) ?>
    </p>

    <dl class="dk-rows wlk-rows">
        <?php if ($searched): ?>
            <?= $label('fas fa-crosshairs', __('Matched')) ?>
            <dd class="dk-ctx"><?= $wp->matches($w['value_matches'] ?? [], count($matchValues) > 1) ?: '<span class="dk-none">' . h(__('Nothing')) . '</span>' ?></dd>
        <?php endif; ?>
        <?= $label('fas fa-filter', __('Matching')) ?>
        <dd class="dk-ctx"><?= $wp->matching($w) ?></dd>
        <?= $label('misp-icon misp-icon-attribute misp-simple', __('Checks')) ?>
        <?= $types === '' ? '<dd class="dk-ctx"><span class="dk-none">' . h(__('No attribute type')) . '</span></dd>' : $types ?>
        <?= $label('fas fa-list', __('Entries')) ?>
        <dd class="dk-ctx"><?= $sample === '' ? '<span class="dk-none">' . h(__('None')) . '</span>' : $sample ?></dd>
    </dl>

    <div class="dk-foot">
        <?= $wp->entries($w, $viewUrl . '#tab-entries') ?>
        <span class="dk-xtra"><?= $wp->version($w) ?></span>
    </div>
    <?= $wp->typesPopover($w) ?>
</article>
