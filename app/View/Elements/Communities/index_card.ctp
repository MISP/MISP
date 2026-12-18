<?php
/*
 * One community in the card view of its index, wired in through
 * `card_element` (see genericElementsBS5/IndexTable/index_card). Built on
 * the index card (index-cards.css) and its shared parts; its own parts are
 * .cyk-* in communities-index.css and come from the CommunityProfile helper.
 */
$id = (int)($row['id'] ?? 0);
if ($id === 0) {
    return;
}
$cp = $this->CommunityProfile;
$url = $baseurl . '/communities/view/' . $id;
$name = $cp->stated($row, 'name');
$description = $cp->stated($row, 'description');
$sector = $cp->stated($row, 'sector');
$scope = $cp->stated($row, 'scope_of_data_to_be_shared');
$meta = $cp->country($row, $communityCountries ?? []) . $cp->type($row);
$contact = $cp->contact($row, $url);

$line = function ($icon, $label, $text, $empty) {
    return '<div class="dk-rl"><i class="' . h($icon) . '"></i>' . h($label) . '</div>'
        . '<div class="dk-ctx">' . ($text === ''
            ? '<span class="dk-none">' . h($empty) . '</span>'
            : '<span class="dk-text" title="' . h($text) . '">' . h($text) . '</span>') . '</div>';
};
?>
<article class="dk-card is-entry cyk-card" data-community-id="<?= $id ?>">
    <div class="dk-kick">
        <span class="dk-lead">
            <i class="fas fa-users" aria-hidden="true"></i>
            <?php if (!empty($sections['selector'])): ?>
                <span class="dk-sel"><?= implode('', $sections['selector']) ?></span>
            <?php endif; ?>
        </span>
        <span class="dk-id">#<?= $id ?></span>
        <?= $cp->vetted($row) ?>
        <?php if (!empty($sections['extra'])): ?>
            <div class="dk-menu"><?= implode('', $sections['extra']) ?></div>
        <?php endif; ?>
    </div>
    <h3 class="dk-title"><a href="<?= h($url) ?>" title="<?= h($name) ?>"><?= h($name) ?></a></h3>
    <p class="dk-desc" title="<?= h($description) ?>">
        <?= $description === '' ? '<span class="dk-none">' . h(__('No description')) . '</span>' : h($description) ?>
    </p>
    <div class="dk-org"><?= $cp->host($row, $communityHosts ?? []) ?></div>
    <?php if ($meta !== ''): ?>
        <div class="dk-meta"><?= $meta ?></div>
    <?php endif; ?>
    <div class="dk-rows">
        <?= $line('fas fa-industry', __('Sector'), $sector, __('Not stated')) ?>
        <?= $line('fas fa-share-nodes', __('Shares'), $scope, __('Not stated')) ?>
    </div>
    <div class="dk-foot">
        <?= $cp->site($row) ?>
        <?php if ($contact !== ''): ?>
            <span class="cyk-contact"><?= $contact ?></span>
        <?php endif; ?>
        <?= $cp->joining($row) ?>
    </div>
</article>
