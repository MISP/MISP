<?php
/*
 * One organisation in the card view of the organisations index, wired in
 * through `card_element` (see genericElementsBS5/IndexTable/index_card).
 * Built on the events index's card (events-index-cards.css); its own parts
 * are .ogk-* in organisations-index.css. Local and remote read as on the
 * organisation's own page; local/remote, users, country and domains come
 * from the OrgProfile helper, which the table shares.
 *
 * $meOrgId marks the reader's own organisation; $canListUsers says whether
 * the reader may open the users index on a given organisation.
 */
App::uses('EventCardTool', 'Tools/EventOverview');

$org = $row['Organisation'] ?? [];
if (empty($org['id'])) {
    return;
}
$id = (int)$org['id'];
$local = !empty($org['local']);
$mine = isset($meOrgId) && (string)$meOrgId === (string)$id;
$profile = implode(' · ', array_filter([trim((string)($org['type'] ?? '')), trim((string)($org['sector'] ?? ''))], 'strlen'));
$description = trim((string)($org['description'] ?? ''));
$grading = $this->OrgGrade->reading();
$created = empty($org['date_created']) ? false : strtotime($org['date_created']);
$op = $this->OrgProfile;
$domains = $op->domains($org);
$country = $op->country($org);
$usersUrl = !empty($canListUsers) && $canListUsers($org) ? $baseurl . '/admin/users/index/searchorg:' . $id : null;
$contacts = array_values(array_filter(array_map('trim', preg_split('/\r\n|\r|\n/', (string)($org['contacts'] ?? ''))), 'strlen'));

$label = function ($icon, $text) {
    return '<dt class="dk-rl"><i class="' . $icon . '" aria-hidden="true"></i>' . h($text) . '</dt>';
};
?>
<article class="dk-card ogk-card <?= $local ? 'is-local' : 'is-remote' ?>" data-org-id="<?= $id ?>">
    <div class="dk-kick">
        <span class="dk-lead">
            <i class="fas fa-building" aria-hidden="true"></i>
            <?php if (!empty($sections['selector'])): ?>
                <span class="dk-sel"><?= implode('', $sections['selector']) ?></span>
            <?php endif; ?>
        </span>
        <span class="dk-id">#<?= $id ?></span>
        <?= $op->state($org) ?>
        <?= $mine ? $op->mine() : '' ?>
        <?php if (!empty($sections['extra'])): ?>
            <div class="dk-menu"><?= implode('', $sections['extra']) ?></div>
        <?php endif; ?>
    </div>

    <div class="ogk-head">
        <span class="org-id-mark ogk-mark"><?= $this->EventIndex->orgTile($org, 40) ?><?= $this->OrgGrade->badge($org, $grading) ?></span>
        <div class="ogk-name">
            <h3 class="dk-title">
                <a href="<?= h($baseurl . '/organisations/view/' . $id) ?>" title="<?= h($org['name'] ?? '') ?>"><?= h($org['name'] ?? '') ?></a>
            </h3>
            <?php if ($profile === ''): ?>
                <span class="ogk-profile is-none"><?= h(__('No type or sector')) ?></span>
            <?php else: ?>
                <span class="ogk-profile" title="<?= h($profile) ?>"><?= h($profile) ?></span>
            <?php endif; ?>
        </div>
    </div>

    <?php if ($description !== ''): ?>
        <p class="ogk-desc" title="<?= h($description) ?>"><?= h($description) ?></p>
    <?php endif; ?>

    <dl class="dk-rows ogk-rows">
        <?= $label('fas fa-flag', __('Country')) ?>
        <dd class="dk-ctx">
            <?php if ($country === ''): ?>
                <span class="dk-none"><?= h(__('Not set')) ?></span>
            <?php else: ?>
                <?= $country ?>
            <?php endif; ?>
        </dd>
        <?php if ($domains !== ''): ?>
            <?= $label('fas fa-at', __('Email domains')) ?>
            <dd class="dk-ctx"><?= $domains ?></dd>
        <?php endif; ?>
        <?= $label('fas fa-address-book', __('Contacts')) ?>
        <dd class="dk-ctx">
            <?php if (empty($contacts)): ?>
                <span class="dk-none"><?= h(__('None given')) ?></span>
            <?php else: ?>
                <span class="ogk-contact" title="<?= h(implode("\n", $contacts)) ?>"><?= h($contacts[0]) ?></span>
                <?php if (count($contacts) > 1): ?>
                    <span class="dk-chip ogk-more" title="<?= h(implode("\n", array_slice($contacts, 1))) ?>">+<?= count($contacts) - 1 ?></span>
                <?php endif; ?>
            <?php endif; ?>
        </dd>
    </dl>

    <div class="dk-foot">
        <?= $op->users($org, $usersUrl) ?>
        <span class="dk-xtra">
            <?php if ($created): ?>
                <span title="<?= h(empty($org['created_by_email'])
                    ? __('Added on %s', date('Y-m-d H:i', $created))
                    : __('Added on %s by %s', date('Y-m-d H:i', $created), $org['created_by_email'])) ?>"><i class="fa-regular fa-calendar-plus" aria-hidden="true"></i> <?= h(__('Added %s', EventCardTool::ago($created, time()))) ?></span>
            <?php endif; ?>
            <?php if (!empty($showUuid) && !empty($org['uuid'])): ?>
                <button type="button" class="ogk-uuid" title="<?= h(__('Copy the UUID %s', $org['uuid'])) ?>"
                        data-copy-value="<?= h($org['uuid']) ?>" data-copy-msg="<?= h(__('UUID copied to clipboard')) ?>"
                        onclick="copyValueToClipboard(this.dataset.copyValue, this.dataset.copyMsg)"><i class="far fa-copy" aria-hidden="true"></i><?= h(__('UUID')) ?></button>
            <?php endif; ?>
        </span>
    </div>
</article>
