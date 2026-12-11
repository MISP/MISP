<?php
/*
 * One auth key in the card view of the auth keys index, wired in through
 * `card_element` (see genericElementsBS5/IndexTable/index_card). Built on the
 * events index's card (events-index-cards.css); its own parts are .akk-* in
 * authkeys-index.css, drawn with the table by the AuthKeyProfile helper.
 *
 * $showUser names whose key it is when the index spans several users;
 * $showSeen and $usageEnabled follow the instance's IP and usage logging;
 * $userUrl links the owner, %id% its id.
 */
App::uses('EventCardTool', 'Tools/EventOverview');

$key = $row['AuthKey'] ?? [];
if (empty($key['id'])) {
    return;
}
$ak = $this->AuthKeyProfile;
$id = (int)$key['id'];
$created = (int)($key['created'] ?? 0);
$life = $ak->lifetime($key);
$allowed = $ak->ips($key['allowed_ips'] ?? null);
$seen = $ak->ips($key['unique_ips'] ?? null);
$comment = trim((string)($key['comment'] ?? ''));
$user = $row['User'] ?? [];

$lane = function (array $ips, $class, $empty) use ($ak) {
    if (empty($ips)) {
        return '<dd class="dk-ctx">' . $empty . '</dd>';
    }
    return '<dd class="dk-ctx" title="' . h(implode("\n", $ips)) . '"><span class="akk-lane">'
        . $ak->ipChips($ips, $class) . '</span></dd>';
};
$label = function ($icon, $text, $n) {
    return '<dt class="dk-rl"><i class="' . $icon . '" aria-hidden="true"></i>' . h($text)
        . ($n ? ' <small>' . (int)$n . '</small>' : '') . '</dt>';
};
?>
<article class="dk-card akk-card <?= h($life['state']) ?><?= empty($key['read_only']) ? '' : ' is-ro' ?>" data-authkey-id="<?= $id ?>">
    <div class="dk-kick">
        <span class="dk-lead">
            <i class="fas fa-key" aria-hidden="true"></i>
            <?php if (!empty($sections['selector'])): ?>
                <span class="dk-sel"><?= implode('', $sections['selector']) ?></span>
            <?php endif; ?>
        </span>
        <span class="dk-id">#<?= $id ?></span>
        <?php if ($life['state'] === 'is-over'): ?>
            <span class="akk-state is-over" title="<?= h($life['end'][2]) ?>"><i class="fas fa-ban" aria-hidden="true"></i><?= h(__('Expired')) ?></span>
        <?php elseif ($life['state'] === 'is-soon'): ?>
            <span class="akk-state is-soon" title="<?= h($life['end'][2]) ?>"><i class="fas fa-hourglass-half" aria-hidden="true"></i><?= h(__n('%s day left', '%s days left', $life['days_left'], $life['days_left'])) ?></span>
        <?php endif; ?>
        <?php if (!empty($sections['extra'])): ?>
            <div class="dk-menu"><?= implode('', $sections['extra']) ?></div>
        <?php endif; ?>
    </div>

    <div class="akk-head">
        <span class="akk-glyph" aria-hidden="true"><i class="fas fa-key"></i></span>
        <div class="akk-name">
            <h3 class="dk-title">
                <a href="<?= h($baseurl . '/auth_keys/view/' . $id) ?>" aria-label="<?= h(__('Auth key #%s', $id)) ?>"><?= $ak->masked($key) ?></a>
            </h3>
            <?php if ($comment === ''): ?>
                <span class="dk-none akk-nocomment"><?= h(__('No comment')) ?></span>
            <?php else: ?>
                <?= $this->element('genericElementsBS5/Badges/comment', ['comment' => $comment, 'class' => 'akk-comment']) ?>
            <?php endif; ?>
        </div>
    </div>

    <?php if (!empty($showUser) && !empty($user['email'])): ?>
        <div class="dk-org akk-owner<?= empty($user['disabled']) ? '' : ' is-off' ?>">
            <?= $this->UserProfile->avatar($user, 'is-sm') ?>
            <a href="<?= h(str_replace('%id%', (int)$user['id'], $userUrl ?? ($baseurl . '/users/view/%id%'))) ?>" title="<?= h(__('Belongs to %s', $user['email'])) ?>"><?= h($user['email']) ?></a>
            <?= $this->UserProfile->states($user, ['status' => true]) ?>
        </div>
    <?php endif; ?>

    <div class="akk-life <?= h($life['state']) ?>">
        <?= $ak->lifeBar($life) ?>
        <div class="akk-life-t">
            <?php if ($created): ?>
                <span title="<?= h(__('Created on %s', date('Y-m-d H:i', $created))) ?>"><i class="fa-regular fa-calendar-plus" aria-hidden="true"></i><?= h(__('Created %s', EventCardTool::ago($created, time()))) ?></span>
            <?php endif; ?>
            <?= $ak->lifeEnd($life) ?>
        </div>
    </div>

    <dl class="dk-rows akk-rows">
        <?= $label('fas fa-shield-halved', __('Allowed from'), count($allowed)) ?>
        <?= $lane($allowed, 'is-allowed', '<span class="dk-none"><i class="fas fa-globe" aria-hidden="true"></i> ' . h(__('Any address')) . '</span>') ?>
        <?php if (!empty($showSeen)): ?>
            <?= $label('fas fa-location-dot', __('Seen from'), count($seen)) ?>
            <?= $lane($seen, 'is-seen', '<span class="dk-none">' . h(__('No address recorded yet')) . '</span>') ?>
        <?php endif; ?>
    </dl>

    <div class="dk-foot">
        <?php if (!empty($usageEnabled)): ?>
            <?= $ak->lastUsed($key['last_used'] ?? null) ?>
        <?php endif; ?>
        <?php if (!empty($key['read_only'])): ?>
            <span class="akk-mode is-ro" title="<?= h(__('Can query, cannot change anything')) ?>"><i class="fas fa-lock" aria-hidden="true"></i><?= h(__('Read only')) ?></span>
        <?php else: ?>
            <span class="akk-mode" title="<?= h(__('Acts with all of its user\'s rights')) ?>"><i class="fas fa-lock-open" aria-hidden="true"></i><?= h(__('Read and write')) ?></span>
        <?php endif; ?>
    </div>
</article>
