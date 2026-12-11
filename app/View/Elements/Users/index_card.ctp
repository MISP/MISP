<?php
/*
 * One user in the card view of the users index, wired in through
 * `card_element` (see genericElementsBS5/IndexTable/index_card). Built on the
 * events index's card (events-index-cards.css); its own parts are .usk-* in
 * users-index.css, drawn with the table by the UserProfile helper.
 *
 * $keyCounts (user id => live auth keys) and $notificationKeys come from the
 * controller; $security says which sign-in and encryption options the
 * instance offers.
 */
App::uses('EventCardTool', 'Tools/EventOverview');

$user = $row['User'] ?? [];
if (empty($user['id'])) {
    return;
}
$up = $this->UserProfile;
$id = (int)$user['id'];
$role = $row['Role'] ?? [];
$org = $row['Organisation'] ?? [];
$server = !empty($user['server_id']) && !empty($row['Server']['name']) ? $row['Server']['name'] : null;
$glyph = empty($role['name']) ? null : $this->RoleGlyph->get($role);
$email = (string)($user['email'] ?? '');
$viewUrl = $baseurl . '/admin/users/view/' . $id;

$keys = isset($keyCounts[$id]) ? (int)$keyCounts[$id] : null;
$notifications = $up->notifications($user, $notificationKeys ?? ['autoalert']);
$created = (int)($user['date_created'] ?? 0);
?>
<article class="dk-card usk-card<?= empty($user['disabled']) ? '' : ' is-off' ?>" data-user-id="<?= $id ?>">
    <div class="dk-kick">
        <span class="dk-lead">
            <i class="fas fa-user" aria-hidden="true"></i>
            <?php if (!empty($sections['selector'])): ?>
                <span class="dk-sel"><?= implode('', $sections['selector']) ?></span>
            <?php endif; ?>
        </span>
        <span class="dk-id">#<?= $id ?></span>
        <span class="usk-flags"><?= $up->states($user, [
            'status' => true,
            'me' => $meId ?? null,
            'monitoring' => !empty($monitoring),
            'server' => $server,
        ]) ?></span>
        <?php if (!empty($sections['extra'])): ?>
            <div class="dk-menu"><?= implode('', $sections['extra']) ?></div>
        <?php endif; ?>
    </div>

    <div class="usk-head">
        <?= $up->avatar($user) ?>
        <div class="usk-name">
            <h3 class="dk-title">
                <a href="<?= h($viewUrl) ?>" title="<?= h($email) ?>"><?= h($up->name($email)) ?></a>
            </h3>
            <span class="usk-mail" title="<?= h($email) ?>"><?= h($email) ?></span>
        </div>
    </div>

    <div class="dk-org usk-org">
        <?= $this->element('genericElementsBS5/Badges/organisation', ['org' => $org, 'orgSize' => 20]) ?>
        <?php if ($glyph): ?>
            <a class="dk-chip usk-role" href="<?= h($baseurl . '/roles/view/' . (int)$role['id']) ?>" style="--rc: <?= h($glyph['colour']) ?>; --rt: <?= h($glyph['tint']) ?>;" title="<?= h(__('Role: %s', $role['name'])) ?>">
                <i class="<?= h($glyph['icon']) ?>" aria-hidden="true"></i><span><?= h($role['name']) ?></span>
            </a>
        <?php endif; ?>
    </div>

    <dl class="dk-rows usk-rows">
        <dt class="dk-rl"><i class="fas fa-right-to-bracket" aria-hidden="true"></i><?= h(__('Signed in')) ?></dt>
        <dd class="dk-ctx"><?= $up->signIn($user, $meId ?? null) ?></dd>
        <dt class="dk-rl"><i class="fas fa-code" aria-hidden="true"></i><?= h(__('API')) ?></dt>
        <dd class="dk-ctx"><?= $up->api($user, $role) ?></dd>
        <dt class="dk-rl"><i class="fas fa-shield-halved" aria-hidden="true"></i><?= h(__('Security')) ?></dt>
        <dd class="dk-ctx usk-secs"><?= $up->security($user, $security ?? []) ?></dd>
    </dl>

    <div class="dk-foot">
        <?php if ($keys !== null): ?>
            <?php
            $keysInner = '<i class="fas fa-key" aria-hidden="true"></i><b>' . h(EventCardTool::compactCount($keys)) . '</b>';
            $keysTitle = $this->EventIndex->plural($keys, '%s auth key in use', '%s auth keys in use');
            ?>
            <?php if ($keys && !empty($canSeeKeys)): ?>
                <a class="dk-n usk-keys" href="<?= h($viewUrl . '#tab-authkeys') ?>" title="<?= h($keysTitle) ?>"><?= $keysInner ?></a>
            <?php else: ?>
                <span class="dk-n usk-keys<?= $keys ? '' : ' is-zero' ?>" title="<?= h($keysTitle) ?>"><?= $keysInner ?></span>
            <?php endif; ?>
        <?php endif; ?>
        <span class="dk-n usk-notifs<?= $notifications['on'] ? '' : ' is-zero' ?>" title="<?= h($notifications['on']
            ? __('Email notifications') . ":\n" . implode("\n", $notifications['names'])
            : __('No email notification')) ?>">
            <i class="fas fa-bell" aria-hidden="true"></i><b><?= (int)$notifications['on'] ?><small class="usk-of">/<?= (int)$notifications['total'] ?></small></b>
        </span>
        <?php if ($created): ?>
            <span class="dk-xtra">
                <span title="<?= h(__('Created on %s', date('Y-m-d H:i', $created))) ?>"><i class="fa-regular fa-calendar-plus" aria-hidden="true"></i> <?= h(__('Created %s', EventCardTool::ago($created, time()))) ?></span>
            </span>
        <?php endif; ?>
    </div>
</article>
