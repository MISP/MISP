<?php
/*
 * One role in the card view of the roles index, wired in through
 * `card_element` (see genericElementsBS5/IndexTable/index_card). Built on the
 * events index's card (events-index-cards.css); its own parts are .rlk-* in
 * roles-index.css, drawn with the table by the RoleProfile helper. Every card
 * draws every permission flag in the same place, grouped by family, so that
 * roles compare at a glance.
 *
 * $userCounts (role id => users) is only there for site admins.
 */
App::uses('EventCardTool', 'Tools/EventOverview');

$role = $row['Role'] ?? [];
if (empty($role['id'])) {
    return;
}
$ei = $this->EventIndex;
$rp = $this->RoleProfile;
$id = (int)$role['id'];
$permFlags = $permFlags ?? [];
$glyph = $this->RoleGlyph->get($role);
$perms = $rp->permissions($role, $permFlags);

$rows = '';
foreach ($perms['families'] as $family) {
    if ($perms['full']) {
        $what = '<span class="rlk-all" title="' . h(__('A site admin role holds every permission')) . '">'
            . h(__('All')) . '</span>';
    } elseif (empty($family['names'])) {
        $what = '<span class="dk-none">' . h(__('None')) . '</span>';
    } else {
        $what = sprintf(
            '<span class="rlk-names" title="%s">%s</span>',
            h(implode("\n", $family['names'])),
            h(implode(', ', $family['names']))
        );
    }
    $rows .= sprintf(
        '<dt class="dk-rl"%s><i class="%s" aria-hidden="true"></i>%s</dt>'
            . '<dd class="rlk-dots" aria-label="%s">%s</dd>'
            . '<dd class="dk-ctx">%s</dd>',
        $family['title'] === '' ? '' : ' title="' . h($family['title']) . '"',
        h($family['icon']),
        h($family['label']),
        h(__('%s of %s granted', $family['on'], $family['total'])),
        $family['dots'],
        $what
    );
}

$limits = empty($showLimits) ? [] : $rp->limits($role, $defaultMemoryLimit ?? '', $defaultMaxExecutionTime ?? '');
$users = isset($userCounts[$id]) ? (int)$userCounts[$id] : null;
$modified = !empty($role['modified']) ? strtotime($role['modified']) : false;
?>
<article class="dk-card rlk-card<?= $perms['full'] ? ' is-full' : '' ?>" data-role-id="<?= $id ?>">
    <div class="dk-kick">
        <span class="dk-lead">
            <i class="fas fa-user-tag" aria-hidden="true"></i>
            <?php if (!empty($sections['selector'])): ?>
                <span class="dk-sel"><?= implode('', $sections['selector']) ?></span>
            <?php endif; ?>
        </span>
        <span class="dk-id">#<?= $id ?></span>
        <span class="rlk-flags"><?= $rp->states($role, $permFlags) ?></span>
        <?php if (!empty($sections['extra'])): ?>
            <div class="dk-menu"><?= implode('', $sections['extra']) ?></div>
        <?php endif; ?>
    </div>

    <div class="rlk-head">
        <span class="rlk-glyph" style="--rc: <?= h($glyph['colour']) ?>; --rt: <?= h($glyph['tint']) ?>;" aria-hidden="true">
            <i class="<?= h($glyph['icon']) ?>"></i>
        </span>
        <div class="rlk-name">
            <h3 class="dk-title">
                <a href="<?= h($baseurl . '/roles/view/' . $id) ?>" title="<?= h($role['name']) ?>"><?= h($role['name']) ?></a>
            </h3>
            <?= $rp->accessLevel($role, $levels ?? []) ?>
        </div>
    </div>

    <?php if (!empty($limits)): ?>
        <div class="dk-meta rlk-limits">
            <?php foreach ($limits as $limit): ?>
                <?= $rp->limit($limit) ?>
            <?php endforeach; ?>
        </div>
    <?php endif; ?>

    <dl class="dk-rows rlk-rows"><?= $rows ?></dl>

    <div class="dk-foot">
        <?php if ($users !== null): ?>
            <?php
            $usersInner = '<i class="fas fa-users" aria-hidden="true"></i><b>' . h(EventCardTool::compactCount($users)) . '</b>';
            $usersTitle = $ei->plural($users, '%s user has this role', '%s users have this role');
            ?>
            <?php if ($users): ?>
                <a class="dk-n rlk-users" href="<?= h($baseurl . '/admin/users/index/searchrole:' . $id) ?>" title="<?= h($usersTitle) ?>"><?= $usersInner ?></a>
            <?php else: ?>
                <span class="dk-n rlk-users is-zero" title="<?= h($usersTitle) ?>"><?= $usersInner ?></span>
            <?php endif; ?>
        <?php endif; ?>
        <span class="dk-n rlk-perms role-perm-counter<?= $perms['granted'] ? '' : ' is-zero' ?>"<?= $rp->permissionsPopover($role, $permFlags) ?>>
            <i class="fas fa-key" aria-hidden="true"></i><b><?= h($perms['granted']) ?><small class="rlk-of">/<?= h($perms['total']) ?></small></b>
        </span>
        <?php if ($modified): ?>
            <span class="dk-xtra">
                <span title="<?= h(__('Last modified on %s', date('Y-m-d H:i', $modified))) ?>"><i class="fa-regular fa-clock" aria-hidden="true"></i> <?= h(__('Modified %s', EventCardTool::ago($modified, time()))) ?></span>
            </span>
        <?php endif; ?>
    </div>
</article>
