<?php
/*
 * The sharing group a blueprint keeps: the events index's sharing group chip
 * (it opens the members), then its id and member count; or why there is
 * none ($blueprintFacts, see blueprint_name).
 */
App::uses('EventCardTool', 'Tools/EventOverview');
$id = (int)($row['SharingGroupBlueprint']['id'] ?? 0);
$sgId = (int)($row['SharingGroupBlueprint']['sharing_group_id'] ?? 0);
$facts = ($blueprintFacts ?? [])[$id] ?? null;
$group = $facts['group'] ?? ($sgId ? 'live' : 'none');
?>
<?php if ($group === 'live' && !empty($row['SharingGroup']['name'])): ?>
    <span class="sgbi-two sgbi-sg">
        <?= $this->EventIndex->distribution(EventCardTool::distribution(4, $row['SharingGroup'])) ?>
        <span class="sgbi-sub">#<?= h($sgId) ?><?php if (isset($facts['members'])): ?> · <?= h(__n('%s member', '%s members', $facts['members'], $facts['members'])) ?><?php endif; ?></span>
    </span>
<?php elseif ($group === 'missing'): ?>
    <span class="sgbi-two is-warn">
        <span class="sgbi-strong"><i class="fas fa-link-slash" aria-hidden="true"></i><?= h(__('#%s no longer exists', $sgId)) ?></span>
        <span class="sgbi-sub"><?= __('Detach it to run again') ?></span>
    </span>
<?php else: ?>
    <span class="sgbi-two is-none">
        <span class="sgbi-strong"><i class="misp-icon misp-icon-sharing-group misp-simple" aria-hidden="true"></i><?= __('Not created yet') ?></span>
        <span class="sgbi-sub"><?= __('The first run creates it') ?></span>
    </span>
<?php endif; ?>
