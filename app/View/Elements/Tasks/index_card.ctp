<?php
/*
 * One scheduled task in the card view of its index, wired in through
 * `card_element` (see genericElementsBS5/IndexTable/index_card). Built on
 * the index card (index-cards.css); its own parts are .tsk-* in
 * tasks-index.css, drawn with the table by the TaskProfile helper. A task
 * has no page of its own: the title is not a link.
 *
 *   $taskActionData  id => name of the servers, feeds, workflows and TAXII
 *                    servers a task may work on
 */
$task = $row['Task'] ?? [];
if (empty($task['id'])) {
    return;
}
$tp = $this->TaskProfile;
$id = (int)$task['id'];
$description = trim((string)($task['description'] ?? ''));
$problem = $tp->problem($task);
?>
<article class="dk-card is-entry tsk-card<?= empty($task['enabled']) ? ' is-off' : '' ?>" data-task-id="<?= $id ?>">
    <div class="dk-kick">
        <span class="dk-lead">
            <i class="fas fa-clock" aria-hidden="true"></i>
            <?php if (!empty($sections['selector'])): ?>
                <span class="dk-sel"><?= implode('', $sections['selector']) ?></span>
            <?php endif; ?>
        </span>
        <span class="dk-id">#<?= $id ?></span>
        <?= $tp->typeBadge($task) ?>
        <div class="dk-kick-end">
            <?= $tp->state($task) ?>
            <?php if (!empty($sections['extra'])): ?>
                <div class="dk-menu"><?= implode('', $sections['extra']) ?></div>
            <?php endif; ?>
        </div>
    </div>
    <h3 class="dk-title is-line"><span title="<?= h($task['action'] ?? '') ?>"><?= h($tp->title($task)) ?></span></h3>
    <p class="dk-desc" title="<?= h($description) ?>">
        <?= $description === '' ? '<span class="dk-none">' . h(__('No description')) . '</span>' : h($description) ?>
    </p>
    <div class="dk-rows">
        <div class="dk-rl"><i class="fas fa-crosshairs"></i><?= h(__('Works on')) ?></div>
        <div class="dk-ctx"><?= $tp->target($task, $taskActionData ?? [], $baseurl) ?></div>
        <div class="dk-rl"><i class="fas fa-user"></i><?= h(__('Runs as')) ?></div>
        <div class="dk-ctx"><?= $tp->runsAs($row, $baseurl) ?></div>
        <div class="dk-rl"><i class="fas fa-clock-rotate-left"></i><?= h(__('Last run')) ?></div>
        <div class="dk-ctx"><?= $tp->lastRun($row) ?></div>
    </div>
    <?php if ($problem !== ''): ?>
        <p class="tsk-problem-line"><?= $problem ?></p>
    <?php endif; ?>
    <div class="dk-foot">
        <span class="tsk-foot-every"><i class="fas fa-repeat" aria-hidden="true"></i><?= $tp->interval($task['timer'] ?? 0) ?></span>
        <span class="tsk-foot-next"><i class="fas fa-forward" aria-hidden="true"></i><?= $tp->nextRun($task) ?></span>
    </div>
</article>
