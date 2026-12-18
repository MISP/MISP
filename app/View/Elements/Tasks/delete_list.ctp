<?php
/*
 * The scheduled tasks a deletion removes, one row each, drawn as their index
 * draws them (TaskProfile helper). Rendered as the $bodyHtml of
 * Modals/confirmation_form by Tasks/ajax/taskDeleteConfirmationForm, laid
 * out as Events/publish_targets lays out its servers.
 *
 *   $tasks  Task rows (id, type, action, params, timer, enabled)
 *   $names  id => name of the servers, feeds, workflows and TAXII servers
 *   $limit  rows shown before the list scrolls (default 5)
 */
$tp = $this->TaskProfile;
$tasks = $tasks ?? [];
$limit = $limit ?? 5;
?>
<div class="dk-index">
    <?= $this->element('genericElementsBS5/Forms/section_label', [
        'accent' => 'danger',
        'label' => __n('Task', 'Tasks', count($tasks)),
        'badge' => (string)count($tasks),
        'class' => 'mb-2',
    ]) ?>
    <div class="border rounded-2 overflow-hidden">
        <div<?= count($tasks) > $limit ? ' style="max-height:15rem; overflow-y:auto;"' : '' ?>>
            <?php foreach (array_values($tasks) as $i => $row): $task = $row['Task']; ?>
                <div class="tsk-del-row px-3 py-2<?= $i ? ' border-top' : '' ?>">
                    <div class="d-flex align-items-center gap-2 min-w-0">
                        <span class="tsk-del-id">#<?= (int)$task['id'] ?></span>
                        <span class="fw-semibold text-truncate" style="font-size:.85rem;"><?= h($tp->title($task)) ?></span>
                        <?= $tp->typeBadge($task) ?>
                        <span class="ms-auto flex-shrink-0"><?= $tp->state($task) ?></span>
                    </div>
                    <div class="tsk-del-meta">
                        <?= $tp->target($task, $names ?? [], $baseurl) ?>
                        <span class="tsk-del-sep" aria-hidden="true">·</span>
                        <?= $tp->interval($task['timer'] ?? 0) ?>
                    </div>
                </div>
            <?php endforeach; ?>
        </div>
    </div>
    <?= $this->element('genericElementsBS5/Forms/field_hint', [
        'text' => __('Their past runs stay in the jobs index.'),
        'icon' => 'fas fa-list-check',
    ]) ?>
</div>
