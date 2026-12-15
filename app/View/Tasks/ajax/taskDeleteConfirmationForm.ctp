<?php
$tasks = $tasks ?? [];
$count = count($tasks);
$enabled = count(array_filter($tasks, function ($row) {
    return !empty($row['Task']['enabled']);
}));

if (!$enabled) {
    $warning = null;
} elseif ($count === 1) {
    $warning = __('This task is enabled: once deleted, it will not run again.');
} elseif ($enabled === $count) {
    $warning = __('All of them are enabled: once deleted, they will not run again.');
} else {
    $warning = __n(
        'One of them is enabled: once deleted, it will not run again.',
        '%s of them are enabled: once deleted, they will not run again.',
        $enabled,
        $enabled
    );
}

echo $this->element('genericElements/assetLoader', [
    'css' => ['index-cards', 'tasks-index'],
]);
echo $this->element('genericElementsBS5/Modals/confirmation_form', [
    'model' => 'Task',
    'url' => $baseurl . '/tasks/deleteSelection',
    'eyebrow' => __('Scheduled tasks'),
    'accent' => 'danger',
    'title' => $count ? __n('Delete scheduled task', 'Delete %s scheduled tasks', $count, $count) : __('Delete scheduled tasks'),
    'message' => $count
        ? __n('Delete this scheduled task?', 'Delete these %s scheduled tasks?', $count, $count)
        : __('None of the selected tasks exist any more.'),
    'bodyHtml' => $count ? $this->element('Tasks/delete_list', ['tasks' => $tasks, 'names' => $taskActionData ?? []]) : '',
    'warning' => $warning,
    'submitLabel' => __('Delete'),
    'submitIcon' => 'trash',
    'canProceed' => $count > 0,
]);
