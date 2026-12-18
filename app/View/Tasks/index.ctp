<?php
$isSiteAdmin = $this->viewVars['isSiteAdmin'] ?? false;
$schedulerEnabled = $this->viewVars['schedulerEnabled'] ?? false;

$headerActions = [
    [
        'type' => 'modal',
        'label' => __('Add scheduled task'),
        'icon' => 'plus',
        'url' => $baseurl . '/tasks/add',
    ],
];
$this->set('headerTitle', __('Scheduled Tasks'));
$this->set('headerDescription', __('Pre-defined tasks (Server pull/push/cache, Feed fetch/cache, Workflow, TAXII push, periodic summary or admin update) executed in the background every X seconds/minutes/hours/days.'));
$this->set('headerActions', $headerActions);

$tp = $this->TaskProfile;
$taskNames = $taskActionData ?? [];

$fields = [
    [
        'element' => 'checkbox',
        'data_path' => 'Task.id',
        'card_section' => 'selector',
    ],
    [
        'name' => __('ID'),
        'sort' => 'Task.id',
        'data_path' => 'Task.id',
        'element' => 'id',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Task'),
        'sort' => 'Task.action',
        'element' => 'custom',
        'function' => function (array $row) use ($tp) {
            return $this->element('genericElementsBS5/IndexTable/Fields/name_description', [
                'row' => ['Task' => ['title' => $tp->title($row['Task']), 'description' => $row['Task']['description'] ?? '']],
                'field' => ['data_path' => 'Task.title, Task.description', 'after_name' => $tp->typeBadge($row['Task'])],
            ]);
        },
        'class' => 'tsk-c-task',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Works on'),
        'sort' => 'Task.params',
        'element' => 'custom',
        'function' => function (array $row) use ($tp, $taskNames, $baseurl) {
            return $tp->target($row['Task'], $taskNames, $baseurl);
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('Interval'),
        'sort' => 'Task.timer',
        'element' => 'custom',
        'function' => function (array $row) use ($tp) {
            return $tp->interval($row['Task']['timer'] ?? 0);
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('Runs as'),
        'sort' => 'User.email',
        'element' => 'custom',
        'function' => function (array $row) {
            if (empty($row['User']['email'])) {
                return '<span class="dk-none">' . h(__('No user')) . '</span>';
            }
            return $this->element('genericElementsBS5/IndexTable/Fields/user_identity', [
                'row' => $row,
                'field' => ['data_path' => 'User', 'states' => false],
            ]);
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('Last run'),
        'sort' => 'Task.last_run_at',
        'element' => 'custom',
        'function' => function (array $row) use ($tp) {
            $problem = $tp->problem($row['Task']);
            return '<span class="dk-stack">' . $tp->lastRun($row) . $problem . '</span>';
        },
        'class' => 'tsk-c-last',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Next run'),
        'sort' => 'Task.next_execution_time',
        'element' => 'custom',
        'function' => function (array $row) use ($tp) {
            return $tp->nextRun($row['Task']);
        },
        'display_in' => ['table'],
    ],
    [
        'name' => __('Enabled'),
        'sort' => 'Task.enabled',
        'data_path' => 'Task.enabled',
        'element' => 'enabled',
        'class' => 'dk-c-flag',
        'header_class' => 'dk-c-flag',
        'display_in' => ['table'],
    ],
    [
        'name' => __('Actions'),
        'element' => 'row_actions',
        'data_path' => 'Task.id',
        'card_section' => 'extra',
        'actions' => [
            [
                'type' => 'modal',
                'label' => __('Force run'),
                'icon' => 'play',
                'url' => $baseurl . '/tasks/forceRun/%id%',
                'requirement' => function ($row) {
                    return !empty($row['Task']['enabled']);
                },
                'size' => 'md',
            ],
            [
                'type' => 'modal',
                'label' => __('View logs'),
                'icon' => 'file-lines',
                'url' => $baseurl . '/tasks/viewLogs/%id%',
                'requirement' => function ($row) {
                    return !empty($row['Job']['id']);
                },
                'size' => 'xl',
            ],
            [
                'type' => 'modal',
                'label' => __('Enable'),
                'icon' => 'toggle-on',
                'url' => $baseurl . '/tasks/toggleEnabled/%id%',
                'requirement' => function ($row) {
                    return empty($row['Task']['enabled']);
                },
                'size' => 'md',
            ],
            [
                'type' => 'modal',
                'label' => __('Disable'),
                'icon' => 'toggle-off',
                'url' => $baseurl . '/tasks/toggleEnabled/%id%',
                'requirement' => function ($row) {
                    return !empty($row['Task']['enabled']);
                },
                'size' => 'md',
            ],
            [
                'type' => 'modal',
                'label' => __('Edit'),
                'icon' => 'pen-to-square',
                'url' => $baseurl . '/tasks/edit/%id%',
            ],
            [
                'type' => 'modal',
                'label' => __('Delete'),
                'icon' => 'trash',
                'size' => 'md',
                'url' => $baseurl . '/tasks/deleteSelection/%id%',
                'class' => 'text-danger',
            ],
        ],
    ],
];

$scaffoldFilterBar = [
    'children' => [
        [
            'type' => 'search',
            'mode' => 'quickFilter',
            'name' => 'quickFilter',
            'placeholder' => __('Search type, action, parameters or description'),
        ],
        [
            'type' => 'more_filters',
            'label' => __('More filters'),
            'children' => [
                [
                    'type' => 'dropdown',
                    'name' => 'type',
                    'label' => __('Type'),
                    'options' => [
                        '' => __('All types'),
                        'Server' => __('Server'),
                        'Feed' => __('Feed'),
                        'Workflow' => __('Workflow'),
                        'Periodic Summary' => __('Periodic Summary'),
                        'TAXII' => __('TAXII'),
                        'Admin' => __('Admin'),
                    ],
                ],
                [
                    'type' => 'dropdown',
                    'name' => 'enabled',
                    'label' => __('Status'),
                    'options' => [
                        '' => __('All'),
                        '1' => __('Enabled'),
                        '0' => __('Disabled'),
                    ],
                ],
            ],
        ],
    ],
    'delete' => '/deleteSelection',
    'delete_url' => '/tasks/deleteSelection',
];

if (!$schedulerEnabled) {
    echo '<div class="container-fluid"><div class="alert alert-danger" role="alert">';
    echo __('The task scheduler is not enabled. To enable it please add the missing %s program configuration to your supervisor configuration file (%s).', '<code>scheduler</code>', '<code>/etc/supervisor/conf.d/*-workers.conf</code>');
    echo '<br>';
    echo __('You can find the sample configuration file in %s.', '<code>build/supervisor/50-workers.conf</code>');
    echo '<br>';
    echo __('For more information, please refer to the %s.', '<a href="https://github.com/MISP/MISP/wiki/Supervisor-Task-Scheduler-Guide-(2.5)">' . __('MISP documentation') . '</a>');
    echo '</div></div>';
}

echo $this->element('genericElements/assetLoader', [
    'css' => ['index-cards', 'user-identity', 'tasks-index'],
    'js' => ['events-index-cards'],
]);
echo '<div class="dk-index tsk-index">';
echo $this->element('genericElementsBS5/IndexTable/scaffold', [
    'scaffold_data' => [
        'data' => [
            'data' => $data,
            'primary_id_path' => 'Task.id',
            'card_element' => 'Tasks/index_card',
            'card_params' => ['taskActionData' => $taskNames],
            'cards_per_row' => 3,
            'filter_bar' => $scaffoldFilterBar,
            'fields' => $fields,
        ],
    ],
    'item_url' => '/tasks',
]);
echo '</div>';
