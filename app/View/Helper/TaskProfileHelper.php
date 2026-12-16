<?php
App::uses('AppHelper', 'View/Helper');
App::uses('EventCardTool', 'Tools/EventOverview');

/**
 * A scheduled task as its index draws it, in both its card
 * (Tasks/index_card) and its table: what it does and on what, how often,
 * as whom, how its last run went and when it runs next. Styled by the shared
 * parts of index-cards.css and by tasks-index.css (.tsk-*); its last run is
 * drawn as the jobs index draws a job (JobProfile helper).
 */
class TaskProfileHelper extends AppHelper
{
    public $helpers = ['Acl', 'JobProfile', 'UserProfile'];

    /** The scheduler stores this message whenever it enqueued a run. */
    const ENQUEUED = 'Enqueued';

    /** How late a run may be before it is flagged: a scheduler pass, and some. */
    const GRACE = 300;

    /** Each type's icon: the one the navigation gives what it works on. */
    const TYPES = [
        'Server' => 'fas fa-server',
        'Feed' => 'fas fa-rss',
        'Workflow' => 'fas fa-project-diagram',
        'TAXII' => 'fas fa-cloud',
        'Periodic Summary' => 'fas fa-envelope',
        'Admin' => 'fas fa-screwdriver-wrench',
    ];

    /** What each admin action updates: the index it lists in (ACL controller, action, path). */
    const ADMIN_SUBJECTS = [
        'updateGalaxies' => ['galaxies', 'index', 'galaxies/index'],
        'updateTaxonomies' => ['taxonomies', 'index', 'taxonomies/index'],
        'updateWarningLists' => ['warninglists', 'index', 'warninglists/index'],
        'updateNoticeLists' => ['noticelists', 'index', 'noticelists/index'],
        'updateObjectTemplates' => ['objectTemplates', 'index', 'objectTemplates/index'],
        'checkUserValidity' => ['users', 'admin_index', 'admin/users/index'],
        'blockInvalidUsers' => ['users', 'admin_index', 'admin/users/index'],
    ];

    private function adminSubjectLabel($action)
    {
        $labels = [
            'updateGalaxies' => __('Galaxies'),
            'updateTaxonomies' => __('Taxonomies'),
            'updateWarningLists' => __('Warninglists'),
            'updateNoticeLists' => __('Noticelists'),
            'updateObjectTemplates' => __('Object templates'),
            'checkUserValidity' => __('Users'),
            'blockInvalidUsers' => __('Users'),
        ];
        return $labels[$action] ?? $action;
    }

    /**
     * Its type as a chip: the type's icon and name.
     */
    public function typeBadge(array $task)
    {
        $type = trim((string)($task['type'] ?? ''));
        if ($type === '') {
            return '';
        }
        return sprintf(
            '<span class="dk-chip tsk-kind" title="%s"><i class="%s" aria-hidden="true"></i><span>%s</span></span>',
            h(__('Type: %s', $type)),
            h(self::TYPES[$type] ?? 'fas fa-circle-question'),
            h($type)
        );
    }

    /**
     * What it does, in words.
     */
    public function title(array $task)
    {
        $type = (string)($task['type'] ?? '');
        $action = (string)($task['action'] ?? '');
        $titles = [
            'Server' => ['pull' => __('Pull from servers'), 'push' => __('Push to servers'), 'cache' => __('Cache servers')],
            'Feed' => ['fetch' => __('Fetch feeds'), 'cache' => __('Cache feeds')],
            'TAXII' => ['push' => __('Push to TAXII servers')],
            'Periodic Summary' => ['send' => __('Send periodic summaries')],
            'Admin' => [
                'updateWarningLists' => __('Update warninglists'),
                'updateNoticeLists' => __('Update noticelists'),
            ],
        ];
        if (isset($titles[$type][$action])) {
            return $titles[$type][$action];
        }
        if ($type === 'Workflow') {
            return __('Run a workflow');
        }
        if ($type === 'Admin' && $action !== '') {
            return $this->JobProfile->words($action);
        }
        return $this->JobProfile->words(trim($type . ' ' . $action)) ?: __('Unnamed task');
    }

    /**
     * What it works on, linked to its page, and how: a pull's technique, a
     * feed cache's scope.
     *
     * @param array $task
     * @param array $names id => name of the servers, feeds, workflows and
     *                     TAXII servers (TasksController::__getTaskActionData)
     * @param string $baseurl
     * @return string
     */
    public function target(array $task, array $names, $baseurl)
    {
        $type = (string)($task['type'] ?? '');
        $action = (string)($task['action'] ?? '');
        $params = trim((string)($task['params'] ?? ''));
        $parts = $params === '' ? [] : array_map('trim', explode(',', $params));
        $id = $parts[0] ?? '';
        $kinds = [
            'Server' => ['servers', __('All servers'), 'servers', 'edit', 'servers/edit/', __('No server with this ID any more')],
            'Feed' => ['feeds', __('All feeds'), 'feeds', 'view', 'feeds/view/', __('No feed with this ID any more')],
            'Workflow' => ['workflows', null, 'workflows', 'view', 'workflows/view/', __('No workflow with this ID any more')],
            'TAXII' => ['taxii', __('All enabled TAXII servers'), 'taxiiServers', 'view', 'taxiiServers/view/', __('No TAXII server with this ID any more')],
        ];
        $chips = [];
        if ($type === 'Server' && $action === 'pull' && !empty($parts[1])) {
            $chips[] = $this->chip(__('Technique'), $parts[1]);
        }
        if ($type === 'Feed' && $action === 'cache' && !empty($parts[1])) {
            $chips[] = $this->chip(__('Scope'), $parts[1]);
        }

        if (isset($kinds[$type])) {
            list($map, $all, $controller, $view, $path, $missing) = $kinds[$type];
            if ($id === '') {
                $main = '<span class="dk-none">' . h(__('None set')) . '</span>';
            } elseif ($id === 'all' && $all !== null) {
                $main = '<span class="dk-text tsk-target">' . h($all) . '</span>';
            } elseif (isset($names[$map][$id])) {
                $main = $this->link($names[$map][$id], $controller, $view, $baseurl . '/' . $path . rawurlencode($id));
            } else {
                $main = sprintf(
                    '<span class="dk-text tsk-target tsk-warn" title="%s"><i class="fas fa-triangle-exclamation" aria-hidden="true"></i>#%s</span>',
                    h($missing),
                    h($id)
                );
            }
        } elseif ($type === 'Admin' && isset(self::ADMIN_SUBJECTS[$action])) {
            list($controller, $view, $path) = self::ADMIN_SUBJECTS[$action];
            $main = $this->link($this->adminSubjectLabel($action), $controller, $view, $baseurl . '/' . $path);
        } elseif ($type === 'Periodic Summary') {
            $main = '<span class="dk-text tsk-target">' . h(__('Subscribed users')) . '</span>';
        } elseif ($params !== '') {
            $main = '<span class="dk-text tsk-target" title="' . h($params) . '">' . h($params) . '</span>';
        } else {
            $main = '<span class="dk-none">' . h(__('None')) . '</span>';
        }
        return '<span class="tsk-on">' . $main . implode('', $chips) . '</span>';
    }

    private function link($name, $controller, $view, $url)
    {
        $name = (string)$name;
        if (!$this->Acl->canAccess($controller, $view)) {
            return '<span class="dk-text tsk-target" title="' . h($name) . '">' . h($name) . '</span>';
        }
        return sprintf('<a class="dk-text tsk-target" href="%s" title="%s">%s</a>', h($url), h($name), h($name));
    }

    private function chip($label, $value)
    {
        return sprintf(
            '<span class="dk-chip tsk-qual" title="%s">%s</span>',
            h($label . ': ' . $value),
            h($value)
        );
    }

    /**
     * How often it runs: "Every day", "Every 6 hours".
     */
    public function interval($timer)
    {
        $seconds = (int)$timer;
        if ($seconds <= 0) {
            return '<span class="dk-text tsk-warn" title="' . h(__('The scheduler cannot run it')) . '">'
                . '<i class="fas fa-triangle-exclamation" aria-hidden="true"></i>' . h(__('Invalid interval')) . '</span>';
        }
        $units = [
            [604800, 'Every week', 'Every %s weeks'],
            [86400, 'Every day', 'Every %s days'],
            [3600, 'Every hour', 'Every %s hours'],
            [60, 'Every minute', 'Every %s minutes'],
        ];
        $text = null;
        foreach ($units as list($size, $one, $many)) {
            if ($seconds % $size === 0) {
                $n = intdiv($seconds, $size);
                $text = __n($one, $many, $n, $n);
                break;
            }
        }
        if ($text === null) {
            $text = __('Every %s', $this->JobProfile->span($seconds));
        }
        return sprintf(
            '<span class="dk-text tsk-every" title="%s">%s</span>',
            h(__n('Every %s second', 'Every %s seconds', $seconds, number_format($seconds))),
            h($text)
        );
    }

    /**
     * The user it runs as, as the users index draws a user.
     */
    public function runsAs(array $row, $baseurl)
    {
        $user = $row['User'] ?? [];
        if (empty($user['email'])) {
            return '<span class="dk-none">' . h(__('No user')) . '</span>';
        }
        return sprintf(
            '<span class="tsk-user">%s<a href="%s/admin/users/view/%d" title="%s">%s</a></span>',
            $this->UserProfile->avatar($user, 'is-sm'),
            $baseurl,
            (int)$user['id'],
            h(__('Runs with the rights of %s', $user['email'])),
            h($user['email'])
        );
    }

    /**
     * How its last run went, as the jobs index tells a job, and when it was.
     */
    public function lastRun(array $row)
    {
        $task = $row['Task'] ?? [];
        $job = $row['Job'] ?? [];
        $ran = (int)($task['last_run_at'] ?? 0);
        if (!empty($job['id'])) {
            $message = trim((string)($job['message'] ?? ''));
            $pill = $this->JobProfile->statePill($this->JobProfile->state($job), $message === '' ? null : $message);
        } elseif ($ran) {
            $pill = '<span class="dk-none" title="' . h(__('Its job entry was purged or never written')) . '">' . h(__('No job entry')) . '</span>';
        } else {
            return '<span class="dk-none">' . h(__('Never run')) . '</span>';
        }
        $when = '';
        if ($ran) {
            $when = sprintf(
                '<span class="tsk-when" title="%s">%s</span>',
                h(__('Last run on %s', date('Y-m-d H:i:s', $ran))),
                h(EventCardTool::ago($ran, time()))
            );
        }
        return '<span class="tsk-last">' . $pill . $when . '</span>';
    }

    /**
     * Why the scheduler could not start it the last time, if it could not.
     */
    public function problem(array $task)
    {
        $message = trim((string)($task['message'] ?? ''));
        if ($message === '' || $message === self::ENQUEUED) {
            return '';
        }
        return sprintf(
            '<span class="tsk-problem" title="%s"><i class="fas fa-triangle-exclamation" aria-hidden="true"></i><span>%s</span></span>',
            h($message),
            h($message)
        );
    }

    /**
     * When it runs next: in how long, or why it does not.
     */
    public function nextRun(array $task)
    {
        if (empty($task['enabled'])) {
            return '<span class="dk-none" title="' . h(__('Disabled: the scheduler skips it')) . '">' . h(__('Paused')) . '</span>';
        }
        $next = (int)($task['next_execution_time'] ?? 0);
        if (!$next) {
            return '<span class="dk-none">' . h(__('Not scheduled')) . '</span>';
        }
        $now = time();
        $exact = date('Y-m-d H:i:s', $next);
        if ($next > $now) {
            return sprintf(
                '<span class="tsk-when tsk-next" title="%s">%s</span>',
                h(__('Next run on %s', $exact)),
                h($this->until($next, $now))
            );
        }
        if ($now - $next <= self::GRACE) {
            return sprintf(
                '<span class="tsk-when tsk-next" title="%s">%s</span>',
                h(__('Due on %s: the scheduler starts it on its next pass', $exact)),
                h(__('Due now'))
            );
        }
        return sprintf(
            '<span class="tsk-when tsk-next tsk-warn" title="%s"><i class="fas fa-triangle-exclamation" aria-hidden="true"></i>%s</span>',
            h(__('Was due on %s: is the scheduler running?', $exact)),
            h(__('Overdue by %s', $this->JobProfile->span($now - $next)))
        );
    }

    public function until($timestamp, $now)
    {
        $m = max(0, (int)$timestamp - (int)$now) / 60;
        $h = $m / 60;
        $d = $h / 24;
        if ($m < 1) {
            return __('in under a minute');
        }
        if ($h < 1) {
            return __('in %s min', round($m));
        }
        if ($d < 1) {
            return __('in %s h', round($h));
        }
        if ($d < 14) {
            return __('in %s d', round($d));
        }
        return date('Y-m-d', (int)$timestamp);
    }

    public function state(array $task)
    {
        if (!empty($task['enabled'])) {
            return sprintf(
                '<span class="dk-status is-on" title="%s"><i class="fas fa-power-off" aria-hidden="true"></i>%s</span>',
                h(__('Run by the scheduler')),
                h(__('Enabled'))
            );
        }
        return sprintf(
            '<span class="dk-status is-off" title="%s"><i class="fas fa-power-off" aria-hidden="true"></i>%s</span>',
            h(__('Skipped by the scheduler')),
            h(__('Disabled'))
        );
    }
}
