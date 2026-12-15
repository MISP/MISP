<?php
App::uses('AppHelper', 'View/Helper');
App::uses('EventCardTool', 'Tools/EventOverview');
App::uses('Job', 'Model');

/**
 * A background job as the card view of its index draws it
 * (Jobs/index_card): its state, queue, what it worked on, how far it got
 * and how long it took. Styled by the shared parts of index-cards.css and
 * by jobs-index.css (.jbk-*).
 */
class JobProfileHelper extends AppHelper
{
    public $helpers = ['Acl'];

    const QUEUES = [
        'prio' => ['fa-bolt', 'danger'],
        'email' => ['fa-envelope', 'info'],
        'cache' => ['fa-database', 'warning'],
        'update' => ['fa-arrows-rotate', 'primary'],
        'default' => ['fa-list-check', 'secondary'],
    ];

    const STATES = [
        'failed' => ['fa-xmark'],
        'running' => ['fa-circle-notch fa-spin'],
        'waiting' => ['fa-hourglass-half'],
        'completed' => ['fa-check'],
        'unknown' => ['fa-question'],
    ];

    /** The pages an input such as "Event ID: 12" points to. */
    const SUBJECTS = [
        'event' => ['events', 'view'],
        'event id' => ['events', 'view'],
        'cluster id' => ['galaxyClusters', 'view'],
        'feed' => ['feeds', 'view'],
        'server' => ['servers', 'edit'],
    ];

    /**
     * Failed, running, waiting, completed or unknown: the worker's live
     * status when it still knows the job, else the one saved with it.
     *
     * @param array $job a Job row as JobsController::index() enriches it
     * @return string
     */
    public function state(array $job)
    {
        $saved = (int)($job['status'] ?? 0);
        if (!empty($job['failed']) || $saved === Job::STATUS_FAILED) {
            return 'failed';
        }
        $live = strtolower((string)($job['job_status'] ?? ''));
        if (in_array($live, ['running', 'waiting', 'completed'], true)) {
            return $live;
        }
        $bySaved = [
            Job::STATUS_WAITING => 'waiting',
            Job::STATUS_RUNNING => 'running',
            Job::STATUS_COMPLETED => 'completed',
        ];
        return $bySaved[$saved] ?? 'unknown';
    }

    public function stateLabel($state)
    {
        $labels = [
            'failed' => __('Failed'),
            'running' => __('Running'),
            'waiting' => __('Waiting'),
            'completed' => __('Completed'),
            'unknown' => __('Unknown'),
        ];
        return $labels[$state] ?? $labels['unknown'];
    }

    /**
     * @param string $state
     * @param string|null $title in place of the state's explanation
     * @return string
     */
    public function statePill($state, $title = null)
    {
        $titles = [
            'failed' => __('The job stopped on an error'),
            'running' => __('A worker is running the job'),
            'waiting' => __('Queued, waiting for a worker'),
            'completed' => __('The job ran to its end'),
            'unknown' => __('Neither the worker nor the job entry tells its state'),
        ];
        $state = isset(self::STATES[$state]) ? $state : 'unknown';
        return sprintf(
            '<span class="dk-status dk-job is-%s" title="%s"><i class="fas %s" aria-hidden="true"></i>%s</span>',
            $state,
            h($title ?? $titles[$state]),
            self::STATES[$state][0],
            h($this->stateLabel($state))
        );
    }

    /**
     * Every state's pill, for the script that follows a running job.
     */
    public function statePills()
    {
        $pills = [];
        foreach (array_keys(self::STATES) as $state) {
            $pills[$state] = $this->statePill($state);
        }
        return $pills;
    }

    public function queueIcon($worker)
    {
        return self::QUEUES[$worker][0] ?? 'fa-gears';
    }

    public function queue($worker)
    {
        $worker = (string)$worker;
        if ($worker === '') {
            return '';
        }
        $tone = self::QUEUES[$worker][1] ?? 'secondary';
        return sprintf(
            '<span class="jbk-queue is-%s" title="%s">%s</span>',
            $tone,
            h(__('Run by the %s queue', $worker)),
            h($worker)
        );
    }

    /**
     * What it does, in words: an admin action by the action it runs.
     */
    public function title(array $job)
    {
        $type = trim((string)($job['job_type'] ?? ''));
        $input = trim((string)($job['job_input'] ?? ''));
        if ($type === 'admin_action' && preg_match('/^[a-z][A-Za-z]+$/', $input)) {
            return $this->words($input);
        }
        return $type === '' ? __('Unnamed job') : $this->words($type);
    }

    /**
     * publish_alert_email and valueDictionaryStats as words.
     */
    public function words($identifier)
    {
        $spaced = preg_replace('/(?<=[a-z0-9])(?=[A-Z])/', ' ', str_replace(['_', '-'], ' ', (string)$identifier));
        $words = preg_split('/\s+/', strtolower(trim($spaced)), -1, PREG_SPLIT_NO_EMPTY);
        foreach ($words as $i => $word) {
            if (in_array($word, ['ai', 'misp', 'stix', 'url', 'id'], true)) {
                $words[$i] = strtoupper($word);
            }
        }
        return ucfirst(implode(' ', $words));
    }

    /**
     * What the job worked on, linked when it names one event, cluster, feed
     * or server.
     */
    public function input($input, $baseurl)
    {
        $input = trim((string)$input);
        if ($input === '' || preg_match('/^command:\s*$/', $input)) {
            return '<span class="dk-none">' . h(__('None')) . '</span>';
        }
        if (preg_match('/^([A-Za-z ]+):\s*(\d+)$/', $input, $m)) {
            $subject = self::SUBJECTS[strtolower(trim($m[1]))] ?? null;
            if ($subject && $this->Acl->canAccess($subject[0], $subject[1])) {
                $path = Inflector::underscore($subject[0]);
                return sprintf(
                    '<a class="dk-text jbk-input" href="%s/%s/%s/%d" title="%s">%s</a>',
                    $baseurl,
                    $path,
                    $subject[1],
                    (int)$m[2],
                    h($input),
                    h($input)
                );
            }
        }
        return '<span class="dk-text jbk-input" title="' . h($input) . '">' . h($input) . '</span>';
    }

    public function requester(array $row)
    {
        if (!empty($row['Org']['name'])) {
            return $this->_View->element('genericElementsBS5/Badges/organisation', [
                'org' => $row['Org'],
                'orgTitle' => __('Queued on behalf of this organisation'),
            ]);
        }
        return sprintf(
            '<span class="dk-text jbk-system" title="%s"><i class="fas fa-gear" aria-hidden="true"></i>%s</span>',
            h(__('Started by MISP itself, not by a user')),
            h(__('System'))
        );
    }

    public function process($processId)
    {
        $processId = trim((string)$processId);
        if ($processId === '') {
            return '<span class="dk-none">' . h(__('Not tracked by a worker')) . '</span>';
        }
        return '<span class="dk-text jbk-pid" title="' . h($processId) . '">' . h($processId) . '</span>';
    }

    /**
     * How far a job that has not simply completed got: a bar while it runs
     * or waits, where a failed one stopped, and its stack trace.
     *
     * @return string empty when there is nothing to tell
     */
    public function meter(array $job, $state, $baseurl)
    {
        if ($state === 'completed') {
            return '';
        }
        $progress = max(0, min(100, (int)($job['progress'] ?? 0)));
        $live = in_array($state, ['running', 'waiting'], true);
        $partial = $progress > 0 && $progress < 100;
        $processId = trim((string)($job['process_id'] ?? ''));
        $trace = '';
        if ($state === 'failed' && $processId !== '') {
            $trace = sprintf(
                '<a class="jbk-error" href="%s" onclick="event.preventDefault(); openModal(this.href, \'lg\');">'
                    . '<i class="fas fa-bug" aria-hidden="true"></i>%s</a>',
                h($baseurl . '/jobs/getError/' . rawurlencode($processId)),
                h(__('Stack trace'))
            );
        }
        if (!$live && !$partial) {
            return $trace === '' ? '' : '<div class="jbk-meter is-failed">' . $trace . '</div>';
        }
        $indeterminate = $live && $progress === 0;
        if ($indeterminate) {
            $label = $state === 'waiting' ? __('In the queue') : __('Started');
        } elseif ($state === 'failed') {
            $label = __('Stopped at %s', $progress . '%');
        } else {
            $label = $progress . '%';
        }
        return sprintf(
            '<div class="jbk-meter is-%s%s"%s>'
                . '<div class="jbk-track" role="progressbar" aria-valuenow="%d" aria-valuemin="0" aria-valuemax="100" aria-label="%s">'
                . '<div class="jbk-fill" style="width: %d%%"></div></div>'
                . '<span class="jbk-meter-label">%s</span>%s</div>',
            $state,
            $indeterminate ? ' is-indeterminate' : '',
            $live ? ' data-job-meter="1"' : '',
            $progress,
            h(__('Progress')),
            $indeterminate ? 100 : $progress,
            h($label),
            $trace
        );
    }

    /**
     * When it was queued, relative, the exact time as its tooltip.
     */
    public function created(array $job)
    {
        $created = strtotime((string)($job['date_created'] ?? ''));
        if (!$created) {
            return '<span class="dk-none">' . h(__('No date')) . '</span>';
        }
        return sprintf(
            '<span class="jbk-when" title="%s"><i class="fa-regular fa-clock" aria-hidden="true"></i>%s</span>',
            h(__('Queued on %s', date('Y-m-d H:i:s', $created))),
            h(EventCardTool::ago($created, time()))
        );
    }

    /**
     * How long it has run: from its creation to its last update.
     */
    public function duration(array $job, $state)
    {
        $created = strtotime((string)($job['date_created'] ?? ''));
        $modified = strtotime((string)($job['date_modified'] ?? ''));
        if (!$created || !$modified || $state === 'waiting') {
            return '';
        }
        $seconds = max(0, $modified - $created);
        $title = $state === 'running'
            ? __('Running since %s, last update at %s', date('Y-m-d H:i:s', $created), date('Y-m-d H:i:s', $modified))
            : __('From %s to %s', date('Y-m-d H:i:s', $created), date('Y-m-d H:i:s', $modified));
        return sprintf(
            '<span class="jbk-took" title="%s"><i class="fas fa-stopwatch" aria-hidden="true"></i>%s</span>',
            h($title),
            h($this->span($seconds))
        );
    }

    public function span($seconds)
    {
        $seconds = (int)$seconds;
        if ($seconds < 1) {
            return __('< 1 s');
        }
        if ($seconds < 60) {
            return __('%s s', $seconds);
        }
        if ($seconds < 3600) {
            $s = $seconds % 60;
            return $s ? __('%s min %s s', intdiv($seconds, 60), $s) : __('%s min', intdiv($seconds, 60));
        }
        if ($seconds < 86400) {
            $m = intdiv($seconds % 3600, 60);
            return $m ? __('%s h %s min', intdiv($seconds, 3600), $m) : __('%s h', intdiv($seconds, 3600));
        }
        $h = intdiv($seconds % 86400, 3600);
        return $h ? __('%s d %s h', intdiv($seconds, 86400), $h) : __('%s d', intdiv($seconds, 86400));
    }
}
