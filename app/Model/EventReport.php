<?php
App::uses('AppModel', 'Model');
App::uses('Tag', 'Model');
App::uses('SyncTool', 'Tools');
App::uses('MISPElementHTMLFormatterTool', 'Tools');
App::uses('ComplexQueryTool', 'Tools');
App::uses('TmpFileTool', 'Tools');
App::uses('JsonTool', 'Tools');
App::uses('Folder', 'Utility');

/**
 * @property Event $Event
 * @property SharingGroup $SharingGroup
 */
class EventReport extends AppModel
{
    public $actsAs = array(
        'AuditLog',
        'Containable',
        'SysLogLogable.SysLogLogable' => array(
            'userModel' => 'User',
            'userKey' => 'user_id',
            'change' => 'full'
        ),
        'Regexp' => array('fields' => array('value')),
        'AnalystDataParent',
    );

    public $validate = array(
        'event_id' => array(
            'numeric' => array(
                'rule' => array('numeric')
            )
        ),
        'uuid' => array(
            'uuid' => array(
                'rule' => 'uuid',
                'message' => 'Please provide a valid RFC 4122 UUID'
            ),
            'unique' => array(
                'rule' => 'isUnique',
                'message' => 'The UUID provided is not unique',
                'on' => 'create'
            )
        ),
        'name' => [
            'rule' => 'notBlank',
            'required' => true,
        ],
        'distribution' => array(
            'rule' => array('inList', array('0', '1', '2', '3', '4', '5')),
            'message' => 'Options: Your organisation only, This community only, Connected communities, All communities, Sharing group, Inherit event',
            'required' => true
        ),
    );

    const CAPTURE_FIELDS = array('uuid', 'name', 'content', 'distribution', 'sharing_group_id', 'timestamp', 'deleted', 'event_id');
    const DEFAULT_CONTAIN = array(
        'SharingGroup' => array('fields' => array('id', 'name', 'uuid')),
        'Event' => array(
            'fields' =>  array('Event.id', 'Event.orgc_id', 'Event.org_id', 'Event.info', 'Event.user_id', 'Event.date'),
            'Orgc' => array('fields' => array('Orgc.id', 'Orgc.name')),
            'Org' => array('fields' => array('Org.id', 'Org.name'))
        )
    );

    const REST_SEARCH_ORDER_FIELDS = [
        'EventReport' => ['id', 'event_id', 'name', 'timestamp', 'distribution'],
    ];

    const REST_SEARCH_CHUNK = 1000;

    // DEFAULT_CONTAIN without the event's organisations, which Cake would fetch once per row
    const REST_SEARCH_CONTAIN = [
        'SharingGroup' => ['fields' => ['id', 'name', 'uuid']],
        'Event' => ['fields' => ['Event.id', 'Event.orgc_id', 'Event.org_id', 'Event.info', 'Event.user_id', 'Event.date']],
    ];

    /**
     * The fields of the restSearch `query` tree (ComplexQueryTool). Reports are
     * searched as children of their event, whose fields keep the other scopes' names.
     */
    const QUERY_FIELDS = [
        'id' => ['kind' => 'int', 'column' => 'EventReport.id', 'level' => ['event_report']],
        'uuid' => ['kind' => 'string', 'column' => 'EventReport.uuid', 'ops' => ComplexQueryTool::EXACT_STRING_OPS, 'level' => ['event_report']],
        'event_id' => ['kind' => 'int', 'column' => 'EventReport.event_id', 'level' => ['event_report']],
        'name' => ['kind' => 'string', 'column' => 'EventReport.name', 'level' => ['event_report']],
        'content' => ['kind' => 'string', 'column' => 'EventReport.content', 'nullable' => 'EventReport.content', 'level' => ['event_report']],
        'distribution' => ['kind' => 'int', 'column' => 'EventReport.distribution', 'level' => ['event_report']],
        'timestamp' => ['kind' => 'time', 'column' => 'EventReport.timestamp', 'level' => ['event_report']],
        'deleted' => ['kind' => 'bool', 'column' => 'EventReport.deleted', 'level' => ['event_report']],
        'tags' => ['kind' => 'string', 'handler' => 'set_filter_tags', 'level' => ['event_report', 'event']],
        'org_id' => ['kind' => 'int', 'column' => 'Event.org_id', 'level' => ['event']],
        'orgc_id' => ['kind' => 'int', 'column' => 'Event.orgc_id', 'level' => ['event']],
        'org' => ['kind' => 'string', 'handler' => 'set_filter_org', 'ops' => ComplexQueryTool::EXACT_STRING_OPS, 'level' => ['event']],
        'eventinfo' => ['kind' => 'string', 'handler' => 'set_filter_eventinfo', 'level' => ['event']],
        'threat_level_id' => ['kind' => 'int', 'column' => 'Event.threat_level_id', 'level' => ['event']],
        'analysis' => ['kind' => 'int', 'column' => 'Event.analysis', 'level' => ['event']],
        'date' => ['kind' => 'date', 'column' => 'Event.date', 'level' => ['event']],
        'event_timestamp' => ['kind' => 'time', 'column' => 'Event.timestamp', 'level' => ['event']],
        'publish_timestamp' => ['kind' => 'time', 'column' => 'Event.publish_timestamp', 'level' => ['event']],
        'published' => ['kind' => 'bool', 'column' => 'Event.published', 'level' => ['event']],
    ];

    public $validFormats = [
        'json' => ['json', 'JsonExport', 'json'],
        'count' => ['txt', 'CountExport', 'txt'],
    ];

    public $belongsTo = array(
        'Event' => array(
            'className' => 'Event',
            'foreignKey' => 'event_id'
        ),
        'SharingGroup' => array(
            'className' => 'SharingGroup',
            'foreignKey' => 'sharing_group_id'
        ),
    );

    public $hasMany = [
        'EventReportTag' => [
            'dependent' => true
        ],
    ];

    const PICTURE_FOLDER_PATH =  APP . 'files/img/eventreports';
    const REDIS_KEY_PICTURE_ALIAS =  'eventreport_picture_alias';
    const REDIS_KEY_PICTURE_FILENAME_FROM_ALIAS =  'eventreport_picture_filename_from_alias';

    const SUPPORTED_IMAGES = ['gif', 'jpg', 'jpeg', 'png', 'svg',];
    private $imageCache = [];

    public function __construct($id = false, $table = null, $ds = null)
    {
        parent::__construct();
        $this->schema();
        $this->_schema['distribution']['default'] = Configure::read('MISP.default_eventreport_distribution') ?? 5;
    }

    public function beforeValidate($options = array())
    {
        $eventReport = &$this->data['EventReport'];
        if (empty($eventReport['uuid'])) {
            // generate UUID if it doesn't exist
            $eventReport['uuid'] = CakeText::uuid();
        } else {
            $eventReport['uuid'] = strtolower($eventReport['uuid']);
        }
        // generate timestamp if it doesn't exist
        if (empty($eventReport['timestamp'])) {
            $eventReport['timestamp'] = time();
        }
        if ($eventReport['distribution'] != 4) {
            $eventReport['sharing_group_id'] = 0;
        }
        return true;
    }

    public function afterSave($created, $options = array())
    {
        $isTriggerCallable = $this->isTriggerCallable('event-report-after-save');
        if ($isTriggerCallable) {
            $report = $this->data['EventReport'];
            $action = $created ? 'add' : 'edit';
            if (!empty($report['deleted'])) {
                $action = 'soft-delete';
            }
            $workflowErrors = [];
            $logging = [
                'model' => 'EventReport',
                'action' => $action,
                'id' => $report['id'],
            ];
            $triggerData = ['EventReport' => $report];
            $this->executeTrigger('event-report-after-save', $triggerData, $workflowErrors, $logging);
        }
    }

    /**
     * captureReport Gets a report then save it
     *
     * @param array $user
     * @param array $report
     * @param int $eventId
     * @return array Any errors preventing the capture
     * @throws Exception
     */
    public function captureReport(array $user, array $report, $eventId, $server = false)
    {
        if (!isset($report['EventReport'])) {
            $report = ['EventReport' => $report];
        }
        $report['EventReport']['event_id'] = $eventId;
        if (!empty($report['EventReport']['id'])) {
            unset($report['EventReport']['id']);
        }
        $report = $this->captureSG($user, $report);
        $this->create();
        $errors = $this->saveAndReturnErrors($report, ['fieldList' => self::CAPTURE_FIELDS]);
        if (!empty($errors)) {
            $this->loadLog()->createLogEntry(
                $user,
                'add',
                'EventReport',
                0,
                __('Event Report dropped due to validation for Event report %s failed: %s', $this->data['EventReport']['uuid'], $this->data['EventReport']['name']),
                __('Validation errors: %s.%sFull report: %s', json_encode($errors), PHP_EOL, json_encode($report['EventReport']))
            );
        } else {
            $savedReport = $this->find('first', [
                'recursive' => -1,
                'fields' => ['id', 'uuid'],
                'conditions' => ['id' => $this->id],
            ]);
            if ($savedReport) {
                if ($user['Role']['perm_tagger']) {
                    $passedReportTags = isset($report['EventReport']['Tag']) ? $report['EventReport']['Tag'] : [];
                    if (
                        (isset($server) && isset($server['Server']['remove_missing_tags']) && $server['Server']['remove_missing_tags']) ||
                        ($user['Role']['perm_sync'] && !empty($user['Role']['perm_sync_authoritative']))
                    ) {
                        $existingGlobalTags = $this->EventReportTag->find('all', [
                            'recursive' => -1,
                            'conditions' => [
                                'event_report_id' => $savedReport['EventReport']['id'],
                                'local' => 0,
                            ],
                            'contain' => [
                                'Tag' => ['fields' => ['Tag.id', 'Tag.name']],
                            ]
                        ]);
                        $this->EventReportTag->pruneOutdatedTagsFromSync($passedReportTags, $existingGlobalTags);
                    }
                    $this->EventReportTag->captureEventReportTags($user, $savedReport['EventReport']['id'], $passedReportTags);
                }
            }
            if ($savedReport) {
                $this->Event->captureAnalystData($user, $report['EventReport'], 'EventReport', $savedReport['EventReport']['uuid']);
            }
        }
        return $errors;
    }

    /**
     * addReport Add a report
     *
     * @param  array $user
     * @param  array $report
     * @param  int|string $eventId
     * @return array Any errors preventing the addition
     */
    public function addReport(array $user, array $report, $eventId)
    {
        $errors = $this->captureReport($user, $report, $eventId);
        if (empty($errors)) {
            $this->Event->unpublishEvent($eventId);
        }
        return $errors;
    }

    /**
     * editReport Edit a report
     *
     * @param  array $user
     * @param  array $report
     * @param  int|string $eventId
     * @param  bool  $fromPull
     * @param  bool  $nothingToChange
     * @return array Any errors preventing the edition
     */
    public function editReport(array $user, array $report, $eventId, $fromPull = false, $server = false, &$nothingToChange = false)
    {
        $errors = array();
        if (!isset($report['EventReport']['uuid'])) {
            if ($fromPull) {
                $report['EventReport']['uuid'] = $attribute['uuid'] = CakeText::uuid();
            } else {
                $errors[] = __('Event Report doesn\'t have an UUID');
                return $errors;
            }
        }
        $report['EventReport']['event_id'] = $eventId;
        $existingReport = $this->find('first', array(
            'conditions' => array('EventReport.uuid' => $report['EventReport']['uuid']),
            'recursive' => -1,
        ));
        if (empty($existingReport)) {
            if ($fromPull) {
                return $this->captureReport($user, $report, $eventId, $server);
            } else {
                $errors[] = __('Event Report not found.');
                return $errors;
            }
        } else {
            // A report UUID is globally unique to one event, so an existing row
            // found by UUID must already belong to the event being edited. If it
            // does not, refuse rather than adopt it: otherwise a nested event
            // edit (or populate) could reparent - and thereby read and overwrite -
            // any report by UUID under an event the caller controls. Genuine sync
            // re-captures a report under the same event, so this only rejects a
            // true cross-event collision.
            if ((string)$existingReport['EventReport']['event_id'] !== (string)$eventId) {
                $errors[] = __('Event Report %s already belongs to a different event.', $report['EventReport']['uuid']);
                return $errors;
            }
            $report['EventReport']['id'] = $existingReport['EventReport']['id'];
        }

        if ($fromPull) {
            if (isset($report['EventReport']['timestamp'])) {
                if ($report['EventReport']['timestamp'] <= $existingReport['EventReport']['timestamp']) {
                    $nothingToChange = true;
                    return array();
                }
            }
        } else {
            unset($report['EventReport']['timestamp']);
        }
        // Validate the sharing group on edit like the add path (captureReport) does. Without this,
        // a user could set distribution=4 + an arbitrary sharing_group_id they have no access to
        // (sharing_group_id is in CAPTURE_FIELDS); captureSG->captureSGForElement resets an
        // unauthorised SG to 0 and downgrades distribution to 0.
        $report = $this->captureSG($user, $report);
        $errors = $this->saveAndReturnErrors($report, ['fieldList' => self::CAPTURE_FIELDS], $errors);
        if (empty($errors)) {
            if ($user['Role']['perm_tagger']) {
                $passedReportTags = isset($report['EventReport']['Tag']) ? $report['EventReport']['Tag'] : [];
                if (
                    (isset($server) && isset($server['Server']['remove_missing_tags']) && $server['Server']['remove_missing_tags']) ||
                    ($user['Role']['perm_sync'] && !empty($user['Role']['perm_sync_authoritative']))
                ) {
                    $existingTags = $this->EventReportTag->find('all', [
                        'recursive' => -1,
                        'conditions' => ['event_report_id' => $report['EventReport']['id']],
                        'contain' => [
                            'Tag' => ['fields' => ['Tag.id', 'Tag.name']],
                        ]
                    ]);
                    $this->EventReportTag->pruneOutdatedTagsFromSync($passedReportTags, $existingTags);
                }
                $this->EventReportTag->captureEventReportTags($user, $report['EventReport']['id'], $passedReportTags);
            }
            $this->Event->captureAnalystData($user, $report['EventReport'], 'EventReport', $report['EventReport']['uuid']);
            if (!$fromPull) {
                $this->Event->unpublishEvent($eventId);
            }
        }
        return $errors;
    }

    /**
     * deleteReport ACL-aware method to delete the report.
     *
     * @param  array $user
     * @param  int|string $id
     * @param  bool $hard
     * @return array Any errors preventing the deletion
     */
    public function deleteReport(array $user, $report, $hard = false)
    {
        $report = $this->fetchIfAuthorized($user, $report, 'delete', $throwErrors = true, $full = false);
        $errors = [];
        if ($hard) {
            $deleted = $this->delete($report['EventReport']['id'], true);
            if (!$deleted) {
                $errors[] = __('Failed to delete report');
            } else {
                ClassRegistry::init('Review')->forget($report['EventReport']['uuid']);
            }
        } else {
            $report['EventReport']['deleted'] = true;
            $errors = $this->saveAndReturnErrors($report, ['fieldList' => ['deleted']]);
        }
        if (empty($errors)) {
            $this->Event->unpublishEvent($report['EventReport']['event_id']);
        }
        return $errors;
    }

    /**
     * restoreReport ACL-aware method to restore a report.
     *
     * @param  array $user
     * @param  int|string $id
     * @return array Any errors preventing the restoration
     */
    public function restoreReport(array $user, $id)
    {
        $report = $this->fetchIfAuthorized($user, $id, 'edit', $throwErrors = true, $full = false);
        $report['EventReport']['deleted'] = false;
        $errors = $this->saveAndReturnErrors($report, ['fieldList' => ['deleted']]);
        if (empty($errors)) {
            $this->Event->unpublishEvent($report['EventReport']['event_id']);
        }
        return $errors;
    }

    /**
     * The AI summary block of a report (AI UX PRD §3.3): a `# AI summary`
     * heading at the very top, the summary, and a visible delineator line of
     * equals signs after it; the original text follows. Both the heading and
     * the delineator are required, so a report that merely contains a line
     * of equals signs is never mistaken for one. The blank line before the
     * delineator matters: Markdown reads an equals line right under a text
     * line as a setext heading.
     */
    const AI_SUMMARY_HEADING = '# AI summary';
    const AI_SUMMARY_DELINEATOR = '==================';
    const AI_SUMMARY_BLOCK_REGEX = '/\A\s*#[ \t]*AI summary[ \t]*(?:\R|\z)(?:(?<body>.*?)\R)?[ \t]*={10,}[ \t]*(?:\R|\z)\R*/is';

    /**
     * The report content without its AI summary block: what the module is
     * sent, so that it always sees the original text and a re-run replaces
     * the previous summary instead of stacking on it.
     *
     * @param string|null $content
     * @return string
     */
    public static function stripAiSummary($content)
    {
        if (!is_string($content) || $content === '') {
            return '';
        }
        return preg_replace(self::AI_SUMMARY_BLOCK_REGEX, '', $content, 1);
    }

    /**
     * The content to store once the module answered, always laid out the
     * same way: heading, summary, blank line, delineator, blank line, the
     * report. The contract says the module returns the full revised report
     * with the summary block on top, and that report is what follows the
     * delineator; two shortfalls are caught so that a summary run can never
     * lose the analyst's text: an answer that is only the block is put on
     * top of the original, and an answer without heading and delineator is
     * taken as the summary itself.
     *
     * @param string|null $original the stored content (a previous block is
     *                              dropped from it)
     * @param string $returned      results.EventReport.content from the module
     * @return string
     */
    public static function mergeAiSummary($original, $returned)
    {
        $original = self::stripAiSummary($original);
        $returned = is_string($returned) ? $returned : '';
        if (preg_match(self::AI_SUMMARY_BLOCK_REGEX, $returned, $matches)) {
            $summary = isset($matches['body']) ? $matches['body'] : '';
            $report = substr($returned, strlen($matches[0]));
        } else {
            // A bare heading on a summary-only answer would double up.
            $summary = preg_replace('/\A\s*#[ \t]*AI summary[ \t]*(?:\R|\z)/i', '', $returned);
            $report = '';
        }
        if (trim($report) === '') {
            $report = $original;
        }
        $block = self::AI_SUMMARY_HEADING . "\n" . trim($summary) . "\n\n" . self::AI_SUMMARY_DELINEATOR . "\n";
        if (trim($report) === '') {
            return $block;
        }
        return $block . "\n" . ltrim($report, "\r\n");
    }

    /**
     * A4 from one report (direct apply): extract indicators out of this
     * report only and add them to its event as the requesting user — a job
     * when MISP.background_jobs is on (cake Event aiSummarize <user>
     * extractReport <report> <job>), inline otherwise. The report is only
     * read; the review flow of the browser lives in the controller.
     *
     * @param array $user
     * @param int $reportId
     * @return array {job_id} or the result of Event::aiExtractAndApply()
     * @throws NotFoundException|ForbiddenException|MethodNotAllowedException|Exception
     */
    public function aiExtractIndicatorsRouter(array $user, $reportId)
    {
        $report = $this->fetchIfAuthorized($user, $reportId, 'edit', true, true);
        if (!empty($report['EventReport']['deleted'])) {
            throw new MethodNotAllowedException(__('The report is deleted.'));
        }
        if (Configure::read('MISP.background_jobs')) {
            $job = ClassRegistry::init('Job');
            $jobId = $job->createJob(
                $user,
                Job::WORKER_DEFAULT,
                'ai_extract_indicators',
                'Event report: ' . (int)$reportId,
                __('Waiting for the AI module.')
            );
            $this->getBackgroundJobsTool()->enqueue(
                BackgroundJobsTool::DEFAULT_QUEUE,
                BackgroundJobsTool::CMD_EVENT,
                ['aiSummarize', $user['id'], 'extractReport', (int)$reportId, $jobId],
                true,
                $jobId
            );
            return ['job_id' => $jobId];
        }
        return $this->Event->aiExtractAndApply($user, (int)$report['EventReport']['event_id'], [$report['EventReport']['uuid']]);
    }

    /**
     * Summarise an event report with the AI module: queued as a background
     * job, or run at once when background jobs are off.
     *
     * @param array $user
     * @param int $reportId
     * @return array ['job_id' => int] when queued, else what aiSummarize() returns
     * @throws Exception see aiSummarize()
     */
    public function aiSummarizeRouter(array $user, $reportId)
    {
        if (Configure::read('MISP.background_jobs')) {
            $job = ClassRegistry::init('Job');
            $jobId = $job->createJob(
                $user,
                Job::WORKER_DEFAULT,
                'ai_summarize_report',
                'Event report: ' . (int)$reportId,
                __('Waiting for the AI module.')
            );
            $this->getBackgroundJobsTool()->enqueue(
                BackgroundJobsTool::DEFAULT_QUEUE,
                BackgroundJobsTool::CMD_EVENT,
                ['aiSummarize', $user['id'], 'report', (int)$reportId, $jobId],
                true,
                $jobId
            );
            return ['job_id' => $jobId];
        }
        return $this->aiSummarize($user, $reportId);
    }

    /**
     * Summarise an event report with the AI module and write the answer
     * into the report, as the given user: the read and edit checks are
     * applied here again so that a worker writes with the requesting user's
     * rights. A previous summary block is stripped before the query and the
     * module's revised content replaces the stored one (re-run replaces),
     * through the same edit path as the UI, so the event is unpublished.
     *
     * @param array $user
     * @param int $reportId
     * @return array ['report_id' => int, 'name' => string]
     * @throws NotFoundException|UnauthorizedException|ForbiddenException|Exception with a user-facing message
     */
    public function aiSummarize(array $user, $reportId)
    {
        $report = $this->fetchIfAuthorized($user, $reportId, 'edit', true, true);
        if (!$this->Event->userCanModifyEvent($user, $report)) {
            throw new ForbiddenException(__('You do not have permission to modify this event.'));
        }
        if (!empty($report['EventReport']['deleted'])) {
            throw new MethodNotAllowedException(__('The report is deleted.'));
        }
        $original = (string)$report['EventReport']['content'];
        // The report as /eventReports/view returns it, with its event for
        // context; the module always sees the text without a summary block.
        $data = [
            'EventReport' => $report['EventReport'],
            'Event' => $report['Event'],
        ];
        $data['EventReport']['content'] = self::stripAiSummary($original);
        $this->Module = ClassRegistry::init('Module');
        $results = $this->Module->queryAI('summarization_on_eventReport', $data);
        $answer = isset($results['EventReport']) && is_array($results['EventReport']) ? $results['EventReport'] : [];
        if (empty($answer['content']) || !is_string($answer['content'])) {
            throw new Exception(__('The AI module returned no summary.'));
        }
        $errors = $this->editReport($user, ['EventReport' => [
            'uuid' => $report['EventReport']['uuid'],
            'name' => $report['EventReport']['name'],
            'content' => self::mergeAiSummary($original, $answer['content']),
            'distribution' => $report['EventReport']['distribution'],
            'sharing_group_id' => $report['EventReport']['sharing_group_id'],
        ]], $report['EventReport']['event_id']);
        if (!empty($errors)) {
            throw new Exception(__('The AI summary could not be saved into the report: %s', json_encode($errors)));
        }
        // The module marks what it produced (the two ai-computer-assisted
        // tags for the event); the report edit above already unpublished.
        $tags = $this->Event->aiAttachResultTags($user, (int)$report['EventReport']['event_id'], $results);
        return ['report_id' => (int)$report['EventReport']['id'], 'name' => $report['EventReport']['name'], 'tags' => $tags];
    }

    private function captureSG(array $user, array $report)
    {
        $this->Event = ClassRegistry::init('Event');
        if (isset($report['EventReport']['distribution']) && $report['EventReport']['distribution'] == 4) {
            $report['EventReport'] = $this->Event->captureSGForElement($report['EventReport'], $user);
        }
        return $report;
    }

    /**
     * The distribution half of buildACLConditions() for the reports of one
     * event the user can already see.
     */
    public function buildConditionsInEvent(array $user, $eventOrgId)
    {
        if ($user['Role']['perm_site_admin'] || $eventOrgId == $user['org_id']) {
            return [];
        }
        return [
            'OR' => [
                'EventReport.distribution' => [1, 2, 3, 5],
                'AND' => [
                    'EventReport.distribution' => 4,
                    'EventReport.sharing_group_id' => $this->SharingGroup->authorizedIds($user),
                ],
            ],
        ];
    }

    /**
     * buildACLConditions Generate ACL conditions for viewing the report
     *
     * @param  array $user
     * @return array
     */
    public function buildACLConditions(array $user)
    {
        $conditions = array();
        if (!$user['Role']['perm_site_admin']) {
            $sgids = $this->SharingGroup->authorizedIds($user);
            $eventConditions = $this->Event->createEventConditions($user);
            $conditions = array(
                'AND' => array(
                    $eventConditions['AND'],
                    array(
                        'OR' => array(
                            'Event.org_id' => $user['org_id'],
                            'EventReport.distribution' => array('1', '2', '3', '5'),
                            'AND' => array(
                                'EventReport.distribution' => 4,
                                'EventReport.sharing_group_id' => $sgids,
                            )
                        )
                    )
                )
            );
        }
        if (!$user['Role']['perm_sync']) {
            // soft-deleted reports only for the event owner, as in fetchEvent()
            $conditions['AND'][] = ['OR' => [
                'EventReport.deleted' => 0,
                'Event.org_id' => $user['org_id'],
            ]];
        }
        return $conditions;
    }

    /**
     * buildACLConditions Generate ACL conditions for viewing the report
     *
     * @param  array $user
     * @param  array $events
     * @return array
     */
    public function attachReportCountsToEvents(array $user, $events)
    {
        $ownEventIds = [];
        $otherEventIds = [];
        if (!$user['Role']['perm_site_admin']) {
            $sgids = $this->SharingGroup->authorizedIds($user);
        }
        foreach ($events as $event) {
            if (!$user['Role']['perm_site_admin'] && $event['Event']['org_id'] != $user['org_id']) {
                $otherEventIds[] = $event['Event']['id'];
            } else {
                $ownEventIds[] = $event['Event']['id'];
            }
        }
        $counts = [];
        if (!empty($ownEventIds)) {
            $counts += $this->__fetchReportCounts($ownEventIds, []);
        }
        if (!empty($otherEventIds)) {
            $counts += $this->__fetchReportCounts($otherEventIds, [
                [
                    'OR' => [
                        'EventReport.distribution' => [1, 2, 3, 5],
                        'AND' => [
                            'EventReport.distribution' => 4,
                            'EventReport.sharing_group_id' => $sgids,
                        ]
                    ]
                ]
            ]);
        }
        foreach ($events as $k => $event) {
            $eventId = $event['Event']['id'];
            $events[$k]['Event']['report_count'] = isset($counts[$eventId]) ? (int)$counts[$eventId] : 0;
        }
        return $events;
    }

    /**
     * Fetch the number of reports per event for the given event IDs in a single grouped query.
     *
     * @param array $eventIds
     * @param array $extraConditions Additional ACL conditions to apply
     * @return array Event ID => report count
     */
    private function __fetchReportCounts(array $eventIds, array $extraConditions)
    {
        $conditions = ['AND' => array_merge([[
            'EventReport.event_id' => $eventIds,
            'EventReport.deleted' => 0,
        ]], $extraConditions)];
        $counts = $this->find('all', [
            'conditions' => $conditions,
            'fields' => ['EventReport.event_id', 'COUNT(EventReport.id) as count'],
            'recursive' => -1,
            'group' => ['EventReport.event_id'],
        ]);
        return Hash::combine($counts, '{n}.EventReport.event_id', '{n}.0.count');
    }

    public function getSummaryForEvent(array $user, $eventId)
    {
        $eventReports = $this->fetchReports($user, [
            'conditions' => [
                'EventReport.event_id' => $eventId,
                'EventReport.deleted' => 0,
            ],
        ]);

        $firstEventReport = null;
        foreach ($eventReports as $report) {
            $content = $report['EventReport']['content'] ?? '';
            if (!empty(trim($content))) {
                $firstEventReport = $report;
                break;
            }
        }

        if ($firstEventReport === null && !empty($eventReports)) {
            $firstEventReport = $eventReports[0];
        }

        return [
            'id' => $firstEventReport['EventReport']['id'] ?? null,
            'markdown' => $firstEventReport['EventReport']['content'] ?? null,
            'count' => count($eventReports),
        ];
    }


    /**
     * fetchById Simple ACL-aware method to fetch a report by Id or UUID
     *
     * @param  array $user
     * @param  int|string $reportId
     * @param  bool  $throwErrors
     * @param  bool  $full
     * @return array
     */
    public function simpleFetchById(array $user, $reportId, $throwErrors = true, $full = false)
    {
        if (is_numeric($reportId)) {
            $options = array('conditions' => array("EventReport.id" => $reportId));
        } elseif (Validation::uuid($reportId)) {
            $options = array('conditions' => array("EventReport.uuid" => $reportId));
        } else {
            if ($throwErrors) {
                throw new NotFoundException(__('Invalid report'));
            }
            return array();
        }

        $report = $this->fetchReports($user, $options, $full);
        if (!empty($report)) {
            return $report[0];
        }
        if ($throwErrors) {
            throw new NotFoundException(__('Invalid report'));
        }
        return array();
    }

    /**
     * Paginated ACL-aware fetch for an event's reports.
     *
     * Supports options: page, limit, sort, direction,
     *   deleted (0=active, 1=all, 2=only deleted), searchFor,
     *   eventIds (int[], extended / extending view: every event whose reports
     *   belong in the list)
     *
     * Returns:
     *   ['EventReport' => [...], 'total' => int,
     *    'page' => int, 'limit' => int]
     *
     * @param  array      $user
     * @param  int|string $eventId
     * @param  array      $options
     * @return array
     */
    public function fetchPaginatedReports(
        array $user,
        $eventId,
        array $options = []
    ) {
        $page  = max(1, (int)($options['page']  ?? 1));
        $limit = min(500, max(1, (int)($options['limit'] ?? 25)));
        $sort  = $options['sort'] ?? 'timestamp';
        $direction = (
            isset($options['direction']) &&
            strtolower($options['direction']) === 'asc'
        ) ? 'ASC' : 'DESC';

        $allowedSortFields = [
            'id', 'name', 'timestamp', 'distribution',
        ];
        if (!in_array($sort, $allowedSortFields, true)) {
            $sort = 'timestamp';
        }

        // In an extended / extending view the list spans every event merged into it.
        $eventIds = empty($options['eventIds'])
            ? [(int)$eventId]
            : array_values(array_unique(array_map(
                'intval', (array)$options['eventIds']
            )));

        $conditions = $this->buildACLConditions($user);
        $conditions['AND'][] = [
            'EventReport.event_id' => $eventIds,
        ];

        $deleted = (int)($options['deleted'] ?? 0);
        if ($deleted === 1) {
            $conditions['AND'][] = [
                'EventReport.deleted' => [0, 1],
            ];
        } elseif ($deleted === 2) {
            $conditions['AND'][] = ['EventReport.deleted' => 1];
        } else {
            $conditions['AND'][] = ['EventReport.deleted' => 0];
        }

        if (!empty($options['searchFor'])) {
            $conditions['AND'][] = ['OR' => [
                'EventReport.name LIKE' =>
                    '%' . $options['searchFor'] . '%',
                'EventReport.content LIKE' =>
                    '%' . $options['searchFor'] . '%',
            ]];
        }

        $total = $this->find('count', [
            'conditions' => $conditions,
            'contain'    => ['Event'],
            'recursive'  => -1,
        ]);

        $reports = $this->find('all', [
            'conditions' => $conditions,
            'contain'    => self::DEFAULT_CONTAIN,
            'recursive'  => -1,
            'order'      => [
                'EventReport.' . $sort => $direction,
            ],
            'limit'  => $limit,
            'offset' => ($page - 1) * $limit,
        ]);

        return [
            'EventReport' => $reports,
            'total'       => (int)$total,
            'page'        => $page,
            'limit'       => $limit,
        ];
    }

    /**
     * fetchReports ACL-aware method. Basically find with ACL
     *
     * @param  array $user
     * @param  array $options
     * @param  bool  $full
     * @return array
     */
    public function fetchReports(array $user, array $options = array(), $full = false)
    {
        $params = array(
            'conditions' => $this->buildACLConditions($user),
            'contain' => self::DEFAULT_CONTAIN,
            'recursive' => -1
        );
        if ($full) {
            $params['recursive'] = 1;
        }
        if (isset($options['fields'])) {
            $params['fields'] = $options['fields'];
        }
        if (isset($options['conditions'])) {
            $params['conditions']['AND'][] = $options['conditions'];
        }
        if (isset($options['group'])) {
            $params['group'] = empty($options['group']) ? $options['group'] : false;
        }
        $reports = $this->find('all', $params);
        return $reports;
    }

    /**
     * Takes only `query`, paging, `order` and `returnFormat` (json or count).
     *
     * @param array|null $complexQuery the `query` tree, checked and passed only by AppController::restSearch()
     */
    public function restSearch(array $user, $returnFormat, $filters, $paramsOnly = false, $jobId = false, &$elementCounter = 0, &$renderView = false, &$skippedElementsCounter = 0, $complexQuery = null)
    {
        if (!isset($this->validFormats[$returnFormat])) {
            throw new NotFoundException('Invalid output format.');
        }
        $tool = new ComplexQueryTool($this, ComplexQueryTool::limitsFromConfig(), self::QUERY_FIELDS);
        $order = [];
        if (!empty($filters['order'])) {
            $tool->validateOrder($filters['order'], self::REST_SEARCH_ORDER_FIELDS, 'EventReport');
            $order = $this->findOrder($filters['order'], 'EventReport', self::REST_SEARCH_ORDER_FIELDS['EventReport']) ?? [];
        }
        // a unique last key, or OFFSET paging can repeat or skip rows
        if (!preg_grep('/^EventReport\.id /', $order)) {
            $order[] = 'EventReport.id asc';
        }
        $limit = (int)($filters['limit'] ?? 0);
        if ($limit < 0) {
            throw new BadRequestException(__('The limit must be a positive integer.'));
        }
        $conditions = $this->buildACLConditions($user);
        $tree = $complexQuery === null ? null : $tool->validate($complexQuery);
        if ($tree === null || !ComplexQueryTool::mentions($tree, 'deleted')) {
            $conditions['AND'][] = ['EventReport.deleted' => 0];
        }
        if ($tree !== null) {
            $conditions['AND'][] = $tool->compile($tree);
        }
        $tmpfile = new TmpFileTool();
        if ($returnFormat === 'count') {
            $elementCounter = $this->find('count', ['conditions' => $conditions, 'contain' => ['Event'], 'recursive' => -1]);
            $tmpfile->write((string)$elementCounter);
            return $tmpfile;
        }
        $offset = $this->restSearchOffset($filters, $limit);
        $elementCounter = 0;
        $separator = '';
        $tmpfile->write('{"response": [');
        do {
            $size = $limit ? min(self::REST_SEARCH_CHUNK, $limit - $elementCounter) : self::REST_SEARCH_CHUNK;
            $reports = $this->find('all', [
                'conditions' => $conditions,
                'contain' => self::REST_SEARCH_CONTAIN,
                'recursive' => -1,
                'order' => $order,
                'limit' => $size,
                'offset' => $offset + $elementCounter,
            ]);
            foreach ($this->restSearchRows($reports) as $row) {
                $tmpfile->write($separator . JsonTool::encode($row));
                $separator = ',';
            }
            $elementCounter += count($reports);
        } while (count($reports) === $size && (!$limit || $elementCounter < $limit));
        $tmpfile->write(']}' . PHP_EOL);
        return $tmpfile;
    }

    /**
     * Rows as the REST index returns them, nested under EventReport, with the report's own tags.
     */
    private function restSearchRows(array $reports)
    {
        if (empty($reports)) {
            return [];
        }
        $flat = $this->attachAnalystDataBulk(array_column($reports, 'EventReport'));
        $tags = [];
        $reportTags = $this->EventReportTag->find('all', [
            'conditions' => ['EventReportTag.event_report_id' => array_column($flat, 'id')],
            'fields' => ['EventReportTag.event_report_id', 'EventReportTag.local', 'Tag.id', 'Tag.name', 'Tag.colour'],
            'contain' => ['Tag'],
            'recursive' => -1,
        ]);
        foreach ($reportTags as $reportTag) {
            $tags[$reportTag['EventReportTag']['event_report_id']][] = $reportTag['Tag'] + ['local' => (bool)$reportTag['EventReportTag']['local']];
        }
        $events = array_column($reports, 'Event');
        $orgs = $this->Event->Orgc->find('list', [
            'conditions' => ['Orgc.id' => array_unique(array_merge(array_column($events, 'orgc_id'), array_column($events, 'org_id')))],
            'fields' => ['Orgc.id', 'Orgc.name'],
        ]);
        $rows = [];
        foreach ($reports as $k => $report) {
            foreach (['Orgc' => 'orgc_id', 'Org' => 'org_id'] as $alias => $key) {
                $orgId = $report['Event'][$key];
                $report['Event'][$alias] = isset($orgs[$orgId]) ? ['id' => $orgId, 'name' => $orgs[$orgId]] : ['id' => null, 'name' => null];
            }
            $report['EventReport'] = $flat[$k];
            $report = $this->reArrangeReport($report);
            $report['EventReport']['Tag'] = $tags[$report['EventReport']['id']] ?? [];
            $rows[] = $report;
        }
        return $rows;
    }

    /**
     * The `tags` field of the restSearch query (ComplexQueryTool): the report or its
     * event carries one of the tags, matched as the legacy tag filter matches them.
     */
    public function set_filter_tags(&$params, $conditions, $options)
    {
        $tagIds = $this->EventReportTag->Tag->fetchTagIdsSimple($params['tags']['OR']);
        $EventTag = $this->Event->EventTag;
        return ['OR' => [
            $this->subQueryGenerator($this->EventReportTag, [
                'fields' => [$this->EventReportTag->alias . '.event_report_id'],
                'conditions' => [$this->EventReportTag->alias . '.tag_id' => $tagIds],
            ], 'EventReport.id'),
            $this->subQueryGenerator($EventTag, [
                'fields' => [$EventTag->alias . '.event_id'],
                'conditions' => [$EventTag->alias . '.tag_id' => $tagIds],
            ], 'EventReport.event_id'),
        ]];
    }

    /**
     * fetchIfAuthorized Fetches a report and checks if the user has the authorization to perform the requested operation
     *
     * @param  array $user
     * @param  int|string|array $report
     * @param  mixed $authorizations the requested actions to be performed on the report
     * @param  bool  $throwErrors Should the function throws exception if users is not allowed to perform the action
     * @param  bool  $full
     * @return array The report or an error message
     */
    public function fetchIfAuthorized(array $user, $report, $authorizations, $throwErrors = true, $full = false)
    {
        $authorizations = is_array($authorizations) ? $authorizations : array($authorizations);
        $possibleAuthorizations = array('view', 'edit', 'delete');
        if (!empty(array_diff($authorizations, $possibleAuthorizations))) {
            throw new NotFoundException(__('Invalid authorization requested'));
        }
        if (isset($report['uuid'])) {
            $report['EventReport'] = $report;
        }
        if (!isset($report['EventReport']['uuid'])) {
            $report = $this->simpleFetchById($user, $report, $throwErrors = $throwErrors, $full = $full);
            if (empty($report)) {
                $message = __('Invalid report');
                return array('authorized' => false, 'error' => $message);
            }
        }
        if ($user['Role']['perm_site_admin']) {
            return $report;
        }

        if (in_array('view', $authorizations) && count($authorizations) == 1) {
            return $report;
        } else {
            if (in_array('edit', $authorizations) || in_array('delete', $authorizations)) {
                $checkResult = $user['Role']['perm_site_admin'] || (
                    $report['Event']['orgc_id'] === $user['org_id'] &&
                    !$this->Event->isProtectedFromSyncUser($user, $report)
                );
                if ($checkResult !== true) {
                    if ($throwErrors) {
                        throw new UnauthorizedException($checkResult);
                    }
                    return array('authorized' => false, 'error' => $checkResult);
                }
            }
            return $report;
        }
    }

    public function reArrangeReport(array $report)
    {
        $rearrangeObjects = array('Event', 'SharingGroup');
        if (isset($report['EventReport'])) {
            foreach ($rearrangeObjects as $ro) {
                if (isset($report[$ro]) && !is_null($report[$ro]['id'])) {
                    $report['EventReport'][$ro] = $report[$ro];
                }
                unset($report[$ro]);
            }
        }
        return $report;
    }

    public function touch($eventReportID)
    {
        $report = $this->find('first', [
            'recursive' => -1,
            'conditions' => [
                'EventReport.id' => $eventReportID,
            ],
        ]);
        $fields = ['timestamp'];
        $report['EventReport']['timestamp'] = time();;
        $success = $this->save($report, true, $fields);
        if ($success) {
            $this->Event->unpublishEvent($report['EventReport']['event_id']);
        }
    }

    public function attachTags($user, $eventReport, $tag_id_list, $local = false)
    {
        $saveResult = $this->EventReportTag->attachTags($user, $eventReport['EventReport']['id'], $tag_id_list, $local);
        $successes = $saveResult['successes'];
        if ($successes > 0) {
            if (empty($local)) {
                $this->touch($eventReport['EventReport']['id']);
            }
            return $saveResult;
        }
        return $saveResult;
    }

    public function detachTag($eventReportTagID, $eventReportID, $local = false): bool
    {
        $success = $this->EventReportTag->delete($eventReportTagID);
        if ($success) {
            if (empty($local)) {
                $this->touch($eventReportID);
            }
            return true;
        }
        return false;
    }

    /**
     * getProxyMISPElements Extract MISP Elements from an event and make them accessible by their UUID
     *
     * @param array $user
     * @param int|string $eventid
     * @return array
     * @throws Exception
     */
    public function getProxyMISPElements(array $user, $eventid)
    {
        $options = [
            'noSightings' => true,
            'sgReferenceOnly' => true,
            'noEventReports' => true,
            'noShadowAttributes' => true,
        ];

        $event = $this->Event->fetchEvent($user, array_merge(['eventid' => $eventid], $options));
        if (empty($event)) {
            throw new NotFoundException(__('Invalid Event'));
        }
        $baseEvent = $event[0];
        $allEvents = [$baseEvent];

        $allTagNames = [];
        $attributes = [];
        $objects = [];
        $templateConditions = [];

        if (!empty($baseEvent['Event']['extends_uuid'])) {
            $extendedParentEvent = $this->Event->fetchEvent($user, array_merge([
                'event_uuid' => $baseEvent['Event']['extends_uuid'],
                'is_extended' => true,
            ], $options));
            if (!empty($extendedParentEvent)) {
                $parentEvent = $extendedParentEvent[0];
                $allEvents[] = $parentEvent;
                // Add parent's children
                $childrenUuids = array_unique($this->Event->find('column', array(
                    'fields' => ['Event.uuid'],
                    'conditions' => [
                        'Event.uuid !=' => $baseEvent['Event']['uuid'],
                        'Event.extends_uuid' => $parentEvent['Event']['uuid'],
                    ],
                    'recursive' => -1
                )));
                if (!empty($childrenUuids)) {
                    foreach ($childrenUuids as $uuid) {
                        $childEvent = $this->Event->fetchEvent($user, array_merge([
                            'event_uuid' => $uuid,
                        ], $options));
                        if (!empty($childEvent)) {
                            $allEvents[] = $childEvent[0];
                        }
                    }
                }
            }
        }

        $extendingChildrenUuids = array_unique($this->Event->find('column', array(
            'fields' => ['Event.uuid'],
            'conditions' => [
                'Event.extends_uuid' => $baseEvent['Event']['uuid'],
            ],
            'recursive' => -1
        )));
        if (!empty($extendingChildrenUuids)) {
            foreach ($extendingChildrenUuids as $uuid) {
                $childEvent = $this->Event->fetchEvent($user, array_merge([
                    'event_uuid' => $uuid,
                ], $options));
                if (!empty($childEvent)) {
                    $allEvents[] = $childEvent[0];
                }
            }
        }

        foreach ($allEvents as $event) {
            foreach ($event['EventTag'] as $eventTag) {
                // include just tags that belongs to requested event or its parent, not to other child
                if ($eventTag['event_id'] == $eventid || $eventTag['event_id'] == $event['Event']['id']) {
                    $allTagNames[$eventTag['Tag']['name']] = $eventTag['Tag'];
                }
            }

            foreach ($event['Attribute'] as $attribute) {
                unset($attribute['ShadowAttribute']);
                foreach ($attribute['AttributeTag'] as $at) {
                    $allTagNames[$at['Tag']['name']] = $at['Tag'];
                }
                $this->Event->Attribute->removeGalaxyClusterTags($attribute);
                $attributes[$attribute['uuid']] = $attribute;
            }

            foreach ($event['Object'] as $k => $object) {
                if (isset($object['Attribute'])) {
                    foreach ($object['Attribute'] as &$objectAttribute) {
                        unset($objectAttribute['ShadowAttribute']);
                        $objectAttribute['object_uuid'] = $object['uuid'];
                        $attributes[$objectAttribute['uuid']] = $objectAttribute;

                        foreach ($objectAttribute['AttributeTag'] as $at) {
                            $allTagNames[$at['Tag']['name']] = $at['Tag'];
                        }
                        $this->Event->Attribute->removeGalaxyClusterTags($objectAttribute);
                    }
                }
                $objects[$object['uuid']] = $object;

                $uniqueCondition = "{$object['template_uuid']}.{$object['template_version']}";
                if (!isset($templateConditions[$uniqueCondition])) {
                    $templateConditions[$uniqueCondition]['AND'] = [
                        'ObjectTemplate.uuid' => $object['template_uuid'],
                        'ObjectTemplate.version' => $object['template_version']
                    ];
                }
            }
            if (!empty($templateConditions)) {
                // Fetch object templates for event objects
                $this->ObjectTemplate = ClassRegistry::init('ObjectTemplate');
                $templates = $this->ObjectTemplate->find('all', array(
                    'conditions' => ['OR' => array_values($templateConditions)],
                    'recursive' => -1,
                    'contain' => array(
                        'ObjectTemplateElement' => [
                            'order' => ['ui-priority' => 'DESC'],
                            'fields' => ['object_relation', 'type', 'ui-priority']
                        ]
                    )
                ));
                $objectTemplates = [];
                foreach ($templates as $template) {
                    $objectTemplates["{$template['ObjectTemplate']['uuid']}.{$template['ObjectTemplate']['version']}"] = $template;
                }
            } else {
                $objectTemplates = [];
            }
        }
        $this->Galaxy = ClassRegistry::init('Galaxy');
        $allowedGalaxies = $this->Galaxy->getAllowedMatrixGalaxies($user);
        $allowedGalaxies = Hash::combine($allowedGalaxies, '{n}.Galaxy.uuid', '{n}.Galaxy');
        $pictureAliases = $this->getAllAliases();
        return [
            'attribute' => $attributes,
            'object' => $objects,
            'objectTemplates' => $objectTemplates,
            'galaxymatrix' => $allowedGalaxies,
            'tagname' => $allTagNames,
            'picture_aliases' => $pictureAliases,
        ];
    }

    public function replaceWithTemplateVars($content, $user)
    {
        $this->EventReportTemplateVariable = ClassRegistry::init('EventReportTemplateVariable');
        $templateVariables = $this->EventReportTemplateVariable->getAll();
        $templateVarProxy = !empty($templateVariables) ? Hash::combine($templateVariables, '{n}.name', '{n}.value') : [];
        foreach ($templateVarProxy as $varName => $replacementValue) {
            $varSyntax = '/{{\s*' . preg_quote($varName, '/') . '\s*}}/';
            $content = preg_replace($varSyntax, $replacementValue, $content);
        }
        return $content;
    }

    public function replaceMISPElementByTheirValue($content, $event_id, $user, $useHtml = false)
    {
        $elementFormatter = new MISPElementHTMLFormatterTool();
        $proxyMISPElements = $this->getProxyMISPElements($user, $event_id);
        $replaceContent = '';
        $authorizedMISPElements = ['attribute', 'object', 'tag'];
        $reMISPElement = '/@\[(?<scope>' . implode('|', $authorizedMISPElements) . ')\]\((?<elementid>[^\)]+)\)/';
        $offset = 0;

        if (preg_match_all($reMISPElement, $content, $matches, PREG_OFFSET_CAPTURE)) {
            foreach ($matches[0] as $index => $match) {
                $scope = $matches['scope'][$index][0];
                $elementId = $matches['elementid'][$index][0];
                $matchPosition = $matches[0][$index][1];

                $scopeProxy = $scope == 'tag' ? 'tagname' : $scope;
                if ($scope == 'tag' && empty($proxyMISPElements['tagname'][$elementId])) {
                    $proxyMISPElements['tagname'][$elementId] = $this->fetchTagDataIfExists($elementId);
                }
                $element = isset($proxyMISPElements[$scopeProxy][$elementId]) ? $proxyMISPElements[$scopeProxy][$elementId] : null;
                if ($element !== null) {
                    if ($scope == 'attribute') {
                        if (!empty($element['object_relation'])) {
                            if (empty($useHtml)) {
                                $replacement = $scope . '[type:' . $element['object_relation'] . '][value:' . $element['value'] . ']';
                            } else {
                                $relatedObject = $proxyMISPElements['object'][$element['object_uuid']];
                                $replacement = $elementFormatter->objectAttribute($relatedObject, $element);
                            }
                        } else {
                            if (empty($useHtml)) {
                                $replacement = $scope . '[type:' . $element['type'] . '][value:' . $element['value'] . ']';
                            } else {
                                $replacement = $elementFormatter->attribute($element);
                            }
                        }
                    } elseif ($scope == 'object') {
                        if (empty($useHtml)) {
                            $replacement = $scope . '[name:' . $element['name'] . '][value:' . $element['Attribute'][0]['value'] . ']';
                        } else {
                            $replacement = $elementFormatter->object($element);
                        }
                    } elseif ($scope == 'tag') {
                        if (empty($useHtml)) {
                            $replacement = $scope . '[' . $element['name'] . ']';
                        } else {
                            $replacement = $elementFormatter->tag($element);
                        }
                    }
                } else {
                    $replacement = $scope . '-' . $elementId;
                }

                $replaceContent .= substr($content, $offset, $matchPosition - $offset) . $replacement;
                $offset = $matchPosition + strlen($match[0]);
            }
        }

        $replaceContent .= substr($content, $offset);
        return $replaceContent;
    }

    public function replacePicturesReferenceWithB64Value($content, $event_id, $user)
    {
        $this->MispAttribute = ClassRegistry::init('MispAttribute');
        $matches = [];
        $rePictureElement = sprintf('/(?<!@)!\[[^\[\]\(\)]+\]\((?<filename>[a-zA-Z0-9_\/\-]+(?>\.(?>%s))?)\)/m', implode('|', self::SUPPORTED_IMAGES));
        $reUUID4 = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
        $reFilenameWithoutPath = sprintf('/\/eventReports\/viewPicture\/(?<uuid>%s(?>\.(?>%s))?)/', $reUUID4, implode('|', self::SUPPORTED_IMAGES));

        // Get all usage of `![]()` and replace it with `<img src="data:image/$ext;base64`
        preg_match_all($rePictureElement, $content, $matches, PREG_SET_ORDER);
        foreach ($matches as $match) {
            $search = $match[0];
            $trueFilenameMatches = [];
            $hasMatched = preg_match($reFilenameWithoutPath, $match['filename'], $trueFilenameMatches);
            if ($hasMatched) {
                if (empty($trueFilenameMatches['uuid'])) {
                    continue;
                }
                $trueFilename = $trueFilenameMatches['uuid'];
            } else {
                $trueFilename = str_replace('/eventReports/viewPicture/', '', $match['filename']);
            }

            try {
                $file = $this->getPicture($trueFilename);
            } catch (NotFoundException $e) {
                continue;
            }
            $b64 = $this->getBase64FromFile(self::PICTURE_FOLDER_PATH . '/' . $file['filename']);
            $replacement = sprintf('<img src="%s"/>', $b64);
            $content = str_replace($search, $replacement, $content);
        }

        $reAttributePicture = sprintf('/@!\[[^\[\]\(\)]+\]\((?<uuid>%s)?\)/m', $reUUID4);
        preg_match_all($reAttributePicture, $content, $matches, PREG_SET_ORDER);
        foreach ($matches as $match) {
            $search = $match[0];
            $uuid = $match['uuid'];

            try {
                $attribute = $this->MispAttribute->fetchAttributeSimple($user, [
                    'conditions' => [
                        'Attribute.uuid' => $uuid,
                    ]
                ]);
                $b64 = $this->MispAttribute->base64EncodeAttachment($attribute['Attribute']);
                $ext = strtolower(pathinfo($attribute['Attribute']['value'], PATHINFO_EXTENSION));
                if ($ext === 'svg') {
                    $mime = 'image/svg+xml';
                } else if (in_array($ext, self::SUPPORTED_IMAGES, true)) {
                    $mime = 'image/' . $ext;
                } else {
                    throw new InvalidArgumentException(sprintf("Only SVG, %s images are supported, '$ext' file provided.", implode(', ', self::SUPPORTED_IMAGES)));
                }
                $encodedPicture = "data:$mime;base64," . $b64;
            } catch (Exception $e) {
                continue;
            }
            $replacement = sprintf('<img src="%s"/>', $encodedPicture);
            $content = str_replace($search, $replacement, $content);
        }

        return $content;
    }

    private function getBase64FromFile($filepath)
    {
        if (isset($this->imageCache[$filepath])) {
            return $this->imageCache[$filepath];
        }

        try {
            $fileContentEncoded = FileAccessTool::readAndBase64Encode($filepath);
        } catch (Exception $e) {
            return 'data:null'; // in case file doesn't exists or is not readable
        }

        $ext = strtolower(pathinfo($filepath, PATHINFO_EXTENSION));
        if ($ext === 'svg') {
            $mime = 'image/svg+xml';
        } else if (in_array($ext, self::SUPPORTED_IMAGES)) {
            $mime = 'image/' . $ext;
        } else {
            throw new InvalidArgumentException(sprintf("Only SVG, %s images are supported, '$ext' file provided.", implode(', ', self::SUPPORTED_IMAGES)));
        }
        $base64 = "data:$mime;base64,$fileContentEncoded";

        return $this->imageCache[$filepath] = $base64;
    }

    public function convertToPDF(array $user, array $report)
    {
        $convertedReport = $this->doReplacementOfCustomSyntax($report, $user);
        $moduleName = 'convert_markdown_to_pdf';
        $mispModule = ClassRegistry::init('Module');
        $postData = [
            'module' => $moduleName,
            'text' => JsonTool::encode([
                'markdown' => $convertedReport,
            ])
        ];

        $module = $mispModule->getEnabledModule($moduleName, 'expansion', $user);
        if (!is_array($module)) {
            throw new MethodNotAllowedException('The requested module is not available.');
        }
        $config = $mispModule->getModuleConfig($module, 'Enrichment', $user);
        if (!empty($config)) {
            $postData['config'] = $config;
        }

        $result = $mispModule->queryModuleServer($postData, false, 'Enrichment', false, [], true);
        if (!empty($result['error'])) {
            throw new BadRequestException('Error Processing Request: ' . $result['error']);
        } else if (empty($result)) {
            throw new BadRequestException('Error Processing Request: Error while querying misp-module `convert_markdown_to_pdf` module.');
        }
        $converted = $result['results'][0]['values'][0]; // The pdf file is base64 encoded
        $pdfFile = base64_decode($converted);
        return $pdfFile;
    }

    private function doReplacementOfCustomSyntax(array $report, array $user)
    {
        $content = $report['EventReport']['content'];
        $contentWithTemplateVars = $this->replaceWithTemplateVars($content, $user);
        $contentWithVarsUnderGFM = $this->replaceMISPElementByTheirValue($contentWithTemplateVars, $report['EventReport']['event_id'], $user, true);
        $contentWithEncodedPictures = $this->replacePicturesReferenceWithB64Value($contentWithVarsUnderGFM, $report['EventReport']['event_id'], $user);
        return $contentWithEncodedPictures;
    }

    private function fetchTagDataIfExists($tagname)
    {
        $this->Tag = ClassRegistry::init('Tag');
        $tag = $this->Tag->find('first', [
            'recursive' => -1,
            'conditions' => [
                'name' => $tagname
            ],
        ]);
        if (!empty($tag)) {
            $tag = $tag['Tag'];
        } else {
            $colour = '#658cc9';
            $tag = [
                'name' => $tagname,
                'colour' => $colour,
            ];
        }
        return $tag;
    }

    private function saveAndReturnErrors($data, $saveOptions = [], $errors = [])
    {
        $saveSuccess = $this->save($data, $saveOptions);
        if (!$saveSuccess) {
            foreach ($this->validationErrors as $validationError) {
                $errors[] = $validationError[0];
            }
        }
        return $errors;
    }

    public function applySuggestions(array $user, array $report, $contentWithSuggestions, array $suggestionsMapping)
    {
        $errors = [];
        $replacedContent = $contentWithSuggestions;
        $success = 0;
        foreach ($suggestionsMapping as $value => $suggestedAttribute) {
            $suggestedAttribute['value'] = $value;
            $savedAttribute = $this->createAttributeFromSuggestion($user, $report, $suggestedAttribute);
            if (empty($savedAttribute['errors'])) {
                $success++;
                $replacedContent = $this->applySuggestionsInText($replacedContent, $savedAttribute['attribute'], $value);
            } else {
                $replacedContent = $this->revertToOriginalInText($replacedContent, $value);
                $errors[] = $savedAttribute['errors'];
            }
        }
        if ($success > 0 || count($suggestionsMapping) == 0) {
            $report['EventReport']['content'] = $replacedContent;
            $editErrors = $this->editReport($user, $report, $report['EventReport']['event_id']);
            if (!empty($editErrors)) {
                $errors[] = $editErrors;
            }
        }
        return $errors;
    }

    public function applySuggestionsInText($contentWithSuggestions, array $attribute, $value)
    {
        $textToBeReplaced = "@[suggestion]($value)";
        $textToInject = "@[attribute]({$attribute['Attribute']['uuid']})";
        $replacedContent = str_replace($textToBeReplaced, $textToInject, $contentWithSuggestions);
        return $replacedContent;
    }

    public function revertToOriginalInText($contentWithSuggestions, $value)
    {
        $textToBeReplaced = sprintf('@[suggestion](%s)', $value);
        $textToInject = $value;
        $replacedContent = str_replace($textToBeReplaced, $textToInject, $contentWithSuggestions);
        return $replacedContent;
    }

    private function createAttributeFromSuggestion($user, $report, $suggestedAttribute)
    {
        $errors = [];
        $attribute = [
            'event_id' => $report['EventReport']['event_id'],
            'distribution' => 5,
            'category' => $suggestedAttribute['category'],
            'type' => $suggestedAttribute['type'],
            'value' => $suggestedAttribute['value'],
            'to_ids' => $suggestedAttribute['to_ids'],
        ];
        $validationErrors = array();
        $this->Event->Attribute->captureAttribute($attribute, $report['EventReport']['event_id'], $user, false, false, false, $validationErrors);
        $savedAttribute = false;
        if (!empty($validationErrors)) {
            $errors = $validationErrors;
        } else {
            $savedAttribute = $this->Event->Attribute->find('first', array(
                'recursive' => -1,
                'conditions' => array('Attribute.id' => $this->Event->Attribute->id),
            ));
        }
        return [
            'errors' => $errors,
            'attribute' => $savedAttribute
        ];
    }

    /**
     * transformFreeTextIntoReplacement
     *
     * @param  array $user
     * @param  array $report
     * @param  array $complexTypeToolResult Uses the complex type tool output to support import regex replacements.
     *                                      Another solution would be to run the regex replacement on each token of the report which is too heavy
     * @return array
     */
    public function transformFreeTextIntoReplacement(array $user, array $report, array $complexTypeToolResult)
    {
        $complexTypeToolResultWithImportRegex = $this->injectImportRegexOnComplexTypeToolResult($complexTypeToolResult);
        $valueToValueWithRegex = Hash::combine($complexTypeToolResultWithImportRegex, '{n}.valueWithImportRegex', '{n}.value');
        $proxyElements = $this->getProxyMISPElements($user, $report['EventReport']['event_id']);
        $originalContent = $report['EventReport']['content'];
        $content = $originalContent;
        $replacedValues = [];
        foreach ($proxyElements['attribute'] as $uuid => $attribute) {
            $count = 0;
            $textToInject = sprintf('@[attribute](%s)', $uuid);
            if (strlen($attribute['value']) < 3) {
                continue;
            }
            $content = str_replace($attribute['value'], $textToInject, $content, $count);
            if ($count > 0 || strpos($originalContent, $attribute['value'])) { // Check if the value has been replaced by the first match
                if (!isset($replacedValues[$attribute['value']])) {
                    $replacedValues[$attribute['value']] = [
                        'attributeUUIDs' => [$uuid],
                        'valueInReport' => $attribute['value'],
                    ];
                } else {
                    $replacedValues[$attribute['value']]['attributeUUIDs'][] = $uuid;
                }
                $count = 0;
            }
            if (isset($valueToValueWithRegex[$attribute['value']]) && $valueToValueWithRegex[$attribute['value']] != $attribute['value']) {
                $content = str_replace($valueToValueWithRegex[$attribute['value']], $textToInject, $content, $count);
                if ($count > 0 || strpos($originalContent, $valueToValueWithRegex[$attribute['value']])) {
                    if (!isset($replacedValues[$attribute['value']])) {
                        $replacedValues[$attribute['value']] = [
                            'attributeUUIDs' => [$uuid],
                            'valueInReport' => $valueToValueWithRegex[$attribute['value']],
                        ];
                    } else {
                        $replacedValues[$attribute['value']]['attributeUUIDs'][] = $uuid;
                    }
                }
            }
        }
        return [
            'contentWithReplacements' => $content,
            'replacedValues' => $replacedValues
        ];
    }

    public function transformFreeTextIntoSuggestion($content, array $complexTypeToolResult)
    {
        $replacedContent = $content;
        $typeToCategoryMapping = $this->Event->Attribute->typeToCategoryMapping();

        // Sort by original value string length, longest values first
        usort($complexTypeToolResult, function ($a, $b) {
            $strlenA = strlen($a['original_value']);
            $strlenB = strlen($b['original_value']);
            if ($strlenA === $strlenB) {
                return 0;
            }
            return ($strlenA < $strlenB) ? 1 : -1;
        });

        $suggestionsMapping = [];
        foreach ($complexTypeToolResult as $complexTypeToolEntry) {
            $textToBeReplaced = $complexTypeToolEntry['value'];
            $textToInject = "@[suggestion]($textToBeReplaced)";
            $suggestionsMapping[$textToBeReplaced] = [
                'category' => $typeToCategoryMapping[$complexTypeToolEntry['default_type']][0],
                'type' => $complexTypeToolEntry['default_type'],
                'value' => $textToBeReplaced,
                'to_ids' => $complexTypeToolEntry['to_ids'] ?? 0,
            ];
            $replacedContent = str_replace($complexTypeToolEntry['original_value'], $textToInject, $replacedContent);
        }
        return [
            'contentWithSuggestions' => $replacedContent,
            'suggestionsMapping' => $suggestionsMapping,
        ];
    }

    public function injectImportRegexOnComplexTypeToolResult($complexTypeToolResult)
    {
        foreach ($complexTypeToolResult as $i => $complexTypeToolEntry) {
            $transformedValue = $this->runRegexp($complexTypeToolEntry['default_type'], $complexTypeToolEntry['value']);
            if ($transformedValue !== false) {
                $complexTypeToolResult[$i]['valueWithImportRegex'] = $transformedValue;
            }
        }
        return $complexTypeToolResult;
    }

    public function getComplexTypeToolResultWithReplacements(array $user, array $report)
    {
        App::uses('ComplexTypeTool', 'Tools');
        $complexTypeTool = new ComplexTypeTool();
        $this->Warninglist = ClassRegistry::init('Warninglist');
        $complexTypeTool->setTLDs($this->Warninglist->fetchTLDLists());
        $complexTypeTool->setSecurityVendorDomains($this->Warninglist->fetchSecurityVendorDomains());

        $complexTypeToolResult = $complexTypeTool->checkFreeText($report['EventReport']['content']);
        $replacementResult = $this->transformFreeTextIntoReplacement($user, $report, $complexTypeToolResult);
        $complexTypeToolResult = $complexTypeTool->checkFreeText($replacementResult['contentWithReplacements']);

        return [
            'complexTypeToolResult' => $complexTypeToolResult,
            'replacementResult' => $replacementResult,
        ];
    }

    /**
     * extractWithReplacements Extract context information from report with special care for ATT&CK
     *
     * @param  array $user
     * @param  array $report
     * @param  array $options
     * @return array
     */
    public function extractWithReplacements(array $user, array $report, array $options = [])
    {
        $baseOptions = [
            'replace' => false,
            'tags' => true,
            'synonyms' => true,
            'synonyms_min_characters' => 4,
            'prune_deprecated' => true,
            'attack' => true,
        ];
        $options = array_merge($baseOptions, $options);
        $this->GalaxyCluster = ClassRegistry::init('GalaxyCluster');
        $mitreAttackGalaxyId = $this->GalaxyCluster->Galaxy->getMitreAttackGalaxyId();
        $clusterContain = ['Tag'];
        $replacedContext = [];

        if ($options['prune_deprecated']) {
            $clusterContain['Galaxy'] = ['conditions' => ['Galaxy.namespace !=' => 'deprecated']];
        }
        if ($options['synonyms']) {
            $clusterContain['GalaxyElement'] = ['conditions' => ['GalaxyElement.key' => 'synonyms']];
        }
        $visibleClusters = [
            'GalaxyCluster.deleted' => 0,
            $this->GalaxyCluster->buildConditions($user),
        ];
        $clusterConditions = $visibleClusters;
        if ($options['attack']) {
            $clusterConditions['GalaxyCluster.galaxy_id !='] = $mitreAttackGalaxyId;
        }
        $clusters = $this->GalaxyCluster->find('all', [
            'conditions' => $clusterConditions,
            'contain' => $clusterContain
        ]);

        $originalContent = $report['EventReport']['content'];
        // Remove all existing event report markers
        $content = preg_replace("/@\[(attribute|tag|galaxymatrix)]\([^)]*\)/", '', $originalContent);

        if ($options['tags']) {
            $this->Tag = ClassRegistry::init('Tag');
            $tags = $this->Tag->fetchUsableTags($user);
            foreach ($tags as $tag) {
                $tagName = $tag['Tag']['name'];
                if (strlen($tagName) < 3) {
                    continue;
                }
                $found = $this->isValidReplacementTag($content, $tagName);
                if ($found) {
                    $replacedContext[$tagName][$tagName] = $tag['Tag'];
                } else {
                    $tagNameUpper = strtoupper($tagName);
                    $found = $this->isValidReplacementTag($content, $tagNameUpper);
                    if ($found) {
                        $replacedContext[$tagNameUpper][$tagName] = $tag['Tag'];
                    }
                }
            }
        }

        foreach ($clusters as $cluster) {
            if (strlen($cluster['GalaxyCluster']['value']) > 2) {
                $cluster['GalaxyCluster']['colour'] = '#0088cc';
                $tagName = $cluster['GalaxyCluster']['tag_name'];
                $found = $this->isValidReplacementTag($content, $tagName);
                if ($found) {
                    $replacedContext[$tagName][$tagName] = $cluster['GalaxyCluster'];
                }
                $toSearch = ' ' . $cluster['GalaxyCluster']['value'] . ' ';
                $found = strpos($originalContent, $toSearch) !== false;
                if ($found) {
                    $replacedContext[$cluster['GalaxyCluster']['value']][$tagName] = $cluster['GalaxyCluster'];
                }
                if ($options['synonyms']) {
                    foreach ($cluster['GalaxyElement'] as $element) {
                        if (strlen($element['value']) >= $options['synonyms_min_characters']) {
                            $toSearch = ' ' . $element['value'] . ' ';
                            $found = strpos($content, $toSearch) !== false;
                            if ($found) {
                                $replacedContext[$element['value']][$tagName] = $cluster['GalaxyCluster'];
                            }
                        }
                    }
                }
            }
        }

        if ($options['attack']) {
            unset($clusterContain['Galaxy']);
            $attackClusters = $this->GalaxyCluster->find('all', [
                'conditions' => $visibleClusters + ['GalaxyCluster.galaxy_id' => $mitreAttackGalaxyId],
                'contain' => $clusterContain
            ]);
            foreach ($attackClusters as $cluster) {
                if (strlen($cluster['GalaxyCluster']['value']) > 2) {
                    $cluster['GalaxyCluster']['colour'] = '#0088cc';
                    $tagName = $cluster['GalaxyCluster']['tag_name'];
                    $toSearch = ' ' . $cluster['GalaxyCluster']['value'] . ' ';
                    $found = strpos($content, $toSearch) !== false;
                    if ($found) {
                        $replacedContext[$cluster['GalaxyCluster']['value']][$tagName] = $cluster['GalaxyCluster'];
                    } else {
                        $clusterParts = explode(' - ', $cluster['GalaxyCluster']['value'], 2);
                        $toSearch = ' ' . $clusterParts[0] . ' ';
                        $found = strpos($content, $toSearch) !== false;
                        if ($found) {
                            $replacedContext[$clusterParts[0]][$tagName] = $cluster['GalaxyCluster'];
                        } elseif (isset($clusterParts[1])) {
                            $toSearch = ' ' . $clusterParts[1] . ' ';
                            $found = strpos($content, $toSearch) !== false;
                            if ($found) {
                                $replacedContext[$clusterParts[1]][$tagName] = $cluster['GalaxyCluster'];
                            }
                        }
                    }
                }
            }
        }
        $toReturn = [
            'replacedContext' => $replacedContext
        ];
        if ($options['replace']) {
            // Sort by original value string length, longest values first
            uksort($replacedContext, function ($a, $b) {
                $strlenA = strlen($a);
                $strlenB = strlen($b);
                if ($strlenA === $strlenB) {
                    return 0;
                }
                return ($strlenA < $strlenB) ? 1 : -1;
            });

            $content = $originalContent;
            $secondPassReplace = [];
            // Replace in two pass to prevent double replace
            $id = 0;
            foreach ($replacedContext as $rawText => $replacements) {
                // Replace with first one until a better strategy is found
                reset($replacements);
                $replacement = key($replacements);
                ++$id;
                $content = str_replace($rawText, "@[mark]($id)", $content);
                $secondPassReplace[$id] = "@[tag]($replacement)";
            }

            $content = preg_replace_callback("/@\[mark]\(([^)]*)\)/", function ($matches) use ($secondPassReplace) {
                return $secondPassReplace[$matches[1]];
            }, $content);
            $toReturn['contentWithReplacements'] = $content;
        }
        return $toReturn;
    }

    public function downloadMarkdownFromURL($user, $event_id, $url, $format = 'html')
    {
        $this->Module = ClassRegistry::init('Module');
        $formatMapping = [
            'html' => 'html_to_markdown',
            'pdf' => 'pdf_enrich',
            'pptx' => 'pptx_enrich',
            'xlsx' => 'xlsx_enrich',
            'ods' => 'ods_enrich',
            'odt' => 'odt_enrich',
            'docx' => 'docx_enrich'
        ];
        // Validated first, so the check does not depend on which modules an
        // instance happens to have enabled, and for both branches rather than
        // only the one that fetches here: the html branch hands the URL to
        // misp-modules, which fetches it from its own network position -
        // 127.0.0.1 on the MISP server itself in a default deployment - so an
        // unchecked URL is an SSRF either way.
        App::uses('UrlEgressValidator', 'Tools');
        $target = UrlEgressValidator::validate($url, UrlEgressValidator::POLICY_DENY_INTERNAL);

        $module = $this->isFetchURLModuleEnabledAndAllowed($user, $formatMapping[$format]);
        if (!is_array($module)) {
            return false;
        }
        $modulePayload = [
            'module' => $module['name'],
            'event_id' => $event_id
        ];
        if ($format === 'html') {
            $modulePayload['url'] = $url;
        } else {
            $modulePayload['attachment'] = 'temp.foo';
            $modulePayload['data'] = base64_encode($this->fetchDocumentFromUrl($url, $target));
        }
        if (!empty($module)) {
            $result = $this->Module->queryModuleServer($modulePayload, false, 'Enrichment', false, []);
            if ($format === 'html') {
                if (empty($result['results'][0]['values'][0])) {
                    return '';
                }
                return $result['results'][0]['values'][0];
            } else {
                if (empty($result['results'][0]['values'])) {
                    return '';
                }
                return $result['results'][0]['values'];
            }
        }
        return false;
    }

    /**
     * Fetch a document for the URL import.
     *
     * Replaces file_get_contents(), which had no timeout, no size limit, no
     * proxy support and followed redirects through PHP's stream wrapper with
     * nothing checking where they led.
     *
     * @param string $url already validated by the caller
     * @param array $target the validator's verdict for $url
     * @return string
     * @throws Exception
     */
    private function fetchDocumentFromUrl($url, array $target)
    {
        App::uses('SyncTool', 'Tools');
        App::uses('CurlClient', 'Tools');
        App::uses('UrlEgressValidator', 'Tools');
        $syncTool = new SyncTool();
        // No explicit timeout: createHttpSocket applies MISP.curl_request_timeout.
        $HttpSocket = $syncTool->createHttpSocket([]);

        // Pinning and the size cap live on CurlClient. Rather than quietly
        // fetching without them, refuse - this is an opt-in, non-default
        // feature and curl is a required extension.
        if (!($HttpSocket instanceof CurlClient)) {
            throw new Exception(__('The event report URL import requires the curl extension.'));
        }

        $maxSize = (int)Configure::read('Security.eventreport_max_fetch_size');
        if ($maxSize > 0) {
            $HttpSocket->setMaxSize($maxSize);
        }
        $this->pinValidatedTarget($HttpSocket, $target);
        // Every hop is validated under the same policy, and the new host is
        // pinned to what was validated. Letting curl follow redirects itself
        // would hand back the whole primitive at the first 302.
        $HttpSocket->setRedirectValidator(function ($from, $to, $client) {
            $hop = UrlEgressValidator::validate($to, UrlEgressValidator::POLICY_DENY_INTERNAL);
            $this->pinValidatedTarget($client, $hop);
            return true;
        });

        $response = $HttpSocket->get($url);
        if (!$response->isOk()) {
            throw new Exception(__('Could not fetch %s - the server responded with %s.', $url, $response->code));
        }
        return $response->body;
    }

    /**
     * Force the connection to the address the validator actually checked.
     * A literal needs no pin - there was no lookup to race.
     *
     * @param CurlClient $client
     * @param array $target
     * @return void
     */
    private function pinValidatedTarget($client, array $target)
    {
        if (empty($target['pin'])) {
            return;
        }
        $port = $target['port'] ?: ($target['scheme'] === 'https' ? 443 : 80);
        $client->pinHost($target['host'], $port, $target['ip']);
    }

    public function isFetchURLModuleEnabled(array $user, $moduleName = 'html_to_markdown')
    {
        $this->Module = ClassRegistry::init('Module');
        $module = $this->Module->getEnabledModule($moduleName, 'expansion', $user);
        return !empty($module) ? $module : false;
    }

    public function getEnabledFetchURLModules($user)
    {
        $formatMapping = [
            'html' => 'html_to_markdown',
            'pdf' => 'pdf_enrich',
            'pptx' => 'pptx_enrich',
            'xlsx' => 'xlsx_enrich',
            'ods' => 'ods_enrich',
            'odt' => 'odt_enrich',
            'docx' => 'docx_enrich'
        ];
        $results = [];
        foreach ($formatMapping as $format => $moduleName) {
            $module = $this->isFetchURLModuleEnabledAndAllowed($user, $moduleName);
            if (!empty($module)) {
                $results[$format] = $moduleName;
            }
        }
        return $results;
    }

    public function isFetchURLModuleEnabledAndAllowed($user, $moduleName = 'html_to_markdown')
    {
        $module = $this->isFetchURLModuleEnabled($user, $moduleName);
        if (empty($module)) {
            return false;
        }
        if (!$this->Module->canUse($user, 'Enrichment', ['name' => $moduleName])) {
            return false;
        }
        return $module;
    }

    /**
     * findValidReplacementTag Search if tagName is in content
     *
     * @param  string $content
     * @param  string $tagName
     * @return bool
     */
    private function isValidReplacementTag($content, $tagName)
    {
        $toSearch = !str_contains($tagName, ':') ? ' ' . $tagName . ' ' : $tagName;
        return str_contains($content, $toSearch);
    }

    public function attachTagsAfterReplacements($user, $replacedContext, $eventId)
    {
        if (!Tag::userCanAttachTags($user)) {
            return;
        }
        $this->EventTag = ClassRegistry::init('EventTag');
        foreach ($replacedContext as $rawText => $tagNames) {
            // Replace with first one until a better strategy is found
            reset($tagNames);
            $tagName = key($tagNames);
            $tagId = $this->EventTag->Tag->captureTag(['name' => $tagName], $user);
            if ($tagId) {
                $this->EventTag->attachTagToEvent($eventId, ['id' => $tagId]);
            }
        }
    }

    public function getReportFromEvent($user, $options)
    {
        App::uses('ReportFromEvent', 'EventReport');
        $reportGenerator = new ReportFromEvent();
        $reportGenerator->construct($this->Event, $user, $options);
        $report = $reportGenerator->generate();
        return $report;
    }

    public function uploadPicture($picture, $report, $saveAsAttachmentConfig = false)
    {
        $saveResult = [
            'success' => false,
            'image_filename' => null,
            'image_name' => null,
            'errors' => [],
        ];
        if (!isset($picture['size'])) {
            $saveResult['errors'][] = __('Picture has not size');
            return $saveResult;
        }



        if ($picture['size'] > 0 && $picture['error'] == 0) {
            // The submitted tmp_name must be a genuine PHP upload. Reject any
            // forged path before it reaches file_exists()/mime_content_type()/
            // exif_imagetype(), which would otherwise leak filesystem state
            // through the distinct validation error messages below.
            if (empty($picture['tmp_name']) || !is_uploaded_file($picture['tmp_name'])) {
                $saveResult['errors'][] = __('File was not uploaded correctly');
                return $saveResult;
            }
            $extension = pathinfo($picture['name'], PATHINFO_EXTENSION);
            $pictureUUID = CakeText::uuid();
            $filename = sprintf('%s.%s', $pictureUUID, $extension);

            if (!in_array($extension, self::SUPPORTED_IMAGES)) {
                $saveResult['errors'][] = __('Invalid file extension, Only images with the following extensions are allowed: ' . implode(',', self::SUPPORTED_IMAGES));
                return $saveResult;
            }
            $matches = null;
            $tmp_name = $picture['tmp_name'];
            if (preg_match_all('/[\w\/\-\.]*/', $tmp_name, $matches) && file_exists($picture['tmp_name'])) {
                $tmp_name = $matches[0][0];
                $imgMime = mime_content_type($tmp_name);
            } else {
                $saveResult['errors'][] = __('Invalid file.');
                return $saveResult;
            }
            if ($extension !== 'svg' && (function_exists('exif_imagetype') && !exif_imagetype($picture['tmp_name']))) {
                $saveResult['errors'][] = __('This is not a valid image format.');
                return $saveResult;
            }

            if ($extension === 'svg' && !($imgMime === 'image/svg+xml' || $imgMime === 'image/svg')) {
                $saveResult['errors'][] = __('This is not a valid SVG image.');
                return $saveResult;
            }

            if ($extension === 'svg' && !Configure::read('Security.enable_svg_logos')) {
                $saveResult['errors'][] = __('Invalid file extension, SVG images are not allowed.');
                return $saveResult;
            }

            if (!empty($tmp_name) && is_uploaded_file($tmp_name)) {
                if (!empty($saveAsAttachmentConfig)) {
                    $this->MispAttribute = ClassRegistry::init('MispAttribute');
                    $tmpfile = new File($tmp_name);
                    $attribute = [
                        'Attribute' => [
                            'value' => $filename,
                            'category' => 'External analysis',
                            'type' => 'attachment',
                            'event_id' => $report['EventReport']['event_id'],
                            'data_raw' => $tmpfile->read(),
                            'comment' => $saveAsAttachmentConfig['comment'],
                            'to_ids' => 0,
                            'distribution' => $saveAsAttachmentConfig['distribution'],
                            'sharing_group_id' => isset($saveAsAttachmentConfig['sharing_group_id']) ? $saveAsAttachmentConfig['sharing_group_id'] : 0,
                        ]
                    ];
                    $this->MispAttribute->create();
                    $attributeSaveResult = $this->MispAttribute->save($attribute);
                    if (!empty($attributeSaveResult)) {
                        $saveResult['success'] = true;
                        $saveResult['attribute_uuid'] = $attributeSaveResult['Attribute']['uuid'];
                    } else {
                        $saveResult['errors'][] = __('Could not create the Attribute');
                    }
                } else {
                    $pictureFolder = new Folder(self::PICTURE_FOLDER_PATH);
                    if (is_null($pictureFolder->path)) {
                        $pictureFolder->create(self::PICTURE_FOLDER_PATH, 0770);
                    }
                    $success = move_uploaded_file($tmp_name, self::PICTURE_FOLDER_PATH . '/' . $filename);
                    if ($success) {
                        $saveResult['success'] = true;
                        $saveResult['image_filename'] = $filename;
                        $saveResult['image_name'] = $picture['name'];
                    } else {
                        $saveResult['errors'][] = __('Could not move file');
                    }
                }
                return $saveResult;
            }
            $saveResult['errors'][] = __('File was not uploaded correctly');
            return $saveResult;
        }
    }

    public function getPicture($filename)
    {
        $imageFromAlias = $this->getImageFromAlias($filename);
        if (!empty($imageFromAlias)) {
            $filename = $imageFromAlias;
        }
        $filename = basename($filename);
        $filepath = self::PICTURE_FOLDER_PATH . '/' . $filename;
        $file = new File($filepath);
        if (!is_file($file->path)) {
            throw new NotFoundException("File '$filepath' does not exist.");
        }
        return [
            'filename' => $file->name,
            'file' => $file,
        ];
    }

    public function collectImportedPicturesStats()
    {
        $pictureFolder = new Folder(self::PICTURE_FOLDER_PATH);
        $files = $pictureFolder->find();
        $fileReferenced = [];
        $fileNotReferenced = [];
        $aliases = [];

        foreach ($files as $filename) {
            $theAlias = $this->getAliasForImage($filename);
            $reportCount = $this->countReportsReferencingPicture($filename, $theAlias);
            if (empty($reportCount)) {
                $fileNotReferenced[] = $filename;
            } else {
                $fileReferenced[$filename] = $reportCount;
            }
            $aliases[$filename] = $theAlias;
        }
        return [
            'all_files' => $files,
            'file_referenced_count' => $fileReferenced,
            'file_not_referenced' => $fileNotReferenced,
            'picture_aliases' => $aliases,
        ];
    }

    public function purgeUnusedPictures()
    {
        $pictureFolder = new Folder(self::PICTURE_FOLDER_PATH);
        $files = $pictureFolder->find();
        foreach ($files as $filename) {
            if (empty($this->countReportsReferencingPicture($filename))) {
                $this->purgeImage($filename);
            }
        }
    }

    /**
     * Count the reports that reference a picture, by filename or by the
     * alias it is published under. Both spellings occur in report content,
     * so a picture referenced only by its alias is still in use.
     *
     * @param string $filename
     * @param string|null $alias Resolved from the filename when not given
     * @return int
     */
    private function countReportsReferencingPicture($filename, $alias = null)
    {
        if ($alias === null) {
            $alias = $this->getAliasForImage($filename);
        }
        $conditions = [
            ['content LIKE' => sprintf('%%/eventReports/viewPicture/%s%%', $filename)],
        ];
        if (!empty($alias)) {
            $conditions[] = [
                'content LIKE' => sprintf('%%/eventReports/viewPicture/%s%%', $alias),
            ];
        }
        return $this->find('count', [
            'recursive' => -1,
            'conditions' => ['OR' => $conditions],
        ]);
    }

    public function purgeImage($filename)
    {
        $filename = basename($filename);
        try {
            $redis = $this->setupRedisWithException();
        } catch (Exception $e) {
            $redis = null;
        }
        $alias = $this->getAliasForImage($filename);
        if (!is_null($redis)) {
            $redis->del(sprintf('%s:%s', self::REDIS_KEY_PICTURE_ALIAS, $filename));
            $redis->del(sprintf('%s:%s', self::REDIS_KEY_PICTURE_FILENAME_FROM_ALIAS, $alias));
        }
        $file = new File(self::PICTURE_FOLDER_PATH . '/' . $filename);
        return $file->delete();
    }

    public function setFileAlias($data): array
    {
        $errors = [];
        $redis = $this->setupRedisWithException();
        $filenameForNewAlias = $redis->exists(sprintf('%s:%s', self::REDIS_KEY_PICTURE_FILENAME_FROM_ALIAS, $data['alias']));
        if (!empty($filenameForNewAlias)) {
            $errors[] = __('This alias is already in use.');
            return $errors;
        }
        $oldAlias = $redis->get(sprintf('%s:%s', self::REDIS_KEY_PICTURE_ALIAS, $data['filename']));
        if (!empty($oldAlias)) {
            $redis->del(sprintf('%s:%s', self::REDIS_KEY_PICTURE_FILENAME_FROM_ALIAS, $oldAlias));
        }
        $redis->set(sprintf('%s:%s', self::REDIS_KEY_PICTURE_ALIAS, $data['filename']), $data['alias']);
        $redis->set(sprintf('%s:%s', self::REDIS_KEY_PICTURE_FILENAME_FROM_ALIAS, $data['alias']), $data['filename']);
        return $errors;
    }

    public function getAllAliases()
    {
        try {
            $redis = $this->setupRedisWithException();
        } catch (Exception $e) {
            $redis = null;
            return null;
        }
        $allKeys = $redis->keys(sprintf('%s:*', self::REDIS_KEY_PICTURE_ALIAS));
        $pipeline = $redis->pipeline();
        foreach ($allKeys as $key) {
            $pipeline->get($key);
        }
        $allAliases = $pipeline->exec();
        return $allAliases;
    }

    public function getAliasForImage($filename)
    {
        if (!isset($this->redis)) {
            try {
                $this->redis = $this->setupRedisWithException();
            } catch (Exception $e) {
                $this->redis = null;
                return null;
            }
        }
        return $this->redis->get(sprintf('%s:%s', self::REDIS_KEY_PICTURE_ALIAS, $filename));
    }

    public function getImageFromAlias($alias)
    {
        if (!isset($this->redis)) {
            try {
                $this->redis = $this->setupRedisWithException();
            } catch (Exception $e) {
                $this->redis = null;
                return null;
            }
        }
        return $this->redis->get(sprintf('%s:%s', self::REDIS_KEY_PICTURE_FILENAME_FROM_ALIAS, $alias));
    }
}
