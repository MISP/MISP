<?php
App::uses('AppController', 'Controller');
App::uses('AuditLog', 'Model');
App::uses('LogRedactionTool', 'Tools');

/**
 * @property AuditLog $AuditLog
 */
class AuditLogsController extends AppController
{
    public $components = [
        'RequestHandler',
    ];

    /** @var array */
    private $actions;

    /** @var string[] */
    private $models = [
        'Attribute',
        'AnalystDataBlocklist',
        'AuthKey',
        'Bookmark',
        'Cerebrate',
        'CorrelationExclusion',
        'CryptographicKey',
        'Event',
        'EventBlocklist',
        'EventDelegation',
        'EventReport',
        'Feed',
        'DecayingModel',
        'Object',
        'ObjectReference',
        'ObjectTemplate',
        'Organisation',
        'OrgBlocklist',
        'Regexp',
        'Role',
        'Server',
        'ShadowAttribute',
        'SharingGroup',
        'SharingGroupBlueprint',
        'SharingGroupOrg',
        'SharingGroupServer',
        'Sightingdb',
        'SightingdbOrg',
        'SystemSetting',
        'Tag',
        'TagCollection',
        'TagCollectionTag',
        'Task',
        'Taxonomy',
        'TaxiiServer',
        'User',
        'UserLoginProfile',
        'UserSetting',
        'Galaxy',
        'GalaxyCluster',
        'GalaxyClusterBlocklist',
        'GalaxyClusterRelation',
        'GalaxyElement',
        'News',
        'Note',
        'Opinion',
        'Warninglist',
        'Workflow',
        'WorkflowBlueprint',
    ];

    /** Columns an org admin may sort on: none of them holds a value */
    const SORTABLE_FOR_ORG_ADMIN = [
        'id', 'created', 'user_id', 'ip', 'org_id', 'action', 'model',
        'model_id', 'event_id', 'request_type', 'authkey_id', 'request_id',
    ];

    // For the trail of one event, which hides users of other organisations
    const SORTABLE_FOR_EVENT_READER = [
        'id', 'created', 'org_id', 'Organisation.name', 'action', 'model',
        'model_id', 'model_title', 'request_type',
    ];

    public $paginate = [
        'recursive' => -1,
        'limit' => 60,
        'fields' => ['id', 'created', 'user_id', 'org_id', 'action', 'model', 'model_id', 'model_title', 'event_id', 'change'],
        'contain' => [
            'User' => ['fields' => ['id', 'email', 'org_id']],
            'Organisation' => ['fields' => ['id', 'name', 'uuid']],
        ],
        'order' => [
            'AuditLog.id' => 'DESC'
        ],
    ];

    public function __construct($request = null, $response = null)
    {
        parent::__construct($request, $response);
        $this->actions = [
            AuditLog::ACTION_ADD => __('Add'),
            AuditLog::ACTION_EDIT => __('Edit'),
            AuditLog::ACTION_SOFT_DELETE => __('Soft delete'),
            AuditLog::ACTION_DELETE => __('Delete'),
            AuditLog::ACTION_UNDELETE => __('Undelete'),
            AuditLog::ACTION_TAG => __('Tag'),
            AuditLog::ACTION_TAG_LOCAL => __('Tag'),
            AuditLog::ACTION_REMOVE_TAG => __('Remove tag'),
            AuditLog::ACTION_REMOVE_TAG_LOCAL => __('Remove tag'),
            AuditLog::ACTION_GALAXY => __('Galaxy cluster'),
            AuditLog::ACTION_GALAXY_LOCAL => __('Galaxy cluster'),
            AuditLog::ACTION_REMOVE_GALAXY => __('Remove galaxy cluster'),
            AuditLog::ACTION_REMOVE_GALAXY_LOCAL => __('Remove galaxy cluster'),
            AuditLog::ACTION_PUBLISH => __('Publish'),
            AuditLog::ACTION_PUBLISH_SIGHTINGS => __('Publish sightings'),
            AuditLog::ACTION_INSTANTIATE => __('Instantiate'),
        ];
    }

    public function admin_index()
    {
        $this->paginate['fields'][] = 'ip';
        $this->paginate['fields'][] = 'request_type';
        $this->paginate['fields'][] = 'authkey_id';

        if ($this->_isRest()) {
            $this->paginate['fields'][] = 'request_id';
        }
        if (!Configure::read('MISP.log_new_audit')) {
            $this->Flash->warning(__("Audit log is not enabled. See 'MISP.log_new_audit' in the Server Settings. (Administration -> Server Settings -> MISP tab)"));
        }
        $exception = null;
        $params = $this->IndexFilter->harvestParameters([
            'ip',
            'user',
            'request_id',
            'authkey_id',
            'model',
            'model_id',
            'event_id',
            'model_title',
            'action',
            'org',
            'created',
            'request_type',
        ], $exception, ['fromQuery' => true]);

        $user = $this->Auth->user();
        $access = $this->__orgAdminAccess($user);
        $quickFilter = $this->IndexFilter->quickFilterTerm();
        $guard = [];
        if ($access) {
            $this->AuditLog->restrictValuesTo($access);
            $this->__restrictSort(self::SORTABLE_FOR_ORG_ADMIN);
            if (isset($params['model_title']) || $quickFilter !== '') {
                $guard = $access->readableCondition('AuditLog');
            }
        }

        $this->paginate['conditions'] = $this->__searchConditions(
            $params,
            $guard
        );

        // Free-text search box: one term, run against the whole index rather
        // than against the rows of the current page. `change` is left out —
        // it is brotli-compressed in the table, so LIKE cannot reach it.
        $like = ['model', 'action', 'request_id'];
        if (!$guard) {
            $like[] = 'model_title';
        }
        $quickFilterConditions = $this->IndexFilter->quickFilterConditions($quickFilter, 'AuditLog', [
            'like' => $like,
            'numeric' => ['model_id', 'event_id'],
            'ip' => 'ip',
            'user' => 'user_id',
            'org' => 'org_id',
        ]);
        if ($guard && !empty($quickFilterConditions)) {
            $titleConditions = $this->IndexFilter->quickFilterConditions(
                $quickFilter,
                'AuditLog',
                ['like' => ['model_title']]
            );
            $quickFilterConditions = ['OR' => [
                $quickFilterConditions,
                ['AND' => [$titleConditions, $guard]],
            ]];
        }
        if (!empty($quickFilterConditions)) {
            $this->paginate['conditions']['AND'][] = $quickFilterConditions;
        }
        $this->set('quickFilter', $quickFilter);

        $acl = $this->__applyAuditAcl($user);
        if ($acl) {
            $this->paginate['conditions']['AND'][] = $acl;
        }
        $list = $this->paginate();

        if ($this->_isRest()) {
            return $this->RestResponse->viewData($list, 'json');
        }

        $list = $this->__appendModelLinks($user, $list);
        foreach ($list as $k => $item) {
            $list[$k]['AuditLog']['action_human'] =  $this->actions[$item['AuditLog']['action']];
        }

        // Free-text fields use partial matching (LIKE) for the search
        if (!empty($params) || $quickFilter !== '') {
            $this->set('headerCount', (int)$this->AuditLog->find('count', [
                'conditions' => $this->paginate['conditions'],
                'recursive' => -1,
                'contain' => [],
            ]));
            $this->set('headerCountApprox', false);
        } else {
            $this->set('headerCount', (int)$this->AuditLog->tableRows());
            $this->set('headerCountApprox', true);
        }

        // If no limit is set, we retrieve the total and set the headerCountApprox flag to true, so the header shows an estimated count
        App::uses('CustomPaginationTool', 'Tools');
        $curPage = (int)($this->request->params['named']['page'] ?? 1);
        $pagingOptions = ['page' => $curPage, 'limit' => (int)($this->paginate['limit'] ?? 60)];
        $paging = (new CustomPaginationTool())->createPaginationRules($list, $pagingOptions, 'AuditLog');
        if (count($list) >= $pagingOptions['limit']) {
            $paging['nextPage'] = true;
            $paging['prevPage'] = $curPage > 1;
            $paging['current'] = count($list);
        }
        $this->request->params['paging']['AuditLog'] = $paging;

        $this->set('list', $list);
        $this->set('actions', $this->__actionOptions());
        $models = $this->models;
        sort($models);
        $this->set('models', $models);
        $this->set('title_for_layout', __('Audit logs'));
    }

    public function eventIndex($eventId = null, $org = null)
    {
        $params = $this->IndexFilter->harvestParameters(['created', 'org', 'eventId']);
        if (!empty($params['eventId'])) {
            $eventId = $params['eventId'];
        } else if (empty($eventId)) {
            $eventId = -1;
        }
        $event = $this->AuditLog->Event->fetchSimpleEvent($this->Auth->user(), $eventId);
        if (empty($event)) {
            throw new NotFoundException('Invalid event.');
        }
        if (!$this->_isSiteAdmin()) {
            $this->__restrictSort(self::SORTABLE_FOR_EVENT_READER);
        }
        $this->paginate['conditions'] = $this->__createEventIndexConditions($event);
        $this->set('passedArgsArray', ['eventId' => $eventId, 'org' => $org]);

        if ($org) {
            $params['org'] = $org;
        }
        $this->paginate['conditions'][] = $this->__searchConditions($params);

        // eventIndex needs real pagination metadata for this bounded per-event result set.
        // AuditLog uses LightPaginator globally to avoid expensive counts on large listings.
        $this->AuditLog->Behaviors->unload('LightPaginator');
        $list = $this->paginate();

        $list = $this->__hideForeignUsers($list);

        if ($this->_isRest()) {
            return $this->RestResponse->viewData($list, 'json');
        }

        foreach ($list as $k => $item) {
            $list[$k]['AuditLog']['action_human'] = $this->actions[$item['AuditLog']['action']];
        }

        $this->set('data', $list);
        $this->set('event', $event);
        $this->set('eventId', $eventId);
        $this->set('mayModify', $this->__canModifyEvent($event));
        if ($this->request->is('ajax')) {
            $this->layout = 'ajax';
            $this->set('ajax', true);
        }
        $this->set('menuData', [
            'menuList' => 'event',
            'menuItem' => 'eventLog'
        ]);
    }

    /**
     * The event view's History tab: the event's audit trail, filtered and
     * drawn as the audit log index is (AuditLogs/event_history), within the
     * part of the event the user may see.
     *
     * The user filters, and the user term of the search, are a site admin's:
     * for anyone else they would tell who changed the event even where the
     * entries hide it.
     */
    public function eventHistory($eventId = null)
    {
        $user = $this->Auth->user();
        $event = $this->AuditLog->Event->fetchSimpleEvent($user, $eventId);
        if (empty($event)) {
            throw new NotFoundException(__('Invalid event.'));
        }
        $isSiteAdmin = $this->_isSiteAdmin();
        $filters = ['model_title', 'action', 'model', 'model_id', 'org', 'request_type', 'created'];
        if ($isSiteAdmin) {
            $filters[] = 'user';
        }
        $exception = null;
        $params = $this->IndexFilter->harvestParameters($filters, $exception, ['fromQuery' => true]);

        $this->paginate['fields'][] = 'request_type';
        if (!$this->_isSiteAdmin()) {
            $this->__restrictSort(self::SORTABLE_FOR_EVENT_READER);
        }
        $this->paginate['conditions'] = $this->__createEventIndexConditions($event);
        $this->paginate['conditions'][] = $this->__searchConditions($params);
        $quickFilter = $this->IndexFilter->quickFilterTerm();
        $quickFilterConditions = $this->IndexFilter->quickFilterConditions($quickFilter, 'AuditLog', [
            'like' => ['model_title', 'model', 'action'],
            'numeric' => ['model_id'],
            'org' => 'org_id',
        ] + ($isSiteAdmin ? ['user' => 'user_id'] : []));
        if (!empty($quickFilterConditions)) {
            $this->paginate['conditions']['AND'][] = $quickFilterConditions;
        }

        // One event's trail is bounded, so it gets real paging, as eventIndex does.
        $this->AuditLog->Behaviors->unload('LightPaginator');
        $list = $this->__hideForeignUsers($this->paginate());
        if ($this->_isRest()) {
            return $this->RestResponse->viewData($list, 'json');
        }
        $list = $this->__appendModelLinks($user, $list);
        foreach ($list as $k => $item) {
            $list[$k]['AuditLog']['action_human'] = $this->actions[$item['AuditLog']['action']];
        }

        $models = $this->models;
        sort($models);
        $this->set('list', $list);
        $this->set('event', $event);
        $this->set('actions', $this->__actionOptions());
        $this->set('models', $models);
        $this->set('quickFilter', $quickFilter);
        $this->layout = false;
        $this->render('event_history');
    }

    /**
     * The value page's History tab: the audit log's filter bar over the
     * value's history (ValueIntelligence::forHistory), grouped by
     * occurrence. The bar's filters narrow the entries the history reads.
     *
     * @param string|null $b64value The value page's address
     * @return CakeResponse|void
     * @throws NotFoundException
     */
    public function valueHistory($b64value = null)
    {
        App::uses('ValueUrlTool', 'Tools/ValueIntelligence');
        $user = $this->Auth->user();
        $address = ValueUrlTool::parse((string)$b64value);
        $value = $address === null
            ? null
            : ClassRegistry::init('AttributeValue')->readableAddressed($user, $address);
        if ($value === null) {
            throw new NotFoundException(__('Invalid value.'));
        }

        $isSiteAdmin = $this->_isSiteAdmin();
        $filters = ['model_title', 'action', 'model', 'model_id', 'org', 'request_type', 'created'];
        if ($isSiteAdmin) {
            $filters[] = 'user';
        }
        $exception = null;
        $params = $this->IndexFilter->harvestParameters($filters, $exception, ['fromQuery' => true]);
        $quickFilter = $this->IndexFilter->quickFilterTerm();
        $quickFilterConditions = $this->IndexFilter->quickFilterConditions($quickFilter, 'AuditLog', [
            'like' => ['model_title', 'model', 'action'],
            'numeric' => ['model_id'],
            'org' => 'org_id',
        ] + ($isSiteAdmin ? ['user' => 'user_id'] : []));
        $conditionsOf = function (array $params) use ($quickFilterConditions) {
            $conditions = array_filter([$this->__searchConditions($params), $quickFilterConditions]);
            return empty($conditions) ? null : ['AND' => array_values($conditions)];
        };

        $profile = ClassRegistry::init('ValueIntelligence')->forHistory($user, $value, [
            'window' => 'all',
            'conditions' => $conditionsOf($params),
            // The bar's time strip draws the entries every other filter keeps.
            'strip_conditions' => $conditionsOf(array_diff_key($params, ['created' => true])),
        ]);
        if ($this->_isRest()) {
            return $this->RestResponse->viewData($profile['history'], 'json');
        }

        $this->set('valueIntelligence', $profile);
        $this->set('valueB64', ValueUrlTool::address($value));
        $this->set('actions', $this->__actionOptions());
        // The models a value's history can hold.
        $this->set('models', ['Attribute', 'Event', 'EventReport', 'Object', 'ShadowAttribute']);
        $this->set('quickFilter', $quickFilter);
        $this->layout = false;
        $this->render('value_history');
    }

    /**
     * The Action picker's options, a tag and its local twin as one.
     *
     * @return array
     */
    private function __actionOptions()
    {
        return [
            AuditLog::ACTION_ADD => __('Add'),
            AuditLog::ACTION_EDIT => __('Edit'),
            AuditLog::ACTION_SOFT_DELETE => __('Soft delete'),
            AuditLog::ACTION_DELETE => __('Delete'),
            AuditLog::ACTION_UNDELETE => __('Undelete'),
            AuditLog::ACTION_TAG . '||' . AuditLog::ACTION_TAG_LOCAL => __('Tag'),
            AuditLog::ACTION_REMOVE_TAG . '||' . AuditLog::ACTION_REMOVE_TAG_LOCAL => __('Remove tag'),
            AuditLog::ACTION_GALAXY . '||' . AuditLog::ACTION_GALAXY_LOCAL  => __('Galaxy cluster'),
            AuditLog::ACTION_REMOVE_GALAXY . '||' . AuditLog::ACTION_REMOVE_GALAXY_LOCAL => __('Remove galaxy cluster'),
            AuditLog::ACTION_PUBLISH => __('Publish'),
            AuditLog::ACTION_PUBLISH_SIGHTINGS => $this->actions[AuditLog::ACTION_PUBLISH_SIGHTINGS],
            AuditLog::ACTION_INSTANTIATE => $this->actions[AuditLog::ACTION_INSTANTIATE],
        ];
    }

    /**
     * Drops what an event's trail says of users outside the user's org; a
     * site admin sees them all.
     *
     * @param array $list paginated AuditLog rows
     * @return array
     */
    private function __hideForeignUsers(array $list)
    {
        if ($this->_isSiteAdmin()) {
            return $list;
        }
        $orgUsers = $this->User->find('list', [
            'conditions' => ['User.org_id' => $this->Auth->user('org_id')],
            'fields' => ['User.id', 'User.email'],
        ]);
        foreach ($list as $k => $item) {
            $list[$k]['AuditLog']['change'] = LogRedactionTool::hideProposerEmail(
                $item['AuditLog']['model'],
                $item['AuditLog']['change'],
                $orgUsers
            );
            if ($item['AuditLog']['user_id'] == 0) {
                continue;
            }
            if (!isset($orgUsers[$item['User']['id']])) {
                unset($list[$k]['User']);
                unset($list[$k]['AuditLog']['user_id']);
            }
        }
        return $list;
    }

    public function returnDates($org = 'all')
    {
        $user = $this->_closeSession();
        if (!$user['Role']['perm_sharing_group'] && !empty(Configure::read('Security.hide_organisation_index_from_users'))) {
            if ($org !== 'all') {
                $this->loadModel('Organisation');
                $requested = $this->Organisation->fetchOrg($org);
                if (empty($requested) || (int)$requested['id'] !== (int)$user['org_id']) {
                    throw new MethodNotAllowedException('Invalid organisation.');
                }
            }
        }

        $data = $this->AuditLog->returnDates($org);
        return $this->RestResponse->viewData($data, $this->response->type());
    }

    private function __applyAuditAcl(array $user)
    {
        $acl = [];
        if (empty($user['Role']['perm_site_admin'])) {
            if (!empty($user['Role']['perm_admin'])) {
                // ORG admins can see their own org info
                $acl = ['AuditLog.org_id' => $user['org_id']];
            } else {
                // users can see their own info
                $acl = ['AuditLog.user_id' => $user['id']];
            }
        }
        return $acl;
    }

    /**
     * Org admins read their organisation's rows, but the values of a row only
     * where the record it is about is theirs.
     *
     * @param array $user
     * @return LogTargetAccess|null Null for site admins and plain users
     */
    private function __orgAdminAccess(array $user)
    {
        if (
            !empty($user['Role']['perm_site_admin']) ||
            empty($user['Role']['perm_admin'])
        ) {
            return null;
        }
        App::uses('LogTargetAccess', 'Tools');
        return new LogTargetAccess($user, true);
    }

    /**
     * Drop a requested sort on any other column: the order of the rows
     * would otherwise tell what a hidden value sorts next to.
     *
     * @param string[] $columns
     * @return void
     */
    private function __restrictSort(array $columns)
    {
        $named = $this->request->params['named'] ?? [];
        if (!isset($named['sort'])) {
            return;
        }
        $sort = preg_replace('/^AuditLog\./', '', (string)$named['sort']);
        if (!in_array($sort, $columns, true)) {
            unset(
                $this->request->params['named']['sort'],
                $this->request->params['named']['direction']
            );
        }
    }

    /**
     * @param array $params
     * @param array $guard Condition a model title search must also meet
     * @return array
     */
    private function __searchConditions(array $params, array $guard = [])
    {
        $conditions = [];
        $qbRules = [];
        foreach ($params as $key => $value) {
            if ($key === 'model' && strpos($value, ':') !== false) {
                $parts = explode(':', $value);
                $qbRules[] = [
                    'id' => 'model',
                    'value' => $parts[0],
                ];
                $qbRules[] = [
                    'id' => 'model_id',
                    'value' => $parts[1],
                ];
            } elseif ($key === 'created') {
                $qbRules[] = [
                    'id' => $key,
                    'operator' => is_array($value) ? 'between' : 'greater_or_equal',
                    'value' => $value,
                ];
            } else {
                if (is_array($value)) {
                    $value = implode('||', $value);
                }
                $qbRules[] = [
                    'id' => $key,
                    'value' => $value,
                ];
            }
        }
        $this->set('qbRules', $qbRules);

        if (isset($params['user'])) {
            if (strtoupper($params['user']) === 'SYSTEM') {
                $conditions['AuditLog.user_id'] = 0;
            } else if (is_numeric($params['user'])) {
                $conditions['AuditLog.user_id'] = $params['user'];
            } else {
                $user = $this->User->find('first', [
                    'conditions' => ['User.email' => $params['user']],
                    'fields' => ['id'],
                ]);
                if (!empty($user)) {
                    $conditions['AuditLog.user_id'] = $user['User']['id'];
                } else {
                    $conditions['AuditLog.user_id'] = -1;
                }
            }
        }
        if (isset($params['ip'])) {
            $conditions['AuditLog.ip'] = inet_pton($params['ip']);
        }
        if (isset($params['authkey_id'])) {
            $conditions['AuditLog.authkey_id'] = $params['authkey_id'];
        }
        if (isset($params['request_id'])) {
            $conditions['AuditLog.request_id'] = $params['request_id'];
        }
        if (isset($params['request_type'])) {
            $conditions['AuditLog.request_type'] = $params['request_type'];
        }
        if (isset($params['model'])) {
            $conditions['AuditLog.model'] = $params['model'];
        }
        if (isset($params['model_id'])) {
            $conditions['AuditLog.model_id'] = $params['model_id'];
        }
        if (isset($params['event_id'])) {
            $conditions['AuditLog.event_id'] = $params['event_id'];
        }
        if (isset($params['model_title'])) {
            $titleCondition = [
                'AuditLog.model_title LIKE' => '%' . $params['model_title'] . '%',
            ];
            if ($guard) {
                $conditions['AND'][] = ['AND' => [$titleCondition, $guard]];
            } else {
                $conditions += $titleCondition;
            }
        }
        if (isset($params['action'])) {
            $conditions['AuditLog.action'] = $params['action'];
        }
        if (isset($params['org'])) {
            if (is_numeric($params['org'])) {
                $conditions['AuditLog.org_id'] = $params['org'];
            } else {
                $org = $this->AuditLog->Organisation->fetchOrg($params['org']);
                if ($org) {
                    $conditions['AuditLog.org_id'] = $org['id'];
                } else {
                    $conditions['AuditLog.org_id'] = -1;
                }
            }
        }
        if (isset($params['created'])) {
            $tempData = is_array($params['created']) ? $params['created'] : [$params['created']];
            $bareDays = [];
            foreach ($tempData as $k => $v) {
                $bareDays[$k] = is_string($v) && preg_match('/^\d{4}-\d{2}-\d{2}$/', trim($v));
                $tempData[$k] = $this->AuditLog->resolveTimeDelta($v);
            }
            if (count($tempData) === 1) {
                $conditions['AuditLog.created >='] = date("Y-m-d H:i:s", $tempData[0]);
            } else {
                // A bare end date keeps its whole day, as the time picker's To means it.
                $end = $tempData[0] < $tempData[1] ? 1 : 0;
                if ($bareDays[$end]) {
                    $tempData[$end] += 86399;
                }
                if ($tempData[0] < $tempData[1]) {
                    $temp = $tempData[1];
                    $tempData[1] = $tempData[0];
                    $tempData[0] = $temp;
                }
                $conditions['AND'][] = ['AuditLog.created <=' => date("Y-m-d H:i:s", $tempData[0])];
                $conditions['AND'][] = ['AuditLog.created >=' => date("Y-m-d H:i:s", $tempData[1])];
            }
        }
        return $conditions;
    }

    /**
     * Create conditions that will include just events parts that user can see.
     * @param array $event
     * @return array
     */
    private function __createEventIndexConditions(array $event)
    {
        if ($this->_isSiteAdmin() || $event['Event']['org_id'] == $this->Auth->user('org_id')) {
            // Site admins and event owners can see all changes
            return ['event_id' => $event['Event']['id']];
        }
        $event = $this->AuditLog->Event->fetchEvent($this->Auth->user(), [
            'eventid' => $event['Event']['id'],
            'sgReferenceOnly' => 1,
            'deleted' => [0, 1],
            'deleted_proposals' => 1,
            'noSightings' => true,
            'includeEventCorrelations' => false,
            'excludeGalaxy' => true,
        ])[0];
        $attributeIds = [];
        $objectIds = [];
        $proposalIds = array_column($event['ShadowAttribute'], 'id');
        $objectReferenceId = [];
        foreach ($event['Attribute'] as $aa) {
            $attributeIds[] = $aa['id'];
            if (!empty($aa['ShadowAttribute'])) {
                foreach ($aa['ShadowAttribute'] as $sa) {
                    $proposalIds[] = $sa['id'];
                }
            }
        }
        unset($event['Attribute']);
        foreach ($event['Object'] as $ob) {
            foreach ($ob['Attribute'] as $aa) {
                $attributeIds[] = $aa['id'];
                if (!empty($aa['ShadowAttribute'])) {
                    foreach ($aa['ShadowAttribute'] as $sa) {
                        $proposalIds[] = $sa['id'];
                    }
                }
            }
            foreach ($ob['ObjectReference'] as $or) {
                $objectReferenceId[] = $or['id'];
            }
            $objectIds[] = $ob['id'];
        }
        unset($event['Object']);

        $conditions = [];
        $conditions['AND']['event_id'] = $event['Event']['id'];
        $conditions['AND']['OR'][] = ['model' => 'Event'];

        $parts = [
            'Attribute' => $attributeIds,
            'ShadowAttribute' => $proposalIds,
            'Object' => $objectIds,
            'ObjectReference' => $objectReferenceId,
            'EventReport' => array_column($event['EventReport'], 'id'),
        ];

        foreach ($parts as $model => $modelIds) {
            if (!empty($modelIds)) {
                $conditions['AND']['OR'][] = [
                    'AND' => [
                        'model' => $model,
                        'model_id' => $modelIds,
                    ],
                ];
            }
        }

        return $conditions;
    }

    /**
     * Generate link to model view if exists and use has permission to access it.
     * @param array $user
     * @param array $auditLogs
     * @return array
     */
    private function __appendModelLinks(array $user, array $auditLogs)
    {
        $models = [];
        foreach ($auditLogs as $auditLog) {
            if (isset($models[$auditLog['AuditLog']['model']])) {
                $models[$auditLog['AuditLog']['model']][] = $auditLog['AuditLog']['model_id'];
            } else {
                $models[$auditLog['AuditLog']['model']] = [$auditLog['AuditLog']['model_id']];
            }
        }

        $eventIds = $models['Event'] ?? [];

        if (isset($models['ObjectReference'])) {
            $this->loadModel('ObjectReference');
            $objectReferences = $this->ObjectReference->find('list', [
                'conditions' => ['ObjectReference.id' => array_unique($models['ObjectReference'])],
                'fields' => ['ObjectReference.id', 'ObjectReference.object_id'],
            ]);
        }

        if (isset($models['Object']) || isset($objectReferences)) {
            $objectIds = array_unique(array_merge(
                $models['Object'] ?? [],
                isset($objectReferences) ? array_values($objectReferences) : []
            ));
            $this->loadModel('MispObject');
            $conditions = $this->MispObject->buildConditions($user);
            $conditions['Object.id'] = $objectIds;
            $objects = $this->MispObject->find('all', [
                'conditions' => $conditions,
                'contain' => ['Event'],
                'fields' => ['Object.id', 'Object.event_id', 'Object.uuid', 'Object.deleted'],
            ]);
            $objects = array_column(array_column($objects, 'Object'), null, 'id');
            array_push($eventIds, ...array_column($objects, 'event_id'));
        }

        if (isset($models['Attribute'])) {
            $this->loadModel('MispAttribute');
            $attributes = $this->MispAttribute->fetchAttributesSimple($user, [
                'conditions' => ['Attribute.id' => array_unique($models['Attribute'])],
                'fields' => ['Attribute.id', 'Attribute.event_id', 'Attribute.uuid', 'Attribute.deleted'],
            ]);
            $attributes = array_column(array_column($attributes, 'Attribute'), null, 'id');
            array_push($eventIds, ...array_column($attributes, 'event_id'));
        }

        if (isset($models['ShadowAttribute'])) {
            $this->loadModel('ShadowAttribute');
            $conditions = $this->ShadowAttribute->buildConditions($user);
            $conditions['AND'][] = ['ShadowAttribute.id' => array_unique($models['ShadowAttribute'])];
            $shadowAttributes = $this->ShadowAttribute->find('all', [
                'conditions' => $conditions,
                'fields' => ['ShadowAttribute.id', 'ShadowAttribute.event_id', 'ShadowAttribute.uuid', 'ShadowAttribute.deleted'],
                'contain' => ['Event', 'Attribute'],
            ]);
            $shadowAttributes = array_column(array_column($shadowAttributes, 'ShadowAttribute'), null, 'id');
            array_push($eventIds, ...array_column($shadowAttributes, 'event_id'));
        }

        if (!empty($eventIds)) {
            $this->loadModel('Event');
            $conditions = $this->Event->createEventConditions($user);
            $conditions['Event.id'] = array_unique($eventIds);
            $events = $this->Event->find('list', [
                'conditions' => $conditions,
                'fields' => ['Event.id', 'Event.info'],
            ]);
        }

        $links = [
            'ObjectTemplate' => 'objectTemplates',
            'AuthKey' => 'auth_keys',
            'GalaxyCluster' => 'galaxy_clusters',
            'Galaxy' => 'galaxies',
            'Organisation' => 'organisation',
            'Warninglist' => 'warninglists',
            'User' => 'admin/users',
            'Role' => 'roles',
            'EventReport' => 'eventReports',
            'SharingGroup' => 'sharing_groups',
            'Taxonomy' => 'taxonomies',
        ];

        $existingObjects = [];
        foreach ($links as $modelName => $foo) {
            if (isset($models[$modelName])) {
                $this->loadModel($modelName);
                $data = $this->{$modelName}->find('column', [
                    'conditions' => ['id' => array_unique($models[$modelName])],
                    'fields' => ['id'],
                ]);
                $existingObjects[$modelName] = array_flip($data);
            }
        }

        foreach ($auditLogs as $k => $auditLog) {
            $auditLog = $auditLog['AuditLog'];
            $modelId = (int)$auditLog['model_id'];
            $url = null;
            $eventInfo = null;
            switch ($auditLog['model']) {
                case 'Event':
                    if (isset($events[$modelId])) {
                        $url = '/events/view/' . $modelId;

                        $eventInfo = $events[$modelId];
                    }
                    break;
                case 'ObjectReference':
                    if (isset($objectReferences[$modelId]) && isset($objects[$objectReferences[$modelId]])) {
                        $url = '/events/view/' . $objects[$objectReferences[$modelId]]['event_id'] . '/focus:' . $objects[$objectReferences[$modelId]]['uuid'];
                        if ($objects[$objectReferences[$modelId]]['deleted']) {
                            $url .= '/deleted:2';
                        }
                        if (isset($events[$objects[$objectReferences[$modelId]]['event_id']])) {
                            $eventInfo = $events[$objects[$objectReferences[$modelId]]['event_id']];
                        }
                    }
                    break;
                case 'Object':
                    if (isset($objects[$modelId])) {
                        $url = '/events/view/' . $objects[$modelId]['event_id'] . '/focus:' . $objects[$modelId]['uuid'];
                        if ($objects[$modelId]['deleted']) {
                            $url .= '/deleted:2';
                        }
                        if (isset($events[$objects[$modelId]['event_id']])) {
                            $eventInfo = $events[$objects[$modelId]['event_id']];
                        }
                    }
                    break;
                case 'Attribute':
                    if (isset($attributes[$modelId])) {
                        $url = '/events/view/' . $attributes[$modelId]['event_id'] . '/focus:' . $attributes[$modelId]['uuid'];
                        if ($attributes[$modelId]['deleted']) {
                            $url .= '/deleted:2';
                        }
                        if (isset($events[$attributes[$modelId]['event_id']])) {
                            $eventInfo = $events[$attributes[$modelId]['event_id']];
                        }
                    }
                    break;
                case 'ShadowAttribute':
                    if (isset($shadowAttributes[$modelId])) {
                        $url = '/events/view/' . $shadowAttributes[$modelId]['event_id'] . '/focus:' . $shadowAttributes[$modelId]['uuid'];
                        if (isset($events[$shadowAttributes[$modelId]['event_id']])) {
                            $eventInfo = $events[$shadowAttributes[$modelId]['event_id']];
                        }
                    }
                    break;
                default:
                    if (isset($existingObjects[$auditLog['model']][$modelId])) {
                        $url = '/' . $links[$auditLog['model']] . '/view/' . $modelId;
                    } else {
                        continue 2;
                    }
            }
            if ($url) {
                $auditLogs[$k]['AuditLog']['model_link'] = $this->baseurl . $url;
            }
            if ($eventInfo) {
                $auditLogs[$k]['AuditLog']['event_info'] = $eventInfo;
            }
        }

        return $auditLogs;
    }
}
