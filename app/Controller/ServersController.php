<?php
App::uses('AppController', 'Controller');
App::uses('Xml', 'Utility');
App::uses('AttachmentTool', 'Tools');
App::uses('FileAccessTool', 'Tools');
App::uses('JsonTool', 'Tools');
App::uses('ServerSyncTool', 'Tools');
App::uses('PullRules', 'Tools');
App::uses('IndexPicker', 'Tools');
App::uses('Validation', 'Utility');
App::uses('RedisTool', 'Tools');
App::uses('SecurityAudit', 'Tools');
App::uses('SystemSetting', 'Model');

/**
 * @property Server $Server
 */
class ServersController extends AppController
{
    public $components = array('RequestHandler');   // XXX ACL component

    public $paginate = array(
        'limit' => 60,
        'recursive' => -1,
        'contain' => array(
            'User' => array(
                'fields' => array('User.id', 'User.org_id', 'User.email'),
            ),
            'Organisation' => array(
                'fields' => array('Organisation.name', 'Organisation.id', 'Organisation.uuid'),
            ),
            'RemoteOrg' => array(
                'fields' => array('RemoteOrg.name', 'RemoteOrg.id', 'RemoteOrg.uuid'),
            ),
        ),
        'maxLimit' => 9999,
        'order' => array(
            'Server.priority' => 'ASC'
        ),
    );

    public $uses = array('Server', 'Event');

    private const CSP_REPORT_MAX_SIZE = 65536;

    public function beforeFilter()
    {
        $this->Auth->allow(['cspReport']); // cspReport must work without authentication

        parent::beforeFilter();
        // Before RequestHandler decodes a JSON body. Auth matches action
        // names case-insensitively, so this has to as well.
        if (strtolower($this->request->params['action']) === 'cspreport' &&
            strlen($this->request->input()) > self::CSP_REPORT_MAX_SIZE
        ) {
            throw new HttpException('CSP report is larger than the allowed maximum.', 413);
        }
        $this->Security->unlockedActions[] = 'cspReport';
        // Only reached by hand-built AJAX, which has no rendered form behind it
        // to produce the field hash _validatePost() compares against. They send
        // the page's CSRF token in the X-CSRF-Token header instead.
        $this->_csrfTokenHeaderOnly([
            'updateJSON',
            'aiDryRun',
            'queryAvailableSyncFilteringRules',
            'previewPullRules',
            'previewPushRules',
            'startZeroMQServer',
            'stopZeroMQServer',
            'changePriority',
        ]);
        // permit reuse of CSRF tokens on some pages.
        switch ($this->request->params['action']) {
            case 'push':
            case 'pull':
            case 'getVersion':
            case 'testConnection':
                $this->Security->csrfUseOnce = false;
        }
    }

    public function index()
    {
        // Do not fetch server authkey from DB
        $fields = $this->Server->schema();
        unset($fields['authkey']);
        $fields = array_keys($fields);

        $filters = $this->IndexFilter->harvestParameters(['search', 'internal', 'push', 'pull']);
        $conditions = [];
        if (!empty($filters['search'])) {
            $strSearch = '%' . trim(strtolower($filters['search'])) . '%';
            $conditions['OR'][]['LOWER(Server.name) LIKE'] = $strSearch;
            $conditions['OR'][]['LOWER(Server.url) LIKE'] = $strSearch;
        }
        // For index's "More filters" panel
        foreach (['internal', 'push', 'pull'] as $flag) {
            if (isset($filters[$flag]) && $filters[$flag] !== '') {
                $conditions['Server.' . $flag] = (int)$filters[$flag];
            }
        }

        if ($this->_isRest()) {
            $params = array(
                'fields' => $fields,
                'recursive' => -1,
                'contain' => array(
                    'User' => array(
                        'fields' => array('User.id', 'User.org_id', 'User.email'),
                    ),
                    'Organisation' => array(
                        'fields' => array('Organisation.id', 'Organisation.name', 'Organisation.uuid', 'Organisation.nationality', 'Organisation.sector', 'Organisation.type'),
                    ),
                    'RemoteOrg' => array(
                        'fields' => array('RemoteOrg.id', 'RemoteOrg.name', 'RemoteOrg.uuid', 'RemoteOrg.nationality', 'RemoteOrg.sector', 'RemoteOrg.type'),
                    ),
                ),
                'conditions' => $conditions,
            );
            $servers = $this->Server->find('all', $params);
            $servers = $this->Server->attachServerCacheTimestamps($servers);
            return $this->RestResponse->viewData($servers, $this->response->type());
        } else {
            $this->paginate['fields'] = $fields;
            $this->paginate['conditions'] = $conditions;
            $servers = $this->paginate();
            $servers = $this->Server->attachServerCacheTimestamps($servers);
            $collection = array();
            $collection['orgs'] = $this->Server->Organisation->find('list', array(
                  'fields' => array('uuid', 'name'),
            ));
            $this->loadModel('Tag');
            $collection['tags'] = $this->Tag->find('list', array(
                  'fields' => array('id', 'name'),
            ));
            $servers = $this->Server->attachRuleDescriptions($servers, $collection);
            $this->set('servers', $servers);
            $this->set('collection', $collection);
        }
    }

    public function previewIndex($id)
    {
        $urlparams = '';
        $passedArgs = array();

        $server = $this->Server->find('first', array('conditions' => array('Server.id' => $id), 'recursive' => -1));
        if (empty($server)) {
            throw new NotFoundException('Invalid server ID.');
        }
        $validFilters = $this->Server->validEventIndexFilters;
        foreach ($validFilters as $k => $filter) {
            if (isset($this->passedArgs[$filter])) {
                $passedArgs[$filter] = $this->passedArgs[$filter];
                if ($k != 0) {
                    $urlparams .= '/';
                }
                $urlparams .= $filter . ':' . $this->passedArgs[$filter];
            }
        }
        $combinedArgs = array_merge($this->passedArgs, $passedArgs);
        if (!isset($combinedArgs['sort'])) {
            $combinedArgs['sort'] = 'timestamp';
            $combinedArgs['direction'] = 'desc';
        }
        if (empty($combinedArgs['page'])) {
            $combinedArgs['page'] = 1;
        }
        if (empty($combinedArgs['limit'])) {
            $combinedArgs['limit'] = 60;
        }
        try {
            list($events, $total_count) = $this->Server->previewIndex($server, $this->Auth->user(), $combinedArgs);
        } catch (Exception $e) {
            if ($this->_isRest()) {
                return $this->RestResponse->throwException(500, $e->getMessage());
            } else {
                $this->Flash->error(__('Download failed.') . ' ' . $e->getMessage());
                $this->redirect(array('action' => 'index'));
            }
        }

        if ($this->_isRest()) {
            return $this->RestResponse->viewData($events, $this->response->type());
        }

        $this->loadModel('Event');
        $this->set('threatLevels', $this->Event->ThreatLevel->listThreatLevels());
        App::uses('CustomPaginationTool', 'Tools');
        $customPagination = new CustomPaginationTool();
        $params = $customPagination->createPaginationRules($events, $this->passedArgs, $this->alias);
        if (!empty($total_count)) {
            /*
             * createPaginationRules() can only count what this page returned (60
             * rows), but the remote reports the real total in X-Result-Count. Take
             * it over, otherwise the header badge and the record counter both read
             * "60" and hasNext() is false so page 2 is unreachable.
             */
            $params['count'] = (int)$total_count;
            $params['pageCount'] = (int)ceil($total_count / $params['limit']);
            $params['prevPage'] = $params['page'] > 1;
            $params['nextPage'] = $params['page'] < $params['pageCount'];
        }
        if (count($events) > 60) {
            $customPagination->truncateByPagination($events, $params);
        }
        // As CakePHP's paginator has it: the rows on this page, which the filter bar counts.
        $params['current'] = count($events);
        $this->params->params['paging'] = array($this->modelClass => $params);
        App::uses('ValueLabelPriority', 'Tools/ValueIntelligence');
        App::uses('EventCardBatch', 'Tools/EventOverview');
        $user = $this->Auth->user();
        $profile = ClassRegistry::init('AnalystProfile')->resolveFor($user);
        $plan = ValueLabelPriority::planFor($profile);
        $rows = $this->__previewIndexRows($events, $user);
        foreach (EventCardBatch::cards($rows, $user, $profile, $plan) as $k => $card) {
            $rows[$k]['EventCard'] = $card;
        }
        // The object counts already read; the page asks previewIndexCounts() for the others.
        $timestamps = [];
        foreach ($rows as $k => $row) {
            $timestamps[(int)$row['Event']['id']] = (int)($row['Event']['timestamp'] ?? 0);
        }
        $cached = $this->Server->previewCounts($server, $timestamps, false);
        foreach ($rows as $k => $row) {
            $rows[$k]['Event'] += (array)($cached[(int)$row['Event']['id']] ?? []);
        }
        $this->set('events', $rows);
        $this->set('labelPlan', $plan);
        $this->set('eventDescriptions', $this->Event->fieldDescriptions);
        $this->set('analysisLevels', $this->Event->analysisLevels);
        $this->set('distributionLevels', $this->Event->distributionLevels);

        $shortDist = array(0 => 'Organisation', 1 => 'Community', 2 => 'Connected', 3 => 'All', 4 => ' sharing Group');
        $this->set('shortDist', $shortDist);
        $this->set('id', $id);
        $this->set('urlparams', $urlparams);
        $this->set('passedArgs', JsonTool::encodeForScript($passedArgs));
        $this->set('passedArgsArray', $passedArgs);
        $this->set('server', $server);
    }

    /**
     * The attribute and object counts of a few events of a remote instance,
     * for its preview index to fill in (Servers/preview_index.ctp). The
     * `events` query lists remote id:timestamp pairs, the timestamp keying the
     * cache.
     */
    public function previewIndexCounts($serverId)
    {
        $server = $this->Server->find('first', [
            'conditions' => ['Server.id' => $serverId],
            'recursive' => -1,
        ]);
        if (empty($server)) {
            throw new NotFoundException(__('Invalid server ID.'));
        }
        // Each event is a download: don't hold the session lock meanwhile.
        $this->_closeSession();
        $events = [];
        foreach (array_slice(explode(',', (string)$this->request->query('events')), 0, 10) as $token) {
            $parts = explode(':', $token, 2);
            if (count($parts) === 2 && ctype_digit($parts[0]) && ctype_digit($parts[1])) {
                $events[(int)$parts[0]] = (int)$parts[1];
            }
        }
        $this->set('counts', $this->Server->previewCounts($server, $events));
        $this->layout = false;
        $this->render('ajax/preview_index_counts');
    }

    /**
     * The server overlap analysis modal. Without an id it opens on the list of
     * servers; its script then fetches each one's event index by id, and asks
     * for the comparison of those it got with `matrix?servers=1,2`.
     */
    public function compareServers($id = null)
    {
        if ($id === null) {
            if (!$this->request->is('ajax')) {
                $this->redirect(['action' => 'index']);
            }
            $this->set('servers', $this->Server->find('all', [
                'recursive' => -1,
                'fields' => ['Server.id', 'Server.name', 'Server.url'],
                'order' => ['Server.id ASC'],
            ]));
            $this->layout = false;
            return $this->render('ajax/compare_servers');
        }
        if ($id === 'matrix') {
            $serverIds = array_filter(array_map(
                'intval',
                explode(',', (string)$this->request->query('servers'))
            ));
            $this->_closeSession();
            $this->set('comparison', $this->Server->overlapSummary($serverIds));
            $this->layout = false;
            return $this->render('ajax/compare_servers_matrix');
        }

        $server = $this->Server->find('first', [
            'conditions' => ['Server.id' => $id],
            'recursive' => -1,
        ]);
        if (empty($server)) {
            throw new NotFoundException(__('Invalid server'));
        }
        // The index is a download: don't hold the session lock meanwhile.
        $this->_closeSession();
        try {
            $result = $this->Server->cacheOverlapIndex($server);
        } catch (Exception $e) {
            $this->log("Could not fetch the event index of server $id: " . $e->getMessage(), LOG_NOTICE);
            return $this->RestResponse->viewData(['error' => $e->getMessage()], 'json');
        }
        return $this->RestResponse->viewData($result, 'json');
    }

    /**
     * The remote index's events as the events index draws its own. The remote
     * instance's ids name nothing here: its creator orgs and sharing groups
     * are matched to local ones by uuid, and kept by name only otherwise.
     *
     * @param array $events rows of Event, as Server::previewIndex() returns them
     * @param array $user
     * @return array rows of Event, Orgc, EventTag, GalaxyCluster, SharingGroup
     */
    private function __previewIndexRows(array $events, array $user)
    {
        $uuids = ['Orgc' => [], 'SharingGroup' => []];
        foreach ($events as $event) {
            foreach ($uuids as $model => $list) {
                if (!empty($event['Event'][$model]['uuid'])) {
                    $uuids[$model][] = $event['Event'][$model]['uuid'];
                }
            }
        }
        $localOrgs = empty($uuids['Orgc']) ? [] : ClassRegistry::init('Organisation')->find('list', [
            'conditions' => ['Organisation.uuid' => array_unique($uuids['Orgc'])],
            'fields' => ['Organisation.uuid', 'Organisation.id'],
        ]);
        $localGroups = [];
        if (!empty($uuids['SharingGroup'])) {
            $SharingGroup = ClassRegistry::init('SharingGroup');
            $localGroups = $SharingGroup->find('list', [
                'conditions' => [
                    'SharingGroup.uuid' => array_unique($uuids['SharingGroup']),
                    'SharingGroup.id' => $SharingGroup->authorizedIds($user),
                ],
                'fields' => ['SharingGroup.uuid', 'SharingGroup.id'],
            ]);
        }
        $local = function ($record, array $ids) {
            if (empty($record)) {
                return [];
            }
            $record['id'] = $ids[$record['uuid'] ?? ''] ?? null;
            return $record;
        };
        $rows = [];
        foreach ($events as $k => $event) {
            $remote = $event['Event'];
            $rows[$k] = [
                'Event' => array_diff_key($remote, array_flip(['Orgc', 'Org', 'EventTag', 'GalaxyCluster', 'SharingGroup'])),
                'Orgc' => $local($remote['Orgc'] ?? [], $localOrgs),
                'EventTag' => $remote['EventTag'] ?? [],
                'GalaxyCluster' => $remote['GalaxyCluster'] ?? [],
                'SharingGroup' => $local($remote['SharingGroup'] ?? [], $localGroups),
            ];
        }
        return $rows;
    }

    public function previewEvent($serverId, $eventId, $all = false)
    {
        $server = $this->Server->find('first', array(
            'conditions' => array('Server.id' => $serverId),
            'recursive' => -1,
        ));
        if (empty($server)) {
            throw new NotFoundException('Invalid server ID.');
        }
        try {
            $event = $this->Server->previewEvent($server, $eventId);
        } catch (NotFoundException $e) {
            throw new NotFoundException(__("Event '%s' not found.", $eventId));
        } catch (Exception $e) {
            $this->Flash->error(__('Download failed. %s', $e->getMessage()));
            $this->redirect(array('action' => 'previewIndex', $serverId));
        }

        if ($this->_isRest()) {
            return $this->RestResponse->viewData($event, $this->response->type());
        }

        $this->loadModel('Warninglist');
        if (isset($event['Event']['Attribute'])) {
            $this->Warninglist->attachWarninglistToAttributes($event['Event']['Attribute']);
        }
        if (isset($event['Event']['ShadowAttribute'])) {
            $this->Warninglist->attachWarninglistToAttributes($event['Event']['ShadowAttribute']);
        }

        $this->loadModel('Event');
        // The preview loads the attribute/object tabs over ajax, so
        // the page itself needs the complete set
        $all = true;
        // Read before rearrangeEventForView() folds the body into `objects`.
        App::uses('RemoteEventOverviewTool', 'Tools/EventOverview');
        $this->set('previewOverview', (new RemoteEventOverviewTool())->overview($this->Auth->user(), $event));
        $this->set('previewContext', $this->__serverPreviewContext($server, $eventId));
        $params = $this->Event->rearrangeEventForView($event, $this->passedArgs, $all);
        $this->__removeGalaxyClusterTags($event);
        $this->params->params['paging'] = array('Server' => $params);
        $this->set('event', $event);
        $this->set('server', $server);
        $dataForView = array(
                'Attribute' => array('attrDescriptions' => 'fieldDescriptions', 'distributionDescriptions' => 'distributionDescriptions', 'distributionLevels' => 'distributionLevels'),
                'Event' => array('eventDescriptions' => 'fieldDescriptions', 'analysisLevels' => 'analysisLevels'),
                'Object' => array()
        );
        foreach ($dataForView as $m => $variables) {
            if ($m === 'Event') {
                $currentModel = $this->Event;
            } elseif ($m === 'Attribute') {
                $currentModel = $this->Event->Attribute;
            } elseif ($m === 'Object') {
                $currentModel = $this->Event->Object;
            }
            foreach ($variables as $alias => $variable) {
                $this->set($alias, $currentModel->{$variable});
            }
        }
        $this->set('threatLevels', $this->Event->ThreatLevel->listThreatLevels());
        $this->set('title_for_layout', __('Remote event preview'));
    }

    public function previewEventAttributes($serverId, $eventId, $all = false)
    {
        $this->__previewEventFragment($serverId, $eventId, 'preview_event_attributes', $all);
    }

    public function previewEventObjects($serverId, $eventId, $all = false)
    {
        $this->__previewEventFragment($serverId, $eventId, 'preview_event_objects', $all);
    }

    /**
     * One attribute/object tab of the remote event preview, rendered on its own
     * so the page does not have to carry a large event up front.
     *
     * @param int $serverId
     * @param int $eventId remote event id
     * @param string $view fragment view name under Servers/ajax/
     * @param bool $all render every row instead of the capped default
     */
    private function __previewEventFragment($serverId, $eventId, $view, $all = false)
    {
        $server = $this->Server->find('first', array(
            'conditions' => array('Server.id' => $serverId),
            'recursive' => -1,
        ));
        if (empty($server)) {
            throw new NotFoundException(__('Invalid server ID.'));
        }
        try {
            $event = $this->Server->previewEvent($server, $eventId);
        } catch (Exception $e) {
            throw new NotFoundException(__("Event '%s' not found.", $eventId));
        }

        $this->loadModel('Warninglist');
        if (isset($event['Event']['Attribute'])) {
            $this->Warninglist->attachWarninglistToAttributes($event['Event']['Attribute']);
        }
        if (isset($event['Event']['ShadowAttribute'])) {
            $this->Warninglist->attachWarninglistToAttributes($event['Event']['ShadowAttribute']);
        }

        $this->loadModel('Event');
        /*
         * Always rearrange with everything: the truncation applies to the merged
         * attribute+object array, so a 60-row slice of a large event would leave
         * the Objects tab all but empty. The view caps what it renders instead.
         */
        $params = $this->Event->rearrangeEventForView(
            $event,
            // The tab's own filters (RemoteEventPreviewFilter) are applied after.
            array_diff_key($this->passedArgs, $this->request->params['named']),
            true
        );
        $this->__removeGalaxyClusterTags($event);
        $this->params->params['paging'] = array('Server' => $params);
        $this->set('event', $event);
        $this->set('server', $server);
        $this->set('showAllAttributes', !empty($all));
        $this->set('previewContext', $this->__serverPreviewContext($server, $eventId));
        $this->layout = false;
        $this->render('ajax/' . $view);
    }

    /**
     * How the shared Servers/View/preview_* partials should address this remote
     * source: events are keyed by remote id and the remote index filters on tag id.
     *
     * @param array $server
     * @param int $eventId
     * @return array
     */
    private function __serverPreviewContext(array $server, $eventId)
    {
        $baseurl = $this->baseurl;
        $serverId = (int)$server['Server']['id'];
        $eventId = rawurlencode((string)$eventId);

        return [
            'eventUrl' => $baseurl . '/servers/previewEvent/' . $serverId . '/%id%',
            'eventKey' => 'id',
            'tagFilterUrl' => $baseurl . '/servers/previewIndex/' . $serverId . '/searchtag:%tag%',
            'tagFilterKey' => 'id',
            'pagingModel' => 'Server',
            // What the tabs' filter bars build on.
            'attributesUrl' => $baseurl . '/servers/previewEventAttributes/' . $serverId . '/' . $eventId,
            'objectsUrl' => $baseurl . '/servers/previewEventObjects/' . $serverId . '/' . $eventId,
            // Reloads this same fragment uncapped, in place.
            'viewAllUrl' => $baseurl . '/servers/previewEventAttributes/'
                . $serverId . '/' . $eventId . '/all',
        ];
    }

    /**
     * Pull one or several events from a remote server. GET renders the
     * confirmation modal, POST performs the pull. Drives both the preview index
     * row action and its selection toolbar.
     */
    public function pullSelectedEvents($serverId, $idList = null)
    {
        $server = $this->Server->find('first', array(
            'conditions' => array('Server.id' => $serverId),
            'recursive' => -1,
        ));
        if (empty($server)) {
            throw new NotFoundException(__('Invalid server ID.'));
        }

        $isPost = $this->request->is(array('post', 'put'));
        if ($isPost && isset($this->request->data['Server']['event_ids'])) {
            $idList = $this->request->data['Server']['event_ids'];
        }
        if (!is_array($idList)) {
            $idList = is_numeric($idList) ? array($idList) : json_decode($idList, true);
        }
        $eventIds = array();
        foreach ((array)$idList as $eventId) {
            if (is_numeric($eventId)) {
                $eventIds[] = (int)$eventId;
            }
        }
        if (empty($eventIds)) {
            throw new NotFoundException(__('Invalid input.'));
        }

        if (!$isPost) {
            $this->request->data['Server']['event_ids'] = json_encode($eventIds);
            $this->set('server', $server);
            $this->set('eventIds', $eventIds);
            $this->layout = false;
            return $this->render('ajax/pullEventsConfirmationForm');
        }

        if (empty($server['Server']['pull'])) {
            $message = __('Pull setting not enabled for this server.');
            if ($this->_isRest()) {
                return $this->RestResponse->saveFailResponse('Servers', 'pullSelectedEvents', false, $message, $this->response->type());
            }
            $this->Flash->error($message);
            return $this->redirect(array('action' => 'previewIndex', $serverId));
        }

        /*
         * Server::pull() takes a single numeric event id as its "technique" and
         * pulls just that event, so the selection is walked one event at a time.
         * Only full/update techniques also pull proposals, sightings and clusters,
         * which keeps each of these calls to the event itself.
         */
        $pulled = 0;
        $failed = 0;
        foreach ($eventIds as $eventId) {
            try {
                $result = $this->Server->pull($this->Auth->user(), $eventId, $server);
            } catch (Exception $e) {
                $this->Server->logException("Could not pull event #$eventId from server #$serverId.", $e);
                $result = false;
            }
            if (!is_array($result) || empty($result[0])) {
                $failed++;
            } else {
                $pulled += count($result[0]);
            }
        }

        $messages = array();
        if ($pulled) {
            $messages[] = __n('%s event pulled.', '%s events pulled.', $pulled, $pulled);
        }
        if ($failed) {
            $messages[] = __n('%s event could not be pulled.', '%s events could not be pulled.', $failed, $failed);
        }
        $message = implode(' ', $messages);

        if ($this->_isRest()) {
            return $this->RestResponse->viewData(array('result' => $message), $this->response->type());
        }
        if (!$pulled) {
            $this->Flash->error($message ?: __('No event was pulled.'));
        } elseif ($failed) {
            $this->Flash->warning($message);
        } else {
            $this->Flash->success($message);
        }
        $this->redirect(array('action' => 'previewIndex', $serverId));
    }

    private function __removeGalaxyClusterTags(array &$event)
    {
        $galaxyTagIds = [];
        foreach ($event['Galaxy'] as $galaxy) {
            foreach ($galaxy['GalaxyCluster'] as $galaxyCluster) {
                $galaxyTagIds[$galaxyCluster['tag_id']] = true;
            }
        }

        if (empty($galaxyTagIds)) {
            return;
        }

        foreach ($event['Tag'] as $k => $eventTag) {
            if (isset($galaxyTagIds[$eventTag['id']])) {
                unset($event['Tag'][$k]);
            }
        }
    }

    public function add()
    {
        if ($this->request->is('post')) {
            if ($this->_isRest()) {
                if (!isset($this->request->data['Server'])) {
                    $this->request->data = array('Server' => $this->request->data);
                }
            }
            if (!empty($this->request->data['Server']['json'])) {
                $json = json_decode($this->request->data['Server']['json'], true);
            } elseif ($this->_isRest()) {
                if (empty($this->request->data['Server']['remote_org_id'])) {
                    throw new MethodNotAllowedException('No remote org ID set. Please pass it as remote_org_id');
                }
            }
            $fail = false;
            if (empty(Configure::read('MISP.host_org_id'))) {
                $this->request->data['Server']['internal'] = 0;
            }
            // test the filter fields
            $pullRulesError = empty($this->request->data['Server']['pull_rules']) ? null : PullRules::pullRulesError($this->request->data['Server']['pull_rules']);
            if ($pullRulesError !== null) {
                $fail = true;
                $error_msg = $pullRulesError;
                if ($this->_isRest()) {
                    return $this->RestResponse->saveFailResponse('Servers', 'add', false, array('pull_rules' => $error_msg), $this->response->type());
                } else {
                    $this->Flash->error($error_msg);
                    $this->redirect(['action' => 'index']);
                }
            }

            if (!$fail && !empty($this->request->data['Server']['push_rules']) && !JsonTool::isValid($this->request->data['Server']['push_rules'])) {
                $fail = true;
                $error_msg = __('The push filter rules must be in valid JSON format.');
                if ($this->_isRest()) {
                    return $this->RestResponse->saveFailResponse('Servers', 'add', false, array('push_rules' => $error_msg), $this->response->type());
                } else {
                    $this->Flash->error($error_msg);
                    $this->redirect(['action' => 'index']);
                }
            }
            if (!$fail) {
                $defaultPushRules = json_encode(["tags" => ["OR" => [], "NOT" => []], "orgs" => ["OR" => [], "NOT" => []]]);
                $defaultPullRules = json_encode(["tags" => ["OR" => [], "NOT" => []], "orgs" => ["OR" => [], "NOT" => []], "type_attributes" => ["NOT" => []], "type_objects" => ["NOT" => []], "url_params" => ""]);
                if ($this->_isRest()) {
                    $defaults = array(
                        'push' => 0,
                        'pull' => 0,
                        'push_sightings' => 0,
                        'push_galaxy_clusters' => 0,
                        'pull_galaxy_clusters' => 0,
                        'caching_enabled' => 0,
                        'json' => '[]',
                        'push_rules' => $defaultPushRules,
                        'pull_rules' => $defaultPullRules,
                        'self_signed' => 0,
                        'remove_missing_tags' => 0
                    );
                    foreach ($defaults as $default => $dvalue) {
                        if (!isset($this->request->data['Server'][$default])) {
                            $this->request->data['Server'][$default] = $dvalue;
                        }
                    }
                }
                // force check userid and orgname to be from yourself
                $this->request->data['Server']['org_id'] = $this->Auth->user('org_id');
                if ($this->_isRest()) {
                    if (empty($this->request->data['Server']['remote_org_id'])) {
                        return $this->RestResponse->saveFailResponse('Servers', 'add', false, array('Organisation' => 'Remote Organisation\'s id/uuid not given (remote_org_id)'), $this->response->type());
                    }
                    $remoteOrgId = $this->__findOrgId($this->request->data['Server']['remote_org_id']);
                    if ($remoteOrgId === false) {
                        return $this->RestResponse->saveFailResponse('Servers', 'add', false, array('Organisation' => 'Invalid Remote Organisation'), $this->response->type());
                    }
                    $this->request->data['Server']['remote_org_id'] = $remoteOrgId;
                } else {
                    if ($this->request->data['Server']['organisation_type'] === ""){
                        $fail = true;
                        $this->Flash->error(__('No organisation type provided'));
                        $this->redirect(['action' => 'index']);
                    }
                    elseif ($this->request->data['Server']['organisation_type'] < 2) {
                        $this->request->data['Server']['remote_org_id'] = $json['id'];
                    } else {
                        $existingOrgs = $this->Server->Organisation->find('first', array(
                                'conditions' => array('uuid' => $json['uuid']),
                                'recursive' => -1,
                                'fields' => array('id', 'uuid')
                        ));
                         if (!empty($existingOrgs)) {
                            $fail = true;
                            $this->Flash->error(__('That organisation could not be created as the uuid is in use already.'));
                            $this->redirect(['action' => 'index']);
                        }
                        if (!$fail) {
                            $this->Server->Organisation->create();
                            $orgSave = $this->Server->Organisation->save(array(
                                    'name' => $json['name'],
                                    'uuid' => $json['uuid'],
                                    'local' => 0,
                                    'created_by' => $this->Auth->user('id')
                            ));

                            if (!$orgSave) {
                                $this->Flash->error(__('Couldn\'t save the new organisation, are you sure that the uuid is in the correct format? Also, make sure the organisation\'s name doesn\'t clash with an existing one.'));
                                $fail = true;
                                $this->redirect(['action' => 'index']);
                                $this->request->data['Server']['external_name'] = $json['name'];
                                $this->request->data['Server']['external_uuid'] = $json['uuid'];
                            } else {
                                $this->request->data['Server']['remote_org_id'] = $this->Server->Organisation->id;
                                $this->request->data['Server']['organisation_type'] = 1;
                            }
                        }
                    }
                }
                if (!$fail) {
                    if (Configure::read('MISP.host_org_id') == 0 || $this->request->data['Server']['remote_org_id'] != Configure::read('MISP.host_org_id')) {
                        $this->request->data['Server']['internal'] = 0;
                    }
                    $this->request->data['Server']['org_id'] = $this->Auth->user('org_id');
                    if (empty($this->request->data['Server']['push_rules'])) {
                        $this->request->data['Server']['push_rules'] = $defaultPushRules;
                    }
                    if (empty($this->request->data['Server']['pull_rules'])) {
                        $this->request->data['Server']['pull_rules'] = $defaultPullRules;
                    }
                    // This action only ever creates a new server entry. Strip any
                    // client-supplied id so an injected Server[id] cannot turn this
                    // INSERT into a covert UPDATE of an arbitrary server row (sync
                    // url/authkey/push-pull rule hijack) - save() with no fieldList
                    // here would otherwise honour it. Reported by Jeroen Pinoy.
                    unset($this->request->data['Server']['id']);
                    if ($this->Server->save($this->request->data)) {
                        if (isset($this->request->data['Server']['submitted_cert'])) {
                            $this->__saveCert($this->request->data, $this->Server->id, false);
                        }
                        if (isset($this->request->data['Server']['submitted_client_cert'])) {
                            $this->__saveCert($this->request->data, $this->Server->id, true);
                        }
                        if ($this->_isRest()) {
                            $server = $this->Server->find('first', array(
                                    'conditions' => array('Server.id' => $this->Server->id),
                                    'recursive' => -1
                            ));
                            return $this->RestResponse->viewData($server, $this->response->type());
                        } else {
                            $this->Flash->success(__('The server has been saved'));
                            $this->redirect(array('action' => 'index'));
                        }
                    } else {
                        if ($this->_isRest()) {
                            return $this->RestResponse->saveFailResponse('Servers', 'add', false, $this->Server->validationErrors, $this->response->type());
                        } else {
                            $this->Flash->error(__('The server could not be saved. Please, try again.'));
                            $this->redirect(['action' => 'index']);
                        }
                    }
                }
            }
        }
        if ($this->_isRest()) {
            return $this->RestResponse->describe('Servers', 'add', false, $this->response->type());
        } else {
            $organisationOptions = array(0 => 'Local organisation', 1 => 'External organisation', 2 => 'New external organisation');

            $temp = $this->Server->Organisation->find('all', array(
                'fields' => array('id', 'name', 'local'),
                'order' => array('lower(Organisation.name) ASC')
            ));
            $localOrganisations = array();
            $externalOrganisations = array();
            foreach ($temp as $o) {
                if ($o['Organisation']['local']) {
                    $localOrganisations[$o['Organisation']['id']] = $o['Organisation']['name'];
                } else {
                    $externalOrganisations[$o['Organisation']['id']] = $o['Organisation']['name'];
                }
            }
            $this->layout = false;
            $allTypes = $this->Server->getAllTypes();

            $this->set('host_org_id', Configure::read('MISP.host_org_id'));
            $this->set('organisationOptions', $organisationOptions);
            $this->set('localOrganisations', $localOrganisations);
            $this->set('externalOrganisations', $externalOrganisations);
            $this->set('allAttributeTypes', $allTypes['attribute']);
            $this->set('allObjectTypes', $allTypes['object']);

            $this->set('host_org_id', Configure::read('MISP.host_org_id'));
            $this->set('pull_scope', 'server');
            $this->render('edit');
        }
    }

    public function edit($id = null)
    {
        $this->Server->id = $id;
        if (!$this->Server->exists()) {
            throw new NotFoundException(__('Invalid server'));
        }
        $s = $this->Server->read(null, $id);
        if ($this->request->is('post') || $this->request->is('put')) {
            if ($this->_isRest()) {
                if (!isset($this->request->data['Server'])) {
                    $this->request->data = array('Server' => $this->request->data);
                }
            }
            if (empty(Configure::read('MISP.host_org_id'))) {
                $this->request->data['Server']['internal'] = 0;
            }
            if (isset($this->request->data['Server']['json'])) {
                $json = json_decode($this->request->data['Server']['json'], true);
            } else {
                $json = null;
            }
            $fail = false;

            // test the filter fields
            $pullRulesError = empty($this->request->data['Server']['pull_rules']) ? null : PullRules::pullRulesError($this->request->data['Server']['pull_rules']);
            if ($pullRulesError !== null) {
                $fail = true;
                $error_msg = $pullRulesError;
                if ($this->_isRest()) {
                    return $this->RestResponse->saveFailResponse('Servers', 'edit', false, array('pull_rules' => $error_msg), $this->response->type());
                } else {
                    $this->Flash->error($error_msg);
                    $this->redirect(['action' => 'index']);
                }
            }
            if (!$fail && !empty($this->request->data['Server']['push_rules']) && !JsonTool::isValid($this->request->data['Server']['push_rules'])) {
                $fail = true;
                $error_msg = __('The push filter rules must be in valid JSON format.');
                if ($this->_isRest()) {
                    return $this->RestResponse->saveFailResponse('Servers', 'edit', false, array('push_rules' => $error_msg), $this->response->type());
                } else {
                    $this->Flash->error($error_msg);
                    $this->redirect(['action' => 'index']);
                }
            }
            if (!$fail && !empty($this->request->data['Server']['push_rules'])) {
                $pushRules = $this->_jsonDecode($this->request->data['Server']['push_rules']);
                if (!empty($pushRules['tags'])) {
                    $this->loadModel('Tag');
                    foreach ($pushRules['tags'] as $operator => $list) {
                        foreach ($list as $i => $tagName) {
                            if (!is_numeric($tagName)) { // tag added from freetext
                                $tag_id = $this->Tag->captureTag(['name' => $tagName], $this->Auth->user());
                                $list[$i] = $tag_id;
                            }
                        }
                    }
                }
            }

            if (!$fail) {
                // say what fields are to be updated
                $fieldList = array('id', 'url', 'push', 'pull', 'push_sightings', 'push_galaxy_clusters', 'pull_galaxy_clusters', 'push_analyst_data', 'pull_analyst_data', 'push_collections', 'pull_collections', 'caching_enabled', 'unpublish_event', 'publish_without_email', 'remote_org_id', 'name' ,'self_signed', 'remove_missing_tags', 'cert_file', 'client_cert_file', 'push_rules', 'pull_rules', 'internal', 'skip_proxy');
                $this->request->data['Server']['id'] = $id;
                if (isset($this->request->data['Server']['authkey']) && "" != $this->request->data['Server']['authkey']) {
                    $fieldList[] = 'authkey';
                }
                if ($this->_isRest() && !isset($json) && !empty($this->request->data['Server']['remote_org_id'])) {
                    $remoteOrgId = $this->__findOrgId($this->request->data['Server']['remote_org_id']);
                    if ($remoteOrgId === false) {
                        return $this->RestResponse->saveFailResponse('Servers', 'edit', false, array('Organisation' => 'Invalid Remote Organisation'), $this->response->type());
                    }
                    $this->request->data['Server']['remote_org_id'] = $remoteOrgId;
                }
                if (isset($this->request->data['Server']['organisation_type']) && isset($json)) {
                    // adds 'remote_org_id' in the fields to update
                    $fieldList[] = 'remote_org_id';
                    if ($this->request->data['Server']['organisation_type'] < 2) {
                        $this->request->data['Server']['remote_org_id'] = $json['id'];
                    } else {
                        $existingOrgs = $this->Server->Organisation->find('first', array(
                                'conditions' => array('uuid' => $json['uuid']),
                                'recursive' => -1,
                                'fields' => array('id', 'uuid')
                        ));
                        if (!empty($existingOrgs)) {
                            $fail = true;
                            if ($this->_isRest()) {
                                return $this->RestResponse->saveFailResponse('Servers', 'edit', false, array('Organisation' => 'Remote Organisation\'s uuid already used'), $this->response->type());
                            } else {
                                $this->Flash->error(__('That organisation could not be created as the uuid is in use already.'));
                                $this->redirect(['action' => 'index']);
                            }
                        }

                        if (!$fail) {
                            $this->Server->Organisation->create();
                            $orgSave = $this->Server->Organisation->save(array(
                                    'name' => $json['name'],
                                    'uuid' => $json['uuid'],
                                    'local' => 0,
                                    'created_by' => $this->Auth->user('id')
                            ));

                            if (!$orgSave) {
                                if ($this->_isRest()) {
                                    return $this->RestResponse->saveFailResponse('Servers', 'edit', false, $this->Server->Organisation->validationErrors, $this->response->type());
                                } else {
                                    $this->Flash->error(__('Couldn\'t save the new organisation, are you sure that the uuid is in the correct format?.'));
                                    $this->redirect(['action' => 'index']);
                                }
                                $fail = true;
                                $this->request->data['Server']['external_name'] = $json['name'];
                                $this->request->data['Server']['external_uuid'] = $json['uuid'];
                            } else {
                                $this->request->data['Server']['remote_org_id'] = $this->Server->Organisation->id;
                            }
                        }
                    }
                    if (empty(Configure::read('MISP.host_org_id')) || $this->request->data['Server']['remote_org_id'] != Configure::read('MISP.host_org_id')) {
                        $this->request->data['Server']['internal'] = 0;
                    }
                }
            }
            if (!$fail) {
                // Save the data
                if ($this->Server->save($this->request->data, true, $fieldList)) {
                    if (isset($this->request->data['Server']['submitted_cert']) && (!isset($this->request->data['Server']['delete_cert']) || !$this->request->data['Server']['delete_cert'])) {
                        $this->__saveCert($this->request->data, $this->Server->id, false);
                    } else {
                        if (isset($this->request->data['Server']['delete_cert']) && $this->request->data['Server']['delete_cert']) {
                            $this->__saveCert($this->request->data, $this->Server->id, false, true);
                        }
                    }
                    if (isset($this->request->data['Server']['submitted_client_cert']) && (!isset($this->request->data['Server']['delete_client_cert']) || !$this->request->data['Server']['delete_client_cert'])) {
                        $this->__saveCert($this->request->data, $this->Server->id, true);
                    } else {
                        if (isset($this->request->data['Server']['delete_client_cert']) && $this->request->data['Server']['delete_client_cert']) {
                            $this->__saveCert($this->request->data, $this->Server->id, true, true);
                        }
                    }
                    if ($this->_isRest()) {
                        $server = $this->Server->find('first', array(
                                'conditions' => array('Server.id' => $this->Server->id),
                                'recursive' => -1
                        ));
                        return $this->RestResponse->viewData($server, $this->response->type());
                    } else {
                        $this->Flash->success(__('The server has been saved'));
                        $this->redirect(array('action' => 'index'));
                    }
                } else {
                    if ($this->_isRest()) {
                        return $this->RestResponse->saveFailResponse('Servers', 'edit', false, $this->Server->validationErrors, $this->response->type());
                    } else {
                        $this->Flash->error(__('The server could not be saved. Please, try again.'));
                        $this->redirect(['action' => 'index']);
                    }
                }
            }
        } else {
            $this->Server->read(null, $id);
            $this->Server->set('authkey', '');
            $this->request->data = $this->Server->data;
        }
        if ($this->_isRest()) {
            return $this->RestResponse->describe('Servers', 'edit', false, $this->response->type());
        } else {
            $organisationOptions = array(0 => 'Local organisation', 1 => 'External organisation', 2 => 'New external organisation');

            $temp = $this->Server->Organisation->find('all', array(
                'fields' => array('id', 'name', 'local', 'uuid'),
                'order' => array('lower(Organisation.name) ASC')
            ));
            $localOrganisations = array();
            $externalOrganisations = array();
            foreach ($temp as $o) {
                if ($o['Organisation']['local']) {
                    $localOrganisations[$o['Organisation']['id']] = $o['Organisation']['name'];
                } else {
                    $externalOrganisations[$o['Organisation']['id']] = $o['Organisation']['name'];
                }
            }

            $allTypes = $this->Server->getAllTypes();

            $oldRemoteSetting = 0;
            if (!$this->Server->data['RemoteOrg']['local']) {
                $oldRemoteSetting = 1;
            }
            $this->layout = false;
            $this->set('host_org_id', Configure::read('MISP.host_org_id'));
            $this->set('oldRemoteSetting', $oldRemoteSetting);
            $this->set('oldRemoteOrg', $this->Server->data['RemoteOrg']['id']);

            $this->set('organisationOptions', $organisationOptions);
            $this->set('localOrganisations', $localOrganisations);
            $this->set('externalOrganisations', $externalOrganisations);

            $this->set('allAttributeTypes', $allTypes['attribute']);
            $this->set('allObjectTypes', $allTypes['object']);
            $this->set('server', $s);
            $this->set('id', $id);
            $this->set('host_org_id', Configure::read('MISP.host_org_id'));
            $this->set('pull_scope', 'server');
        }
    }

    public function delete($id = null)
    {
        if (!$this->request->is('post')) {
            throw new MethodNotAllowedException(__('This endpoint expects POST requests.'));
        }
        $this->Server->id = $id;
        if (!$this->Server->exists()) {
            throw new NotFoundException(__('Invalid server'));
        }
        $s = $this->Server->read(null, $id);
        if ($this->Server->delete()) {
            $message = __('Server deleted');
            if ($this->_isRest()) {
                return $this->RestResponse->saveSuccessResponse('Servers', 'delete', $id, $this->response->type(), $message);
            } else {
                $this->Flash->success($message);
                $this->redirect(array('controller' => 'servers', 'action' => 'index'));
            }

        }
        $message = __('Server was not deleted');
        if ($this->_isRest()) {
            return $this->RestResponse->saveFailResponse('Servers', 'delete', $id, $message, $this->response->type());
        } else {
            $this->Flash->error($message);
            $this->redirect(array('action' => 'index'));
        }
    }

    public function deleteSelection($id = null)
    {
        return $this->CRUD->deleteSelection($id, [
            'modelName' => 'Server',
            'restName' => 'Servers',
            'itemName' => 'Server',
            'view' => 'ajax/serverDeleteConfirmationForm',
            'checkModifyCallback' => function($itemId) {
                return $this->userRole['perm_sharing_group'];
            },
            'multiSuccessMessageCallback' => function($count) {
                return __n('%s server deleted.', '%s servers deleted.', $count, $count);
            }
        ]);
    }


    public function eventBlockRule()
    {
        $this->AdminSetting = ClassRegistry::init('AdminSetting');
        $value = $this->AdminSetting->getSetting('eventBlockRule') ?: '';
        if ($this->request->is('post')) {
            $data = $this->request->data['Server'] ?? $this->request->data;
            $value = $data['value'] ?? null;
            $message = $this->__eventBlockRuleError($value);
            $result = false;
            if ($message === null) {
                $result = $this->AdminSetting->changeSetting('eventBlockRule', $value) === true;
                $message = $result ? __('Settings saved') : __('Could not save the settings.');
            }
            if ($this->_isRest()) {
                if ($result) {
                    return $this->RestResponse->saveSuccessResponse('Servers', 'eventBlockRule', false, $this->response->type(), $message);
                } else {
                    return $this->RestResponse->saveFailResponse('Servers', 'eventBlockRule', false, $message, $this->response->type());
                }
            } else {
                if ($result) {
                    $this->Flash->success($message);
                    return $this->redirect(['action' => 'eventBlockRule']);
                } else {
                    $this->Flash->error($message);
                }
            }
        } elseif ($this->_isRest()) {
            return $this->RestResponse->viewData(['value' => $value], $this->response->type());
        }
        $this->set('setting', ['AdminSetting' => ['setting' => 'eventBlockRule', 'value' => is_string($value) ? $value : '']]);
        // Opened as a modal from the Event Blocklists index
        if ($this->request->is('ajax')) {
            $this->layout = false;
        }
    }

    /**
     * The rule set Event::checkEventBlockRules() understands: empty for none,
     * or a JSON object whose only key, "tags", holds a tag name or a list of them.
     *
     * @param mixed $value
     * @return string|null Why the rule set is refused, null when it is valid
     */
    private function __eventBlockRuleError($value)
    {
        if (!is_string($value)) {
            return __('The rule set has to be given as a JSON string in "value".');
        }
        if (trim($value) === '') {
            return null;
        }
        try {
            $rules = json_decode($value, false, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            return __('The rule set is not valid JSON: %s', $e->getMessage());
        }
        if (!$rules instanceof stdClass) {
            return __('The rule set has to be a JSON object, such as {"tags": ["tlp:red"]}.');
        }
        $unknown = array_diff(array_keys((array)$rules), ['tags']);
        if (!empty($unknown)) {
            return __('Unknown key(s) in the rule set: %s. Only "tags" is supported.', implode(', ', $unknown));
        }
        if (isset($rules->tags)) {
            $tags = is_array($rules->tags) ? $rules->tags : [$rules->tags];
            foreach ($tags as $tag) {
                if (!is_string($tag)) {
                    return __('"tags" has to be a tag name or a list of tag names.');
                }
            }
        }
        return null;
    }

    /**
     * Pull one or more events with attributes from a remote instance.
     * Set $technique to
     *      full - download everything
     *      incremental - only new events
     *      <int>   - specific id of the event to pull
     */
    public function pull($id = null, $technique = 'full')
    {
        $this->request->allowMethod(['post']);
        if (empty($id)) {
            if (!empty($this->request->data['id'])) {
                $id = $this->request->data['id'];
            } else {
                throw new NotFoundException(__('Invalid server'));
            }
        }

        $s = $this->Server->find('first', [
            'conditions' => ['id' => $id],
            'recursive' => -1,
        ]);
        if (empty($s)) {
            throw new NotFoundException(__('Invalid server'));
        }
        $error = false;

        if (false == $s['Server']['pull'] && ($technique === 'full' || $technique === 'incremental')) {
            $error = __('Pull setting not enabled for this server.');
        }
        if (false == $s['Server']['pull_galaxy_clusters'] && ($technique === 'pull_relevant_clusters')) {
            $error = __('Pull setting not enabled for this server.');
        }
        if (empty($error)) {
            if (!Configure::read('MISP.background_jobs')) {
                $result = $this->Server->pull($this->Auth->user(), $technique, $s);
                if (is_array($result)) {
                    $success = __('Pull completed. %s events pulled, %s events could not be pulled, %s proposals pulled, %s sightings pulled, %s clusters pulled, %s analyst data pulled, %s collections pulled.', count($result[0]), count($result[1]), $result[2], $result[3], $result[4], $result[5], $result[6]);
                } else {
                    $error = $result;
                }
                $this->set('successes', $result[0]);
                $this->set('fails', $result[1]);
                $this->set('pulledProposals', $result[2]);
                $this->set('pulledSightings', $result[3]);
                $this->set('pulledAnalystData', $result[5]);
                $this->set('pulledCollections', $result[6]);
            } else {
                $this->loadModel('Job');
                $jobId = $this->Job->createJob(
                    $this->Auth->user(),
                    Job::WORKER_DEFAULT,
                    'pull',
                    'Server: ' . $id,
                    __('Pulling.')
                );

                $this->Server->getBackgroundJobsTool()->enqueue(
                    BackgroundJobsTool::DEFAULT_QUEUE,
                    BackgroundJobsTool::CMD_SERVER,
                    [
                        'pull',
                        $this->Auth->user('id'),
                        $id,
                        $technique,
                        $jobId
                    ],
                    false,
                    $jobId
                );

                $success = __('Pull queued for background execution. Job ID: %s', $jobId);
            }
        }
        if ($this->_isRest()) {
            if (!empty($error)) {
                return $this->RestResponse->saveFailResponse('Servers', 'pull', $id, $error, $this->response->type());
            } else {
                return $this->RestResponse->saveSuccessResponse('Servers', 'pull', $id, $this->response->type(), $success);
            }
        } else {
            if (!empty($error)) {
                $this->Flash->error($error);
                $this->redirect(array('action' => 'index'));
            } else {
                $this->Flash->success($success);
                $this->redirect($this->referer());
            }
        }
    }

    public function push($id = null, $technique=false)
    {
        $this->request->allowMethod(['post']);
        if (!empty($id)) {
            $this->Server->id = $id;
        } else if (!empty($this->request->data['id'])) {
            $this->Server->id = $this->request->data['id'];
        } else {
            throw new NotFoundException(__('Invalid server'));
        }
        if (!empty($this->request->data['technique'])) {
            $technique = $this->request->data['technique'];
        }
        if (!$this->Server->exists()) {
            throw new NotFoundException(__('Invalid server'));
        }
        $s = $this->Server->read(null, $id);

        if (!Configure::read('MISP.background_jobs')) {
            App::uses('SyncTool', 'Tools');
            $syncTool = new SyncTool();
            $HttpSocket = $syncTool->setupHttpSocket($s);
            $result = $this->Server->push($id, $technique, false, $HttpSocket, $this->Auth->user());
            if ($result === false) {
                $error = __('The remote server is too outdated to initiate a push towards it. Please notify the hosting organisation of the remote instance.');
            } elseif (!is_array($result)) {
                $error = $result;
            }
            if (!empty($error)) {
                if ($this->_isRest()) {
                    return $this->RestResponse->saveFailResponse('Servers', 'push', false, $error, $this->response->type());
                } else {
                    $this->Flash->info($error);
                    $this->redirect(array('action' => 'index'));
                }
            }
            if ($this->_isRest()) {
                return $this->RestResponse->saveSuccessResponse('Servers', 'push', $id, $this->response->type(), __('Push complete. %s events pushed, %s events could not be pushed.', count($result[0]), count($result[1])));
            } else {
                $this->set('successes', $result[0]);
                $this->set('fails', $result[1]);
            }
        } else {
            $this->loadModel('Job');
            $jobId = $this->Job->createJob(
                $this->Auth->user(),
                Job::WORKER_DEFAULT,
                'push',
                'Server: ' . $id,
                __('Pushing.')
            );

            $this->Server->getBackgroundJobsTool()->enqueue(
                BackgroundJobsTool::DEFAULT_QUEUE,
                BackgroundJobsTool::CMD_SERVER,
                [
                    'push',
                    $this->Auth->user('id'),
                    $id,
                    $technique,
                    $jobId
                ],
                false,
                $jobId
            );

            $message = sprintf(__('Push queued for background execution. Job ID: %s'), $jobId);

            if ($this->_isRest()) {
                return $this->RestResponse->saveSuccessResponse('Servers', 'push', $id, $this->response->type(), $message);
            }
            $this->Flash->success($message);
            $this->redirect(array('action' => 'index'));
        }
    }

    /**
     * @param int|string $idOrUuid
     * @return int|false
     */
    private function __findOrgId($idOrUuid)
    {
        $org = $this->Server->Organisation->find('first', [
            'conditions' => [Validation::uuid($idOrUuid) ? 'uuid' : 'id' => $idOrUuid],
            'recursive' => -1,
            'fields' => ['id'],
        ]);
        return empty($org) ? false : (int)$org['Organisation']['id'];
    }

    private function __saveCert($server, $id, $client = false, $delete = false)
    {
        if ($client) {
            $subm = 'submitted_client_cert';
            $attr = 'client_cert_file';
            $ins  = '_client';
        } else {
            $subm = 'submitted_cert';
            $attr = 'cert_file';
            $ins  = '';
        }
        if (!$delete) {
            $ext = '';
            App::uses('File', 'Utility');
            App::uses('Folder', 'Utility');
            App::uses('FileAccessTool', 'Tools');
            App::uses('SyncTool', 'Tools');
            if (isset($server['Server'][$subm]['name'])) {
                if ($this->request->data['Server'][$subm]['size'] != 0) {
                    if (!$this->Server->checkFilename($server['Server'][$subm]['name'])) {
                        throw new Exception(__('Filename not allowed'));
                    }

                    if (!is_uploaded_file($server['Server'][$subm]['tmp_name'])) {
                        throw new Exception(__('File not uploaded correctly'));
                    }

                    $ext = pathinfo($server['Server'][$subm]['name'], PATHINFO_EXTENSION);
                    if (!in_array($ext, SyncTool::ALLOWED_CERT_FILE_EXTENSIONS)) {
                        $this->Flash->error(__('Invalid extension.'));
                        $this->redirect(array('action' => 'index'));
                    }

                    if (!($server['Server'][$subm]['size'] > 0)) {
                        $this->Flash->error(__('Incorrect extension or empty file.'));
                        $this->redirect(array('action' => 'index'));
                    }

                    // read certificate file data
                    $certData = FileAccessTool::readFromFile($server['Server'][$subm]['tmp_name'], $server['Server'][$subm]['size']);
                } else {
                    return true;
                }
            } else {
                $ext = 'pem';
                $certData = base64_decode($server['Server'][$subm]);
            }

            // check if the file is a valid x509 certificate
            try {
                $cert = openssl_x509_parse($certData);
                if (!$cert) {
                    throw new Exception(__('Invalid certificate.'));
                }
            } catch (Exception $e) {
                $this->Flash->error(__('Invalid certificate.'));
                $this->redirect(array('action' => 'index'));
            }

            $destpath = APP . "files" . DS . "certs" . DS;
            $pemfile = new File($destpath . $id . $ins . '.' . $ext);
            $result = $pemfile->write($certData);
            $s = $this->Server->read(null, $id);
            $s['Server'][$attr] = $s['Server']['id'] . $ins . '.' . $ext;
            if ($result) {
                $this->Server->save($s);
            }
        } else {
            $s = $this->Server->read(null, $id);
            $s['Server'][$attr] = '';
            $this->Server->save($s);
        }
        return true;
    }

    public function serverSettingsReloadSetting($setting, $id)
    {
        $pathToSetting = explode('.', $setting);
        if ($this->Server->isDynamicSetting($setting)) {
            $settingObject = $this->Server->getCurrentServerSettings();
        } else {
            $settingObject = $this->Server->serverSettings;
        }
        foreach ($pathToSetting as $key) {
            if (!isset($settingObject[$key])) {
                throw new MethodNotAllowedException();
            }
            $settingObject = $settingObject[$key];
        }
        $result = $this->Server->serverSettingReadSingle($settingObject, $setting, $key);
        if (isset($result['optionsSource']) && is_callable($result['optionsSource'])) {
            $result['options'] = $result['optionsSource']();
        }
        $this->set('setting', $result);
        $priorityErrorColours = array(0 => 'red', 1 => 'yellow', 2 => 'green');
        $this->set('priorityErrorColours', $priorityErrorColours);
        $priorities = array(0 => 'Critical', 1 => 'Recommended', 2 => 'Optional', 3 => 'Deprecated');
        $this->set('priorities', $priorities);
        $this->set('k', $id);
        $this->layout = false;

        $subGroup = 'general';
        if ($pathToSetting[0] === 'Plugin') {
            $subGroup = explode('_', $pathToSetting[1])[0];
        }
        $this->set('subGroup', $subGroup);

        if (!$this->_isRest()) {
            $this->set('variant', $this->request->query('variant') === 'essential' ? 'essential' : 'standard');
            $this->set('rowDestination', (string)$this->request->query('dest'));
            $this->set('rowDestinationTitle', (string)$this->request->query('destTitle'));
            $this->set('label', (string)$this->request->query('label'));
            App::uses('ServerSettingGroups', 'Tools');
            $this->set('setting', ServerSettingGroups::markModule($result, (string)$this->request->query('module')));
            return $this->render('/Elements/healthElementsBS5/setting_row');
        }

        return $this->render('/Elements/healthElements/settings_row');
    }

    public function serverSettings($tab=false)
    {
        if (!$this->request->is('get')) {
            throw new MethodNotAllowedException('Just GET method is allowed.');
        }

        if ($tab !== 'download' && !$this->_isRest()) {
            return $this->__overmindServerSettings($tab);
        }

        $tabs = array(
            'MISP' => array('count' => 0, 'errors' => 0, 'severity' => 5),
            'Encryption' => array('count' => 0, 'errors' => 0, 'severity' => 5),
            'Proxy' => array('count' => 0, 'errors' => 0, 'severity' => 5),
            'Security' => array('count' => 0, 'errors' => 0, 'severity' => 5),
            'Plugin' => array('count' => 0, 'errors' => 0, 'severity' => 5),
            'AI' => array('count' => 0, 'errors' => 0, 'severity' => 5),
            'SimpleBackgroundJobs' => array('count' => 0, 'errors' => 0, 'severity' => 5)
        );

        extract($this->__diagnosticLabels());
        $backgroundJobsErrors = array(
            0 => __('OK'),
            1 => __('Not configured (so not tested)'),
            2 => __('Error connecting to Redis.'),
            3 => __('Error connecting to Supervisor.'),
            4 => __('Error connecting to Redis and Supervisor.')
        );

        $finalSettings = $this->Server->serverSettingsRead();
        $issues = array(
            'errors' => array(
                0 => array(
                    'value' => 0,
                    'description' => __('MISP will not operate correctly or will be unsecure until these issues are resolved.')
                ),
                1 => array(
                    'value' => 0,
                    'description' => __('Some of the features of MISP cannot be utilised until these issues are resolved.')
                ),
                2 => array(
                    'value' => 0,
                    'description' => __('There are some optional tweaks that could be done to improve the looks of your MISP instance.')
                ),
            ),
            'deprecated' => 0,
            'overallHealth' => 3,
        );
        $dumpResults = array();
        $tempArray = array();
        foreach ($finalSettings as $result) {
            if ($result['level'] == 3) {
                $issues['deprecated']++;
            }
            $tabs[$result['tab']]['count']++;
            if (isset($result['error']) && $result['level'] < 3) {
                $issues['errors'][$result['level']]['value']++;
                if ($result['level'] < $issues['overallHealth']) {
                    $issues['overallHealth'] = $result['level'];
                }
                $tabs[$result['tab']]['errors']++;
                if ($result['level'] < $tabs[$result['tab']]['severity']) {
                    $tabs[$result['tab']]['severity'] = $result['level'];
                }
            }
            if (isset($result['optionsSource']) && is_callable($result['optionsSource'])) {
                $result['options'] = $result['optionsSource']();
            }
            $dumpResults[] = $result;
            if ($result['tab'] == $tab) {
                if (isset($result['subGroup'])) {
                    $tempArray[$result['subGroup']][] = $result;
                } else {
                    $tempArray['general'][] = $result;
                }
            }
        }
        $finalSettings = $tempArray;
        // Diagnostics portion
        $diagnostic_errors = 0;
        App::uses('File', 'Utility');
        App::uses('Folder', 'Utility');

        if ($tab === 'correlations') {
            $this->loadModel('Correlation');
            $correlation_metrics = $this->Correlation->collectMetrics();
            $this->set('correlation_metrics', $correlation_metrics);
        } else if ($tab === 'files') {
            if (!empty(Configure::read('Security.disable_instance_file_uploads'))) {
                throw new MethodNotAllowedException(__('This functionality is disabled.'));
            }
            $files = $this->Server->grabFiles();
            $this->set('files', $files);
        } else if ($tab === 'AI') {
            $this->loadModel('Module');
            $this->set('aiModuleStatus', $this->Module->aiStatus());
        }

        // Only run this check on the diagnostics tab
        if ($tab === 'diagnostics' || $tab === 'download' || $this->_isRest()) {
            $php_ini = php_ini_loaded_file();
            $this->set('php_ini', $php_ini);

            $attachmentTool = new AttachmentTool();
            try {
                $advanced_attachments = $attachmentTool->checkAdvancedExtractionStatus();
            } catch (Exception $e) {
                $this->log($e->getMessage(), LOG_NOTICE);
                $advanced_attachments = false;
            }

            $this->set('advanced_attachments', $advanced_attachments);

            $gitStatus = $this->Server->getCurrentGitStatus(true);
            $this->set('branch', $gitStatus['branch']);
            $this->set('commit', $gitStatus['commit']);
            $this->set('latestCommit', $gitStatus['latestCommit']);
            $this->set('version', $gitStatus['version']);

            $phpSettings = $this->__phpSettings();
            $this->set('phpSettings', $phpSettings);

            if ($gitStatus['version'] && $gitStatus['version']['upToDate'] === 'older') {
                $diagnostic_errors++;
            }

            // check if the STIX and Cybox libraries are working and the correct version using the test script stixtest.py
            $stix = $this->Server->stixDiagnostics($diagnostic_errors);

            $yaraStatus = $this->Server->yaraDiagnostics($diagnostic_errors);

            // if GnuPG is set up in the settings, try to encrypt a test message
            $gpgStatus = $this->Server->gpgDiagnostics($diagnostic_errors);

            // if the message queue pub/sub is enabled, check whether the extension works
            $zmqStatus = $this->Server->zmqDiagnostics($diagnostic_errors);

            // if Proxy is set up in the settings, try to connect to a test URL
            $proxyStatus = $this->Server->proxyDiagnostics($diagnostic_errors);

            // if SimpleBackgroundJobs is set up in the settings, try to connect to Redis
            $backgroundJobsStatus = $this->Server->backgroundJobsDiagnostics($diagnostic_errors);

            // get the DB diagnostics
            $dbDiagnostics = $this->Server->dbSpaceUsage();
            $dbSchemaDiagnostics = $this->Server->dbSchemaDiagnostic();
            $dbConfiguration = $this->Server->dbConfiguration();

            $redisInfo = $this->Server->redisInfo();

            $moduleTypes = array('Enrichment', 'Import', 'Export', 'Gathering', 'Cortex', 'AI');
            foreach ($moduleTypes as $type) {
                $moduleStatus[$type] = $this->Server->moduleDiagnostics($diagnostic_errors, $type);
            }

            // get php session diagnostics
            $sessionStatus = $this->Server->sessionDiagnostics($diagnostic_errors);

            $this->loadModel('AttachmentScan');
            try {
                $attachmentScan = ['status' => true, 'software' => $this->AttachmentScan->diagnostic()];
            } catch (Exception $e) {
                $attachmentScan = ['status' => false, 'error' => $e->getMessage()];
            }

            $securityAudit = (new SecurityAudit())->run($this->Server);

            $view = compact('gpgStatus', 'sessionErrors', 'proxyStatus', 'sessionStatus', 'zmqStatus', 'moduleStatus', 'yaraStatus', 'gpgErrors', 'proxyErrors', 'zmqErrors', 'stix', 'moduleErrors', 'moduleTypes', 'dbDiagnostics', 'dbSchemaDiagnostics', 'dbConfiguration', 'redisInfo', 'attachmentScan', 'securityAudit');
        } else {
            $view = [];
        }

        // check whether the files are writeable
        $writeableDirs = $this->Server->writeableDirsDiagnostics($diagnostic_errors);
        $writeableFiles = $this->Server->writeableFilesDiagnostics($diagnostic_errors);
        $readableFiles = $this->Server->readableFilesDiagnostics($diagnostic_errors);
        $extensions = $this->Server->extensionDiagnostics();

        // check if the encoding is not set to utf8
        $dbEncodingStatus = $this->Server->databaseEncodingDiagnostics($diagnostic_errors);

        $view = array_merge($view, compact('diagnostic_errors', 'tabs', 'tab', 'issues', 'finalSettings', 'writeableErrors', 'readableErrors', 'writeableDirs', 'writeableFiles', 'readableFiles', 'extensions', 'dbEncodingStatus'));
        $this->set($view);

        $workerIssueCount = 4;
        $worker_array = array();
        if (Configure::read('MISP.background_jobs')) {
            $workerIssueCount = 0;
            $worker_array = $this->Server->workerDiagnostics($workerIssueCount);
        }
        $this->set('worker_array', $worker_array);
        if ($tab === 'download' || $this->_isRest()) {
            foreach ($dumpResults as $key => $dr) {
                unset($dumpResults[$key]['description'], $dumpResults[$key]['modified']);
            }
            $dump = array(
                'version' => $gitStatus['version'],
                'phpSettings' => $phpSettings,
                'gpgStatus' => $gpgErrors[$gpgStatus['status']],
                'proxyStatus' => $proxyErrors[$proxyStatus],
                'zmqStatus' => $zmqStatus,
                'stix' => $stix,
                'moduleStatus' => $moduleStatus,
                'writeableDirs' => $writeableDirs,
                'writeableFiles' => $writeableFiles,
                'readableFiles' => $readableFiles,
                'dbDiagnostics' => $dbDiagnostics,
                'dbSchemaDiagnostics' => $dbSchemaDiagnostics,
                'dbConfiguration' => $dbConfiguration,
                'redisInfo' => $redisInfo,
                'finalSettings' => $dumpResults,
                'extensions' => $extensions,
                'workers' => $worker_array,
                'backgroundJobsStatus' => $backgroundJobsErrors[$backgroundJobsStatus]
            );
            foreach ($dump['finalSettings'] as $k => $v) {
                if (!empty($v['redacted'])) {
                    $dump['finalSettings'][$k]['value'] = '*****';
                }
            }
            $this->response->body(json_encode($dump, JSON_PRETTY_PRINT));
            $this->response->type('json');
            $this->response->download('MISP.report.json');
            return $this->response;
        }

        $priorities = array(0 => 'Critical', 1 => 'Recommended', 2 => 'Optional', 3 => 'Deprecated');
        $this->set('priorities', $priorities);
        $this->set('workerIssueCount', $workerIssueCount);
        $priorityErrorColours = array(0 => 'red', 1 => 'yellow', 2 => 'green');
        $this->set('priorityErrorColours', $priorityErrorColours);
        $this->set('phpversion', PHP_VERSION);
        $this->set('phpmin', $this->phpmin);
        $this->set('phprec', $this->phprec);
        $this->set('phptoonew', $this->phptoonew);
        $this->set('title_for_layout', __('Diagnostics'));
    }

    /**
     * Overmind's server settings: a navigation of destinations (see
     * ServerSettingGroups::destinations()), each answering both as a full
     * page and, for an XHR, as the bare fragment the navigation swaps in.
     * Nothing slow runs here: the health checks are fetched one by one from
     * serverDiagnostic().
     *
     * @param string|false $tab A destination id, or one of the former tab names
     */
    private function __overmindServerSettings($tab)
    {
        App::uses('ServerSettingGroups', 'Tools');
        App::uses('ServerHealthProbes', 'Tools');
        $isAjax = $this->request->is('ajax');

        $settings = $this->Server->serverSettingsRead();
        foreach ($settings as $key => $setting) {
            if (isset($setting['optionsSource']) && is_callable($setting['optionsSource'])) {
                $settings[$key]['options'] = $setting['optionsSource']();
            }
        }
        $routed = ServerSettingGroups::byDestination($settings);
        $destinations = ServerSettingGroups::destinations($routed['subGroups']);

        if ($tab === 'searchIndex' && $isAjax) {
            return $this->RestResponse->viewData($this->__settingsSearchIndex($routed['sections'], $destinations), 'json');
        }

        $destination = ServerSettingGroups::resolve($tab, $routed['subGroups']);
        if ($destination === false) {
            throw new NotFoundException(__('Unknown server settings section.'));
        }
        if ($tab !== false && $tab !== $destination && !$isAjax) {
            return $this->redirect('/servers/serverSettings/' . $destination);
        }
        $definition = $destinations[$destination];
        if ($definition['kind'] === 'files' && !empty(Configure::read('Security.disable_instance_file_uploads'))) {
            throw new MethodNotAllowedException(__('This functionality is disabled.'));
        }

        $counters = array();
        foreach ($routed['sections'] as $id => $sections) {
            $counters[$id] = ServerSettingGroups::counters($sections);
        }
        $counters['integrations'] = array(0 => 0, 1 => 0, 2 => 0);
        foreach ($destinations as $id => $entry) {
            if (isset($entry['parent'], $counters[$id])) {
                foreach ($counters[$id] as $level => $count) {
                    $counters['integrations'][$level] += $count;
                }
            }
        }

        if ($definition['kind'] === 'overview') {
            $this->set($this->__settingsOverview($routed['sections'], $destinations));
        } elseif ($definition['kind'] === 'correlations') {
            $this->loadModel('Correlation');
            $this->set('correlation_metrics', $this->Correlation->collectMetrics());
        } elseif ($definition['kind'] === 'files') {
            $this->set('files', $this->Server->grabFiles());
        } elseif ($destination === 'ai') {
            $this->loadModel('Module');
            $this->set('aiModuleStatus', $this->Module->aiStatus());
        }

        $this->set('destination', $destination);
        $this->set('definition', $definition);
        $this->set('destinations', $destinations);
        $this->set('sectionsByDestination', $routed['sections']);
        $this->set('counters', $counters);
        $this->set('healthVerdicts', ServerHealthProbes::cached(array_keys(ServerHealthProbes::probes())));
        $this->set('configWriteable', Configure::read('MISP.system_setting_db') || is_writable(APP . 'Config/config.php'));
        $this->set('title_for_layout', __('Server Settings'));

        if ($isAjax) {
            $this->layout = false;
            return $this->render('/Servers/ajax/server_settings_tab');
        }
    }

    /**
     * @param array $sectionsByDestination
     * @param array $destinations
     * @return array View variables of the Overview: problems, essentials, counts
     */
    private function __settingsOverview(array $sectionsByDestination, array $destinations)
    {
        $essentialNames = ServerSettingGroups::essentials();
        $problems = array();
        $essentials = array();
        $issueCounts = array(0 => 0, 1 => 0, 2 => 0);
        foreach ($sectionsByDestination as $destination => $sections) {
            foreach ($sections as $section) {
                foreach ($section['settings'] as $setting) {
                    if (isset($essentialNames[$setting['setting']])) {
                        $essentials[$setting['setting']] = $setting;
                    }
                    if (!ServerSettingGroups::inError($setting)) {
                        continue;
                    }
                    $issueCounts[$setting['level']]++;
                    if ($setting['level'] < 2) {
                        $problems[] = array('setting' => $setting, 'destination' => $destination);
                    }
                }
            }
        }
        usort($problems, function ($a, $b) {
            return $a['setting']['level'] <=> $b['setting']['level'];
        });
        $ordered = array();
        foreach ($essentialNames as $name => $label) {
            if (isset($essentials[$name])) {
                $ordered[] = $essentials[$name];
            }
        }
        return array('problems' => $problems, 'essentials' => $ordered, 'issueCounts' => $issueCounts);
    }

    /**
     * What the global settings search looks through: every listed setting with
     * the page it lives on.
     *
     * @param array $sectionsByDestination
     * @param array $destinations
     * @return array
     */
    private function __settingsSearchIndex(array $sectionsByDestination, array $destinations)
    {
        $index = array();
        foreach ($sectionsByDestination as $destination => $sections) {
            foreach ($sections as $section) {
                foreach ($section['settings'] as $setting) {
                    $description = trim(preg_replace('/\s+/', ' ', html_entity_decode(strip_tags((string)$setting['description']), ENT_QUOTES)));
                    $index[] = array(
                        'name' => $setting['setting'],
                        'description' => mb_substr($description, 0, 200),
                        'destination' => $destination,
                        'destinationTitle' => $destinations[$destination]['title'],
                        'tier' => ServerSettingGroups::tier($setting),
                        'level' => (int)$setting['level'],
                        'error' => ServerSettingGroups::inError($setting),
                        'module' => isset($setting['module']) ? $setting['module'] : null,
                    );
                }
            }
        }
        return $index;
    }

    /**
     * One health check of the server settings page, run on its own so a slow
     * probe never holds the others back. Answers the probe's card, or with
     * `?summary=1` only its verdict (Overview tiles, navigation dots).
     *
     * @param string|null $probe See ServerHealthProbes::probes()
     */
    public function serverDiagnostic($probe = null)
    {
        if (!$this->request->is('get')) {
            throw new MethodNotAllowedException(__('Just GET method is allowed.'));
        }
        App::uses('ServerHealthProbes', 'Tools');
        if ($this->_isRest() || !ServerHealthProbes::isKnown($probe)) {
            throw new NotFoundException(__('Unknown diagnostic.'));
        }
        // The probes of a page run in parallel; a locked session would queue them.
        session_write_close();

        $data = $this->__diagnosticData($probe);
        $verdict = ServerHealthProbes::store($probe, ServerHealthProbes::verdict($probe, $data));
        if ($this->request->query('summary')) {
            return $this->RestResponse->viewData($verdict, 'json');
        }
        $this->set($data);
        $this->set('probe', $probe);
        $this->set('verdict', $verdict);
        $this->layout = false;
        return $this->render('/Servers/ajax/server_diagnostic');
    }

    /**
     * @param string $probe
     * @return array The data the probe's verdict and card are built from
     */
    private function __diagnosticData($probe)
    {
        App::uses('File', 'Utility');
        App::uses('Folder', 'Utility');
        $errors = 0;
        $labels = $this->__diagnosticLabels();
        switch ($probe) {
            case 'version':
                $gitStatus = $this->Server->getCurrentGitStatus(true);
                return array(
                    'branch' => $gitStatus['branch'],
                    'commit' => $gitStatus['commit'],
                    'latestCommit' => $gitStatus['latestCommit'],
                    'version' => $gitStatus['version'],
                );
            case 'php':
                return array(
                    'phpSettings' => $this->__phpSettings(),
                    'extensions' => $this->Server->extensionDiagnostics(),
                    'phpversion' => PHP_VERSION,
                    'phpmin' => $this->phpmin,
                    'phprec' => $this->phprec,
                    'phptoonew' => $this->phptoonew,
                    'php_ini' => php_ini_loaded_file(),
                );
            case 'filesystem':
                return array(
                    'writeableDirs' => $this->Server->writeableDirsDiagnostics($errors),
                    'writeableFiles' => $this->Server->writeableFilesDiagnostics($errors),
                    'readableFiles' => $this->Server->readableFilesDiagnostics($errors),
                    'writeableErrors' => $labels['writeableErrors'],
                    'readableErrors' => $labels['readableErrors'],
                );
            case 'dbSchema':
                return array(
                    'dbSchemaDiagnostics' => $this->Server->dbSchemaDiagnostic(),
                    'dbEncodingStatus' => $this->Server->databaseEncodingDiagnostics($errors),
                );
            case 'dbSpace':
                return array('dbDiagnostics' => $this->Server->dbSpaceUsage());
            case 'dbConfig':
                return array('dbConfiguration' => $this->Server->dbConfiguration());
            case 'redis':
                return array('redisInfo' => $this->Server->redisInfo());
            case 'workers':
                $issues = 0;
                return array('worker_array' => Configure::read('MISP.background_jobs')
                    ? $this->Server->workerDiagnostics($issues)
                    : array());
            case 'services':
                $attachmentTool = new AttachmentTool();
                try {
                    $advancedAttachments = $attachmentTool->checkAdvancedExtractionStatus();
                } catch (Exception $e) {
                    $this->log($e->getMessage(), LOG_NOTICE);
                    $advancedAttachments = false;
                }
                $this->loadModel('AttachmentScan');
                try {
                    $attachmentScan = array('status' => true, 'software' => $this->AttachmentScan->diagnostic());
                } catch (Exception $e) {
                    $attachmentScan = array('status' => false, 'error' => $e->getMessage());
                }
                return array_merge($labels, array(
                    'gpgStatus' => $this->Server->gpgDiagnostics($errors),
                    'proxyStatus' => $this->Server->proxyDiagnostics($errors),
                    'zmqStatus' => $this->Server->zmqDiagnostics($errors),
                    'sessionStatus' => $this->Server->sessionDiagnostics($errors),
                    'yaraStatus' => $this->Server->yaraDiagnostics($errors),
                    'attachmentScan' => $attachmentScan,
                    'advanced_attachments' => $advancedAttachments,
                ));
            case 'modules':
                $moduleTypes = array('Enrichment', 'Import', 'Export', 'Gathering', 'Cortex', 'AI');
                $moduleStatus = array();
                foreach ($moduleTypes as $type) {
                    $moduleStatus[$type] = $this->Server->moduleDiagnostics($errors, $type);
                }
                return array(
                    'moduleTypes' => $moduleTypes,
                    'moduleStatus' => $moduleStatus,
                    'moduleErrors' => $labels['moduleErrors'],
                );
            case 'stix':
                return array('stix' => $this->Server->stixDiagnostics($errors));
            case 'audit':
                return array('securityAudit' => (new SecurityAudit())->run($this->Server));
        }
        throw new NotFoundException(__('Unknown diagnostic.'));
    }

    /**
     * @return array Messages for the status codes the Server diagnostics return
     */
    private function __diagnosticLabels()
    {
        return array(
            'writeableErrors' => array(0 => __('OK'), 1 => __('not found'), 2 => __('is not writeable')),
            'readableErrors' => array(0 => __('OK'), 1 => __('not readable')),
            'gpgErrors' => array(0 => __('OK'), 1 => __('FAIL: settings not set'), 2 => __('FAIL: Failed to load GnuPG'), 3 => __('FAIL: Issues with the key/passphrase'), 4 => __('FAIL: sign failed')),
            'proxyErrors' => array(0 => __('OK'), 1 => __('not configured (so not tested)'), 2 => __('Getting URL via proxy failed')),
            'zmqErrors' => array(0 => __('OK'), 1 => __('not enabled (so not tested)'), 2 => __('Python ZeroMQ library not installed correctly.'), 3 => __('ZeroMQ script not running.')),
            'sessionErrors' => array(
                0 => __('OK'),
                1 => __('Too many expired sessions in the database, please clear the expired sessions'),
                2 => __('PHP session handler is using the default file storage. This is not recommended, please use the redis or database storage'),
                8 => __('Alternative setting used'),
                9 => __('Test failed')
            ),
            'moduleErrors' => array(0 => __('OK'), 1 => __('System not enabled'), 2 => __('No modules found')),
        );
    }

    /**
     * @return array PHP limits with their current value and the recommended one
     */
    private function __phpSettings()
    {
        $phpSettings = array(
            'max_execution_time' => array(
                'explanation' => 'The maximum duration that a script can run (does not affect the background workers). A too low number will break long running scripts like comprehensive API exports',
                'recommended' => 300,
                'unit' => 'seconds',
            ),
            'memory_limit' => array(
                'explanation' => 'The maximum memory that PHP can consume. It is recommended to raise this number since certain exports can generate a fair bit of memory usage',
                'recommended' => 2048,
                'unit' => 'MB'
            ),
            'upload_max_filesize' => array(
                'explanation' => 'The maximum size that an uploaded file can be. It is recommended to raise this number to allow for the upload of larger samples',
                'recommended' => 50,
                'unit' => 'MB'
            ),
            'post_max_size' => array(
                'explanation' => 'The maximum size of a POSTed message, this has to be at least the same size as the upload_max_filesize setting',
                'recommended' => 50,
                'unit' => 'MB'
            )
        );
        foreach ($phpSettings as $setting => $settingArray) {
            $phpSettings[$setting]['value'] = $this->Server->getIniSetting($setting);
            if ($phpSettings[$setting]['value'] && $settingArray['unit'] && $settingArray['unit'] === 'MB') {
                // convert basic unit to M
                $phpSettings[$setting]['value'] = (int) floor($phpSettings[$setting]['value'] / 1024 / 1024);
            }
        }
        return $phpSettings;
    }

    /**
     * Dry run of the AI module from the AI settings tab: run a use-case and
     * hand the module's answer back. An event is only read, never modified.
     *
     * POST {"event_id": <id>, "use_case": "summarization_on_event" | "tag_suggest"}
     * Answer: {"success": true, "event_id", "event_info", "use_case",
     *          "result": {"EventReport": {name, content}} | {"Tag": [{name, exists, colour, provenance}]}}
     *
     * POST {"use_case": "ping"} — no event: the module checks that the LLM
     * endpoint is reachable and serves the configured model (the Test LLM
     * button of the status card). A dead endpoint fails only after the
     * module's own request timeout.
     * Answer: {"success": true, "use_case": "ping",
     *          "result": {ok, endpoint, model: {name, server, digest, quantization}, latency_ms, models_listed, tag_suggest: {url, reachable}}}
     */
    public function aiDryRun()
    {
        if (!$this->request->is('post')) {
            throw new MethodNotAllowedException(__('This endpoint only accepts POST requests.'));
        }
        $data = isset($this->request->data['Server']) ? $this->request->data['Server'] : $this->request->data;
        $eventId = isset($data['event_id']) ? (int)$data['event_id'] : 0;
        $useCase = isset($data['use_case']) ? (string)$data['use_case'] : '';
        $useCases = ['summarization_on_event', 'tag_suggest', 'ping'];
        if (!in_array($useCase, $useCases, true) || ($useCase !== 'ping' && $eventId < 1)) {
            return $this->RestResponse->saveFailResponse(
                'Servers',
                'aiDryRun',
                false,
                __('Expected {"event_id": <id>, "use_case": "summarization_on_event" | "tag_suggest"} or {"use_case": "ping"}.'),
                $this->response->type()
            );
        }
        $this->loadModel('Module');
        $timeout = (int)$this->Module->aiSetting('timeout') ?: 300;
        @set_time_limit($timeout + 30);
        if ($useCase === 'ping') {
            try {
                $results = $this->Module->queryAI('ping', [], $timeout);
            } catch (Exception $e) {
                return $this->RestResponse->saveFailResponse('Servers', 'aiDryRun', false, $e->getMessage(), $this->response->type());
            }
            return $this->RestResponse->viewData([
                'success' => true,
                'use_case' => 'ping',
                'result' => $results,
            ], $this->response->type());
        }
        $this->loadModel('Event');
        $event = $this->Event->fetchEventForAi($this->Auth->user(), $eventId);
        if (empty($event)) {
            throw new NotFoundException(__('Invalid event.'));
        }
        try {
            $results = $this->Module->queryAI($useCase, $event, $timeout);
        } catch (Exception $e) {
            return $this->RestResponse->saveFailResponse('Servers', 'aiDryRun', false, $e->getMessage(), $this->response->type());
        }
        $answer = [];
        if ($useCase === 'tag_suggest') {
            $names = [];
            foreach ($results['Tag'] ?? [] as $tag) {
                if (!empty($tag['name']) && is_string($tag['name'])) {
                    $names[] = $tag['name'];
                }
            }
            $existing = empty($names) ? [] : $this->Event->EventTag->Tag->find('list', [
                'conditions' => ['Tag.name' => $names],
                'fields' => ['Tag.name', 'Tag.colour'],
            ]);
            $provenance = array_map('mb_strtolower', Event::splitAiTagNames($names)['provenance']);
            $answer['Tag'] = [];
            foreach ($names as $name) {
                $answer['Tag'][] = [
                    'name' => $name,
                    'exists' => isset($existing[$name]),
                    'colour' => $existing[$name] ?? null,
                    // the ai-computer-assisted names are provenance, not a suggestion
                    'provenance' => in_array(mb_strtolower($name), $provenance, true),
                ];
            }
        } else {
            $report = $results['EventReport'] ?? [];
            $answer['EventReport'] = [
                'name' => (string)($report['name'] ?? ''),
                'content' => (string)($report['content'] ?? ''),
            ];
        }
        return $this->RestResponse->viewData([
            'success' => true,
            'event_id' => $eventId,
            'event_info' => (string)($event['Event']['info'] ?? ''),
            'use_case' => $useCase,
            'result' => $answer,
        ], $this->response->type());
    }

    /**
     * The AI module's installation guide, as a modal. It is docs/INSTALL.md
     * of the module's repository, downloaded by Module::aiGuide().
     *
     * @param string|null $tab section to open on, e.g. 'troubleshooting'
     */
    public function aiConnectorGuide($tab = null)
    {
        $this->loadModel('Module');
        try {
            $this->set(Module::splitAiGuide($this->Module->aiGuide()));
        } catch (Exception $e) {
            $this->set('error', $e->getMessage());
        }
        $this->set('guidePage', Module::AI_GUIDE_PAGE);
        $this->set('openTab', $tab);
        $this->render('ajax/ai_connector_guide');
    }

    public function startWorker($type)
    {
        if (!$this->request->is('post')) {
            throw new MethodNotAllowedException();
        }

        $message = __('Worker start signal sent');
        $this->Server->getBackgroundJobsTool()->startWorkerByQueue($type);

        if ($this->_isRest()) {
            return $this->RestResponse->saveSuccessResponse('Servers', 'startWorker', $type, $this->response->type(), $message);
        } else {
            $this->Flash->info($message);
            $this->redirect('/servers/serverSettings/workers');
        }
    }

    public function stopWorker($pid)
    {
        if (!$this->request->is('post')) {
            throw new MethodNotAllowedException();
        }

        $message = __('Worker stop signal sent');
        $this->Server->getBackgroundJobsTool()->stopWorker($pid);

        if ($this->_isRest()) {
            return $this->RestResponse->saveSuccessResponse('Servers', 'stopWorker', $pid, $this->response->type(), $message);
        } else {
            $this->Flash->info($message);
            $this->redirect('/servers/serverSettings/workers');
        }
    }

    public function getWorkers()
    {
        if (Configure::read('MISP.background_jobs')) {
            $workerIssueCount = 0;
            $worker_array = $this->Server->workerDiagnostics($workerIssueCount);
        } else {
            $worker_array = [__('Background jobs not enabled')];
        }
        return $this->RestResponse->viewData($worker_array);
    }

    public function idTranslator($localId = null)
    {
        // We retrieve the list of remote servers that we can query
        $servers = $this->Server->find('all', [
            'conditions' => ['OR' => ['pull' => true, 'push' => true]],
            'recursive' => -1,
            'order' => ['Server.priority ASC'],
        ]);

        // We generate the list of servers for the dropdown
        $displayServers = array();
        foreach ($servers as $s) {
            $displayServers[] = [
                'name' => $s['Server']['name'],
                'value' => $s['Server']['id'],
            ];
        }
        $this->set('servers', $displayServers);

        if ($localId || $this->request->is('post')) {
            if ($localId && $this->request->is('get')) {
                $this->request->data['Event']['local'] = 'local';
                $this->request->data['Event']['uuid'] = $localId;
            }
            $remote_events = array();
            if (!empty($this->request->data['Event']['uuid']) && $this->request->data['Event']['local'] === "local") {
                $local_event = $this->Event->fetchSimpleEvent($this->Auth->user(), $this->request->data['Event']['uuid']);
            } else if (!empty($this->request->data['Event']['uuid']) && $this->request->data['Event']['local'] === "remote" && !empty($this->request->data['Server']['id'])) {
                //We check on the remote server for any event with this id and try to find a match locally
                $conditions = array('AND' => array('Server.id' => $this->request->data['Server']['id'], 'Server.pull' => true));
                $remote_server = $this->Server->find('first', array('conditions' => $conditions));
                if (!empty($remote_server)) {
                    try {
                        $remote_event = $this->Event->downloadEventMetadataFromServer($this->request->data['Event']['uuid'], $remote_server);
                    } catch (Exception $e) {
                        $this->Flash->error(__("Issue while contacting the remote server to retrieve event information"));
                        return;
                    }

                    if (empty($remote_event)) {
                        $this->Flash->error(__("This event could not be found or you don't have permissions to see it."));
                        return;
                    }

                    $local_event = $this->Event->fetchSimpleEvent($this->Auth->user(), $remote_event['uuid']);
                    // we record it to avoid re-querying the same server in the 2nd phase
                    if (!empty($local_event)) {
                        $remote_events[] = array(
                            "server_id" => $remote_server['Server']['id'],
                            "server_name" => $remote_server['Server']['name'],
                            "url" => $remote_server['Server']['url']."/events/view/".(int)$remote_event['id'],
                            "remote_id" => (int)$remote_event['id'],
                            "exception" => null,
                        );
                    }
                }
            }
            if (empty($local_event)) {
                $this->Flash->error(__("This event could not be found or you don't have permissions to see it."));
                return;
            } else {
                $this->Flash->success(__('The event has been found.'));
            }

            // In the second phase, we query all configured sync servers to get their info on the event
            foreach ($servers as $server) {
                // We check if the server was not already contacted in phase 1
                if (count($remote_events) > 0 && $remote_events[0]['server_id'] == $server['Server']['id']) {
                    continue;
                }

                $exception = null;
                try {
                    $remoteEvent = $this->Event->downloadEventMetadataFromServer($local_event['Event']['uuid'], $server);
                } catch (Exception $e) {
                    $remoteEvent = null;
                    $exception = $e->getMessage();
                }
                $remoteEventId = isset($remoteEvent['id']) ? (int)$remoteEvent['id'] : null;
                $remote_events[] = array(
                    "server_id" => $server['Server']['id'],
                    "server_name" => $server['Server']['name'],
                    "url" => isset($remoteEventId) ? $server['Server']['url'] . "/events/view/" . $remoteEventId : $server['Server']['url'],
                    "remote_id" => isset($remoteEventId) ? $remoteEventId : false,
                    "exception" => $exception,
                );
            }

            $this->set('local_event', $local_event);
            $this->set('remote_events', $remote_events);
        }
        $this->set('title_for_layout', __('Event ID translator'));
    }

    public function getSubmodulesStatus()
    {
        $this->set('submodules', $this->Server->getSubmodulesGitStatus());
        $this->render('ajax/submoduleStatus');
    }

    public function getSetting($settingName)
    {
        $setting = $this->Server->getSettingData($settingName);
        if (!$setting) {
            throw new NotFoundException(__('Setting %s is invalid.', $settingName));
        }
        if (!empty($setting["redacted"])) {
            throw new ForbiddenException(__('This setting is redacted.'));
        }
        if (Configure::check($settingName)) {
            $setting['value'] = Configure::read($settingName);
        }
        return $this->RestResponse->viewData($setting);
    }

    public function serverSettingsEdit($settingName, $id = false, $forceSave = false)
    {
        if (!$this->_isRest()) {
            if (!isset($id)) {
                throw new MethodNotAllowedException();
            }
            $this->set('id', $id);
        }
        $setting = $this->Server->getSettingData($settingName);
        if ($setting === false) {
            throw new NotFoundException(__('Setting %s is invalid.', $settingName));
        }
        if (!empty($setting['cli_only'])) {
            throw new MethodNotAllowedException(__('This setting can only be edited via the CLI.'));
        }
        if ($this->request->is('get')) {
            $value = Configure::read($setting['name']);
            if (isset($value)) {
                $setting['value'] = $value;
            }
            $setting['setting'] = $setting['name'];
            if (isset($setting['optionsSource']) && is_callable($setting['optionsSource'])) {
                $setting['options'] = $setting['optionsSource']();
            }
            $subGroup = explode('.', $setting['name']);
            if ($subGroup[0] === 'Plugin') {
                $subGroup = explode('_', $subGroup[1])[0];
            } else {
                $subGroup = 'general';
            }
            if ($this->_isRest()) {
                if (!empty($setting['redacted'])) {
                    throw new ForbiddenException(__('This setting is redacted.'));
                }
                return $this->RestResponse->viewData([$setting['name'] => $setting['value']]);
            } else {
                $this->set('subGroup', $subGroup);
                $this->set('setting', $setting);
                $this->render('/Servers/ajax/server_settings_edit_bs5');
            }
        } else if ($this->request->is('post')) {
            if (!isset($this->request->data['Server'])) {
                $this->request->data = array('Server' => $this->request->data);
            }
            if (!isset($this->request->data['Server']['value']) || !is_scalar($this->request->data['Server']['value'])) {
                if ($this->_isRest()) {
                    return $this->RestResponse->saveFailResponse('Servers', 'serverSettingsEdit', false, 'Invalid input. Expected: {"value": "new_setting"}', $this->response->type());
                }
            }
            if (!empty($this->request->data['Server']['force'])) {
                $forceSave = $this->request->data['Server']['force'];
            }
            if (trim($this->request->data['Server']['value']) === '*****') {
                if ($this->_isRest()) {
                    return $this->RestResponse->saveFailResponse('Servers', 'serverSettingsEdit', false, 'No change.', $this->response->type());
                } else {
                    return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => 'No change.')), 'status'=>200, 'type' => 'json'));
                }
            }
            $this->autoRender = false;
            if (!Configure::read('MISP.system_setting_db') && !is_writeable(APP . 'Config/config.php')) {
                // Never log the raw value of a sensitive setting (passwords, API keys, salts, ...):
                // mask it the same way the successful-save path does (see Server::serverSettingsEditValue).
                $loggedValue = SystemSetting::isSensitive($setting['name']) ? '*****' : $this->request->data['Server']['value'];
                $this->loadModel('Log');
                $this->Log->create();
                $this->Log->saveOrFailSilently(array(
                    'org' => $this->Auth->user('Organisation')['name'],
                    'model' => 'Server',
                    'model_id' => 0,
                    'email' => $this->Auth->user('email'),
                    'action' => 'serverSettingsEdit',
                    'user_id' => $this->Auth->user('id'),
                    'title' => 'Server setting issue',
                    'change' => 'There was an issue with changing ' . $setting['name'] . ' to ' . $loggedValue  . '. The error message returned is: app/Config.config.php is not writeable to the apache user. No changes were made.',
                ));
                if ($this->_isRest()) {
                    return $this->RestResponse->saveFailResponse('Servers', 'serverSettingsEdit', false, 'app/Config.config.php is not writeable to the apache user.', $this->response->type());
                } else {
                    return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => 'app/Config.config.php is not writeable to the apache user.')), 'status'=>200, 'type' => 'json'));
                }
            }
            $result = $this->Server->serverSettingsEditValue($this->Auth->user(), $setting, $this->request->data['Server']['value'], $forceSave);
            if ($result === true) {
                if ($this->_isRest()) {
                    return $this->RestResponse->saveSuccessResponse('Servers', 'serverSettingsEdit', false, $this->response->type(), 'Field updated');
                } else {
                    return new CakeResponse(array('body'=> json_encode(array('saved' => true, 'success' => 'Field updated.')), 'status'=>200, 'type' => 'json'));
                }
            } else {
                if ($this->_isRest()) {
                    return $this->RestResponse->saveFailResponse('Servers', 'serverSettingsEdit', false, $result, $this->response->type());
                } else {
                    return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => $result)), 'status'=>200, 'type' => 'json'));
                }
            }
        }
    }

    public function restartWorkers()
    {
        if (!$this->request->is('post')) {
            throw new MethodNotAllowedException();
        }

        $this->Server->getBackgroundJobsTool()->restartWorkers();

        if ($this->_isRest()) {
            return $this->RestResponse->saveSuccessResponse('Server', 'restartWorkers', false, $this->response->type(), __('Restarting workers.'));
        }
        $this->redirect(array('controller' => 'servers', 'action' => 'serverSettings', 'workers'));
    }

    public function restartDeadWorkers()
    {
        if (!$this->request->is('post')) {
            throw new MethodNotAllowedException();
        }

        $this->Server->getBackgroundJobsTool()->restartDeadWorkers();

        if ($this->_isRest()) {
            return $this->RestResponse->saveSuccessResponse('Server', 'restartDeadWorkers', false, $this->response->type(), __('Restarting workers.'));
        }
        $this->redirect(array('controller' => 'servers', 'action' => 'serverSettings', 'workers'));
    }

    public function deleteFile($type, $filename)
    {
        if ($this->request->is('post')) {
            $validItems = $this->Server->getFileRules();
            if (!isset($validItems[$type])) {
                throw new NotFoundException(__('Invalid type.'));
            }
            App::uses('File', 'Utility');
            // $filename is a raw route parameter. Strip any path component
            // before joining, exactly as uploadFile() below already does, so
            // the target cannot leave the type's own directory. basename()
            // leaves '.' and '..' as-is and both resolve to a directory, so
            // reject them rather than handing a directory to File::delete().
            $filename = basename($filename);
            if ($filename === '' || $filename === '.' || $filename === '..') {
                throw new NotFoundException(__('Invalid filename.'));
            }
            $existingFile = new File($validItems[$type]['path'] . DS . $filename);
            if (!$existingFile->exists()) {
                $this->Flash->error(__('File not found.', true), 'default', array(), 'error');
                $this->redirect(array('controller' => 'servers', 'action' => 'serverSettings', 'files'));
            }
            (new AttachmentTool())->deleteImageFromS3($existingFile->path);
            if ($existingFile->delete()) {
                $this->Flash->success('File deleted.');
            } else {
                $this->Flash->error(__('File could not be deleted.', true), 'default', array(), 'error');
            }
            $this->redirect(array('controller' => 'servers', 'action' => 'serverSettings', 'files'));
        } else {
            throw new MethodNotAllowedException('This action expects a POST request.');
        }
    }

    public function uploadFile($type)
    {
        if (!$this->request->is('post')) {
            throw new MethodNotAllowedException();
        }
        if (!empty(Configure::read('Security.disable_instance_file_uploads'))) {
            throw new MethodNotAllowedException(__('Feature disabled.'));
        }
        $validItems = $this->Server->getFileRules();

        if (!isset($validItems[$type])) {
            throw new NotFoundException(__('Invalid type.'));
        }

        $extension = pathinfo($this->request->data['Server']['file']['name'], PATHINFO_EXTENSION);
        if ($extension === 'svg' && !Configure::read('Security.enable_svg_logos')) {
            $this->Flash->error(__('Invalid file extension, SVG images are not allowed.'));
            return false;
        }

        // Check if there were problems with the file upload
        // only keep the last part of the filename, this should prevent directory attacks
        $filename = basename($this->request->data['Server']['file']['name']);
        if (!preg_match("/" . $validItems[$type]['regex'] . "/", $filename)) {
            $this->Flash->error($validItems[$type]['regex_error'], 'default', array(), 'error');
            $this->redirect(array('controller' => 'servers', 'action' => 'serverSettings', 'files'));
        }
        if (empty($this->request->data['Server']['file']['tmp_name']) || !is_uploaded_file($this->request->data['Server']['file']['tmp_name'])) {
            $this->Flash->error(__('Upload failed.', true), 'default', array(), 'error');
            $this->redirect(array('controller' => 'servers', 'action' => 'serverSettings', 'files'));
        }

        // check if the file already exists
        App::uses('File', 'Utility');
        $existingFile = new File($validItems[$type]['path'] . DS . $filename);
        if ($existingFile->exists()) {
            $this->Flash->info(__('File already exists. If you would like to replace it, remove the old one first.', true), 'default', array(), 'error');
            $this->redirect(array('controller' => 'servers', 'action' => 'serverSettings', 'files'));
        }

        (new AttachmentTool())->saveImageToS3($existingFile->path, FileAccessTool::readFromFile($this->request->data['Server']['file']['tmp_name']));
        $result = move_uploaded_file($this->request->data['Server']['file']['tmp_name'], $existingFile->path);
        if ($result) {
            $this->Flash->success('File uploaded.');
        } else {
            $this->Flash->error(__('Upload failed.', true), 'default', array(), 'error');
        }
        $this->redirect(array('controller' => 'servers', 'action' => 'serverSettings', 'files'));
    }

    public function fetchServersForSG($idList = '{}')
    {
        $id_exclusion_list = json_decode($idList, true);
        $temp = $this->Server->find('all', array(
                'conditions' => array(
                        'id !=' => $id_exclusion_list,
                ),
                'recursive' => -1,
                'fields' => array('id', 'name', 'url')
        ));
        $servers = array();
        foreach ($temp as $server) {
            $servers[] = array('id' => $server['Server']['id'], 'name' => $server['Server']['name'], 'url' => $server['Server']['url']);
        }
        $this->layout = false;
        $this->autoRender = false;
        $this->set('servers', $servers);
        $this->render('ajax/fetch_servers_for_sg');
    }

    public function postTest()
    {
        if (!$this->request->is('post')) {
            throw new MethodNotAllowedException('Invalid request, expecting a POST request.');
        }
        // Fix for PHP-FPM / Nginx / etc
        // Fix via https://www.popmartian.com/tipsntricks/2015/07/14/howto-use-php-getallheaders-under-fastcgi-php-fpm-nginx-etc/
        if (!function_exists('getallheaders')) {
            $headers = [];
            foreach ($_SERVER as $name => $value) {
                $name = strtolower($name);
                if (substr($name, 0, 5) === 'http_') {
                    $headers[str_replace('_', '-', substr($name, 5))] = $value;
                }
            }
        } else {
            $headers = getallheaders();
            $headers = array_change_key_case($headers, CASE_LOWER);
        }
        $result = [
            'body' => $this->request->data,
            'headers' => [
                'Content-type' => isset($headers['content-type']) ? $headers['content-type'] : 0,
                'Accept' => isset($headers['accept']) ? $headers['accept'] : 0,
                'Authorization' => isset($headers['authorization']) ? 'OK' : 0,
            ],
        ];
        return $this->RestResponse->viewData($result, 'json');
    }

    public function getRemoteUser($id)
    {
        $user = $this->Server->getRemoteUser($id);
        if ($user === null) {
            throw new NotFoundException(__('Invalid server'));
        }
        return $this->RestResponse->viewData($user);
    }

    public function testConnection($id = false)
    {
        $server = $this->Server->find('first', ['conditions' => ['Server.id' => $id]]);
        if (!$server) {
            throw new NotFoundException(__('Invalid server'));
        }
        @session_write_close(); // close session to allow concurrent requests
        $result = $this->Server->runConnectionTest($server);
        if ($result['status'] == 1) {
            if (isset($result['info']['version']) && preg_match('/^[0-9]+\.+[0-9]+\.[0-9]+$/', $result['info']['version'])) {
                $perm_sync = isset($result['info']['perm_sync']) ? $result['info']['perm_sync'] : false;
                $perm_sighting = isset($result['info']['perm_sighting']) ? $result['info']['perm_sighting'] : false;
                $local_version = $this->Server->checkMISPVersion();
                $version = explode('.', $result['info']['version']);
                $uuid = isset($result['info']['uuid']) ? $result['info']['uuid'] : '?';
                $mismatch = false;
                $newer = false;
                $parts = array('major', 'minor', 'hotfix');
                foreach ($parts as $k => $v) {
                    if (!$mismatch) {
                        if ($version[$k] > $local_version[$v]) {
                            $mismatch = $v;
                            $newer = 'remote';
                        } elseif ($version[$k] < $local_version[$v]) {
                            $mismatch = $v;
                            $newer = 'local';
                        }
                    }
                }
                if (!$mismatch && version_compare($result['info']['version'], '2.4.111', '<')) {
                    $mismatch = 'proposal';
                }
                if (!$perm_sync && !$perm_sighting) {
                    $result['status'] = 7;
                    return new CakeResponse(array('body'=> json_encode($result), 'type' => 'json'));
                }
                if (!$perm_sync && $perm_sighting) {
                    $result['status'] = 8;
                    return new CakeResponse(array('body'=> json_encode($result), 'type' => 'json'));
                }
                // Handle 2.5 <-> 2.4 compatibility
                if ($mismatch && ($version[1] == 4 && $local_version['minor'] == 5) || ($version[1] == 5 && $local_version['minor'] == 4)) {
                    $mismatch = 'minor_compatible';
                    if ($version[1] == 4 && $version[2] < 111) {
                            $mismatch = 'proposal';
                    }
                }
                if ($mismatch === 'major' && ServerSyncTool::isCrossMajorCompatible(implode('.', $local_version), $result['info']['version'])) {
                    $mismatch = 'major_compatible';
                }
                return $this->RestResponse->viewData([
                    'status' => 1,
                    'local_version' => implode('.', $local_version),
                    'version' => implode('.', $version),
                    'mismatch' => $mismatch,
                    'newer' => $newer,
                    'post' => isset($result['post']) ? $result['post']['status'] : 'too old',
                    'response_encoding' => isset($result['post']['content-encoding']) ? $result['post']['content-encoding'] : null,
                    'request_encoding' => isset($result['info']['request_encoding']) ? $result['info']['request_encoding'] : null,
                    'client_certificate' => $result['client_certificate'],
                    'uuid' => $uuid,
                ], 'json');
            } else {
                $result['status'] = 3;
            }
        }
        return new CakeResponse(array('body'=> json_encode($result), 'type' => 'json'));
    }

    public function testSyncRules($id, $method)
    {
        $result = $this->Server->runTestSyncRules($id, $method);
        if ($result === null) {
            throw new NotFoundException(__('Invalid server'));
        }
        return $this->RestResponse->viewData($result);
    }

    public function startZeroMQServer()
    {
        $this->request->allowMethod(['post']);
        $pubSubTool = $this->Server->getPubSubTool();
        $result = $pubSubTool->restartServer();
        if ($result === true) {
            return new CakeResponse(array('body'=> json_encode(array('saved' => true, 'success' => 'ZeroMQ server successfully started.')), 'status'=>200, 'type' => 'json'));
        } else {
            return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => $result)), 'status'=>200, 'type' => 'json'));
        }
    }

    public function stopZeroMQServer()
    {
        $this->request->allowMethod(['post']);
        $pubSubTool = $this->Server->getPubSubTool();
        $result = $pubSubTool->killService();
        if ($result === true) {
            return new CakeResponse(array('body'=> json_encode(array('saved' => true, 'success' => 'ZeroMQ server successfully killed.')), 'status'=>200, 'type' => 'json'));
        } else {
            return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => 'Could not kill the previous instance of the ZeroMQ script.')), 'status'=>200, 'type' => 'json'));
        }
    }

    public function statusZeroMQServer()
    {
        $pubSubTool = $this->Server->getPubSubTool();
        $result = $pubSubTool->statusCheck();
        if (!empty($result)) {
            $this->set('events', $result['publishCount']);
            $this->set('messages', $result['messageCount']);
            $this->set('time', $result['timestamp']);
            $this->set('time2', $result['timestampSettings']);
        }
        $this->render('ajax/zeromqstatus');
    }

    public function purgeSessions()
    {
        $this->request->allowMethod(['post']);
        if ($this->Server->updateDatabase('cleanSessionTable') == false) {
            $this->Flash->error('Could not purge the session table.');
        }
        $this->redirect('/servers/serverSettings/diagnostics');
    }

    public function clearWorkerQueue($worker)
    {
        if (!$this->request->is('Post') || $this->request->is('ajax')) {
            throw new MethodNotAllowedException();
        }

        $this->Server->getBackgroundJobsTool()->clearQueue($worker);

        $this->Flash->success('Queue cleared.');
        $this->redirect($this->referer());
    }

    public function getVersion()
    {
        $user = $this->_closeSession();
        $versionArray = $this->Server->checkMISPVersion();
        $response = [
            'version' => $versionArray['major'] . '.' . $versionArray['minor'] . '.' . $versionArray['hotfix'],
            'pymisp_recommended_version' => $this->pyMispVersion,
            'perm_sync' => (bool) $user['Role']['perm_sync'],
            'perm_sighting' => (bool) $user['Role']['perm_sighting'],
            'perm_galaxy_editor' => (bool) $user['Role']['perm_galaxy_editor'],
            'perm_analyst_data' => (bool) $user['Role']['perm_analyst_data'],
            'uuid' => $user['Role']['perm_sync'] ? Configure::read('MISP.uuid') : '-',
            'request_encoding' => $this->CompressedRequestHandler->supportedEncodings(),
            'filter_sightings' => true, // check if Sightings::filterSightingUuidsForPush method is supported
            'collection_sync' => true, // check if Collection sync (indexMinimal/fetch/capture) is supported
            'analyst_graph' => true, // analyst data sync carries the Graph type
            'analyst_data_batch_push' => true, // analyst_data/pushAnalystDataBatch takes a list of records
            'standalone_objects' => true, // collections carry objects MISP does not hold, with their records
            // protected events verified over their exact bytes
            'signature_v2' => true,
        ];
        return $this->RestResponse->viewData($response, 'json');
    }

    /**
     * @deprecated Use field `pymisp_recommended_version` from getVersion instead
     */
    public function getPyMISPVersion()
    {
        $this->set('response', array('version' => $this->pyMispVersion));
        $this->set('_serialize', 'response');
    }

    public function checkout()
    {
        $this->request->allowMethod(['post']);
        $result = $this->Server->checkoutMain();
        if ($this->_isRest()) {
            return $this->RestResponse->viewData(array('results' => $result), $this->response->type());
        }
        return new CakeResponse(array('body' => $result, 'type' => 'txt'));
    }

    public function update($branch = false)
    {
        if ($this->request->is('post')) {
            $filterData = array(
                'request' => $this->request,
                'named_params' => $this->params['named'],
                'paramArray' => ['branch'],
                'ordered_url_params' => [],
                'additional_delimiters' => PHP_EOL
            );
            $exception = false;
            $settings = $this->_harvestParameters($filterData, $exception);
            $status = $this->Server->getCurrentGitStatus();
            $raw = array();
            if (empty($status['branch'])) { // do not try to update if you are not on branch
                $msg = 'Update failed, you are not on branch';
                $raw[] = $msg;
                $update = $msg;
            } else {
                if ($settings === false) {
                    $settings = [];
                }
                $update = $this->Server->update($status, $raw, $settings);
            }
            if ($this->_isRest()) {
                return $this->RestResponse->viewData(array('results' => $raw), $this->response->type());
            } else {
                return new CakeResponse(array('body' => $update, 'type' => 'txt'));
            }
        } else {
            $this->set('isUpdatePossible', $this->Server->isUpdatePossible());
            $this->set('branch', $this->Server->getCurrentBranch());
            $this->render('ajax/update');
        }
    }

    public function ondemandAction()
    {
        $this->AdminSetting = ClassRegistry::init('AdminSetting');
        $actions = $this->Server->actions_description;
        $default_fields = array(
            'title' => '',
            'description' => '',
            'liveOff' => false,
            'recommendBackup' => false,
            'exitOnError' => false,
            'requirements' => '',
            'url' => $this->baseurl . '/'
        );
        foreach($actions as $id => $action) {
            foreach($default_fields as $field => $value) {
                if (!isset($action[$field])) {
                    $actions[$id][$field] = $value;
                }
            }
            $done = $this->AdminSetting->getSetting($id);
            $actions[$id]['done'] = ($done == '1');
        }
        $this->set('actions', $actions);
        $this->set('updateLocked', $this->Server->isUpdateLocked());
    }

    public function updateProgress($ajaxHtml=false)
    {
        $this->AdminSetting = ClassRegistry::init('AdminSetting');
        $dbVersion = $this->AdminSetting->getSetting('db_version');
        $updateProgress = $this->Server->getUpdateProgress();
        $updateProgress['db_version'] = $dbVersion;
        // Not max(array_keys(Server::DB_CHANGES)) - $dbVersion any more: that
        // counted version numbers rather than updates, and after the freeze
        // db_version cannot move at all, so it would count nothing while ledger
        // migrations were still pending.
        $updateProgress['complete_update_remaining'] = $this->Server->countPendingUpdates($dbVersion);
        $updateProgress['update_locked'] = $this->Server->isUpdateLocked();
        $updateProgress['lock_remaining_time'] = $this->Server->getLockRemainingTime();
        $updateProgress['update_fail_number_reached'] = $this->Server->UpdateFailNumberReached();
        $currentIndex = $updateProgress['current'];
        $currentCommand = !isset($updateProgress['commands'][$currentIndex]) ? '' : $updateProgress['commands'][$currentIndex];
        $lookupString = preg_replace('/\s{2,}/', '', substr($currentCommand, 0, -1));
        // Empty on an engine with no process list of its own, which degrades the
        // screen to no live DDL state rather than erroring.
        $sqlInfo = $this->Server->getSchemaInspector()->runningQueries();
        if (empty($sqlInfo)) {
            $updateProgress['process_list'] = array();
        } else {
            // retrieve current update process
            foreach ($sqlInfo as $row) {
                if (isset($row['INFO']) && preg_replace('/\s{2,}/', '', $row['INFO']) == $lookupString) {
                    $sqlInfo = $row;
                    break;
                }
            }
            $updateProgress['process_list'] = array();
            $updateProgress['process_list']['STATE'] = isset($sqlInfo['STATE']) ? $sqlInfo['STATE'] : '';
            $updateProgress['process_list']['PROGRESS'] = isset($sqlInfo['PROGRESS']) ? $sqlInfo['PROGRESS'] : 0;
            $updateProgress['process_list']['STAGE'] = isset($sqlInfo['STAGE']) ? $sqlInfo['STAGE'] : 0;
            $updateProgress['process_list']['MAX_STAGE'] = isset($sqlInfo['MAX_STAGE']) ? $sqlInfo['MAX_STAGE'] : 0;
        }
        $this->set('ajaxHtml', $ajaxHtml);
        if ($this->request->is('ajax') && $ajaxHtml) {
            $this->set('updateProgress', $updateProgress);
            $this->layout = false;
        } elseif ($this->request->is('ajax') || $this->_isRest()) {
            return $this->RestResponse->viewData(h($updateProgress), $this->response->type());
        } else {
            $this->set('updateProgress', $updateProgress);
        }
    }


    public function getSubmoduleQuickUpdateForm($submodule_path=false) {
        $this->set('submodule', base64_decode($submodule_path));
        $this->render('ajax/submodule_quick_update_form');
    }

    public function updateSubmodule()
    {
        if ($this->request->is('post')) {
            $request = $this->request->data;
            $submodule = $request['Server']['submodule'];
            $res = $this->Server->updateSubmodule($this->Auth->user(), $submodule);
            return new CakeResponse(array('body'=> json_encode($res), 'type' => 'json'));
        } else {
            throw new MethodNotAllowedException();
        }
    }

    public function getInstanceUUID()
    {
        return $this->RestResponse->viewData(array('uuid' => Configure::read('MISP.uuid')), $this->response->type());
    }

    public function cache($id = 'all')
    {
        $this->request->allowMethod(['post']);
        if (Configure::read('MISP.background_jobs')) {

            $this->loadModel('Job');
            $jobId = $this->Job->createJob(
                $this->Auth->user(),
                Job::WORKER_DEFAULT,
                'cache_servers',
                intval($id) ? $id : 'all',
                __('Starting server caching.')
            );

            $this->Server->getBackgroundJobsTool()->enqueue(
                BackgroundJobsTool::DEFAULT_QUEUE,
                BackgroundJobsTool::CMD_SERVER,
                [
                    'cacheServer',
                    $this->Auth->user('id'),
                    $id,
                    $jobId
                ],
                false,
                $jobId
            );

            $message = 'Server caching job initiated.';
        } else {
            $result = $this->Server->cacheServerInitiator($this->Auth->user(), $id);
            if ($result !== true) {
                $this->Flash->error(__('Caching the servers has failed.'));
                $this->redirect(array('action' => 'index'));
            }
            $message = __('Caching the servers has successfully completed.');
        }
        if ($this->_isRest()) {
            return $this->RestResponse->saveSuccessResponse('Server', 'cache', false, $this->response->type(), $message);
        } else {
            $this->Flash->info($message);
            $this->redirect(array('action' => 'index'));
        }
    }

public function updateJSON()
    {
        $this->request->allowMethod(['post']);
        $results = [];

        $async = Configure::read('MISP.background_jobs') && isset($this->params['named']['async']) ? filter_var($this->params['named']['async'], FILTER_VALIDATE_BOOLEAN) : false;

        if ($async) {
            $this->loadModel('Job');
            $jobId = $this->Job->createJob(
                $this->Auth->user(),
                Job::WORKER_DEFAULT,
                'updateJSON',
                $this->Auth->user('id'),
                __('Starting server JSON update.')
            );

            $this->Server->getBackgroundJobsTool()->enqueue(
                BackgroundJobsTool::DEFAULT_QUEUE,
                BackgroundJobsTool::CMD_ADMIN,
                [
                    'updateJSON',
                    $this->Auth->user('id'),
                    $jobId,
                    $jobId
                ],
                true,
                $jobId
            );

            $results['message'] = __('Server updateJSON job queued. Job ID: %s', $jobId);
        } else {
            foreach ($this->Server->updateJSON() as $type => $result) {
                $results[$type] = $result['success'];
            }
        }

        return $this->RestResponse->viewData($results, $this->response->type());
    }

    public function resetRemoteAuthKey($id)
    {
        if (!$this->request->is('post')) {
            throw new MethodNotAllowedException(__('This endpoint expects POST requests.'));
        }
        $result = $this->Server->resetRemoteAuthkey($id);
        if ($result !== true) {
            if (!$this->_isRest()) {
                $this->Flash->error($result);
                $this->redirect(array('action' => 'index'));
            } else {
                return $this->RestResponse->saveFailResponse('Servers', 'resetRemoteAuthKey', $id, $result, $this->response->type());
            }
        } else {
            $message = __('API key updated.');
            if (!$this->_isRest()) {
                $this->Flash->success($message);
                $this->redirect(array('action' => 'index'));
            } else {
                return $this->RestResponse->saveSuccessResponse('Servers', 'resetRemoteAuthKey', $id, $this->response->type(), $message);
            }
        }
    }

    public function changePriority($id = false, $direction = 'down')
    {
        $this->request->allowMethod(['post']);
        $this->Server->id = $id;
        if (!$this->Server->exists()) {
            throw new NotFoundException(__('Invalid server.'));
        }
        if ($direction !== 'up' && $direction !== 'down') {
            throw new BadRequestException(
                __('Invalid direction. Valid options: %s', 'up, down')
            );
        }
        $success = $this->Server->reprioritise($id, $direction);
        if ($success) {
            $message = __('Priority changed.');
            return $this->RestResponse->saveSuccessResponse('Servers', 'changePriority', $id, $this->response->type(), $message);
        } else {
            $message = __('Priority could not be changed.');
            return $this->RestResponse->saveFailResponse('Servers', 'changePriority', $id, $message, $this->response->type());
        }
    }

    public function releaseUpdateLock()
    {
        if (!$this->request->is('post')) {
            throw new MethodNotAllowedException(__('This endpoint expects POST requests.'));
        }
        $this->Server->changeLockState(false);
        $this->Server->resetUpdateFailNumber();
        $this->redirect(array('action' => 'updateProgress'));
    }

    public function dbSchemaDiagnostic()
    {
        $dbSchemaDiagnostics = $this->Server->dbSchemaDiagnostic();
        if ($this->_isRest()) {
            return $this->RestResponse->viewData($dbSchemaDiagnostics, $this->response->type());
        } else {
            $this->set('expectedDbVersion', $dbSchemaDiagnostics['expected_db_version']);
            $this->set('actualDbVersion', $dbSchemaDiagnostics['actual_db_version']);
            $this->set('remainingLockTime', $dbSchemaDiagnostics['remaining_lock_time']);
            $this->set('updateFailNumberReached', $dbSchemaDiagnostics['update_fail_number_reached']);
            $this->set('updateLocked', $dbSchemaDiagnostics['update_locked']);
            $this->set('dataSource', $dbSchemaDiagnostics['dataSource']);
            $this->set('warnings', $dbSchemaDiagnostics['warnings']);
            $this->set('migrationsPending', $dbSchemaDiagnostics['migrations_pending']);
            $this->set('migrationsPendingIds', $dbSchemaDiagnostics['migrations_pending_ids']);
            $this->set('migrationsFailed', $dbSchemaDiagnostics['migrations_failed']);
            $this->set('migrationsFailedIds', $dbSchemaDiagnostics['migrations_failed_ids']);
            $this->set('migrationsDeferredReasons', $dbSchemaDiagnostics['migrations_deferred_reasons']);
            $this->set('migrationsApplied', $dbSchemaDiagnostics['migrations_applied']);
            $this->render('/Elements/healthElements/db_schema_diagnostic');
        }
    }

    public function dbConfiguration()
    {
        $dbConfiguration = $this->Server->dbConfiguration();
        if ($this->_isRest()) {
            return $this->RestResponse->viewData($dbConfiguration, $this->response->type());
        } else {
            $this->set('dbConfiguration', $dbConfiguration);
            $this->render('/Elements/healthElements/db_config_diagnostic');
        }
    }

    public function cspReport()
    {
        if (!$this->request->is('post')) {
            throw new MethodNotAllowedException('This action expects a POST request.');
        }

        $report = JsonTool::decode($this->request->input());
        if (!isset($report['csp-report'])) {
            throw new RuntimeException("Invalid report");
        }

        $message = 'CSP reported violation';
        $remoteIp = $this->_remoteIp();
        if ($remoteIp) {
            $message .= ' from IP ' . $remoteIp;
        }
        // Not pretty-printed: indentation multiplies nested input before the cut
        $report = JsonTool::encode($report['csp-report']);
        if (strlen($report) > 1024) { // limit report to 1 kB
            $report = substr($report, 0, 1024) . '...';
        }
        $this->log("$message: $report");

        return new CakeResponse(['status' => 204]);
    }

    /**
     * List all tags for the rule picker.
     *
     * @return array
     */

    public function removeOrphanedCorrelations()
    {
        $this->request->allowMethod(['post']);
        $count = $this->Server->removeOrphanedCorrelations();
        $message = __('%s orphaned correlation removed', $count);
        if ($this->_isRest()) {
            return $this->RestResponse->viewData($message, $this->response->type());
        } else {
            $this->Flash->success($message);
            $this->redirect(array('action' => 'serverSettings', 'diagnostics'));
        }
    }

    /**
     * The pull filter vocabulary, marked with what the remote's version reads.
     *
     * @param int|null $id null while the server is not saved yet
     */
    public function pullFilterCatalogue($id = null)
    {
        $this->request->allowMethod(['get']);
        if (!$this->request->is('ajax')) {
            throw new MethodNotAllowedException(__('This action is only reachable from the page that uses it.'));
        }
        $remote = ['reachable' => false, 'version' => null, 'now' => time()];
        if ($id === null) {
            $remote['error'] = __('Save the server first: suggestions and the preview come from the remote.');
        } else {
            $server = $this->__pullRulesServer($id);
            $this->_closeSession();
            try {
                $remote['version'] = $this->__pullRulesVersion($server, $this->__pullRulesSync($server), true);
                $remote['reachable'] = true;
            } catch (Exception $e) {
                $remote['error'] = __('Connection failed. Error returned: %s', $e->getMessage());
            }
        }
        $catalogue = PullRules::catalogue($remote['version']);
        $catalogue['remote'] = $remote;
        return $this->RestResponse->viewData($catalogue, 'json');
    }

    /**
     * Suggestions for a pull rule, from the remote: organisations and tags from
     * the lists it already gives for sync rules, sharing groups from its index,
     * galaxy clusters from its picker search (3.0+). With `values`, the rows
     * labelling those saved values.
     *
     * @param int $id
     */
    public function remotePickerSearch($id)
    {
        $this->request->allowMethod(['get']);
        if (!$this->request->is('ajax')) {
            throw new MethodNotAllowedException(__('This action is only reachable from the page that uses it.'));
        }
        $server = $this->__pullRulesServer($id);
        $this->_closeSession();
        $kind = (string)$this->request->query('kind');
        $term = (string)$this->request->query('q');
        $limit = min(max((int)$this->request->query('limit') ?: 20, 1), 50);
        $values = $this->request->query('values');
        if ($values !== null && !is_array($values)) {
            $values = explode(',', (string)$values);
        }
        $sync = $this->__pullRulesSync($server);
        try {
            switch ($kind) {
                case 'org':
                    $orgs = $this->__pullRulesLists($server, $sync)['organisations'] ?? [];
                    if (empty($orgs)) {
                        // No organisation at all means the remote hides them from this sync
                        // user; it still filters on them, so saved values are unchecked.
                        if ($values !== null) {
                            return $this->RestResponse->viewData(array_map(function ($value) {
                                return ['value' => (string)$value, 'label' => (string)$value, 'style' => new stdClass(), 'unverified' => true];
                            }, $values), 'json');
                        }
                        return new CakeResponse([
                            'body' => JsonTool::encode([
                                'error' => __('This remote does not list its organisations to the sync user: names cannot be shown or checked. Type an organisation\'s UUID or exact name.'),
                                'orgs_hidden' => true,
                            ]),
                            'status' => 409,
                            'type' => 'json',
                        ]);
                    }
                    $rows = [];
                    foreach ($orgs as $org) {
                        $rows[] = ['value' => $org['uuid'], 'label' => $org['name'], 'style' => new stdClass()];
                    }
                    break;
                case 'tag':
                    // A 3.0 remote searches its own tags (with their colours)
                    // instead of us decoding its whole tag list per keystroke.
                    if ($values === null && version_compare($this->__pullRulesVersion($server, $sync), '3.0.0', '>=')) {
                        $found = $sync->pickerSearch('tags', ['q' => $term, 'limit' => $limit])->json();
                        $rows = [];
                        foreach (is_array($found) ? $found : [] as $row) {
                            $rows[] = [
                                'value' => $row['value'],
                                'label' => $row['label'] ?? $row['value'],
                                'style' => $row['style'] ?? new stdClass(),
                            ];
                        }
                        return $this->RestResponse->viewData($rows, 'json');
                    }
                    $rows = [];
                    foreach ($this->__pullRulesLists($server, $sync)['tags'] ?? [] as $name) {
                        if (!str_starts_with((string)$name, 'misp-galaxy:')) {
                            $rows[] = ['value' => $name, 'label' => $name, 'style' => new stdClass()];
                        }
                    }
                    break;
                case 'sharinggroup':
                    $rows = $this->__pullRulesSharingGroups($server, $sync);
                    break;
                case 'galaxy':
                    $version = $this->__pullRulesVersion($server, $sync);
                    if (version_compare($version, '3.0.0', '<')) {
                        return $this->__pullRulesError(__('This remote (MISP %s) cannot filter on galaxy clusters.', $version), 409);
                    }
                    if ($values !== null) {
                        return $this->RestResponse->viewData($this->__pullRulesClusterRows($values), 'json');
                    }
                    $rows = $sync->pickerSearch('galaxy_clusters', ['q' => $term, 'limit' => $limit])->json();
                    return $this->RestResponse->viewData(is_array($rows) ? array_values($rows) : [], 'json');
                default:
                    return $this->__pullRulesError(__('Unknown kind.'), 400);
            }
        } catch (Exception $e) {
            return $this->__pullRulesError(__('Connection failed. Error returned: %s', $e->getMessage()), 502);
        }
        if ($values !== null) {
            $wanted = array_flip(array_map('strval', $values));
            $rows = array_values(array_filter($rows, function ($row) use ($wanted) {
                return isset($wanted[(string)$row['value']]);
            }));
        } else {
            $rows = PullRules::search($rows, 'label', $term, $limit);
        }
        if ($kind === 'tag') {
            $rows = $this->__pullRulesTagColours($rows);
        }
        return $this->RestResponse->viewData($rows, 'json');
    }

    /**
     * What unsaved pull rules would bring: the request the remote receives,
     * how many of its published events match, and the newest of them.
     * Conditions on attribute values are only counted when asked (run_heavy).
     *
     * @param int $id
     */
    public function previewPullRules($id)
    {
        $this->request->allowMethod(['post']);
        $server = $this->__pullRulesServer($id);
        $this->_closeSession();
        $rules = $this->request->data['pull_rules'] ?? [];
        if (!is_array($rules)) {
            return $this->__pullRulesError(__('pull_rules must be an object.'), 400);
        }
        $error = PullRules::urlParamsError($rules['url_params'] ?? null);
        if ($error !== null) {
            return $this->__pullRulesError($error, 400);
        }
        $request = $this->Server->filterRuleToParameter(JsonTool::encode($rules));
        $request['minimal'] = 1;
        $request['published'] = 1;
        if (!empty($server['Server']['internal'])) {
            $request['include_event_tags_fingerprint'] = 1;
        }
        $sync = $this->__pullRulesSync($server);
        $result = ['request' => $request, 'count' => null, 'total' => null, 'sample' => [], 'deferred' => false];
        if (PullRules::isHeavy($request) && empty($this->request->data['run_heavy'])) {
            $result['deferred'] = true;
            return $this->RestResponse->viewData($result, 'json');
        }
        try {
            $result['remote'] = ['version' => $this->__pullRulesVersion($server, $sync)];
            $result['count'] = $this->__remoteEventCount($sync, $request);
            $sampleQuery = array_merge($request, ['limit' => 5, 'page' => 1, 'sort' => 'timestamp', 'direction' => 'desc']);
            unset($sampleQuery['minimal'], $sampleQuery['include_event_tags_fingerprint'], $sampleQuery['order']);
            $rows = $sync->eventIndex($sampleQuery)->json();
            $result['sample'] = array_map([PullRules::class, 'previewRow'], is_array($rows) ? $rows : []);
            $totalKey = 'misp:pull_rules:total:' . $server['Server']['id'];
            $redis = RedisTool::init();
            $total = $redis->get($totalKey);
            if ($total === false) {
                $total = $this->__remoteEventCount($sync, ['minimal' => 1, 'published' => 1]);
                $redis->setex($totalKey, 600, (string)$total);
            }
            $result['total'] = (int)$total;
        } catch (Exception $e) {
            return $this->__pullRulesError(__('Connection failed. Error returned: %s', $e->getMessage()), 502);
        }
        return $this->RestResponse->viewData($result, 'json');
    }

    /**
     * The push rule vocabulary: tags and creator organisations, checked here.
     */
    public function pushFilterCatalogue()
    {
        $this->request->allowMethod(['get']);
        $catalogue = PullRules::pushCatalogue();
        $catalogue['remote'] = ['reachable' => true, 'version' => null, 'now' => time(), 'local' => true];
        return $this->RestResponse->viewData($catalogue, 'json');
    }

    /**
     * Suggestions for a push rule, from this instance: organisations and tags
     * by id, as push rules store them; galaxy cluster tags included. With
     * `values`, the rows labelling saved values; organisations saved by UUID
     * are labelled too.
     */
    public function localPickerSearch()
    {
        $this->request->allowMethod(['get']);
        $kind = (string)$this->request->query('kind');
        $term = mb_strtolower(trim((string)$this->request->query('q')));
        $limit = min(max((int)$this->request->query('limit') ?: 20, 1), 50);
        $values = $this->request->query('values');
        if ($values !== null && !is_array($values)) {
            $values = explode(',', (string)$values);
        }
        if ($kind === 'org') {
            $this->loadModel('Organisation');
            $model = $this->Organisation;
            $fields = ['Organisation.id', 'Organisation.uuid', 'Organisation.name'];
            $byValues = ['OR' => ['Organisation.uuid' => $values ?? [], 'Organisation.id' => array_filter($values ?? [], 'ctype_digit')]];
            $nameField = 'Organisation.name';
        } elseif ($kind === 'tag') {
            $this->loadModel('Tag');
            $model = $this->Tag;
            $fields = ['Tag.id', 'Tag.name', 'Tag.colour', 'Tag.is_galaxy'];
            $byValues = ['Tag.id' => array_filter($values ?? [], 'ctype_digit')];
            $nameField = 'Tag.name';
        } else {
            return $this->__pullRulesError(__('Unknown kind.'), 400);
        }
        $toRow = function (array $row) use ($kind, $values) {
            if ($kind === 'org') {
                $value = (string)$row['Organisation']['id'];
                if ($values !== null && in_array($row['Organisation']['uuid'], $values, true)) {
                    $value = $row['Organisation']['uuid'];
                }
                return ['value' => $value, 'label' => $row['Organisation']['name'], 'style' => new stdClass()];
            }
            $style = ['colour' => $row['Tag']['colour']];
            if (!empty($row['Tag']['is_galaxy'])) {
                $style['is_galaxy'] = true;
            }
            return ['value' => (string)$row['Tag']['id'], 'label' => $row['Tag']['name'], 'style' => $style];
        };
        if ($values !== null) {
            $found = $model->find('all', ['conditions' => $byValues, 'fields' => $fields, 'recursive' => -1]);
            return $this->RestResponse->viewData(array_map($toRow, $found), 'json');
        }
        // tags.name compares case-blind on its own; organisations.name does not.
        $rows = IndexPicker::search(
            $model,
            ['fields' => $fields, 'order' => [$nameField => 'ASC'], 'recursive' => -1],
            $kind === 'org' ? 'LOWER(Organisation.name)' : 'Tag.name',
            $term,
            $toRow,
            $limit
        );
        return $this->RestResponse->viewData($rows, 'json');
    }

    /**
     * What unsaved push rules let through: how many published events here
     * would go to this server, and the newest of them. Distribution is
     * checked as a full push checks it; sharing groups need the server.
     *
     * @param int|null $id null while the server is not saved yet
     */
    public function previewPushRules($id = null)
    {
        $this->request->allowMethod(['post']);
        $rules = $this->request->data['push_rules'] ?? [];
        if (!is_array($rules)) {
            return $this->__pullRulesError(__('push_rules must be an object.'), 400);
        }
        $server = $id === null ? null : $this->__pullRulesServer($id);
        $this->loadModel('Event');
        $distribution = [
            'Event.distribution >=' => empty($server['Server']['internal']) ? 2 : 1,
            'Event.distribution <' => 4,
        ];
        $sgIds = [-1];
        if ($server !== null) {
            $sharingGroups = $this->Event->SharingGroup->find('all', [
                'recursive' => -1,
                'contain' => ['Organisation', 'SharingGroupOrg' => ['Organisation'], 'SharingGroupServer'],
            ]);
            foreach ($sharingGroups as $sharingGroup) {
                if ($this->Event->SharingGroup->checkIfServerInSG($sharingGroup, $server)) {
                    $sgIds[] = $sharingGroup['SharingGroup']['id'];
                }
            }
        }
        $base = [
            'Event.published' => 1,
            'OR' => [
                ['AND' => $distribution],
                ['AND' => ['Event.distribution' => 4, 'Event.sharing_group_id' => $sgIds]],
            ],
        ];
        $conditions = ['AND' => array_merge([$base], $this->__pushRuleConditions($rules))];
        $count = $this->Event->find('count', ['conditions' => $conditions, 'recursive' => -1]);
        $total = $this->Event->find('count', ['conditions' => $base, 'recursive' => -1]);
        $events = $count === 0 ? [] : $this->Event->find('all', [
            'conditions' => $conditions,
            'fields' => ['Event.uuid', 'Event.info', 'Event.date', 'Event.timestamp', 'Event.publish_timestamp',
                'Event.distribution', 'Event.threat_level_id', 'Event.analysis'],
            'contain' => ['Orgc' => ['fields' => ['Orgc.name', 'Orgc.uuid']], 'EventTag' => ['Tag' => ['fields' => ['Tag.name', 'Tag.colour', 'Tag.is_galaxy']]]],
            'order' => ['Event.timestamp' => 'DESC'],
            'limit' => 5,
        ]);
        return $this->RestResponse->viewData([
            'request' => null,
            'count' => $count,
            'total' => $total,
            'sample' => array_map([PullRules::class, 'previewRow'], $events),
            'deferred' => false,
            'remote' => ['version' => null, 'local' => true],
        ], 'json');
    }

    /**
     * Push rules as conditions on events, matching what a push lets through:
     * tags by id on the event, creator organisations by id or UUID. A value
     * that is neither matches nothing, as in the push check.
     *
     * @param array $rules
     * @return array
     */
    private function __pushRuleConditions(array $rules)
    {
        $conditions = [];
        $eventTags = $this->Event->EventTag->table;
        foreach (['OR' => 'IN', 'NOT' => 'NOT IN'] as $op => $sql) {
            $tagIds = array_map('intval', array_filter(array_map('strval', (array)($rules['tags'][$op] ?? [])), 'ctype_digit'));
            if (!empty($tagIds) || ($op === 'OR' && !empty($rules['tags'][$op]))) {
                $conditions[] = sprintf(
                    'Event.id %s (SELECT %s.event_id FROM %s WHERE %s.tag_id IN (%s))',
                    $sql, $eventTags, $eventTags, $eventTags, implode(',', $tagIds ?: [-1])
                );
            }
            $orgs = array_map('strval', (array)($rules['orgs'][$op] ?? []));
            if (empty($orgs)) {
                continue;
            }
            $orgIds = array_map('intval', array_filter($orgs, 'ctype_digit'));
            $uuids = array_values(array_filter($orgs, [Validation::class, 'uuid']));
            if (!empty($uuids)) {
                $orgIds = array_merge($orgIds, array_map('intval', $this->Event->Orgc->find('column', [
                    'fields' => ['id'],
                    'conditions' => ['uuid' => $uuids],
                ])));
            }
            if ($op === 'OR') {
                $conditions[] = ['Event.orgc_id' => $orgIds ?: [-1]];
            } elseif (!empty($orgIds)) {
                $conditions[] = ['NOT' => ['Event.orgc_id' => $orgIds]];
            }
        }
        return $conditions;
    }

    private function __pullRulesServer($id)
    {
        $server = $this->Server->find('first', ['conditions' => ['Server.id' => $id], 'recursive' => -1]);
        if (empty($server)) {
            throw new NotFoundException(__('Invalid server'));
        }
        return $server;
    }

    private function __pullRulesSync(array $server)
    {
        return new ServerSyncTool($server, $this->Server->setupSyncRequest($server));
    }

    private function __pullRulesError($message, $status)
    {
        return new CakeResponse(['body' => JsonTool::encode(['error' => $message]), 'status' => $status, 'type' => 'json']);
    }

    /**
     * @param bool $fresh ask the remote even when a version is cached
     * @return string
     */
    private function __pullRulesVersion(array $server, ServerSyncTool $sync, $fresh = false)
    {
        $key = 'misp:pull_rules:version:' . $server['Server']['id'];
        $redis = RedisTool::init();
        $version = $fresh ? false : $redis->get($key);
        if ($version === false) {
            $version = (string)$sync->info()['version'];
            $redis->setex($key, 600, $version);
        }
        return $version;
    }

    /**
     * The remote's organisations and tag names, as it gives them for sync
     * rules, kept ten minutes: a busy remote has hundreds of thousands of tags.
     */
    private function __pullRulesLists(array $server, ServerSyncTool $sync)
    {
        $key = 'misp:pull_rules:lists:' . $server['Server']['id'];
        $redis = RedisTool::init();
        $cached = $redis->get($key);
        if ($cached !== false) {
            return JsonTool::decode(RedisTool::decompress($cached));
        }
        $lists = $sync->getAvailableSyncFilteringRules()->json();
        $redis->setex($key, 600, RedisTool::compress(JsonTool::encode($lists)));
        return $lists;
    }

    private function __pullRulesSharingGroups(array $server, ServerSyncTool $sync)
    {
        $key = 'misp:pull_rules:sharing_groups:' . $server['Server']['id'];
        $redis = RedisTool::init();
        $cached = $redis->get($key);
        if ($cached !== false) {
            return JsonTool::decode(RedisTool::decompress($cached));
        }
        $index = $sync->sharingGroupIndex()->json();
        $rows = [];
        foreach ($index['response'] ?? $index as $entry) {
            if (isset($entry['SharingGroup']['id'], $entry['SharingGroup']['name'])) {
                $rows[] = [
                    'value' => (string)$entry['SharingGroup']['id'],
                    'label' => $entry['SharingGroup']['name'],
                    'style' => new stdClass(),
                ];
            }
        }
        $redis->setex($key, 600, RedisTool::compress(JsonTool::encode($rows)));
        return $rows;
    }

    /**
     * Saved cluster tag names, labelled from the tag name and this instance's
     * galaxies: a remote's shipped galaxies are the same ones.
     */
    private function __pullRulesClusterRows(array $tagNames)
    {
        $parsed = [];
        foreach ($tagNames as $tagName) {
            $cluster = PullRules::parseClusterTag($tagName);
            if ($cluster !== null) {
                $parsed[$tagName] = $cluster;
            }
        }
        if (empty($parsed)) {
            return [];
        }
        $this->loadModel('Galaxy');
        $galaxies = $this->Galaxy->find('all', [
            'conditions' => ['Galaxy.type' => array_unique(array_column($parsed, 0))],
            'fields' => ['Galaxy.type', 'Galaxy.name', 'Galaxy.icon', 'Galaxy.namespace'],
            'recursive' => -1,
        ]);
        $byType = array_column(array_column($galaxies, 'Galaxy'), null, 'type');
        $rows = [];
        foreach ($parsed as $tagName => [$type, $value]) {
            $galaxy = $byType[$type] ?? null;
            $rows[] = [
                'value' => $tagName,
                'label' => $value,
                'style' => [
                    'galaxy' => $galaxy['name'] ?? $type,
                    'icon' => $galaxy['icon'] ?? null,
                    'galaxy_type' => $type,
                ],
            ];
        }
        return $rows;
    }

    /**
     * Tag colours from this instance where it has the same tag: the remote's
     * list carries names only.
     */
    private function __pullRulesTagColours(array $rows)
    {
        if (empty($rows)) {
            return $rows;
        }
        $this->loadModel('Tag');
        $colours = $this->Tag->find('list', [
            'conditions' => ['Tag.name' => array_column($rows, 'value')],
            'fields' => ['Tag.name', 'Tag.colour'],
        ]);
        $colours = array_change_key_case($colours, CASE_LOWER);
        foreach ($rows as &$row) {
            $colour = $colours[mb_strtolower($row['value'])] ?? null;
            if ($colour !== null) {
                $row['style'] = ['colour' => $colour];
            }
        }
        return $rows;
    }

    private function __remoteEventCount(ServerSyncTool $sync, array $request)
    {
        $response = $sync->eventIndex(array_merge($request, ['limit' => 1, 'page' => 1]));
        $count = $response->getHeader('X-Result-Count');
        if (!is_numeric($count)) {
            throw new Exception(__('The remote did not say how many events match.'));
        }
        return (int)$count;
    }

    public function queryAvailableSyncFilteringRules($serverID)
    {
        if (!$this->_isRest()) {
            throw new MethodNotAllowedException(__('This method can only be access via REST'));
        }
        $server = $this->Server->find('first', ['conditions' => ['Server.id' => $serverID]]);
        if (!$server) {
            throw new NotFoundException(__('Invalid server'));
        }
        $syncFilteringRules = $this->Server->queryAvailableSyncFilteringRules($server);
        return $this->RestResponse->viewData($syncFilteringRules);
    }

    public function getAvailableSyncFilteringRules()
    {
        if (!$this->_isRest()) {
            throw new MethodNotAllowedException(__('This method can only be access via REST'));
        }
        $syncFilteringRules = $this->Server->getAvailableSyncFilteringRules($this->Auth->user());
        return $this->RestResponse->viewData($syncFilteringRules);
    }

    public function cleanModelCaches()
    {
        if (!$this->request->is('post')) {
            throw new MethodNotAllowedException();
        }
        $this->Server->cleanCacheFiles();
        $this->Flash->success('Caches cleared.');
        $this->redirect(array('controller' => 'servers', 'action' => 'serverSettings', 'diagnostics'));
    }

    public function ipUser($input = false)
    {
        $exception = null;
        $params = $this->IndexFilter->harvestParameters(['ip'], $exception, ['fromQuery' => true]);
        if (!empty($params['ip'])) {
            $input = $params['ip'];
        }
        $redis = $this->Server->setupRedis();
        if (!is_array($input)) {
            $input = [$input];
        }
        $users = [];
        foreach ($input as $ip) {
            if (!filter_var($ip, FILTER_VALIDATE_IP)) {
                continue;
            }
            $user_id = $redis->get('misp:ip_user:' . $ip);
            if (empty($user_id)) {
                continue;
            }
            $this->loadModel('User');
            $user = $this->User->find('first', [
                'recursive' => -1,
                'conditions' => ['User.id' => $user_id],
                'contain' => ['Organisation.name']
            ]);
            if (empty($user)) {
                throw new NotFoundException(__('User not found (perhaps it has been removed?).'));
            }
            $users[$ip] = [
                'id' => $user['User']['id'],
                'email' => $user['User']['email'],
            ];
        }
        return $this->RestResponse->viewData($users, $this->response->type());
    }
}
