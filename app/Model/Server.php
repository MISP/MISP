<?php
App::uses('AppModel', 'Model');
App::uses('AnalystData', 'Model');
App::uses('GpgTool', 'Tools');
App::uses('ServerSyncTool', 'Tools');
App::uses('SharingGroup', 'Model');
App::uses('SystemSetting', 'Model');
App::uses('EncryptedValue', 'Tools');
App::uses('GitTool', 'Tools');
App::uses('ProcessTool', 'Tools');

/**
 * @property-read array $serverSettings
 * @property-read array $command_line_functions
 * @property Organisation $Organisation
 * @property User $User
 */
class Server extends AppModel
{
    const SETTING_CRITICAL = 0,
        SETTING_RECOMMENDED = 1,
        SETTING_OPTIONAL = 2;

    // Families whose per-module settings are generated from misp-modules.
    const MODULE_SETTING_FAMILIES = [
        'Enrichment', 'Import', 'Export', 'Action', 'Gathering', 'Cortex'
    ];

    public $name = 'Server';

    public $actsAs = array(
        'AuditLog',
        'SysLogLogable.SysLogLogable' => array(
            'userModel' => 'User',
            'userKey' => 'user_id',
            'change' => 'full'
        ),
        'Trim',
        'Containable'
    );

    public $belongsTo = array(
        'Organisation' => array(
            'className' => 'Organisation',
            'foreignKey' => 'org_id',
        ),
        'RemoteOrg' => array(
            'className' => 'Organisation',
            'foreignKey' => 'remote_org_id',
        )
    );

    public $hasMany = array(
        'SharingGroupServer' => array(
            'className' => 'SharingGroupServer',
            'foreignKey' => 'server_id',
            'dependent'=> true,
        ),
        'User' => array(
            'className' => 'User',
            'foreignKey' => 'server_id',
        ),
    );

    public $displayField = 'url';

    public $validate = array(
        'url' => array(
            'url' => array(
                'rule' => array('validateURL'),
                'message' => 'Please enter a valid base-url.'
            )
        ),
        'authkey' => array(
            'rule' => array('validateAuthkey')
        ),
        'name' => array(
            'rule' => array('notBlank'),
            'allowEmpty' => false,
            'required' => true
        ),
        'org_id' => array(
            'numeric' => array(
                'rule' => array('valueIsID'),
                'allowEmpty' => false,
                'required' => true,
            ),
        ),
        'push' => array(
            'boolean' => array(
                'rule' => array('boolean'),
                //'message' => 'Your custom message here',
                'allowEmpty' => true,
                'required' => false,
                //'last' => false, // Stop validation after this rule
                //'on' => 'create', // Limit validation to 'create' or 'update' operations
            ),
        ),
        'pull' => array(
            'boolean' => array(
                'rule' => array('boolean'),
                //'message' => 'Your custom message here',
                'allowEmpty' => true,
                //'required' => false,
                //'last' => false, // Stop validation after this rule
                //'on' => 'create', // Limit validation to 'create' or 'update' operations
            ),
        ),
        'push_sightings' => array(
            'boolean' => array(
                'rule' => array('boolean'),
                //'message' => 'Your custom message here',
                'allowEmpty' => true,
                'required' => false,
                //'last' => false, // Stop validation after this rule
                //'on' => 'create', // Limit validation to 'create' or 'update' operations
            ),
        ),
        'lastpushedid' => array(
            'numeric' => array(
                'rule' => array('numeric'),
                //'message' => 'Your custom message here',
                'allowEmpty' => true,
                'required' => false,
                //'last' => false, // Stop validation after this rule
                //'on' => 'create', // Limit validation to 'create' or 'update' operations
            ),
        ),
        'lastpulledid' => array(
            'numeric' => array(
                'rule' => array('numeric'),
                //'message' => 'Your custom message here',
                'allowEmpty' => true,
                'required' => false,
                //'last' => false, // Stop validation after this rule
                //'on' => 'create', // Limit validation to 'create' or 'update' operations
            ),
        ),
    );

    public $syncTestErrorCodes = array();

    const MYSQL_RECOMMENDED_SETTINGS = [
        'innodb_buffer_pool_size' => [
            'default' => '134217728',
            'recommended' => '2147483648',
            'explanation' => 'The InnoDB buffer pool is the memory area where caches table and index data reside. It is the most important MySQL setting, in a dedicated server it should be around 3/4 of all the available RAM. In a shared server it should be around 1/2 of the available RAM.',
        ],
        'innodb_dedicated_server' => [
            'default' => '0',
            'recommended' => '',
            'explanation' => 'Set to `1` if the database is running in a dedicated server. The database engine will examine the available memory and dynamically set `innodb_buffer_pool_size`, `innodb_log_file_size`, `innodb_log_files_in_group` and `innodb_flush_method`. It is particularly useful in cloud environments that can be auto-scaled.',
        ],
        'innodb_log_file_size' => [
            'default' => '100663296',
            'recommended' => '629145600',
            'explanation' => 'This parameter determines the fixed size for MySQLs redo logs. Tuning this value affects the crash recovery time and also overall system performance.',
        ],
        'innodb_log_files_in_group' => [
            'default' => '2',
            'recommended' => '2',
            'explanation' => 'Defines the number of log files in the log group.',
        ],
        'innodb_change_buffering' => [
            'default' => 'none',
            'recommended' => 'none',
            'explanation' => 'Whether InnoDB performs change buffering, an optimization that delays write operations to secondary indexes so that the I/O operations can be performed sequentially, enabling it causes extremely long shutdown times for upgrades.',
        ],
        'innodb_io_capacity' => [
            'default' => '200',
            'recommended' => '1000',
            'explanation' => 'Defines the number of I/O operations per second (IOPS) available to InnoDB background tasks, such as flushing pages from the buffer pool and merging data from the change buffer.',
        ],
        'innodb_io_capacity_max' => [
            'default' => '2000',
            'recommended' => '2000',
            'explanation' => 'If flushing activity falls behind, InnoDB can flush more aggressively, at a higher rate of I/O operations per second (IOPS) than defined by the `innodb_io_capacity variable`.',
        ],
        'innodb_stats_persistent' => [
            'default' => 'ON',
            'recommended' => 'ON',
            'explanation' => 'Specifies whether InnoDB index statistics are persisted to disk. Otherwise, statistics may be recalculated frequently which can lead to variations in query execution plans.',
        ],
        'innodb_read_io_threads' => [
            'default' => '4',
            'recommended' => '16',
            'explanation' => 'The number of I/O threads for read operations in InnoDB.',
        ],
        'innodb_write_io_threads' => [
            'default' => '4',
            'recommended' => '4',
            'explanation' => 'The number of I/O threads for write operations in InnoDB.',
        ],
    ];

    public function __construct($id = false, $table = null, $ds = null)
    {
        parent::__construct($id, $table, $ds);

        $this->syncTestErrorCodes = array(
            2 => __('Server unreachable'),
            3 => __('Unexpected error'),
            4 => __('Authentication failed'),
            5 => __('Password change required'),
            6 => __('Terms not accepted')
        );
    }

    public $actions_description = array(
        'verifyGnuPGkeys' => array(
            'title' => 'Verify GnuPG keys',
            'description' => "Run a full validation of all GnuPG keys within this instance's userbase. The script will try to identify possible issues with each key and report back on the results.",
            'url' => '/users/verifyGPG/'
        ),
        'databaseCleanupScripts' => array(
            'title' => 'Database Cleanup Scripts',
            'description' => 'If you run into an issue with an infinite upgrade loop (when upgrading from version ~2.4.50) that ends up filling your database with upgrade script log messages, run the following script.',
            'url' => '/logs/pruneUpdateLogs/'
        ),
        'releaseUpdateLock' => array(
            'title' => 'Release update lock',
            'description' => 'If your database is locked and is not updating, unlock it here.',
            'ignore_disabled' => true,
            'url' => '/servers/releaseUpdateLock/'
        ),
        'normalizeCustomTagsToTaxonomyFormat' => array(
            'title' => 'Normalize custom tags to taxonomy format',
            'description' => 'Transform all custom tags existing in a taxonomy into the taxonomy version',
            'url' => '/taxonomies/normalizeCustomTagsToTaxonomyFormat/'
        ),
    );

    public $validEventIndexFilters = array('searchall', 'searchpublished', 'searchorg', 'searchtag', 'searcheventid', 'searchdate', 'searcheventinfo', 'searchthreatlevel', 'searchdistribution', 'searchanalysis', 'searchattribute');

    public function beforeSave($options = array())
    {
        $server = &$this->data['Server'];
        if (!empty($server['url'])) {
            $server['url'] = rtrim($server['url'], '/');
        }
        if (empty($server['id'])) {
            $max_prio = $this->find('first', array(
                'recursive' => -1,
                'order' => array('Server.priority' => 'DESC'),
                'fields' => array('Server.priority')
            ));
            if (empty($max_prio)) {
                $max_prio = 0;
            } else {
                $max_prio = $max_prio['Server']['priority'];
            }
            $server['priority'] = $max_prio + 1;
        }
        // Encrypt authkey if plain key provided and encryption is enabled
        if (!empty($server['authkey']) && strlen($server['authkey']) === 40) {
            $server['authkey'] = EncryptedValue::encryptIfEnabled($server['authkey']);
        }

        try {
            // Clean caches when remote server setting changed
            $cacheKeys = [
                "misp:event_index:{$this->id}",
                "misp:fetched_sightings:{$this->id}",
                "misp:empty_events:{$this->id}",
            ];
            RedisTool::unlink(RedisTool::init(), $cacheKeys);
        } catch (Exception $e) {
            // ignore
        }

        return true;
    }

    /**
     * @param int|string $technique 'full', 'update', remote event ID or remote event UUID
     * @param ServerSyncTool $serverSync
     * @param bool $force
     * @return array Event UUIDSs or IDs
     * @throws HttpSocketHttpException
     * @throws HttpSocketJsonException
     */
    private function __getEventIdListBasedOnPullTechnique($technique, ServerSyncTool $serverSync, $force = false)
    {
        if ("full" === $technique) {
            // get a list of the event_ids on the server
            $eventIds = $this->getEventIdsFromServer($serverSync, false, false, $force);
            // reverse array of events, to first get the old ones, and then the new ones
            return array_reverse($eventIds);
        } elseif ("update" === $technique) {
            $eventIds = $this->getEventIdsFromServer($serverSync, false, true,  $force);
            $eventModel = ClassRegistry::init('Event');
            $localEventUuids = $eventModel->find('column', array(
                'fields' => array('Event.uuid'),
            ));
            return array_intersect($eventIds, $localEventUuids);
        } elseif (is_numeric($technique)) {
            return array(intval($technique));
        } elseif (Validation::uuid($technique)) {
            return array($technique);
        }
        throw new InvalidArgumentException("Invalid pull technique `$technique`.");
    }

    /**
     * @param array $event
     * @param array $server
     * @param array $user
     * @param array $pullRules
     * @return bool Return true if event was emptied by pull rules
     */
    private function __updatePulledEventBeforeInsert(array &$event, array $server, array $user, array $pullRules, $remoteUser = false)
    {
        $pullRulesEmptiedEvent = false;
        // we have an Event array
        // The event came from a pull, so it should be locked.
        $event['Event']['locked'] = true;
        if (!isset($event['Event']['distribution'])) { // version 1
            $event['Event']['distribution'] = '1';
        }
        // Distribution
        $downgrade = empty(Configure::read('MISP.host_org_id')) || !$server['Server']['internal'] ||  Configure::read('MISP.host_org_id') != $server['Server']['org_id'] || empty($remoteUser['Role']['perm_sync_internal']);
        if ($downgrade) {
            switch ($event['Event']['distribution']) {
                case 1:
                    // if community only, downgrade to org only after pull
                    $event['Event']['distribution'] = '0';
                    break;
                case 2:
                    // if connected communities downgrade to community only
                    $event['Event']['distribution'] = '1';
                    break;
            }

            $filterOnTypeEnabled = !empty(Configure::read('MISP.enable_synchronisation_filtering_on_type'));
            $attributeTypeFilteringEnabled = $filterOnTypeEnabled && !empty($pullRules['type_attributes']['NOT']);

            if (isset($event['Event']['Attribute'])) {
                $originalCount = count($event['Event']['Attribute']);
                foreach ($event['Event']['Attribute'] as $key => $attribute) {
                    if ($attributeTypeFilteringEnabled && in_array($attribute['type'], $pullRules['type_attributes']['NOT'], true)) {
                        unset($event['Event']['Attribute'][$key]);
                        continue;
                    }
                    switch ($attribute['distribution']) {
                        case '1':
                            $event['Event']['Attribute'][$key]['distribution'] = '0';
                            break;
                        case '2':
                            $event['Event']['Attribute'][$key]['distribution'] = '1';
                            break;
                    }

                }
                if ($attributeTypeFilteringEnabled && $originalCount > 0 && empty($event['Event']['Attribute'])) {
                    $pullRulesEmptiedEvent = true;
                }
            }

            if (isset($event['Event']['Object'])) {
                $originalObjectCount = count($event['Event']['Object']);
                foreach ($event['Event']['Object'] as $i => $object) {
                    if (
                        $filterOnTypeEnabled &&
                        !empty($pullRules['type_objects']['NOT']) &&
                        in_array($object['template_uuid'], $pullRules['type_objects']['NOT'], true)
                    ) {
                        unset($event['Event']['Object'][$i]);
                        continue;
                    }
                    switch ($object['distribution']) {
                        case '1':
                            $event['Event']['Object'][$i]['distribution'] = '0';
                            break;
                        case '2':
                            $event['Event']['Object'][$i]['distribution'] = '1';
                            break;
                    }
                    if (isset($object['Attribute'])) {
                        $originalAttributeCount = count($object['Attribute']);
                        foreach ($object['Attribute'] as $j => $a) {
                            if ($attributeTypeFilteringEnabled && in_array($a['type'], $pullRules['type_attributes']['NOT'], true)) {
                                unset($event['Event']['Object'][$i]['Attribute'][$j]);
                                continue;
                            }
                            switch ($a['distribution']) {
                                case '1':
                                    $event['Event']['Object'][$i]['Attribute'][$j]['distribution'] = '0';
                                    break;
                                case '2':
                                    $event['Event']['Object'][$i]['Attribute'][$j]['distribution'] = '1';
                                    break;
                            }

                        }
                        if ($attributeTypeFilteringEnabled && $originalAttributeCount > 0 && empty($event['Event']['Object'][$i]['Attribute'])) {
                            unset($event['Event']['Object'][$i]); // Object is empty, get rid of it
                        }
                    }
                }
                if ($filterOnTypeEnabled && $originalObjectCount > 0 && empty($event['Event']['Object'])) {
                    $pullRulesEmptiedEvent = true;
                }
            }
            if (isset($event['Event']['EventReport'])) {
                foreach ($event['Event']['EventReport'] as $key => $r) {
                    switch ($r['distribution']) {
                        case '1':
                            $event['Event']['EventReport'][$key]['distribution'] = '0';
                            break;
                        case '2':
                            $event['Event']['EventReport'][$key]['distribution'] = '1';
                            break;
                    }
                }
            }
        }

        $event['Event'] = AnalystData::updatePulledNested($event['Event'], $downgrade);
        foreach (['Attribute', 'Object', 'EventReport'] as $scope) {
            if (empty($event['Event'][$scope])) {
                continue;
            }
            foreach ($event['Event'][$scope] as $k => $element) {
                $event['Event'][$scope][$k] = AnalystData::updatePulledNested($element, $downgrade);
                if ($scope === 'Object' && !empty($element['Attribute'])) {
                    foreach ($element['Attribute'] as $j => $attribute) {
                        $event['Event']['Object'][$k]['Attribute'][$j] = AnalystData::updatePulledNested($attribute, $downgrade);
                    }
                }
            }
        }

        // Distribution, set reporter of the event, being the admin that initiated the pull
        $event['Event']['user_id'] = $user['id'];

        return $pullRulesEmptiedEvent;
    }

    /**
     * @param array $event
     * @return bool True if event is not empty
     */
    private function __checkIfEventSaveAble(array $event)
    {
        if (!empty($event['Event']['Attribute'])) {
            foreach ($event['Event']['Attribute'] as $attribute) {
                if (empty($attribute['deleted'])) {
                    return true;
                }
            }
        }
        if (!empty($event['Event']['Object'])) {
            foreach ($event['Event']['Object'] as $object) {
                if (!empty($object['deleted'])) {
                    continue;
                }
                if (!empty($object['Attribute'])) {
                    foreach ($object['Attribute'] as $attribute) {
                        if (empty($attribute['deleted'])) {
                            return true;
                        }
                    }
                }
            }
        }
        if (!empty($event['Event']['EventReport'])) {
            foreach ($event['Event']['EventReport'] as $report) {
                if (empty($report['deleted'])) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * @param array $event
     * @param int|string $eventId
     * @param array $successes
     * @param array $fails
     * @param Event $eventModel
     * @param array $server
     * @param array $user
     * @param int $jobId
     * @param bool $force
     * @param HttpSocketResponseExtended $response
     * @return false|void
     * @throws Exception
     */
    private function __checkIfPulledEventExistsAndAddOrUpdate($event, $eventId, &$successes, &$fails, Event $eventModel, $server, $user, $jobId, $force = false, $response)
    {
        // check if the event already exist (using the uuid)
        $existingEvent = $eventModel->find('first', [
            'conditions' => ['Event.uuid' => $event['Event']['uuid']],
            'recursive' => -1,
            'fields' => ['id', 'uuid', 'locked', 'protected'],
            'contain' => ['CryptographicKey']
        ]);
        $passAlong = $server['Server']['id'];
        $peer = sprintf(
            'server #%s (%s)',
            $server['Server']['id'],
            $server['Server']['name'] ?? ''
        );
        if (!$existingEvent) {
            // add data for newly imported events
            // An internal link needs no signature
            $fingerprint = true;
            if (!$server['Server']['internal'] && isset($event['Event']['protected']) && $event['Event']['protected']) {
                $fingerprint = $eventModel->CryptographicKey->validateProtectedEvent($response->body, $user, $response->getHeader('x-pgp-signature'), $event, $response->getHeader('x-pgp-signature-v2'), $peer);
                if (!$fingerprint) {
                    $fails[$eventId] = __('Event failed the validation checks. The remote instance claims that the event can be signed with a valid key which is sus.');
                    return false;
                }
            }
            $created_id = 0;
            $validationIssues = array();
            $result = $eventModel->_add($event, true, $user, $server['Server']['org_id'], $passAlong, true, $jobId, $created_id, $validationIssues, $fingerprint);
            if ($result) {
                $successes[] = $eventId;
                if ($this->pubToZmq('event')) {
                    $pubSubTool = $this->getPubSubTool();
                    $pubSubTool->event_save(array('Event' => $eventId, 'Server' => $server['Server']['id']), 'add_from_connected_server');
                }
            } else {
                $fails[$eventId] = __('Failed (partially?) because of validation errors: ') . json_encode($eventModel->validationErrors);
            }
        } else {
            if (!$existingEvent['Event']['locked'] && !$server['Server']['internal']) {
                $fails[$eventId] = __('Blocked an edit to an event that was created locally. This can happen if a synchronised event that was created on this instance was modified by an administrator on the remote side.');
            } else {
                if (!$server['Server']['internal'] && $existingEvent['Event']['protected']) {
                    if (!$eventModel->CryptographicKey->validateProtectedEvent($response->body, $user, $response->getHeader('x-pgp-signature'), $existingEvent, $response->getHeader('x-pgp-signature-v2'), $peer)) {
                        $fails[$eventId] = __('Event failed the validation checks. The remote instance claims that the event can be signed with a valid key which is sus.');
                        return false;
                    }
                }
                $result = $eventModel->_edit($event, $user, $existingEvent['Event']['id'], $jobId, $passAlong, $force);
                if ($result === true) {
                    $successes[] = $eventId;
                    if ($this->pubToZmq('event')) {
                        $pubSubTool = $this->getPubSubTool();
                        $pubSubTool->event_save(array('Event' => $eventId, 'Server' => $server['Server']['id']), 'edit_from_connected_server');
                    }
                } elseif (isset($result['error'])) {
                    $fails[$eventId] = $result['error'];
                } else {
                    $fails[$eventId] = json_encode($result);
                }
            }
        }
    }

    /**
     * @param int|string $eventId Event ID or UUID
     * @param array $successes
     * @param array $fails
     * @param Event $eventModel
     * @param ServerSyncTool $serverSync
     * @param array $user
     * @param int $jobId
     * @param bool $force
     * @return bool
     */
    private function __pullEvent($eventId, array &$successes, array &$fails, Event $eventModel, ServerSyncTool $serverSync, $user, $jobId, $force = false)
    {
        $params = [
            'deleted' => [0, 1],
            'excludeGalaxy' => 1,
            'includeEventCorrelations' => 0, // we don't need remote correlations
            'includeFeedCorrelations' => 0,
            'includeWarninglistHits' => 0, // we don't need remote warninglist hits
            'noSightings' => 1
        ];
        if (empty($serverSync->server()['Server']['internal'])) {
            $params['excludeLocalTags'] = 1;
        }
        try {
            $response = $serverSync->fetchEvent($eventId, $params);
            $event = $response->json();
        } catch (Exception $e) {
            $this->logException("Failed to download the event $eventId from remote server {$serverSync->serverId()} '{$serverSync->serverName()}'", $e);
            $fails[$eventId] = __('failed downloading the event');
            return false;
        }

        $remoteUser = $serverSync->cachedUserInfo();
        $pullRulesEmptiedEvent = $this->__updatePulledEventBeforeInsert($event, $serverSync->server(), $user, $serverSync->pullRules(), $remoteUser);

        if (!$this->__checkIfEventSaveAble($event)) {
            if (!$pullRulesEmptiedEvent) { // The event is empty because of the filtering rule. This is not considered a failure
                $fails[$eventId] = __('Empty event detected.');
                $this->addEmptyEvent($serverSync->serverId(), $event);
            }
            return false;
        }
        try {
            $this->__checkIfPulledEventExistsAndAddOrUpdate($event, $eventId, $successes, $fails, $eventModel, $serverSync->server(), $user, $jobId, $force, $response);
        } catch (Exception $e) {
            $title = __('Pulling an event (#%s) from Server #%s has failed. The sync process was not interrupted.', $eventId, $serverSync->serverId());
            $this->loadLog()->createLogEntry(
                $user,
                'error',
                'Server',
                $serverSync->serverId(),
                $title, $e->getMessage());
        }
        return true;
    }

    /**
     * @param array $user
     * @param string $technique
     * @param array $server
     * @param int|false $jobId
     * @param bool $force
     * @return array|string
     * @throws HttpSocketHttpException
     * @throws HttpSocketJsonException
     * @throws JsonException
     * @throws Exception
     */
    public function pull(array $user, $technique, array $server, $jobId = false, $force = false)
    {
        return SharingGroup::captureRemote($server, function () use ($user, $technique, $server, $jobId, $force) {
            return $this->__pull($user, $technique, $server, $jobId, $force);
        });
    }

    private function __pull(array $user, $technique, array $server, $jobId, $force)
    {
        if ($jobId) {
            Configure::write('CurrentUserId', $user['id']);
            $job = ClassRegistry::init('Job');
            $email = "Scheduled job";
        } else {
            $email = $user['email'];
        }

        $serverSync = new ServerSyncTool($server, $this->setupSyncRequest($server));
        try {
            $server['Server']['version'] = $serverSync->info()['version'];
        } catch (Exception $e) {
            $this->logException("Could not get remote server `{$serverSync->serverName()}` version.", $e);
            if ($e instanceof HttpSocketHttpException && $e->getCode() === 403) {
                $message = __('Not authorised. This is either due to an invalid auth key, or due to the sync user not having authentication permissions enabled on the remote server. Another reason could be an incorrect sync server setting.');
            } else {
                $message = $e->getMessage();
            }
            $title = 'Failed pull from ' . $server['Server']['url'] . ' initiated by ' . $email;
            $this->loadLog()->createLogEntry($user, 'error', 'Server', $server['Server']['id'], $title, $message);
            return $message;
        }

        $pulledClusters = 0;
        if (!empty($server['Server']['pull_galaxy_clusters'])) {
            $this->GalaxyCluster = ClassRegistry::init('GalaxyCluster');
            if ($jobId) {
                $job->saveProgress($jobId, $technique === 'pull_relevant_clusters' ? __('Pulling relevant galaxy clusters.') : __('Pulling galaxy clusters.'));
            }
            $pulledClusters = $this->GalaxyCluster->pullGalaxyClusters($user, $serverSync, $technique);
            if ($technique === 'pull_relevant_clusters') {
                if ($jobId) {
                    $job->saveStatus($jobId, true, 'Pulling complete.');
                }
                return array(array(), array(), 0, 0, $pulledClusters);
            }
            if ($jobId) {
                $job->saveProgress($jobId, 'Pulling events.', 10);
            }
        }

        $serverSync->debug("Pulling event list with technique $technique");

        try {
            $eventIds = $this->__getEventIdListBasedOnPullTechnique($technique, $serverSync, $force);
        } catch (Exception $e) {
            $this->logException("Could not fetch event IDs from server `{$server['Server']['name']}`.", $e);
            if ($e instanceof HttpSocketHttpException && $e->getCode() === 403) {
                $message = __('Not authorised. This is either due to an invalid auth key, or due to the sync user not having authentication permissions enabled on the remote server. Another reason could be an incorrect sync server setting.');
            } else {
                $message = $e->getMessage();
            }
            $title = 'Failed pull from ' . $server['Server']['url'] . ' initiated by ' . $email;
            $this->loadLog()->createLogEntry($user, 'error', 'Server', $server['Server']['id'], $title, $message);
            return $message;
        }

        /** @var Event $eventModel */
        $eventModel = ClassRegistry::init('Event');
        $successes = [];
        $fails = [];
        // now process the $eventIds to pull each of the events sequentially
        if (!empty($eventIds)) {
            // download each event
            if ($jobId) {
                $job->saveProgress($jobId, __n('Pulling %s event.', 'Pulling %s events.', count($eventIds), count($eventIds)));
            }
            foreach ($eventIds as $k => $eventId) {
                $serverSync->debug("Pulling event $eventId");
                $this->__pullEvent($eventId, $successes, $fails, $eventModel, $serverSync, $user, $jobId, $force);
                if ($jobId && $k % 10 === 0) {
                    $job->saveProgress($jobId, null, 10 + 40 * (($k + 1) / count($eventIds)));
                }
            }
            foreach ($fails as $eventid => $message) {
                $this->loadLog()->createLogEntry($user, 'pull', 'Server', $serverSync->serverId(), "Failed to pull event #$eventid.", 'Reason: ' . $message);
            }
        }
        if ($jobId) {
            $job->saveProgress($jobId, 'Pulling proposals.', 50);
        }
        $pulledProposals = $pulledSightings = $pulledAnalystData = $pulledCollections = 0;
        if ($technique === 'full' || $technique === 'update') {
            $pulledProposals = $eventModel->ShadowAttribute->pullProposals($user, $serverSync);

            if ($jobId) {
                $job->saveProgress($jobId, 'Pulling sightings.', 75);
            }

            $pulledSightings = $eventModel->Sighting->pullSightings($user, $serverSync);

            if ($jobId) {
                $job->saveProgress($jobId, 'Pulling analyst data.', 87);
            }

            $this->AnalystData = ClassRegistry::init('AnalystData');
            $pulledAnalystData = $this->AnalystData->pull($user, $serverSync);

            // Collections: gated on the per-server pull_collections toggle (T1.2) AND
            // feature negotiation (isSupported reads the already-cached remote info, so no
            // extra round-trip) — an older peer without the capability is skipped silently.
            // Collection::pull re-checks isSupported and owns the downgrade/locked/D6 rules.
            if (!empty($server['Server']['pull_collections']) && $serverSync->isSupported(ServerSyncTool::FEATURE_COLLECTION_SYNC)) {
                if ($jobId) {
                    $job->saveProgress($jobId, 'Pulling collections.', 90);
                }
                $this->Collection = ClassRegistry::init('Collection');
                $pulledCollections = $this->Collection->pull($user, $serverSync);
            }
        }
        if ($jobId) {
            $job->saveStatus($jobId, true, 'Pull completed.');
        }

        $change = sprintf(
            '%s events, %s proposals, %s sightings, %s galaxy clusters, %s analyst data and %s collections pulled or updated. %s events failed or didn\'t need an update.',
            count($successes),
            $pulledProposals,
            $pulledSightings,
            $pulledClusters,
            $pulledAnalystData,
            $pulledCollections,
            count($fails)
        );
        $this->loadLog()->createLogEntry($user, 'pull', 'Server', $server['Server']['id'], 'Pull from ' . $server['Server']['url'] . ' initiated by ' . $email, $change);
        return [$successes, $fails, $pulledProposals, $pulledSightings, $pulledClusters, $pulledAnalystData, $pulledCollections];
    }

    public function filterRuleToParameter($filter_rules)
    {
        $final = array();
        if (empty($filter_rules)) {
            return $final;
        }
        $filter_rules = $this->jsonDecode($filter_rules);
        $url_params = array();
        foreach ($filter_rules as $field => $rules) {
            $temp = array();
            if ($field === 'url_params') {
                $url_params = empty($rules) ? [] : $this->jsonDecode($rules);
            } else {
                foreach ($rules as $operator => $elements) {
                    foreach ($elements as $k => $element) {
                        if ($operator === 'NOT') {
                            $element = '!' . $element;
                        }
                        if (!empty($element)) {
                            $temp[] = $element;
                        }
                    }
                }
                if (!empty($temp)) {
                    $final[substr($field, 0, strlen($field) -1)] = $temp;
                }
            }
        }
        if (!empty($url_params)) {
            $final = array_merge_recursive($final, $url_params);
        }
        return $final;
    }

    /**
     * fetchCustomClusterIdsFromServer Fetch custom-published remote clusters' UUIDs and versions
     *
     * @param ServerSyncTool $serverSync
     * @param array $conditions
     * @return array The list of clusters
     * @throws JsonException|HttpSocketHttpException|HttpSocketJsonException
     */
    private function fetchCustomClusterIdsFromServer(ServerSyncTool $serverSync, array $conditions = [])
    {
        $filterRules = [
            'published' => 1,
            'minimal' => 1,
            'custom' => 1,
        ];
        $filterRules = array_merge($filterRules, $conditions);
        $clusterArray = $serverSync->galaxyClusterSearch($filterRules)->json();
        if (isset($clusterArray['response'])) {
            $clusterArray = $clusterArray['response'];
        }
        return $clusterArray;
    }

    /**
     * fetchUUIDsFromServer Fetch remote analyst datas' UUIDs and timestamp
     *
     * @param ServerSyncTool $serverSync
     * @param array $conditions
     * @return array The list of analyst data
     * @throws JsonException|HttpSocketHttpException|HttpSocketJsonException
     */
    public function fetchUUIDsFromServer(ServerSyncTool $serverSync, array $conditions = [])
    {
        $filterRules = $conditions;
        $dataArray = $serverSync->fetchIndexMinimal($filterRules)->json();
        if (isset($dataArray['response'])) {
            $dataArray = $dataArray['response'];
        }
        return $dataArray;
    }

    /**
     * filterAnalystDataForPush Send a candidate data to be pushed and returns the list of accepted entries
     *
     * @param ServerSyncTool $serverSync
     * @param array $conditions
     * @return array The list of analyst data
     * @throws JsonException|HttpSocketHttpException|HttpSocketJsonException
     */
    public function filterAnalystDataForPush(ServerSyncTool $serverSync, array $candidates = [])
    {
        $dataArray = $serverSync->filterAnalystDataForPush($candidates)->json();
        if (isset($dataArray['response'])) {
            $dataArray = $dataArray['response'];
        }
        return $dataArray;
    }

    /**
     * Get a list of cluster IDs that are present on the remote server and returns clusters that should be pulled
     *
     * @param ServerSyncTool $serverSync
     * @param bool $onlyUpdateLocalCluster If set to true, only cluster present locally will be returned
     * @param array $eligibleClusters Array of cluster present locally that could potentially be updated. Linked to $onlyUpdateLocalCluster
     * @param array $conditions Conditions to be sent to the remote server while fetching accessible clusters IDs
     * @return array List of cluster UUIDs to be pulled
     * @throws HttpSocketHttpException
     * @throws HttpSocketJsonException
     * @throws JsonException
     */
    public function getEligibleClusterIdsFromServerForPull(ServerSyncTool $serverSync, $onlyUpdateLocalCluster=true, array $eligibleClusters=array(), array $conditions=array())
    {
        $serverSync->debug("Fetching eligible clusters for pull: " . JsonTool::encode($conditions));

        if ($onlyUpdateLocalCluster && empty($eligibleClusters)) {
            return []; // no clusters for update
        }

        $clusterArray = $this->fetchCustomClusterIdsFromServer($serverSync, $conditions=$conditions);
        if (empty($clusterArray)) {
            return []; // empty remote clusters
        }

        /** @var GalaxyClusterBlocklist $GalaxyClusterBlocklist */
        $GalaxyClusterBlocklist = ClassRegistry::init('GalaxyClusterBlocklist');

        if (!$onlyUpdateLocalCluster) {
            /** @var GalaxyCluster $GalaxyCluster */
            $GalaxyCluster = ClassRegistry::init('GalaxyCluster');
            // Do not fetch clusters with the same or newer version that already exists on local instance
            $eligibleClusters = $GalaxyCluster->find('list', [
                'conditions' => ['GalaxyCluster.uuid' => array_column(array_column($clusterArray, 'GalaxyCluster'), 'uuid')],
                'fields' => ['GalaxyCluster.uuid', 'GalaxyCluster.version'],
            ]);
        }

        $clustersForPull = [];
        foreach ($clusterArray as $cluster) {
            $clusterUuid = $cluster['GalaxyCluster']['uuid'];

            if ($GalaxyClusterBlocklist->checkIfBlocked($clusterUuid)) {
                continue; // skip blocked clusters
            }

            if (isset($eligibleClusters[$clusterUuid])) {
                $localVersion = $eligibleClusters[$clusterUuid];
                if ($localVersion < $cluster['GalaxyCluster']['version']) {
                    $clustersForPull[] = $clusterUuid;
                }
            } elseif (!$onlyUpdateLocalCluster) {
                $clustersForPull[] = $clusterUuid;
            }
        }
        return $clustersForPull;
    }

    /**
     * Get an array of cluster_ids that are present on the remote server and returns clusters that should be pushed.
     * @param ServerSyncTool $serverSync
     * @param array $localClusters
     * @param array $conditions
     * @return array
     * @throws HttpSocketHttpException
     * @throws HttpSocketJsonException
     * @throws JsonException
     */
    private function getEligibleClusterIdsFromServerForPush(ServerSyncTool $serverSync, array $localClusters=array(), array $conditions=array())
    {
        $serverSync->debug("Fetching eligible clusters for push: " . JsonTool::encode($conditions));
        $clusterArray = $this->fetchCustomClusterIdsFromServer($serverSync, $conditions=$conditions);
        $keyedClusterArray = Hash::combine($clusterArray, '{n}.GalaxyCluster.uuid', '{n}.GalaxyCluster.version');
        if (!empty($localClusters)) {
            foreach ($localClusters as $k => $localCluster) {
                if (isset($keyedClusterArray[$localCluster['GalaxyCluster']['uuid']])) {
                    $remoteVersion = $keyedClusterArray[$localCluster['GalaxyCluster']['uuid']];
                    if ($localCluster['GalaxyCluster']['version'] <= $remoteVersion) {
                        unset($localClusters[$k]);
                    }
                }
            }
        }
        return $localClusters;
    }

    /**
     * @param ServerSyncTool $serverSync
     * @param bool $ignoreFilterRules Ignore defined server pull rules
     * @param array $pagination Optional ['page' => int, 'limit' => int]. When set,
     *                          a single ordered page is requested instead of the
     *                          whole index (see getEventIdsFromServer()).
     * @param int|null $resultCount Set to the remote's X-Result-Count, or null
     *                              when unknown (e.g. served from cache).
     * @return array
     * @throws HttpSocketHttpException
     * @throws HttpSocketJsonException
     * @throws JsonException
     * @throws RedisException
     */
    public function getEventIndexFromServer(ServerSyncTool $serverSync, $ignoreFilterRules = false, array $pagination = [], &$resultCount = null)
    {
        $resultCount = null;
        if (!$ignoreFilterRules) {
            $filterRules = $this->filterRuleToParameter($serverSync->server()['Server']['pull_rules']);
            if (!empty($filterRules['org']) && !$serverSync->isSupported(ServerSyncTool::FEATURE_ORG_RULE)) {
                $filterRules['org'] = implode('|', $filterRules['org']);
            }
        } else {
            $filterRules = [];
        }
        $filterRules['minimal'] = 1;
        $filterRules['published'] = 1;
        if ($serverSync->server()['Server']['internal']) {
            $filterRules['include_event_tags_fingerprint'] = 1;
        }

        // When paginating, ask the remote for a single ordered page. The sort key
        // is mandatory and must be unique: the remote applies LIMIT/OFFSET to the
        // minimal index with no implicit ordering, so without an explicit unique
        // sort (Event.id) page boundaries could skip or duplicate events. The
        // filter rules above are still applied per page, so the union of pages is
        // exactly the same set the non-paginated request would have returned.
        $paginated = !empty($pagination);
        if ($paginated) {
            $filterRules['page'] = $pagination['page'];
            $filterRules['limit'] = $pagination['limit'];
            $filterRules['sort'] = 'id';
            $filterRules['direction'] = 'asc';
        }

        // Fetch event index from cache if exists and is not modified on server.
        // Paginated requests are cached per page so each page can be revalidated
        // independently by its own ETag.
        $cacheSuffix = $paginated ? ":page:{$pagination['page']}:{$pagination['limit']}" : '';
        $etagCacheKey = "misp:event_index_cache:etag:{$serverSync->serverId()}{$cacheSuffix}";
        $contentCacheKey = "misp:event_index_cache:content:{$serverSync->serverId()}{$cacheSuffix}";
        $redis = RedisTool::init();
        $cacheEtag = $redis->get($etagCacheKey);
        if ($cacheEtag) {
            $serverSync->debug("Event index loaded from Redis cache with etag $cacheEtag");
        } else {
            $cacheEtag = '""';  // Provide empty ETag, so MISP will compute ETag for returned data
        }

        $response = $serverSync->eventIndex($filterRules, $cacheEtag);

        if ($response->isNotModified() && $cacheEtag !== '""') {
            $eventIndexFromCache = $redis->get($contentCacheKey);
            if ($eventIndexFromCache) {
                $eventIndexFromCache = RedisTool::decompress($eventIndexFromCache);
                return JsonTool::decode($eventIndexFromCache);
            }
        }

        $count = $response->getHeader('X-Result-Count');
        if (is_numeric($count)) {
            $resultCount = (int)$count;
        }

        $eventIndex = $response->json();

        // Save to cache for 24 hours if ETag provided. Empty pages are not
        // cached: a 304 has no X-Result-Count to tell a filtered page from the end.
        $etag = $response->getHeader('etag');
        if ($etag && !empty($eventIndex)) {
            $serverSync->debug("Event index from remote server has different etag $etag, saving to cache");
            $data = RedisTool::compress($response->body);
            $redis->setex($etagCacheKey, 3600 * 24, $etag);
            $redis->setex($contentCacheKey, 3600 * 24, $data);
            unset($data);
        }

        // correct $eventArray if just one event, probably this response returns old MISP
        if (isset($eventIndex['id'])) {
            $eventIndex = [$eventIndex];
        }

        return $eventIndex;
    }

    /**
     * @param array $events
     * @return void
     */
    private function removeOlderEvents(array &$events, $server=null)
    {
        // Only internal sync re-pulls an already-synced event when its local tags
        // differ (see areLocalTagsDifferent below). For every other connection the
        // tags are never consulted, so we must not load them: eagerly hydrating the
        // full Tag model for every local event here - potentially the whole events
        // table on the count > 10000 branch - was the cause of the pull memory
        // blow-up (#10881). When tags are needed we fetch only the few fields the
        // comparison actually reads.
        $isInternal = $server !== null && !empty($server['Server']['internal']);
        $conditions = (count($events) > 10000) ? [] : ['Event.uuid' => array_column($events, 'uuid')];
        $this->Event = ClassRegistry::init('Event');
        $findOptions = [
            'recursive' => -1,
            'conditions' => $conditions,
            'fields' => ['Event.uuid', 'Event.timestamp', 'Event.locked'],
        ];
        if ($isInternal) {
            $findOptions['contain'] = [
                'EventTag' => [
                    'fields' => ['EventTag.event_id', 'EventTag.tag_id', 'EventTag.local', 'EventTag.relationship_type'],
                    'Tag' => ['fields' => ['Tag.id', 'Tag.name']],
                ],
            ];
        }
        $localEvents = $this->Event->find('all', $findOptions);
        $reindexed = [];
        foreach ($localEvents as $item) {
            $event = $item['Event'];
            if ($isInternal) {
                $event['EventTag'] = $item['EventTag'] ?? [];
            }
            $reindexed[$event['uuid']] = $event;
        }
        $localEvents = $reindexed;
        foreach ($events as $k => $event) {
            $uuid = $event['uuid'];
            
            if (isset($localEvents[$uuid])) {
                $isUnlocked = !$localEvents[$uuid]['locked'];

                $localTs = (int)$localEvents[$uuid]['timestamp'];
                $incomingTs = (int)$event['timestamp'];

                if ($isInternal) {
                    $localEventTagsFingerprint = $this->Event->getTagsFingerprint($localEvents[$uuid]['EventTag']);
                    $eventTagsFingerprint = $event['event_tags_fingerprint'] ?? null;

                    $sameFingerprint =
                        $eventTagsFingerprint === null || // If the remote doesn't provide a fingerprint, skip
                        $localEventTagsFingerprint === $eventTagsFingerprint;

                    $shouldDiscard =
                        $isUnlocked ||
                        ($localTs > $incomingTs) || // strictly newer local event
                        (
                            $localTs === $incomingTs && // same timestamp handling
                            $sameFingerprint
                        );
                } else {
                    $shouldDiscard =
                        $isUnlocked ||
                        ($localTs >= $incomingTs); // same timestamp handling
                }
                if ($shouldDiscard) {
                    unset($events[$k]);
                }
            }
        }
    }

    /**
     * @param int $serverId
     * @param array $event
     * @return void
     * @throws RedisException
     */
    private function addEmptyEvent($serverId, array $event)
    {
        $emptyEventKey = "{$event['Event']['uuid']}:{$event['Event']['timestamp']}";
        $redis = RedisTool::init();
        $redis->sAdd("misp:empty_events:$serverId", $emptyEventKey);
        $redis->expire("misp:empty_events:$serverId", 24 * 3600);
    }

    /**
     * Remove from $events array events, that was already fetched before and was empty.
     * @param int $serverId
     * @param array $events
     * @return void
     */
    private function removeEmptyEvents($serverId, array &$events)
    {
        try {
            $emptyEvents = RedisTool::init()->sMembers("misp:empty_events:$serverId");
        } catch (Exception $e) {
            return;
        }
        if (empty($emptyEvents)) {
            return;
        }
        $emptyEvents = array_flip($emptyEvents);
        foreach ($events as $k => $event) {
            if (isset($emptyEvents["{$event['uuid']}:{$event['timestamp']}"])) {
                unset($events[$k]);
            }
        }
    }

    /**
     * Get an array of event UUIDs that are present on the remote server.
     *
     * @param ServerSyncTool $serverSync
     * @param bool $all
     * @param bool $ignoreFilterRules Ignore defined server pull rules
     * @param bool $force If true, returns all events regardless their update timestamp
     * @return array Array of event UUIDs.
     * @throws HttpSocketHttpException
     * @throws HttpSocketJsonException
     * @throws InvalidArgumentException
     */
    private function getEventIdsFromServer(ServerSyncTool $serverSync, $all = false, $ignoreFilterRules = false, $force = false)
    {
        // The remote index is fetched one page at a time and each page is run
        // through the exact same filter pipeline as before, so the accumulated set
        // of UUIDs is identical to the previous whole-index implementation - only
        // the peak memory changes, from "the entire index at once" to "one page".
        // Keeping the page at/below 10000 also lets removeOlderEvents() use its
        // cheap `Event.uuid IN (...)` branch instead of scanning the whole local
        // events table (#10881).
        $pageSize = (int)Configure::read('MISP.event_index_pull_chunk_size');
        if ($pageSize <= 0) {
            $pageSize = 10000;
        }

        if (!$all) {
            if (Configure::read('MISP.enableEventBlocklisting') !== false) {
                $this->EventBlocklist = ClassRegistry::init('EventBlocklist');
            }
            if (Configure::read('MISP.enableOrgBlocklisting') !== false) {
                $this->OrgBlocklist = ClassRegistry::init('OrgBlocklist');
            }
        }

        $eventUuids = []; // keyed by uuid for O(1) dedup, insertion order preserved
        $page = 1;
        $previousMaxId = null;
        while (true) {
            $eventArray = $this->getEventIndexFromServer($serverSync, $ignoreFilterRules, ['page' => $page, 'limit' => $pageSize], $remoteCount);
            $fetched = count($eventArray);
            // The remote drops protected events after paging, so a short or even
            // empty page is not the end. X-Result-Count is counted before that
            // filter; without it (cached page) only an empty page proves the end.
            $lastPage = $remoteCount === null ? $fetched === 0 : $page * $pageSize >= $remoteCount;
            if ($fetched === 0) {
                if ($lastPage) {
                    break;
                }
                $page++;
                continue;
            }
            // A remote that does not honour the limit (older instance) returns the
            // whole index in one response. Detecting more rows than we asked for
            // tells us this page already is the complete set: process it and stop,
            // which reproduces the previous non-paginated behaviour exactly.
            $remoteIgnoredPagination = $fetched > $pageSize;
            // Safety net against a remote that honours `limit` but ignores `page`
            // (would otherwise loop forever): the minimal index is sorted by
            // Event.id asc, so the max id must strictly advance between pages.
            $maxId = (int)max(array_column($eventArray, 'id'));
            $notAdvancing = ($previousMaxId !== null && $maxId <= $previousMaxId);
            $previousMaxId = $maxId;

            if (!$all) {
                if (!empty($this->EventBlocklist)) {
                    $this->EventBlocklist->removeBlockedEvents($eventArray);
                }
                if (!empty($this->OrgBlocklist)) {
                    $this->OrgBlocklist->removeBlockedEvents($eventArray);
                }
                foreach ($eventArray as $k => $event) {
                    if (1 != $event['published']) {
                        unset($eventArray[$k]); // do not keep non-published events
                    }
                }
                if (!$force) {
                    $this->removeOlderEvents($eventArray, $serverSync->server());
                    $this->removeEmptyEvents($serverSync->serverId(), $eventArray);
                }
            }

            foreach ($eventArray as $event) {
                $eventUuids[$event['uuid']] = true;
            }
            unset($eventArray);

            if ($remoteIgnoredPagination || $notAdvancing || $lastPage) {
                break; // last page (or a remote that is not paginating)
            }
            $page++;
        }
        return array_keys($eventUuids);
    }

    public function serverEventsOverlap()
    {
        $servers = $this->find('all', [
            'conditions' => ['Server.pull' => 1],
            'order' => ['Server.id ASC'],
            'recursive' => -1,
        ]);

        if (count($servers) < 2) {
            return [$servers, []];
        }

        $serverUuids = [];
        foreach ($servers as &$server) {
            try {
                $serverSync = new ServerSyncTool($server, $this->setupSyncRequest($server));
                $uuids = array_column($this->getEventIndexFromServer($serverSync, true), 'uuid');
                $serverUuids[$server['Server']['id']] = array_flip($uuids);
                $server['Server']['events_count'] = count($uuids);
            } catch (Exception $e) {
                $this->logException("Could not get event UUIDs for server {$server['Server']['id']}", $e);
            }
        }
        unset($server);

        $compared = [];
        foreach ($servers as $server) {
            if (!isset($serverUuids[$server['Server']['id']])) {
                continue;
            }

            foreach ($servers as $server2) {
                if ($server['Server']['id'] == $server2['Server']['id']) {
                    continue;
                }
                if (!isset($serverUuids[$server2['Server']['id']])) {
                    continue;
                }

                $intersect = count(array_intersect_key($serverUuids[$server['Server']['id']], $serverUuids[$server2['Server']['id']]));
                $percentage = round(100 * $intersect / $server['Server']['events_count']);
                $compared[$server['Server']['id']][$server2['Server']['id']] = [
                    'percentage' => $percentage,
                    'events' => $intersect,
                ];
            }
        }
        return [$servers, $compared];
    }

    /**
     * @param int $id Server ID
     * @param string|int $technique Can be 'full', 'incremental' or event ID
     * @param int|false $jobId
     * @param HttpSocket $HttpSocket
     * @param array $user
     * @return array|bool
     * @throws Exception
     */
    public function push($id, $technique, $jobId = false, $HttpSocket, array $user)
    {
        if ($jobId) {
            $job = ClassRegistry::init('Job');
        }
        $server = $this->find('first', ['conditions' => ['Server.id' => $id]]);
        if (!$server) {
            throw new NotFoundException('Server not found');
        }
        $serverSync = new ServerSyncTool($server, $this->setupSyncRequest($server));

        $this->Event = ClassRegistry::init('Event');
        $url = $server['Server']['url'];
        $push = $this->checkVersionCompatibility($server, $user, $serverSync);
        if (is_array($push) && !$push['canPush'] && !$push['canSight']) {
            $push = 'Remote instance is outdated or no permission to push.';
        }
        if (!is_array($push)) {
            $message = __('Push to server %s failed. Reason: %s', $id, $push);
            $this->Log = ClassRegistry::init('Log');
            $this->Log->create();
            $this->Log->saveOrFailSilently(array(
                'org' => $user['Organisation']['name'],
                'model' => 'Server',
                'model_id' => $id,
                'email' => $user['email'],
                'action' => 'error',
                'user_id' => $user['id'],
                'title' => 'Failed: Push to ' . $url . ' initiated by ' . $user['email'],
                'change' => $message
            ));
            if ($jobId) {
                $job->saveStatus($jobId, false, $message);
            }
            return $push;
        }

        // sync events if user is capable and server is configured for push
        if ($push['canPush'] && $server['Server']['push']) {
            $successes = array();
            if ("full" == $technique) {
                $eventid_conditions_key = 'Event.id >';
                $eventid_conditions_value = 0;
            } elseif ("incremental" == $technique) {
                $eventid_conditions_key = 'Event.id >';
                $eventid_conditions_value = $server['Server']['lastpushedid'];
            } elseif (intval($technique) !== 0) {
                $eventid_conditions_key = 'Event.id';
                $eventid_conditions_value = intval($technique);
            } else {
                throw new InvalidArgumentException("Technique parameter must be 'full', 'incremental' or event ID.");
            }

            // sync custom galaxy clusters if user is capable
            if ($push['canEditGalaxyCluster'] && $server['Server']['push_galaxy_clusters'] && "full" == $technique) {
                $clustersSuccesses = $this->syncGalaxyClusters($serverSync, $server, $user, $technique='full');
            } else {
                $clustersSuccesses = array();
            }
            $successes = array_merge($successes, $clustersSuccesses);

            $sgs = $this->Event->SharingGroup->find('all', array(
                'recursive' => -1,
                'contain' => array('Organisation', 'SharingGroupOrg' => array('Organisation'), 'SharingGroupServer')
            ));
            $sgIds = array();
            foreach ($sgs as $sg) {
                if ($this->Event->SharingGroup->checkIfServerInSG($sg, $server)) {
                    $sgIds[] = $sg['SharingGroup']['id'];
                }
            }
            if (empty($sgIds)) {
                $sgIds = array(-1);
            }
            $tableName = $this->Event->EventReport->table;
            $eventReportQuery = sprintf('EXISTS (SELECT id, deleted FROM %s WHERE %s.event_id = Event.id and %s.deleted = FALSE)', $tableName, $tableName, $tableName);
            $findParams = array(
                    'conditions' => array(
                            $eventid_conditions_key => $eventid_conditions_value,
                            'Event.published' => 1,
                            'OR' => array(
                                array('Event.attribute_count >' => 0),
                                array($eventReportQuery),
                            ),
                            'OR' => array(
                                array(
                                    'AND' => array(
                                        array('Event.distribution >' => 0),
                                        array('Event.distribution <' => 4),
                                    ),
                                ),
                                array(
                                    'AND' => array(
                                        'Event.distribution' => 4,
                                        'Event.sharing_group_id' => $sgIds
                                    ),
                                )
                            )
                    ), // array of conditions
                    'recursive' => -1, //int
                    'contain' => array('EventTag' => array('fields' => array('EventTag.tag_id'))),
                    'fields' => array('Event.id', 'Event.timestamp', 'Event.sighting_timestamp', 'Event.uuid', 'Event.orgc_id'), // array of field names
            );
            $eventIds = $this->Event->find('all', $findParams);
            $eventUUIDsFiltered = $this->getEventIdsForPush($server, $serverSync, $eventIds);
            if (!empty($eventUUIDsFiltered)) {
                $eventCount = count($eventUUIDsFiltered);
                // now process the $eventIds to push each of the events sequentially
                $fails = array();
                foreach ($eventUUIDsFiltered as $k => $eventUuid) {
                    $params = array();
                    if (!empty($server['Server']['push_rules'])) {
                        $push_rules = json_decode($server['Server']['push_rules'], true);
                        if (!empty($push_rules['tags']['NOT'])) {
                            $params['blockedAttributeTags'] = $push_rules['tags']['NOT'];
                        }
                    }
                    $params = array_merge($params, array(
                        'event_uuid' => $eventUuid,
                        'includeAttachments' => true,
                        'includeAllTags' => true,
                        'deleted' => array(0,1),
                        'excludeGalaxy' => 1
                    ));
                    if (empty($server['Server']['push_sightings'])) {
                        $params['noSightings'] = 1;
                    }
                    $event = $this->Event->fetchEvent($user, $params);
                    if (empty($event)) {
                        continue;
                    }
                    $event = $event[0];
                    $event['Event']['locked'] = 1;

                    // Check if remote server supports galaxy cluster push, is set to push and if event will be pushed to
                    // server
                    $reason = null;
                    $pushGalaxyClustersForEvent = $push['canEditGalaxyCluster'] &&
                        $server['Server']['push_galaxy_clusters'] &&
                        "full" !== $technique &&
                        $this->Event->shouldBePushedToServer($event, $server, $reason);

                    if ($pushGalaxyClustersForEvent) {
                        $this->syncGalaxyClusters($serverSync, $server, $user, $technique=$event['Event']['id'], $event=$event);
                    }

                    $result = $this->Event->uploadEventToServer($event, $server, $serverSync);
                    if ('Success' === $result) {
                        $successes[] = $event['Event']['id'];
                    } else {
                        $fails[$event['Event']['id']] = $result;
                    }
                    if ($jobId && $k % 10 == 0) {
                        $job->saveProgress($jobId, null, 100 * $k / $eventCount);
                    }
                }
                if (count($fails) > 0) {
                    // there are fails, take the lowest fail
                    $lastpushedid = min(array_keys($fails));
                } elseif (!empty($successes)) {
                    // no fails, take the highest success
                    $lastpushedid = max($successes);
                } else {
                    $lastpushedid = $server['Server']['lastpushedid'];
                }
                // increment lastid based on the highest ID seen
                // Save the entire Server data instead of just a single field, so that the logger can be fed with the extra fields.
                $server['Server']['lastpushedid'] = $lastpushedid;
                $this->save($server);
            }
            $this->syncProposals($HttpSocket, $server, null, null, $this->Event);
        }

        if ($push['canPush'] || $push['canSight']) {
            $this->Sighting = ClassRegistry::init('Sighting');
            $sightingSuccesses = $this->Sighting->pushSightings($user, $serverSync);
        } else {
            $sightingSuccesses = array();
        }

        if (!isset($successes)) {
            $successes = $sightingSuccesses;
        } else {
            $successes = array_merge($successes, $sightingSuccesses);
        }

        if ($push['canPush'] || $push['canEditAnalystData']) {
            $this->AnalystData = ClassRegistry::init('AnalystData');
            $analystDataSuccesses = $this->AnalystData->push($user, $serverSync);
        } else {
            $analystDataSuccesses = array();
        }

        if (!isset($successes)) {
            $successes = $analystDataSuccesses;
        } else {
            $successes = array_merge($successes, $analystDataSuccesses);
        }

        if (!isset($fails)) {
            $fails = array();
        }

        // Collections: gated on the remote's general push capability ($push['canPush'] =
        // remote perm_sync) AND the per-server push_collections toggle (T1.2) AND feature
        // negotiation (isSupported reads the remote info already cached by the version check,
        // so no extra round-trip). Collections have no separate remote capability (D3), so
        // canPush is the faithful analogue of the sibling sightings/analyst-data gates — it
        // skips a guaranteed-403 upload to a sightings-only remote (one that can sight but not
        // sync); an older peer without the capability is skipped silently too. Collection::push
        // re-checks isSupported; the remote captureCollection sink owns the distribution
        // downgrade + locked=1, so the push sends RAW (mirroring the pull side).
        $pushedCollections = 0;
        if ($push['canPush'] && !empty($server['Server']['push_collections']) && $serverSync->isSupported(ServerSyncTool::FEATURE_COLLECTION_SYNC)) {
            if ($jobId) {
                $job->saveProgress($jobId, __('Pushing collections.'));
            }
            $this->Collection = ClassRegistry::init('Collection');
            $pushedCollections = $this->Collection->push($user, $serverSync);
        }

        $this->Log = ClassRegistry::init('Log');
        $this->Log->create();
        $this->Log->saveOrFailSilently(array(
            'org' => $user['Organisation']['name'],
            'model' => 'Server',
            'model_id' => $id,
            'email' => $user['email'],
            'action' => 'push',
            'user_id' => $user['id'],
            'title' => 'Push to ' . $url . ' initiated by ' . $user['email'],
            'change' => count($successes) . ' events pushed or updated. ' . count($fails) . ' events failed or didn\'t need an update. ' . $pushedCollections . ' collections pushed.'
        ));
        if ($jobId) {
            $job->saveStatus($jobId, true, __('Push to server %s complete.', $id));
        } else {
            return array($successes, $fails);
        }
        return true;
    }

    /**
     * @param array $server
     * @param ServerSyncTool $serverSync
     * @param array $events
     * @return array|false
     */
    private function getEventIdsForPush(array $server, ServerSyncTool $serverSync, array $events, $ignoreFilterRules = false)
    {
        $request = [];
        foreach ($events as $event) {
            if (!$ignoreFilterRules && empty($this->eventFilterPushableServers($event, [$server]))) {
                continue;
            }
            $request[] = ['Event' => [
                'uuid' => $event['Event']['uuid'],
                'timestamp' => $event['Event']['timestamp'],
            ]];
        }

        if (empty($request)) {
            return [];
        }

        try {
            $wanted = $serverSync->filterEventIdsForPush($request)->json();
        } catch (Exception $e) {
            $this->logException("Could not filter events for push when pushing to server {$serverSync->serverId()}", $e);
            return false;
        }
        if (!is_array($wanted)) {
            $this->log("Invalid reply when filtering events for push to server {$serverSync->serverId()}.", LOG_WARNING);
            return [];
        }
        // The remote only picks from what was offered
        $wanted = array_flip(array_filter($wanted, 'is_string'));
        $eventUuids = [];
        foreach ($request as $offered) {
            if (isset($wanted[$offered['Event']['uuid']])) {
                $eventUuids[] = $offered['Event']['uuid'];
            }
        }
        return $eventUuids;
    }

    /**
     * syncGalaxyClusters Push eligible clusters depending on the provided technique
     *
     * @param  ServerSyncTool $serverSync
     * @param  array $server
     * @param  array $user
     * @param  string|int $technique Either the 'full' string or the event id
     * @param  array|bool  $event
     * @return array List of successfully pushed clusters
     */
    public function syncGalaxyClusters(ServerSyncTool $serverSync, array $server, array $user, $technique='full', $event=false)
    {
        if (!$server['Server']['push_galaxy_clusters']) {
            return []; // pushing clusters is not enabled
        }

        $serverSync->debug("Starting $technique clusters sync");

        $this->GalaxyCluster = ClassRegistry::init('GalaxyCluster');
        $this->Event = ClassRegistry::init('Event');

        if ($technique === 'full') {
            $clusters = $this->GalaxyCluster->getEligibleClustersToPush($user, $conditions=array(), $full=true);
        } else {
            if ($event === false) {
                throw new InvalidArgumentException('The event from which the cluster should be taken must be provided.');
            }
            $tagNames = $this->User->Event->extractAllTagNames($event);
            if (empty($tagNames)) {
                return [];
            }
            // Filter out tag names that are not in custom galaxy cluster format
            $customGalaxyClusterTags = array_filter($tagNames, function ($tagName) {
                return $this->User->Event->EventTag->Tag->isCustomGalaxyClusterTag($tagName);
            });
            if (empty($customGalaxyClusterTags)) {
                return [];
            }
            $clusters = $this->GalaxyCluster->getEligibleClustersToPush($user, $conditions=array('GalaxyCluster.tag_name' => $customGalaxyClusterTags), $full=true);
        }
        if (empty($clusters)) {
            return []; // no local clusters eligible for push
        }
        $localClusterUUIDs = Hash::extract($clusters, '{n}.GalaxyCluster.uuid');
        try {
            $clustersToPush = $this->getEligibleClusterIdsFromServerForPush($serverSync, $localClusters = $clusters, $conditions = array('uuid' => $localClusterUUIDs));
        } catch (Exception $e) {
            $this->logException("Could not get eligible cluster IDs from server #{$server['Server']['id']} for push.", $e);
            return [];
        }
        $successes = [];
        foreach ($clustersToPush as $cluster) {
            $result = $this->GalaxyCluster->uploadClusterToServer($cluster, $server, $serverSync, $user);
            if ($result === 'Success') {
                $successes[] = __('GalaxyCluster %s', $cluster['GalaxyCluster']['uuid']);
            }
        }
        return $successes;
    }

    public function syncProposals($HttpSocket, array $server, $sa_id = null, $event_id = null, $eventModel)
    {
        $saModel = ClassRegistry::init('ShadowAttribute');
        $HttpSocket = $this->setupHttpSocket($server, $HttpSocket);
        if ($sa_id == null) {
            if ($event_id == null) {
                // event_id is null when we are doing a push
                $serverSync = new ServerSyncTool($server, $this->setupSyncRequest($server));
                try {
                    $ids = $this->getEventIdsFromServer($serverSync, true, true);
                } catch (Exception $e) {
                    $this->logException("Could not fetch event IDs from server {$server['Server']['name']}", $e);
                    return false;
                }
                $conditions = array('uuid' => $ids);
            } else {
                $conditions = array('id' => $event_id);
                // event_id is not null when we are doing a publish
            }
            $events = $eventModel->find('all', array(
                    'conditions' => $conditions,
                    'recursive' => 1,
                    'contain' => ['ShadowAttribute' => 'Org'],
                    'fields' => array('Event.uuid')
            ));

            $fails = 0;
            $success = 0;
            $error_message = "";
            foreach ($events as $k => &$event) {
                if (!empty($event['ShadowAttribute'])) {
                    foreach ($event['ShadowAttribute'] as &$sa) {
                        $sa['data'] = $saModel->base64EncodeAttachment($sa);
                        unset($sa['id']);
                        unset($sa['value1']);
                        unset($sa['value2']);
                    }

                    $data = json_encode($event['ShadowAttribute']);
                    $request = $this->setupSyncRequest($server);
                    $uri = $server['Server']['url'] . '/events/pushProposals/' . $event['Event']['uuid'];
                    $response = $HttpSocket->post($uri, $data, $request);
                    if ($response->code == '200') {
                        $result = json_decode($response->body(), true);
                        if ($result['success']) {
                            $success += intval($result['counter']);
                        } else {
                            $fails++;
                            if ($error_message == "") {
                                $result['message'];
                            } else {
                                $error_message .= " --- " . $result['message'];
                            }
                        }
                    } else {
                        $fails++;
                    }
                }
            }
        } else {
            // connect to checkuuid($uuid)
            $request = $this->setupSyncRequest($server);
            $uri = $server['Server']['url'] . '/events/checkuuid/' . $sa_id;
            $response = $HttpSocket->get($uri, '', $request);
            if ($response->code != '200') {
                return false;
            }
        }
        return true;
    }

    /**
     * @return array
     */
    public function getCurrentServerSettings()
    {
        return $this->readModuleSettings(
            $this->serverSettings,
            self::MODULE_SETTING_FAMILIES
        );
    }

    /**
     * Whether a setting is generated at runtime (per-module or workflow
     * trigger settings), so it only exists in getCurrentServerSettings().
     *
     * @param string $settingName
     * @return bool
     */
    public static function isDynamicSetting($settingName)
    {
        $families = array_merge(self::MODULE_SETTING_FAMILIES, ['Workflow']);
        foreach ($families as $family) {
            if (strpos($settingName, 'Plugin.' . $family . '_') === 0) {
                return true;
            }
        }
        return false;
    }

    /**
     * Only `test*` validators may be invoked by name; a setting definition cannot reach other methods.
     * @param mixed $test
     * @return bool
     */
    private static function isSettingTest($test)
    {
        return is_string($test) && strpos($test, 'test') === 0 && method_exists('Server', $test);
    }

    /**
     * @param array $serverSettings
     * @param array $moduleTypes
     * @return array
     */
    private function readModuleSettings(array $serverSettings, array $moduleTypes)
    {
        $this->Module = ClassRegistry::init('Module');
        foreach ($moduleTypes as $moduleType) {
            if (Configure::read('Plugin.' . $moduleType . '_services_enable')) {
                $results = $this->Module->getModuleSettings($moduleType);
                foreach ($results as $module => $data) {
                    foreach ($data as $result) {
                        $setting = array('level' => 1, 'errorMessage' => '');
                        if ($result['type'] === 'boolean') {
                            $setting['test'] = 'testBool';
                            $setting['type'] = 'boolean';
                            $setting['description'] = __('Enable or disable the %s module.', $module);
                            if (!empty($result['description'])) {
                                $setting['description'] = sprintf(
                                    "[%s%s%s] %s",
                                    '<span class="bold">',
                                    $setting['description'],
                                    '</span>',
                                    $result['description']
                                );
                            }
                            $setting['value'] = false;
                        } elseif ($result['type'] === 'orgs') {
                            $setting['description'] = __('Restrict the %s module to the given organisation.', $module);
                            $setting['value'] = 0;
                            $setting['test'] = 'testLocalOrg';
                            $setting['type'] = 'numeric';
                            $setting['optionsSource'] = function () {
                                return $this->loadLocalOrganisations();
                            };
                        } else {
                            $setting['test'] = isset($result['test']) ? $result['test'] : 'testForEmpty';
                            $setting['type'] = isset($result['type']) ? $result['type'] : 'string';
                            $setting['description'] = isset($result['description']) ? $result['description'] : __('Set this required module specific setting.');
                            $setting['value'] = isset($result['value']) ? $result['value'] : '';
                        }
                        // The module's own guard flags are part of its setting definition.
                        foreach (['redacted', 'cli_only'] as $flag) {
                            if (!empty($result[$flag])) {
                                $setting[$flag] = true;
                            }
                        }
                        $serverSettings['Plugin'][$moduleType . '_' . $module . '_' .  $result['name']] = $setting;
                    }
                }
            }
            if (Configure::read('Plugin.Workflow_enable')) {
                $this->Workflow = ClassRegistry::init('Workflow');
                $triggerModules = $this->Workflow->getModulesByType('trigger');
                foreach ($triggerModules as $triggerModule) {
                    $setting = [
                        'level' => 1,
                        'description' => __('Enable/disable the `%s` trigger', $triggerModule['id']),
                        'value' => false,
                        'test' => 'testBool',
                        'type' => 'boolean'
                    ];
                    $serverSettings['Plugin']['Workflow_triggers_' . $triggerModule['id']] = $setting;
                }
            }
        }
        return $serverSettings;
    }

    private function __serverSettingsRead($serverSettings, $currentSettings)
    {
        foreach ($serverSettings as $branchKey => &$branchValue) {
            if (isset($branchValue['branch'])) {
                foreach ($branchValue as $leafKey => &$leafValue) {
                    if ($leafKey !== 'branch' && $leafValue['level'] == 3 && !isset($currentSettings[$branchKey][$leafKey])) {
                        continue;
                    }
                    $setting = null;
                    if (isset($currentSettings[$branchKey][$leafKey])) {
                        $setting = $currentSettings[$branchKey][$leafKey];
                    }
                    if ($leafKey !== 'branch') {
                        $leafValue = $this->__evaluateLeaf($leafValue, $leafKey, $setting);
                        if ($branchKey == 'Plugin') {
                            $pluginData = explode('_', $leafKey);
                            $leafValue['subGroup'] = $pluginData[0];
                        }
                        if (strpos($branchKey, 'Secur') === 0) {
                            $leafValue['tab'] = 'Security';
                        } elseif ($branchKey === 'Plugin' && $leafValue['subGroup'] === 'AI') {
                            // The AI family has a settings tab of its own; the names keep
                            // the Plugin. prefix the module-family plumbing reads.
                            $leafValue['tab'] = 'AI';
                        } else {
                            $leafValue['tab'] = $branchKey;
                        }
                        $finalSettingsUnsorted[$branchKey . '.' . $leafKey] = $leafValue;
                    }
                }
            } else {
                $setting = null;
                if (isset($currentSettings[$branchKey])) {
                    $setting = $currentSettings[$branchKey];
                }
                $branchValue = $this->__evaluateLeaf($branchValue, $branchKey, $setting);
                $branchValue['tab'] = 'misc';
                $finalSettingsUnsorted[$branchKey] = $branchValue;
            }
        }
        return $finalSettingsUnsorted;
    }

    private function __sortFinalSettings($finalSettingsUnsorted)
    {
        $finalSettings = array();
        for ($i = 0; $i < 4; $i++) {
            foreach ($finalSettingsUnsorted as $k => $s) {
                $s['setting'] = $k;
                // Expose file-only (security-sensitive) status alongside the name
                // so the settings view can show it as a posture badge (#10812).
                $s['file_only'] = SystemSetting::isSensitive($k);
                if ($s['level'] == $i) {
                    $finalSettings[] = $s;
                }
            }
        }
        return $finalSettings;
    }

    public function serverSettingsRead($unsorted = false)
    {
        $settingTabMergeRules = array(
            'GnuPG' => 'Encryption',
            'SMIME' => 'Encryption',
            'misc' => 'Security',
            'Security' => 'Security',
            'Session' => 'Security',
            'LinOTPAuth' => 'Security',
            'SimpleBackgroundJobs' => 'SimpleBackgroundJobs'
        );

        $serverSettings = $this->getCurrentServerSettings();
        $currentSettings = Configure::read();
        $finalSettingsUnsorted = $this->__serverSettingsRead($serverSettings, $currentSettings);
        foreach ($finalSettingsUnsorted as $key => $temp) {
            if (isset($settingTabMergeRules[$temp['tab']])) {
                $finalSettingsUnsorted[$key]['tab'] = $settingTabMergeRules[$temp['tab']];
            }
        }
        if ($unsorted) {
            return $finalSettingsUnsorted;
        }
        return $this->__sortFinalSettings($finalSettingsUnsorted);
    }

    public function serverSettingReadSingle($settingObject, $settingName, $leafKey)
    {
        $setting = Configure::read($settingName);
        $result = $this->__evaluateLeaf($settingObject, $leafKey, $setting);
        $result['setting'] = $settingName;
        // Expose whether the setting is stored in the config file only for security
        // reasons (passwords, API keys, secrets) so the UI can surface it (#10812).
        $result['file_only'] = SystemSetting::isSensitive($settingName);
        return $result;
    }

    /**
     * @param array $leafValue
     * @param string $leafKey
     * @param mixed $setting
     * @return array
     */
    private function __evaluateLeaf(array $leafValue, $leafKey, $setting)
    {
        if (isset($setting)) {
            if ($setting instanceof EncryptedValue) {
                try {
                    $setting = $setting->decrypt();
                } catch (Exception $e) {
                    $leafValue['errorMessage'] = 'Could not decrypt.';
                    return $leafValue;
                }
            }

            if (!empty($leafValue['test'])) {
                if ($leafValue['test'] instanceof Closure) {
                    $result = $leafValue['test']($setting);
                } elseif (!self::isSettingTest($leafValue['test'])) {
                    $result = true;
                } else {
                    $result = $this->{$leafValue['test']}($setting, empty($leafValue['errorMessage']) ? false : $leafValue['errorMessage']);
                }
                if ($result !== true) {
                    $leafValue['error'] = 1;
                    if ($result !== false) {
                        $leafValue['errorMessage'] = $result;
                    }
                } else {
                    $leafValue['errorMessage'] = null;
                }
            }
            if (isset($leafValue['optionsSource'])) {
                $leafValue['options'] = $leafValue['optionsSource']();
            }
            if (!isset($leafValue['error']) && isset($leafValue['options']) && !isset($leafValue['options'][$setting])) {
                $leafValue['error'] = 1;
                $validValues = implode(', ', array_keys($leafValue['options']));
                $leafValue['errorMessage'] = __('Invalid setting `%s`, valid values are: %s', $setting, $validValues);
            }

            $leafValue['modified'] = $setting !== '' && $setting != ($leafValue['value'] ?? null);
            if ($setting !== '') {
                $leafValue['value'] = $setting;
            }
        } else {
            if ($leafKey !== 'branch' && (!isset($leafValue['null']) || !$leafValue['null'])) {
                $leafValue['error'] = 1;
                $leafValue['errorMessage'] = __('Value not set.');
            }
        }
        return $leafValue;
    }

    public function loadAvailableLanguages()
    {
        $dirs = glob(APP . 'Locale/*', GLOB_ONLYDIR);
        $languages = array('eng' => 'eng');
        foreach ($dirs as $dir) {
            $dir = str_replace(APP . 'Locale' . DS, '', $dir);
            $languages[$dir] = $dir;
        }
        return $languages;
    }

    public function loadAvailableThemes()
    {
        $this->UserSetting = ClassRegistry::init('UserSetting');
        return array_flip($this->UserSetting::VALID_SETTINGS['ui_theme']['options']);
    }

    public function testLanguage($value)
    {
        $languages = $this->loadAvailableLanguages();
        if (!isset($languages[$value])) {
            return __('Invalid language.');
        }
        return true;
    }

    public function loadTagCollections()
    {
        $this->TagCollection = ClassRegistry::init('TagCollection');
        $user = array('Role' => array('perm_site_admin' => 1));
        $tagCollections = $this->TagCollection->fetchTagCollection($user);
        $options = array(0 => 'None');
        foreach ($tagCollections as $tagCollection) {
            $options[intval($tagCollection['TagCollection']['id'])] = $tagCollection['TagCollection']['name'];
        }
        return $options;
    }

    private function loadLocalOrganisations($strict = false)
    {
        static $localOrgs;

        if ($localOrgs === null) {
            $localOrgs = $this->Organisation->find('list', array(
                'conditions' => array('local' => 1),
                'recursive' => -1,
                'fields' => array('Organisation.id', 'Organisation.name')
            ));
        }

        if (!$strict) {
            return array_replace(array(0 => __('No organisation selected.')), $localOrgs);
        }

        return $localOrgs;
    }

    public function testTagCollections($value)
    {
        $tag_collections = $this->loadTagCollections();
        if (!isset($tag_collections[intval($value)])) {
            return __('Invalid tag_collection.');
        }
        return true;
    }

    public function testForNumeric($value)
    {
        if (!is_numeric($value)) {
            return __('This setting has to be a number.');
        }
        return true;
    }

    /**
     * Validator for a `float` setting with optional bounds (either may be
     * null). Returns a closure usable as a setting's `test`.
     *
     * @param float|null $min
     * @param float|null $max
     * @return Closure
     */
    public function floatInRange($min = null, $max = null)
    {
        return function ($value) use ($min, $max) {
            if (!is_numeric($value)) {
                return __('This setting has to be a number.');
            }
            $value = (float)$value;
            if ($min !== null && $max !== null && ($value < $min || $value > $max)) {
                return __('The value has to be a number between %s and %s.', $min, $max);
            }
            if ($min !== null && $value < $min) {
                return __('The value has to be a number greater or equal %s.', $min);
            }
            if ($max !== null && $value > $max) {
                return __('The value has to be a number lower or equal %s.', $max);
            }
            return true;
        };
    }

    /**
     * Validator for a whole-number setting with optional bounds (either may
     * be null). Returns a closure usable as a setting's `test`.
     *
     * @param int|null $min
     * @param int|null $max
     * @return Closure
     */
    public function integerInRange($min = null, $max = null)
    {
        return function ($value) use ($min, $max) {
            if (!is_numeric($value) || (float)$value != (int)$value) {
                return __('The value has to be a whole number.');
            }
            $value = (int)$value;
            if ($min !== null && $max !== null && ($value < $min || $value > $max)) {
                return __('The value has to be a whole number between %s and %s.', $min, $max);
            }
            if ($min !== null && $value < $min) {
                return __('The value has to be a whole number greater or equal %s.', $min);
            }
            if ($max !== null && $value > $max) {
                return __('The value has to be a whole number lower or equal %s.', $max);
            }
            return true;
        };
    }

    public function testTheme($value)
    {
        $themes = $this->loadAvailableThemes();
        if (!isset($themes[$value])) {
            return __('Invalid theme.');
        }
        return true;
    }

    public function testForPositiveInteger($value)
    {
        if ((is_int($value) && $value >= 0) || ctype_digit($value)) {
            return true;
        }
        return __('The value has to be a whole number greater or equal 0.');
    }

    public function testForCookieTimeout($value)
    {
        $numeric = $this->testForNumeric($value);
        if ($numeric !== true) {
            return $numeric;
        }
        if ($value < Configure::read('Session.timeout') && $value !== 0) {
            return __('The cookie timeout is currently lower than the session timeout. This will invalidate the cookie before the session expires.');
        }
        return true;
    }

    public function testUuid($value)
    {
        if (empty($value) || !preg_match('/^\{?[a-z0-9]{8}-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{12}\}?$/', $value)) {
            return 'Invalid UUID.';
        }
        return true;
    }

    public function testForSessionDefaults($value)
    {
        if (empty($value) || !in_array($value, array('php', 'database', 'cake', 'cache'))) {
            return 'Please choose a valid session handler. Recommended value: php. Alternate options are cake (cakephp file based sessions) and cache.';
        } else {
            return true;
        }
    }

    public function testForCorrelationEngine($value)
    {
        $defaults = $this->generateServerSettings();
        $options = $defaults['MISP']['correlation_engine']['options'];
        if (!empty($value) && !in_array($value, array_keys($options))) {
            return __('Please select a valid option from the list of available engines: ', implode(', ', array_keys($options)));
        }
        if ($value === 'OnDemand' && !$this->isMysql()) {
            return $this->onDemandEngineUnsupportedMessage();
        }
        return true;
    }

    /**
     * Why the On Demand correlation engine cannot be selected on anything but
     * MySQL or MariaDB: its temporary tables and index hints are tuned
     * against the MySQL planner, and porting it means re-tuning, not
     * translating. The other two engines are portable.
     *
     * @return string
     */
    private function onDemandEngineUnsupportedMessage()
    {
        return __('The On Demand correlation engine is MySQL/MariaDB only: its MEMORY temporary tables and index hints are tuned against the MySQL planner. Use the Default or No ACL engine on this database.');
    }

    public function testLocalOrg($value)
    {
        if ($value == 0) {
            return true; // `No organisation selected` option
        }

        return $this->testLocalOrgStrict($value);
    }

    public function testLocalOrgStrict($value)
    {
        if ($value == 0) {
            return 'No organisation selected';
        }
        $local_orgs = $this->loadLocalOrganisations(true);
        if (in_array($value, array_keys($local_orgs))) {
            return true;
        }
        return 'Invalid organisation';
    }

    public function testForEmpty($value)
    {
        $value = trim($value);
        if ($value === '') {
            return 'Value not set.';
        }
        return true;
    }

    public function testClientIpHeader($value)
    {
        $result = $this->testForEmpty($value);
        if ($result !== true || trim($value) === 'REMOTE_ADDR') {
            return $result;
        }
        if (empty(ClientIpTool::parseList(Configure::read('MISP.trusted_proxies')))) {
            return __('MISP.trusted_proxies is empty, so a client that reaches MISP without passing through a proxy that appends to this header chooses the address used for API key IP restrictions, brute-force protection and logs. List your reverse proxies in MISP.trusted_proxies.');
        }
        return true;
    }

    public function testForPath($value)
    {
        if ($value === '') {
            return true;
        }
        if (preg_match('@^\/?(([a-z0-9_.]+[a-z0-9_.\-.\:]*[a-z0-9_.\-.\:]|[a-z0-9_.])+\/?)+$@i', $value)) {
            return true;
        }
        return 'Invalid characters in the path.';
    }

    public function beforeHookBinExec($setting, $value)
    {
        return $this->testForBinExec($value);
    }

    public function testForBinExec($value)
    {
        if (substr($value, 0, 7) === "phar://") {
            return 'Phar protocol not allowed.';
        }
        if ($value === '') {
            return true;
        }
        if (is_executable($value)) {
            $finfo = finfo_open(FILEINFO_MIME_TYPE);
            $type = finfo_file($finfo, $value);
            finfo_close($finfo);
            if ($type === "application/x-executable" || $type === "application/x-pie-executable" || $type === "application/x-sharedlib") {
                return true;
            } else {
                return 'Binary file not executable. It is of type: ' . $type;
            }
        } else {
            return 'Binary file not executable.';
        }
    }

    public function testForWritableDir($value)
    {
        if (substr($value, 0, 7) === "phar://") {
            return 'Phar protocol not allowed.';
        }
        if (substr($value, 0, 5) === "s3://") {
            return true;
        }
        if (!is_dir($value)) {
            return 'Not a valid directory.';
        }
        if (!is_writeable($value)) {
            return 'Not a writable directory.';
        }
        return true;
    }

    public function testDebug($value)
    {
        if ($this->testForEmpty($value) !== true) {
            return $this->testForEmpty($value);
        }
        if ($this->testForNumeric($value) !== true) {
            return 'This setting has to be a number between 0 and 2, with 0 disabling debug mode.';
        }
        if ($value === 0) {
            return true;
        }
        return 'This setting has to be set to 0 on production systems. Ignore this warning if this is not the case.';
    }

    public function testDebugAdmin($value)
    {
        if ($this->testBool($value) !== true) {
            return 'This setting has to be either true or false.';
        }
        if (!$value) {
            return true;
        }
        return 'Enabling debug is not recommended. Turn this on temporarily if you need to see a stack trace to debug an issue, but make sure this is not left on.';
    }

    public function testDate($date)
    {
        if ($this->testForEmpty($date) !== true) {
            return $this->testForEmpty($date);
        }
        if (!strtotime($date)) {
            return 'The date that you have entered is invalid. Expected: yyyy-mm-dd';
        }
        return true;
    }

    public function getHost()
    {
        if (function_exists('apache_request_headers')) {
            $headers = apache_request_headers();
        } else {
            $headers = $_SERVER;
        }

        if (array_key_exists('X-Forwarded-Host', $headers)) {
            $host = $headers['X-Forwarded-Host'];
        } else {
            $host = $_SERVER['HTTP_HOST'];
        }
        return $host;
    }

    public function getProto()
    {
        if (function_exists('apache_request_headers')) {
            $headers = apache_request_headers();
        } else {
            $headers = $_SERVER;
        }

        if (array_key_exists('X-Forwarded-Proto', $headers)) {
            $proto = $headers['X-Forwarded-Proto'];
        } else {
            $proto = ((!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') || $_SERVER['SERVER_PORT'] == 443) === true ? 'HTTPS' : 'HTTP';
        }
        return $proto;
    }

    public function validateURL($check)
    {
        $check = array_values($check);
        $check = $check[0];
        $result = $this->testURL($check);
        if ($result !== true) {
            return $result;
        }
        App::uses('SyncTool', 'Tools');
        return SyncTool::syncUrlError($check) ?? true;
    }

    public function testBaseURL($value)
    {
        // only run this check via the GUI, via the CLI it won't work
        if (php_sapi_name() == 'cli') {
            if (!empty($value) && !preg_match('/^http(s)?:\/\//i', $value)) {
                return 'Invalid baseurl, please make sure that the protocol is set.';
            }
            return true;
        }
        if (empty($value)) {
            return true;
        }
        if ($this->testForEmpty($value) !== true) {
            return $this->testForEmpty($value);
        }
        $regex = "/^(?<proto>https?):\/\/(?<host>([\w,\-,\.]+))(?::(?<port>[0-9]+))?(?<base>\/[a-z0-9_\-\.]+)?$/i";
        if (
            !preg_match($regex, $value, $matches) ||
            strtolower($matches['proto']) != strtolower($this->getProto()) ||
            (
                strtolower($matches['host']) != strtolower($this->getHost()) &&
                strtolower($matches['host']) . ':' . $matches['port'] != strtolower($this->getHost())
            )
        ) {
            return 'Invalid baseurl, it has to be in the "https://FQDN" format.';
        }
        return true;
    }

    public function testURL($value)
    {
        // only run this check via the GUI, via the CLI it won't work
        if (!empty($value) && !preg_match('/^http(s)?:\/\//i', $value)) {
            return 'Invalid baseurl, please make sure that the protocol is set.';
        }
        if ($this->testForEmpty($value) !== true) {
            return $this->testForEmpty($value);
        }
        return true;
    }

    public function testDisableEmail($value)
    {
        if (isset($value) && $value) {
            return 'E-mailing is blocked.';
        }
        return true;
    }

    public function testDisableCache($value)
    {
        if (isset($value) && $value) {
            return 'Export caches are disabled.';
        }
        return true;
    }

    public function testLive($value)
    {
        if ($this->testBool($value) !== true) {
            return $this->testBool($value);
        }
        if (!$value) {
            return 'MISP disabled.';
        }
        return true;
    }

    public function testBool($value, $errorMessage = false)
    {
        if ($value !== true && $value !== false) {
            if ($errorMessage) {
                return $errorMessage;
            }
            return __('Value is not a boolean, make sure that you convert \'true\' to true for example.');
        }
        return true;
    }

    public function testBoolTrue($value, $errorMessage = false)
    {
        if ($this->testBool($value, $errorMessage) !== true) {
            return $this->testBool($value, $errorMessage);
        }
        if ($value === false) {
            if ($errorMessage) {
                return $errorMessage;
            }
            return 'It is highly recommended that this setting is enabled. Make sure you understand the impact of having this setting turned off.';
        } else {
            return true;
        }
    }

    public function testBoolFalse($value, $errorMessage = false)
    {
        if ($this->testBool($value, $errorMessage) !== true) {
            return $this->testBool($value, $errorMessage);
        }
        if ($value !== false) {
            if ($errorMessage) {
                return $errorMessage;
            }
            return 'It is highly recommended that this setting is disabled. Make sure you understand the impact of having this setting turned on.';
        } else {
            return true;
        }
    }

    public function testParanoidSkipDb($value)
    {
        if (!empty(Configure::read('MISP.log_paranoid')) && empty($value)) {
            return 'Perhaps consider skipping the database when using paranoid mode. A great number of entries will be added to your log database otherwise that will lead to performance degradation.';
        }
        return true;
    }

    public function testSalt($value)
    {
        if ($this->testForEmpty($value) !== true) {
            return $this->testForEmpty($value);
        }
        if (strlen($value) < 32) {
            return 'The salt has to be an at least 32 byte long string.';
        }
        if ($value == "Rooraenietu8Eeyo<Qu2eeNfterd-dd+") {
            return 'This is the default salt shipped with the application and is therefore unsecure.';
        }
        return true;
    }

    public function testForTermsFile($value)
    {
        return $this->__testForFile($value, APP . 'files' . DS . 'terms');
    }

    public function testForCABundle($value)
    {
        $file = new File($value);
        if (!$file->exists()) {
            return __('Invalid file path or file not accessible.');
        }
        if ($file->ext() !== 'pem') {
            return __('File has to be in .pem format.');
        }
        return true;
    }

    public function testForStyleFile($value)
    {
        if (empty($value)) {
            return true;
        }
        return $this->__testForFile($value, APP . 'webroot' . DS . 'css');
    }

    public function testForCustomImage($value)
    {
        return $this->__testForFile($value, APP . 'files' . DS . 'img' . DS . 'custom');
    }

    public function testPasswordLength($value)
    {
        $numeric = $this->testForNumeric($value);
        if ($numeric !== true) {
            return $numeric;
        }
        if ($value < 0) {
            return 'Length cannot be negative, set a positive integer or 0 (to choose the default option).';
        }
        return true;
    }

    public function testForPortNumber($value)
    {
        $numeric = $this->testForNumeric($value);
        if ($numeric !== true) {
            return $numeric;
        }
        if ($value < 21 || $value > 65535) {
            return 'Make sure that you pick a valid port number.';
        }
        return true;
    }

    public function testForZMQPortNumber($value)
    {
        $numeric = $this->testForNumeric($value);
        if ($numeric !== true) {
            return $numeric;
        }
        if ($value < 49152 || $value > 65535) {
            return 'It is recommended that you pick a port number in the dynamic range (49152-65535). However, if you have a valid reason to use a different port, ignore this message.';
        }
        return true;
    }

    public function testPasswordRegex($value)
    {
        if (!empty($value) && @preg_match($value, 'test') === false) {
            return 'Invalid regex.';
        }
        return true;
    }

    public function testPasswordResetText($value)
    {
        if (strpos($value, '$password') === false || strpos($value, '$username') === false || strpos($value, '$misp') === false) {
            return 'The text served to the users must include the following replacement strings: "$username", "$password", "$misp"';
        }
        return true;
    }

    public function testForgotPasswordText($value)
    {
        if (strpos($value, '$misp') === false || strpos($value, '$reset_link') === false || strpos($value, '$ip') === false) {
            return 'The text served to the users must include the following replacement strings: "$misp", "$reset_link", "$ip"';
        }
        return true;
    }

    public function testForgotPasswordTextNoEnc($value)
    {
        if (strpos($value, '$misp') === false || strpos($value, '$ip') === false) {
            return 'The text served to the users must include the following replacement strings: "$misp", "$ip". It can also optionally include "$reset_link".';
        }
        return true;
    }

    public function testForGPGBinary($value)
    {
        if (empty($value)) {
            $value = $this->serverSettings['GnuPG']['binary']['value'];
        }
        if (file_exists($value)) {
            return true;
        }
        return 'Could not find the GnuPG executable at the defined location.';
    }

    public function testForRPZDuration($value)
    {
        if (($this->testForNumeric($value) !== true && preg_match('/^[0-9]*[mhdw]$/i', $value)) || $value >= 0) {
            return true;
        } else {
            return 'Negative seconds found. The following formats are accepted: seconds (positive integer), or duration (positive integer) followed by a letter denoting scale (such as m, h, d, w for minutes, hours, days, weeks)';
        }
    }

    public function testForRPZBehaviour($value)
    {
        $numeric = $this->testForNumeric($value);
        if ($numeric !== true) {
            return $numeric;
        }
        if ($value < 0 || $value > 5) {
            return 'Invalid setting, valid range is 0-5 (0 = DROP, 1 = NXDOMAIN, 2 = NODATA, 3 = walled garden, 4 = PASSTHRU, 5 = TCP-only.';
        }
        return true;
    }

    public function testSecFetchSiteHeader($value)
    {
        if (!empty($value)) {
            return true;
        }
        return 'Sec-Fetch-Site header disabled. This can potentially open up the instance to CSRF attacks via automation endpoints. Enabling this is recommended but can actively prevent the operation of instances hosted under multiple addresses.';
    }

    public function sightingsBeforeHook($setting, $value)
    {
        if ($value == true) {
            $this->updateDatabase('addSightings');
        }
        return true;
    }

    public function email_otpBeforeHook($setting, $value)
    {
        if ($value && !empty(Configure::read('MISP.disable_emailing'))) {
            return __('Emailing is currently disabled. Enabling OTP without e-mailing being configured would lock all users out.');
        }
        return true;
    }

    public function otpBeforeHook($setting, $value)
    {
        if ($value && (!class_exists('\OTPHP\TOTP') || !class_exists('\BaconQrCode\Writer'))) {
            return __('The TOTP and QR code generation libraries are not installed. Enabling OTP without those libraries installed would lock all users out.');
        }
        if ($value && Configure::read('LinOTPAuth.enabled')) {
            return __('The TOTP and LinOTPAuth should not be used at the same time.');
        }
        return true;
    }

    public function testForRPZSerial($value)
    {
        if ($this->testForEmpty($value) !== true) {
            return $this->testForEmpty($value);
        }
        if (!preg_match('/^((\$date(\d*)|\$time|\d*))$/', $value)) {
            return 'Invalid format.';
        }
        return true;
    }

    public function testForRPZNS($value)
    {
        if ($this->testForEmpty($value) !== true) {
            return $this->testForEmpty($value);
        }
        if (!preg_match('/^\w+(\.\w+)*(\.?) \w+(\.\w+)*$/', $value)) {
            return 'Invalid format.';
        }
        return true;
    }

    public function testNDJSONLogPath($value)
    {
        // Controls where the ndjson error log is written (JsonLogTool). Those log
        // lines can contain attacker-influenced content, so an unconstrained path
        // is an RCE primitive (e.g. writing a *.php file under the webroot). We are
        // therefore strict about BOTH the target directory and the file name.

        // Empty is allowed: the logger falls back to its built-in default under
        // APP/tmp/logs. On the save path the value already arrives trimmed.
        if ($value === null || !is_string($value) || trim($value) === '') {
            return true;
        }
        $value = trim($value);

        // No NUL bytes, line breaks or stream wrappers (phar://, php://, ...).
        if (strpos($value, "\0") !== false || preg_match('/[\r\n]/', $value) || strpos($value, '://') !== false) {
            return 'Invalid characters in the log path.';
        }

        // Must be an absolute path.
        if ($value[0] !== '/') {
            return 'The log path must be an absolute path.';
        }

        // Resolve the parent directory so that symlinks and '..' traversal are
        // collapsed before the allow-list check. The file need not exist yet, but
        // its directory must (JsonLogTool does not create directories).
        $realDir = realpath(dirname($value));
        if ($realDir === false) {
            return 'The directory for the log file does not exist.';
        }

        // The directory must sit inside one of the two permitted roots, and
        // nowhere else - this is what keeps the log out of the webroot.
        $allowedRoots = array();
        foreach (array(realpath(APP . 'tmp/logs'), realpath('/var/log')) as $root) {
            if ($root !== false) {
                $allowedRoots[] = $root;
            }
        }
        $inAllowedRoot = false;
        foreach ($allowedRoots as $root) {
            if ($realDir === $root || strpos($realDir, $root . DS) === 0) {
                $inAllowedRoot = true;
                break;
            }
        }
        if (!$inAllowedRoot) {
            return 'The log file must be located within ' . APP . 'tmp/logs/ or /var/log/.';
        }

        // Strict file name: ASCII alphanumerics plus '_' and '-', split into
        // dot-separated segments and ending in an allowed log extension. Each
        // segment must be non-empty, so '..' (and path traversal) cannot occur;
        // this also rules out path separators, unicode look-alikes, leading dots
        // and executable extensions such as .php.
        $fileName = basename($value);
        if (!preg_match('/^[a-zA-Z0-9_-]+(\.[a-zA-Z0-9_-]+)*\.(log|ndjson|json)$/', $fileName)) {
            return 'Invalid log file name. Use ASCII letters, digits, "_", "-" and "." only (no ".."), ending in .log, .ndjson or .json (e.g. error.log.ndjson).';
        }

        // Defence in depth: reject script/executable extensions appearing as any
        // dotted segment (e.g. error.php.ndjson), which some web server
        // mis-configurations would still execute.
        $forbidden = array(
            'php', 'php3', 'php4', 'php5', 'php7', 'php8', 'phps', 'phtml',
            'pht', 'phar', 'cgi', 'pl', 'py', 'sh', 'asp', 'aspx', 'jsp', 'exe',
        );
        foreach (explode('.', strtolower($fileName)) as $segment) {
            if (in_array($segment, $forbidden, true)) {
                return 'The log file name must not contain an executable extension.';
            }
        }

        return true;
    }

    public function testForRdKafkaConfig($value)
    {
        // Path to the ini file parsed for rdkafka (AppModel::getKafkaPubTool ->
        // parse_ini_file). rdkafka can be steered into loading external code via
        // config options (e.g. plugin.library.paths), so pointing this loader at
        // an attacker-supplied file - one uploaded through MISP (attachment, admin
        // image, ...) - is an RCE primitive. We restrict it to a .ini file in one
        // of a few sane config directories that are outside the webroot and are
        // never written to by MISP's upload interfaces.

        // Empty is allowed: no ini file is parsed and the Kafka tool just uses its
        // defaults. On the save path the value already arrives trimmed.
        if ($value === null || !is_string($value) || trim($value) === '') {
            return true;
        }
        $value = trim($value);

        // No NUL bytes, line breaks or stream wrappers (phar://, php://, ...).
        if (strpos($value, "\0") !== false || preg_match('/[\r\n]/', $value) || strpos($value, '://') !== false) {
            return 'Invalid characters in the rdkafka config path.';
        }

        // Must be an absolute path.
        if ($value[0] !== '/') {
            return 'The rdkafka config path must be an absolute path.';
        }

        // Resolve the parent directory so that symlinks and '..' traversal are
        // collapsed before the allow-list check. The file need not exist yet, but
        // its directory must.
        $realDir = realpath(dirname($value));
        if ($realDir === false) {
            return 'The directory for the rdkafka config file does not exist.';
        }

        // The file must live in one of the whitelisted config directories - all
        // outside the webroot and outside any MISP upload target.
        $allowedRoots = array();
        foreach (array(realpath('/etc'), realpath('/usr/local/etc'), realpath(APP . 'Config')) as $root) {
            if ($root !== false) {
                $allowedRoots[] = $root;
            }
        }
        $inAllowedRoot = false;
        foreach ($allowedRoots as $root) {
            if ($realDir === $root || strpos($realDir, $root . DS) === 0) {
                $inAllowedRoot = true;
                break;
            }
        }
        if (!$inAllowedRoot) {
            return 'The rdkafka config file must be located within /etc/, /usr/local/etc/ or ' . APP . 'Config/.';
        }

        // Strict file name: ASCII alphanumerics plus '_' and '-', split into
        // dot-separated segments and ending in .ini. Each segment must be
        // non-empty, so '..' cannot occur; executable extensions are rejected too.
        $fileName = basename($value);
        if (!preg_match('/^[a-zA-Z0-9_-]+(\.[a-zA-Z0-9_-]+)*\.ini$/', $fileName)) {
            return 'Invalid rdkafka config file name. Use ASCII letters, digits, "_", "-" and "." only (no ".."), ending in .ini (e.g. rdkafka.ini).';
        }
        $forbidden = array(
            'php', 'php3', 'php4', 'php5', 'php7', 'php8', 'phps', 'phtml',
            'pht', 'phar', 'cgi', 'pl', 'py', 'sh', 'asp', 'aspx', 'jsp', 'exe',
        );
        foreach (explode('.', strtolower($fileName)) as $segment) {
            if (in_array($segment, $forbidden, true)) {
                return 'The rdkafka config file name must not contain an executable extension.';
            }
        }

        return true;
    }

    public function zmqAfterHook($setting, $value)
    {
        // If we are trying to change the enable setting to false, we don't need to test anything, just kill the server and return true.
        if ($setting === 'Plugin.ZeroMQ_enable') {
            if ($value == false || $value == 0) {
                if (Configure::read('Plugin.ZeroMQ_supervisor_managed')) {
                    return true;
                }
                $this->getPubSubTool()->killService();
                return true;
            }
        } elseif (!Configure::read('Plugin.ZeroMQ_enable')) {
            // If we are changing any other ZeroMQ settings but the feature is disabled, don't reload the service
            return true;
        }
        $this->getPubSubTool()->reloadServer();
        return true;
    }

    public function disableCacheAfterHook($setting, $value)
    {
        if ($value) {
            $this->Event = ClassRegistry::init('Event');
            App::uses('Folder', 'Utility');
            App::uses('File', 'Utility');
            // delete all cache files
            foreach ($this->Event->exportTypes() as $type => $settings) {
                $dir = new Folder(APP . 'tmp/cached_exports/' . $type);
                // No caches created for this type of export, move on
                if ($dir == null) {
                    continue;
                }
                $files = $dir->find('.*' . $settings['extension']);
                foreach ($files as $file) {
                    $file = new File($dir->pwd() . DS . $file);
                    $file->delete();
                    $file->close();
                }
            }
        }
        return true;
    }

    public function correlationAfterHook($setting, $value)
    {
        if (!Configure::read('MISP.background_jobs')) {
            $this->Attribute = ClassRegistry::init('MispAttribute');
            if ($value) {
                $this->Attribute->purgeCorrelations();
            } else {
                $this->Attribute->generateCorrelation();
            }
        } else {
            if ($value) {
                $jobType = 'jobPurgeCorrelation';
                $jobTypeText = 'purge correlations';
            } else {
                $jobType = 'jobGenerateCorrelation';
                $jobTypeText = 'generate correlation';
            }

            /** @var Job $job */
            $job = ClassRegistry::init('Job');
            $jobId = $job->createJob(
                'SYSTEM',
                Job::WORKER_PRIO,
                $jobTypeText,
                'All attributes',
                'Job created.'
            );

            $this->getBackgroundJobsTool()->enqueue(
                BackgroundJobsTool::DEFAULT_QUEUE,
                BackgroundJobsTool::CMD_ADMIN,
                [
                    $jobType,
                    $jobId
                ],
                true,
                $jobId
            );
        }
        return true;
    }

    public function ipLogBeforeHook($setting, $value)
    {
        if ($setting == 'MISP.log_client_ip') {
            if ($value == true) {
                $this->updateDatabase('addIPLogging');
            }
        }
        return true;
    }

    public function customAuthBeforeHook($setting, $value)
    {
        if (!empty($value)) {
            $this->updateDatabase('addCustomAuth');
        }
        $this->cleanCacheFiles();
        return true;
    }

    // never come here directly, always go through a secondary check like testForTermsFile in order to also pass along the expected file path
    private function __testForFile($value, $path)
    {
        if ($this->testForEmpty($value) !== true) {
            return $this->testForEmpty($value);
        }
        if (!$this->checkFilename($value)) {
            return 'Invalid filename.';
        }
        $file = $path . DS . $value;
        if (!file_exists($file)) {
            return 'Could not find the specified file. Make sure that it is uploaded into the following directory: ' . $path;
        }
        return true;
    }

    /**
     * Cast a raw setting value to the PHP type its definition declares. Every
     * save path (web, REST, CLI) goes through here. A non-numeric value for a
     * `float` setting is left untouched so that the setting's test rejects it
     * instead of it silently becoming 0.
     *
     * @param array $setting Setting definition, only `type` is read
     * @param mixed $value
     * @return mixed
     */
    public static function normaliseSettingValue(array $setting, $value)
    {
        if (!empty($setting['type'])) {
            if ($setting['type'] === 'boolean') {
                $value = (bool)$value;
            } elseif ($setting['type'] === 'numeric') {
                $value = (int)$value;
            } elseif ($setting['type'] === 'float' && is_numeric($value)) {
                $value = (float)$value;
            }
        }
        return $value;
    }

    /**
     * @param string $settingName
     * @return array|false False if setting doesn't exists
     */
    public function getSettingData($settingName, $withOptions = true)
    {
        // This is just hack to reset opcache, so for next request cache will be reloaded.
        $this->opcacheResetConfig();

        if (self::isDynamicSetting($settingName)) {
            $serverSettings = $this->getCurrentServerSettings();
        } else {
            $serverSettings = $this->serverSettings;
        }

        $setting = $serverSettings;
        $parts = explode('.', $settingName);
        foreach ($parts as $part) {
            if (isset($setting[$part])) {
                $setting = $setting[$part];
            } else {
                return false;
            }
        }

        // Only an individual setting can be addressed, never a whole branch:
        // every caller treats the result as a leaf, and a branch carries no redaction flag.
        if (!is_array($setting) || !isset($setting['level'])) {
            return false;
        }

        $setting['name'] = $settingName;
        if ($withOptions && isset($setting['optionsSource'])) {
            $setting['options'] = $setting['optionsSource']();
        }

        return $setting;
    }

    /**
     * @param array|string $user
     * @param array $setting
     * @param mixed $value
     * @param bool $forceSave
     * @return mixed|string|true|null
     * @throws Exception
     */
    public function serverSettingsEditValue($user, array $setting, $value, $forceSave = false, $cli = false)
    {
        if (isset($setting['beforeHook'])) {
            $beforeResult = $this->{$setting['beforeHook']}($setting['name'], $value);
            if ($beforeResult !== true) {
                $change = 'There was an issue with changing ' . $setting['name'] . ' to ' . $value  . '. The error message returned is: ' . $beforeResult . 'No changes were made.';
                $this->loadLog()->createLogEntry($user, 'serverSettingsEdit', 'Server', 0, 'Server setting issue', $change);
                return $beforeResult;
            }
        }
        if ($value !== null) {
            $value = self::normaliseSettingValue($setting, trim($value));
            if (isset($setting['test'])) {
                if ($setting['test'] instanceof Closure) {
                    $testResult = $setting['test']($value);
                } elseif (!self::isSettingTest($setting['test'])) {
                    $testResult = true;
                } else {
                    $testResult = $this->{$setting['test']}($value);
                }
            } else {
                $testResult = true;  # No test defined for this setting: cannot fail
            }
        } else if (isset($setting['null']) && $setting['null']) {
            $testResult = true;
        } else {
            $testResult = __('Value could not be null.');
        }

        if (!$forceSave && $testResult !== true) {
            if ($testResult === false) {
                $errorMessage = $setting['errorMessage'];
            } else {
                $errorMessage = $testResult;
            }
            return $errorMessage;
        }
        $oldValue = Configure::read($setting['name']);
        $cliOnly = isset($setting['cli_only']) && $setting['cli_only'];
        if (!$cli && $cliOnly) {
            return __('This setting can only changed via the CLI. Change request ignored.');
        }
        App::uses('EnvSetting', 'Tools');
        if (EnvSetting::isSetViaEnv($setting['name'])) {
            return __('This setting is set via an environment variable and cannot be changed here. Change request ignored.');
        }
        $settingSaveResult = $this->serverSettingsSaveValue($setting['name'], $value);
        if ($settingSaveResult) {
            if (SystemSetting::isSensitive($setting['name'])) {
                $change = array($setting['name'] => array('*****', '*****'));
            } else {
                $change = array($setting['name'] => array($oldValue, $value));
            }
            $this->loadLog()->createLogEntry($user, 'serverSettingsEdit', 'Server', 0, 'Server setting changed', $change);

            // execute after hook
            if (isset($setting['afterHook'])) {
                if ($setting['afterHook'] instanceof Closure) {
                    $afterResult = $setting['afterHook']($setting['name'], $value, $oldValue);
                } else {
                    $afterResult = $this->{$setting['afterHook']}($setting['name'], $value, $oldValue);
                }
                if ($afterResult !== true) {
                    $change = 'There was an issue after setting a new setting. The error message returned is: ' . $afterResult;
                    $this->loadLog()->createLogEntry($user, 'serverSettingsEdit', 'Server', 0, 'Server setting issue', $change);
                    return $afterResult;
                }
            }
            return true;
        }
        return __('Something went wrong. MISP tried to save a malformed config file or you dont have permission to write to config file. Setting change reverted.');
    }

    /**
     * @param string $setting
     * @param mixed $value
     * @param bool $fileOnly If true, always store value in config file even when `MISP.system_setting_db` is enabled
     * @return bool
     * @throws Exception
     */
    public function serverSettingsSaveValue($setting, $value, $fileOnly = false)
    {
        if (!$fileOnly && Configure::read('MISP.system_setting_db')) {
            /** @var SystemSetting $systemSetting */
            $systemSetting = ClassRegistry::init('SystemSetting');
            if (!in_array($setting, $systemSetting::BLOCKED_SETTINGS)) {
                return $systemSetting->setSetting($setting, $value);
            }
        }

        $configFilePath = APP . 'Config' . DS . 'config.php';
        if (!is_writable($configFilePath)) {
            return false; // config file is not writeable
        }

        // validate if current config.php is intact:
        $current = FileAccessTool::readFromFile($configFilePath);
        if (strlen(trim($current)) < 20) {
            $this->loadLog()->createLogEntry('SYSTEM', 'error', 'Server', 0, 'Error: Tried to modify server settings but current config is broken.');
            return false;
        }
        $safeConfigChanges = empty(Configure::read('MISP.server_settings_skip_backup_rotate'));
        if ($safeConfigChanges) {
            $backupFilePath = APP . 'Config' . DS . 'config.backup.php';
            // Create current config file backup
            if (!copy($configFilePath, $backupFilePath)) {
                throw new Exception("Could not create config backup `$backupFilePath`.");
            }
        }

        $settingObject = $this->getSettingData($setting, false);
        if ($settingObject) {
            $value = self::normaliseSettingValue($settingObject, $value);
        }

        /** @var array $config */
        require $configFilePath;
        if (!isset($config)) {
            throw new Exception("Could not load config file `$configFilePath`.");
        }
        $config = Hash::insert($config, $setting, $value);

        $settingsToSave = array(
            'debug', 'MISP', 'GnuPG', 'SMIME', 'Proxy', 'SecureAuth',
            'Security', 'Session', 'site_admin_debug', 'Plugin', 'CertAuth',
            'ApacheShibbAuth', 'ApacheSecureAuth', 'OidcAuth', 'AadAuth',
            'SimpleBackgroundJobs', 'LinOTPAuth', 'LdapAuth'
        );
        $settingsArray = array();
        foreach ($settingsToSave as $setting) {
            if (Hash::check($config, $setting)) {
                $settingsArray[$setting] = Hash::get($config, $setting);
            }
        }
        $settingsString = var_export($settingsArray, true);
        $settingsString = '<?php' . "\n" . '$config = ' . $settingsString . ';';

        if ($safeConfigChanges) {
            $previous_file_perm = substr(sprintf('%o', fileperms($configFilePath)), -4);
            try {
                $tmpFile = FileAccessTool::writeToTempFile($settingsString);
            } catch (Exception $e) {
                $this->logException('Could not create temp config file.', $e);
                $this->loadLog()->createLogEntry('SYSTEM', 'error', 'Server', 0, 'Error: Could not create temp config file.');
                return false;
            }
            if (!rename($tmpFile, $configFilePath)) {
                FileAccessTool::deleteFile($tmpFile);
                throw new Exception("Could not rename `$tmpFile` to config file `$configFilePath`.");
            }
            $this->opcacheResetConfig();
            chmod($configFilePath, octdec($previous_file_perm));
            $config_saved = FileAccessTool::readFromFile($configFilePath);
            // if the saved config file is empty, restore the backup.
            if (strlen($config_saved) < 20) {
                rename($backupFilePath, $configFilePath);
                $this->loadLog()->createLogEntry('SYSTEM', 'error', 'Server', 0, 'Error: Something went wrong saving the config file, reverted to backup file.');
                return false;
            } else {
                FileAccessTool::deleteFile($backupFilePath);
            }
        } else {
            FileAccessTool::writeToFile($configFilePath, $settingsString);
            $this->opcacheResetConfig();
        }
        return true;
    }

    public function getFileRules()
    {
        return [
            'orgs' => [
                'name' => __('Organisation logos'),
                'description' => __('The logo used by an organisation on the event index, event view, proposals, etc. Make sure that the filename is in the org.png format, where org is the case-sensitive organisation name.'),
                'expected' => [],
                'valid_format' => __('48x48 pixel .png files or .svg file'),
                'path' => APP . 'files' . DS . 'img' . DS . 'orgs',
                'regex' => '.*\.(png|svg)$',
                'regex_error' => __('Filename must be in the following format: *.png or *.svg'),
                'files' => [],
            ],
            'img' => [
                'name' => __('Additional image files'),
                'description' => __('Image files uploaded into this directory can be used for various purposes, such as for the login page logos'),
                'expected' => [
                    'MISP.footer_logo' => Configure::read('MISP.footer_logo'),
                    'MISP.home_logo' => Configure::read('MISP.home_logo'),
                    'MISP.welcome_logo' => Configure::read('MISP.welcome_logo'),
                    'MISP.welcome_logo2' => Configure::read('MISP.welcome_logo2'),
                ],
                'valid_format' => __('PNG or SVG file'),
                'path' => APP . 'files' . DS . 'img' . DS . 'custom',
                'regex' => '.*\.(png|svg)$',
                'regex_error' => __('Filename must be in the following format: *.png or *.svg'),
                'files' => array(),
            ],
        ];
    }

    public function grabFiles()
    {
        $validItems = $this->getFileRules();
        App::uses('Folder', 'Utility');
        foreach ($validItems as $k => $item) {
            $dir = new Folder($item['path']);
            $files = $dir->find($item['regex'], true);
            foreach ($files as $file) {
                $f = new SplFileInfo($item['path'] . DS . $file);
                $validItems[$k]['files'][] = [
                    'filename' => $file,
                    'filesize' => $f->getSize(),
                    'read' => $f->isReadable(),
                    'write' => $f->isWritable(),
                    'execute' => $f->isExecutable(),
                    'link' => $f->isLink(),
                ];
            }
        }
        return $validItems;
    }

    /**
     * @param array $server
     * @param bool $withPostTest
     * @return array
     * @throws JsonException
     */
    public function runConnectionTest(array $server, $withPostTest = true)
    {
        App::uses('SyncTool', 'Tools');
        try {
            $clientCertificate = SyncTool::getServerClientCertificateInfo($server);
            if ($clientCertificate) {
                $clientCertificate['valid_from'] = $clientCertificate['valid_from'] ? $clientCertificate['valid_from']->format('c') : __('Not defined');
                $clientCertificate['valid_to'] = $clientCertificate['valid_to'] ? $clientCertificate['valid_to']->format('c') : __('Not defined');
                $clientCertificate['public_key_size'] = $clientCertificate['public_key_size'] ?: __('Unknown');
                $clientCertificate['public_key_type'] = $clientCertificate['public_key_type'] ?: __('Unknown');
            }
        } catch (Exception $e) {
            $clientCertificate = ['error' => $e->getMessage()];
        }

        $serverSync = new ServerSyncTool($server, $this->setupSyncRequest($server));

        try {
            $info = $serverSync->info();
            $response = [
                'status' => 1,
                'info' => $info,
                'client_certificate' => $clientCertificate,
            ];

            $connectionMeta = $serverSync->connectionMetaData();
            if (isset($connectionMeta['crypto']['protocol'])) {
                $response['tls_version'] = $connectionMeta['crypto']['protocol'];
            }
            if (isset($connectionMeta['crypto']['cipher_name'])) {
                $response['tls_cipher'] = $connectionMeta['crypto']['cipher_name'];
            }

            if ($withPostTest) {
                $response['post'] = $serverSync->isSupported(ServerSyncTool::FEATURE_POST_TEST) ? $this->runPOSTtest($serverSync) : null;
            }

            return $response;

        } catch (HttpSocketHttpException $e) {
            if ($e->getCode() === 403) {
                return ['status' => 4, 'client_certificate' => $clientCertificate];
            } else if ($e->getCode() === 405) {
                try {
                    $responseText = $e->getResponse()->json()['message'];
                    if ($responseText === 'Your user account is expecting a password change, please log in via the web interface and change it before proceeding.') {
                        return array('status' => 5, 'client_certificate' => $clientCertificate);
                    } elseif ($responseText === 'You have not accepted the terms of use yet, please log in via the web interface and accept them.') {
                        return array('status' => 6, 'client_certificate' => $clientCertificate);
                    }
                } catch (Exception $e) {
                    // pass
                }
            }
            $response = $e->getResponse();
        } catch (HttpSocketJsonException $e) {
            $response = $e->getResponse();
        } catch (Exception $e) {
            $logTitle = 'Error: Connection test failed. Reason: ' .  $e->getMessage();
            $this->loadLog()->createLogEntry('SYSTEM', 'error', 'Server', $server['Server']['id'], $logTitle);
            return ['status' => 2, 'client_certificate' => $clientCertificate];
        }

        $logTitle = 'Error: Connection test failed. Returned data is in the change field.';
        $this->loadLog()->createLogEntry('SYSTEM', 'error', 'Server', $server['Server']['id'], $logTitle, [
            'response' => ['', $response->body],
            'response-code' => ['', $response->code],
        ]);
        return ['status' => 3, 'client_certificate' => $clientCertificate];
    }

    /**
     * @param ServerSyncTool $serverSync
     * @return array
     * @throws Exception
     */
    private function runPOSTtest(ServerSyncTool $serverSync)
    {
        $testFile = file_get_contents(APP . 'files/scripts/test_payload.txt');
        if (!$testFile) {
            throw new Exception("Could not load payload for POST test.");
        }

        try {
            $response = $serverSync->postTest($testFile);
            $contentEncoding = $response->getHeader('Content-Encoding');
            $rawBody = $response->body;
            $response = $response->json();
        } catch (Exception $e) {
            $this->logException("Invalid response for remote server {$serverSync->server()['Server']['name']} POST test.", $e);
            $title = 'Error: POST connection test failed. Reason: ' . $e->getMessage();
            $this->loadLog()->createLogEntry('SYSTEM', 'error', 'Server', $serverSync->serverId(), $title);
            return ['status' => 8];
        }
        if (!isset($response['body']['testString']) || $response['body']['testString'] !== $testFile) {
            if (!empty($response['body']['testString'])) {
                $responseString = $response['body']['testString'];
            } else if (!empty($rawBody)){
                $responseString = $rawBody;
            } else {
                $responseString = __('Response was empty.');
            }

            $title = 'Error: POST connection test failed due to the message body not containing the expected data. Response: ' . PHP_EOL . PHP_EOL . $responseString;
            $this->loadLog()->createLogEntry('SYSTEM', 'error', 'Server', $serverSync->serverId(), $title);
            return ['status' => 9, 'content-encoding' => $contentEncoding];
        }
        $headers = array('Accept', 'Content-type');
        foreach ($headers as $header) {
            if (!isset($response['headers'][$header]) || $response['headers'][$header] !== 'application/json') {
                $responseHeader = isset($response['headers'][$header]) ? $response['headers'][$header] : 'Header was not set.';
                $title = 'Error: POST connection test failed due to a header ' . $header . ' not matching the expected value. Expected: "application/json", received "' . $responseHeader . '"';
                $this->loadLog()->createLogEntry('SYSTEM', 'error', 'Server', $serverSync->serverId(), $title);
                return ['status' => 10, 'content-encoding' => $contentEncoding];
            }
        }
        return ['status' => 1, 'content-encoding' => $contentEncoding];
    }

    /**
     * @param string $id
     * @param string $method
     * @return array
     * @throws Exception
     */
    public function runTestSyncRules($id, $method): array
    {
        $results = [];
        $server = $this->find('first', array(
            'conditions' => array('Server.id' => $id),
            'contain' => [
                'RemoteOrg' => ['fields' => ['RemoteOrg.id', 'RemoteOrg.uuid', 'RemoteOrg.name']]
            ],
            'recursive' => -1,
        ));
        if (empty($server)) {
            return null; // server not found
        }

        $serverSync = new ServerSyncTool($server, $this->setupSyncRequest($server));

        try {
            $eventArrayWithRules = '?';
            $eventArrayWithoutRules = '?';
            if ($method == 'pull') {
                $eventArrayWithRules = $this->getEventIndexFromServer($serverSync, false);
                $eventArrayWithoutRules = $this->getEventIndexFromServer($serverSync, true);
            } else {
                $this->Event = ClassRegistry::init('Event');
                $eventid_conditions_key = 'Event.id >';
                $eventid_conditions_value = 0;
                $sgs = $this->Event->SharingGroup->find('all', [
                    'recursive' => -1,
                    'contain' => ['Organisation', 'SharingGroupOrg' => ['Organisation'], 'SharingGroupServer'],
                ]);
                $sgIds = [];
                foreach ($sgs as $sg) {
                    if ($this->Event->SharingGroup->checkIfServerInSG($sg, $server)) {
                        $sgIds[] = $sg['SharingGroup']['id'];
                    }
                }
                if (empty($sgIds)) {
                    $sgIds = [-1];
                }
                $tableName = $this->Event->EventReport->table;
                $eventReportQuery = sprintf('EXISTS (SELECT id, deleted FROM %s WHERE %s.event_id = Event.id and %s.deleted = FALSE)', $tableName, $tableName, $tableName);
                $findParams = [
                    'conditions' => [
                        $eventid_conditions_key => $eventid_conditions_value,
                        'Event.published' => 1,
                        'OR' => [
                            ['Event.attribute_count >' => 0],
                            [$eventReportQuery],
                        ],
                        'OR' => [
                            [
                                'AND' => [
                                    ['Event.distribution >' => 0],
                                    ['Event.distribution <' => 4],
                                ],
                            ],
                            [
                                'AND' => [
                                    'Event.distribution' => 4,
                                    'Event.sharing_group_id' => $sgIds
                                ],
                            ]
                        ]
                    ],
                    'recursive' => -1,
                    'contain' => ['EventTag' => ['fields' => ['EventTag.tag_id']]],
                    'fields' => ['Event.id', 'Event.timestamp', 'Event.sighting_timestamp', 'Event.uuid', 'Event.orgc_id'],
                ];
                $eventIds = $this->Event->find('all', $findParams);
                $eventArrayWithRules = $this->getEventIdsForPush($server, $serverSync, $eventIds, false);
                $eventArrayWithoutRules = $this->getEventIdsForPush($server, $serverSync, $eventIds, true);
            }

            $results = [
                'with_rules' => count($eventArrayWithRules),
                'without_rules' => count($eventArrayWithoutRules),
            ];
        } catch (HttpSocketHttpException $e) {
            $this->logException('Could not perform sync rules test.', $e);
            return ['error' => $e->getCode()];
        } catch (Exception $e) {
            $this->logException('Could not perform sync rules test.', $e);
            $message = __('Could not perform sync rules test.');
            $this->loadLog()->createLogEntry('SYSTEM', 'error', 'Server', $id, 'Error: ' . $message);
            return ['error' => $message];
        }
        return $results;
    }

    /**
     * @param array $server
     * @param array $user
     * @param ServerSyncTool|null $serverSync
     * @return array|string
     * @throws JsonException
     */
    public function checkVersionCompatibility(array $server, $user = [], ServerSyncTool $serverSync = null)
    {
        // for event publishing when we don't have a user.
        if (empty($user)) {
            $user = 'SYSTEM';
        }

        $serverSync = $serverSync ? $serverSync : new ServerSyncTool($server, $this->setupSyncRequest($server));

        try {
            $remoteVersion = $serverSync->info();
        } catch (Exception $e) {
            $this->logException("Connection to the server {$server['Server']['id']} has failed", $e);

            if ($e instanceof HttpSocketHttpException) {
                $title = 'Error: Connection to the server has failed. Returned response code: ' . $e->getCode();
            } else {
                $title = 'Error: Connection to the server has failed. The returned exception\'s error message was: ' . $e->getMessage();
            }
            $this->loadLog()->createLogEntry($user, 'error', 'Server', $server['Server']['id'], $title);
            return $title;
        }

        $canPush = isset($remoteVersion['perm_sync']) ? $remoteVersion['perm_sync'] : false;
        $canSight = isset($remoteVersion['perm_sighting']) ? $remoteVersion['perm_sighting'] : false;
        $canEditGalaxyCluster = isset($remoteVersion['perm_galaxy_editor']) ? $remoteVersion['perm_galaxy_editor'] : false;
        $canEditAnalystData = isset($remoteVersion['perm_analyst_data']) ? $remoteVersion['perm_analyst_data'] : false;
        $remoteVersionString = $remoteVersion['version'];
        $remoteVersion = explode('.', $remoteVersion['version']);
        if (!isset($remoteVersion[0])) {
            $message = __('Error: Server didn\'t send the expected response. This may be because the remote server version is outdated.');
            $this->loadLog()->createLogEntry($user, 'error', 'Server', $server['Server']['id'], $message);
            return $message;
        }
        $localVersion = $this->checkMISPVersion();
        $protectedMode = version_compare($remoteVersionString, '2.4.156') >= 0;
        $crossMajor = ServerSyncTool::isCrossMajorCompatible(implode('.', $localVersion), $remoteVersionString);
        $response = false;
        $success = false;
        $issueLevel = "warning";
        if (!$crossMajor && $localVersion['major'] > $remoteVersion[0]) {
            $response = "Sync to Server ('{$server['Server']['id']}') aborted. The remote instance's MISP version is behind by a major version.";
        }
        if ($response === false && !$crossMajor && $localVersion['major'] < $remoteVersion[0]) {
            $response = "Sync to Server ('{$server['Server']['id']}') aborted. The remote instance is at least a full major version ahead - make sure you update your MISP instance!";
        }
        if ($response === false && !$crossMajor && $localVersion['minor'] > $remoteVersion[1]) {
            $response = "Sync to Server ('{$server['Server']['id']}') aborted. The remote instance's MISP version is behind by a minor version.";
        }
        if ($response === false && !$crossMajor && $localVersion['minor'] < $remoteVersion[1]) {
            $response = "Sync to Server ('{$server['Server']['id']}') aborted. The remote instance is at least a full minor version ahead - make sure you update your MISP instance!";
        }

        // if we haven't set a message yet, we're good to go. We are only behind by a hotfix version
        if ($response === false) {
            $success = true;
        } else {
            $issueLevel = "error";
        }
        if ($response === false && !$crossMajor && $localVersion['hotfix'] > $remoteVersion[2]) {
            $response = "Sync to Server ('{$server['Server']['id']}') initiated, but the remote instance is a few hotfixes behind.";
        }
        if ($response === false && !$crossMajor && $localVersion['hotfix'] < $remoteVersion[2]) {
            $response = "Sync to Server ('{$server['Server']['id']}') initiated, but the remote instance is a few hotfixes ahead. Make sure you keep your instance up to date!";
        }
        if (empty($response) && version_compare($remoteVersionString, '2.4.111', '<')) {
            $response = "Sync to Server ('{$server['Server']['id']}') initiated, but version 2.4.111 is required in order to be able to pull proposals from the remote side.";
        }

        if ($response !== false) {
            $this->loadLog()->createLogEntry($user, $issueLevel, 'Server', $server['Server']['id'], ucfirst($issueLevel) . ': ' . $response);
        }
        return [
            'success' => $success,
            'response' => $response,
            'canPush' => $canPush,
            'canSight' => $canSight,
            'canEditAnalystData' => $canEditAnalystData,
            'canEditGalaxyCluster' => $canEditGalaxyCluster,
            'version' => $remoteVersion,
            'protectedMode' => $protectedMode,
        ];
    }

    public function captureServer($server, $user)
    {
        if (isset($server[0])) {
            $server = $server[0];
        }
        if (empty($server['url']) || !is_string($server['url'])) {
            return false;
        }
        if (self::isLocalInstanceUrl($server['url'])) {
            return 0;
        }
        $existingServer = $this->find('first', array(
                'recursive' => -1,
                'conditions' => array('url' => $server['url'])
        ));
        // unlike with other capture methods, if we find a server that we don't know
        // we don't want to save it.
        if (empty($existingServer)) {
            return false;
        }
        return $existingServer[$this->alias]['id'];
    }

    /**
     * Whether a sharing group's server URL names this instance: MISP.baseurl,
     * or MISP.external_baseurl, which other instances know it by. Case and
     * trailing slashes are ignored.
     *
     * @param mixed $url
     * @return bool
     */
    public static function isLocalInstanceUrl($url)
    {
        $url = is_string($url) ? rtrim($url, '/') : '';
        if ($url === '') {
            return false;
        }
        foreach (['MISP.baseurl', 'MISP.external_baseurl'] as $setting) {
            $instanceUrl = Configure::read($setting);
            if (
                is_string($instanceUrl) &&
                strcasecmp($url, rtrim($instanceUrl, '/')) === 0
            ) {
                return true;
            }
        }
        return false;
    }

    /**
     * How much disk every table costs, keyed by table name.
     *
     * `used` and `reclaimable` are the human-readable forms the diagnostics
     * screen renders; the `_in_bytes` trio is what LogShell and the Overmind
     * theme do arithmetic on.
     *
     * The two engines used to answer in different shapes as well as different
     * SQL - MySQL keyed by table with the byte figures, PostgreSQL an unkeyed
     * list without them, which meant `dbSpaceUsage()['logs']` simply did not
     * work there. One shape now, out of SchemaInspector.
     *
     * @return array
     */
    public function dbSpaceUsage()
    {
        $inMb = function ($value) {
            return round($value / 1024 / 1024, 2) . " MB";
        };

        $result = [];
        foreach ($this->getSchemaInspector()->tableSizes() as $table => $size) {
            $result[$table] = [
                'table' => $table,
                'used' => $inMb($size['total_in_bytes']),
                'reclaimable' => $inMb($size['reclaimable_in_bytes']),
                'data_in_bytes' => $size['data_in_bytes'],
                'index_in_bytes' => $size['index_in_bytes'],
                'reclaimable_in_bytes' => $size['reclaimable_in_bytes'],
            ];
        }
        return $result;
    }

    public function redisInfo()
    {
        $output = [
            'extensionVersion' => phpversion('redis'),
            'connection' => false,
        ];

        try {
            $redis = RedisTool::init();
            $output['connection'] = true;
            $output = array_merge($output, $redis->info());
        } catch (Exception $e) {
            $output['connection_error'] = $e->getMessage();
        }

        return $output;
    }

    public function dbSchemaDiagnostic()
    {
        $this->AdminSetting = ClassRegistry::init('AdminSetting');
        $actualDbVersion = $this->AdminSetting->getSetting('db_version');
        $dataSource = $this->getDataSource()->config['datasource'];
        $schemaDiagnostic = array(
            'dataSource' => $dataSource,
            'actual_db_version' => $actualDbVersion,
            'checked_table_column' => array(),
            'diagnostic' => array(),
            'diagnostic_index' => array(),
            'expected_db_version' => '?',
            'error' => '',
            'update_locked' => $this->isUpdateLocked(),
            'remaining_lock_time' => $this->getLockRemainingTime(),
            'update_fail_number_reached' => $this->UpdateFailNumberReached(),
            'indexes' => array(),
            'warnings' => array(),
        );
        // A setting that validates only on MySQL can still arrive on another
        // engine with the rest of the configuration, for example through a
        // pgloader migration. It is not an error - the engine simply is not
        // usable here - but the instance should know.
        if (!$this->isMysql() && Configure::read('MISP.correlation_engine') === 'OnDemand') {
            $schemaDiagnostic['warnings'][] = $this->onDemandEngineUnsupportedMessage();
        }
        // db_version is frozen, so actual_db_version and expected_db_version are
        // now the same number on every healthy *and* every stalled instance -
        // the pair fleet monitoring has always alerted on can no longer differ.
        // These replace it: migrations_pending > 0 is the direct successor to
        // the version mismatch, migrations_failed > 0 is new signal the old
        // scheme could not express at all, and the IDs name exactly which change
        // an instance is behind on rather than just how far. A failed migration
        // is still pending - it is retried first on the next run - so its id is
        // in both lists.
        // The expected version is the one db_schema.json was dumped at, on
        // any engine - the file is JSON and reads the same everywhere. Only
        // the column-by-column comparison below is MySQL-shaped.
        $dbExpectedSchema = $this->getExpectedDBSchema();
        if ($dbExpectedSchema !== false && isset($dbExpectedSchema['db_version'])) {
            $schemaDiagnostic['expected_db_version'] = $dbExpectedSchema['db_version'];
        }
        $migrationManager = $this->getMigrationManager();
        $pendingMigrations = array_keys($migrationManager->pending());
        $failedMigrations = $migrationManager->failed();
        $schemaDiagnostic['migrations_pending'] = count($pendingMigrations);
        $schemaDiagnostic['migrations_pending_ids'] = $pendingMigrations;
        $schemaDiagnostic['migrations_failed'] = count($failedMigrations);
        $schemaDiagnostic['migrations_failed_ids'] = $failedMigrations;
        $schemaDiagnostic['migrations_applied'] = count($migrationManager->applied());
        if ($this->isMysql()) {
            $dbActualSchema = $this->getActualDBSchema();
            if ($dbExpectedSchema !== false) {
                $db_schema_comparison = $this->compareDBSchema($dbActualSchema['schema'], $dbExpectedSchema['schema']);
                $db_indexes_comparison = $this->compareDBIndexes($dbActualSchema['indexes'], $dbExpectedSchema['indexes'], $dbExpectedSchema);
                $schemaDiagnostic['checked_table_column'] = $dbActualSchema['column'];
                $schemaDiagnostic['diagnostic'] = $db_schema_comparison;
                $schemaDiagnostic['diagnostic_index'] = $db_indexes_comparison;
                $schemaDiagnostic['expected_db_version'] = $dbExpectedSchema['db_version'];
                foreach($dbActualSchema['schema'] as $tableName => $tableMetas) {
                    foreach($tableMetas as $tableMeta) {
                        $schemaDiagnostic['columnPerTable'][$tableName][] = $tableMeta['column_name'];
                    }
                }
                $schemaDiagnostic['indexes'] = $dbActualSchema['indexes'];
            } else {
                $schemaDiagnostic['error'] = 'Diagnostic not available as the expected schema file could not be loaded';
            }
        } else {
            $schemaDiagnostic['error'] = sprintf('Diagnostic not available for DataSource `%s`', $dataSource);
        }
        if (!empty($schemaDiagnostic['diagnostic'])) {
            foreach ($schemaDiagnostic['diagnostic'] as $table => &$fields) {
                foreach ($fields as &$field) {
                    $field = $this->__attachRecoveryQuery($field, $table);
                }
            }
        }
        return $schemaDiagnostic;
    }

    /**
     * The engine settings MISP has a recommendation for, and what they are set
     * to right now.
     *
     * No engine branch any more, and none needed: the recommendations are all
     * MySQL tunable names, and an engine that has none of them simply matches
     * nothing and gets an empty list - which is exactly what the isMysql()
     * branch used to return by hand. The SESSION_VARIABLES / session_variables
     * key-casing dance is gone too; that existed only because Model::query()
     * nests a raw row under a driver-dependent table name.
     *
     * @return array
     */
    public function dbConfiguration(): array
    {
        $configuration = [];
        $variables = $this->getSchemaInspector()->serverVariables();
        foreach (self::MYSQL_RECOMMENDED_SETTINGS as $name => $recommendation) {
            if (!isset($variables[$name])) {
                continue;
            }
            $configuration[] = [
                'name' => $name,
                'value' => $variables[$name],
                'default' => $recommendation['default'],
                'recommended' => $recommendation['recommended'],
                'explanation' => $recommendation['explanation'],
            ];
        }
        return $configuration;
    }

    /*
     * Work in progress, still needs DEFAULT in the schema for it to work correctly
     * Currently only works for missing_column and column_different
     * Only currently supported field types are: int, tinyint, varchar, text
     */
    private function __attachRecoveryQuery($field, $table)
    {
        if (isset($field['error_type'])) {
            $length = false;
            if (in_array($field['error_type'], array('missing_column', 'column_different'))) {
                preg_match('/([a-z]+)(?:\((?<dw>[0-9,]+)\))?\s*([a-z]+)?/i', $field['expected']['column_type'], $displayWidthMatches);
                if (isset($displayWidthMatches['dw'])) {
                    $length = $displayWidthMatches[2];
                } elseif ($field['expected']['data_type'] === 'int') {
                    $length = 11;
                } elseif ($field['expected']['data_type'] === 'tinyint') {
                    $length = 1;
                } elseif ($field['expected']['data_type'] === 'varchar') {
                    $length = $field['expected']['character_maximum_length'];
                } elseif ($field['expected']['data_type'] === 'text') {
                    $length = null;
                }
            }
            if ($length !== false) {
                switch($field['error_type']) {
                    case 'missing_column':
                        $field['sql'] = sprintf(
                            'ALTER TABLE `%s` ADD COLUMN `%s` %s%s %s %s %s %s %s;',
                            $table,
                            $field['column_name'],
                            $field['expected']['data_type'],
                            $length !== null ? sprintf('(%d)', $length) : '',
                            strpos($field['expected']['column_type'], 'unsigned') !== false ? 'UNSIGNED' : '',
                            isset($field['expected']['column_default']) ? 'DEFAULT "' . $field['expected']['column_default'] . '"' : '',
                            $field['expected']['is_nullable'] === 'NO' ? 'NOT NULL' : 'NULL',
                            empty($field['expected']['collation_name']) ? '' : 'COLLATE ' . $field['expected']['collation_name'],
                            empty($field['expected']['extra']) ? '' : $field['expected']['extra']
                        );
                        break;
                    case 'column_different':
                        $field['sql'] = sprintf(
                            'ALTER TABLE `%s` MODIFY COLUMN `%s` %s%s %s %s %s %s %s;',
                            $table,
                            $field['column_name'],
                            $field['expected']['data_type'],
                            $length !== null ? sprintf('(%d)', $length) : '',
                            strpos($field['expected']['column_type'], 'unsigned') !== false ? 'UNSIGNED' : '',
                            isset($field['expected']['column_default']) ? 'DEFAULT "' . $field['expected']['column_default'] . '"' : '',
                            $field['expected']['is_nullable'] === 'NO' ? 'NOT NULL' : 'NULL',
                            empty($field['expected']['collation_name']) ? '' : 'COLLATE ' . $field['expected']['collation_name'],
                            empty($field['expected']['extra']) ? '' : $field['expected']['extra']
                        );
                        break;
                }
            } elseif($field['error_type'] == 'missing_table') {
                $allFields = array();
                foreach ($field['expected_table'] as $expectedField) {
                    $length = false;
                    if ($expectedField['data_type'] === 'int') {
                        $length = 11;
                    } elseif ($expectedField['data_type'] === 'tinyint') {
                        $length = 1;
                    } elseif ($expectedField['data_type'] === 'varchar') {
                        $length = $expectedField['character_maximum_length'];
                    } elseif ($expectedField['data_type'] === 'text') {
                        $length = null;
                    }
                    $fieldSql = sprintf('`%s` %s%s %s %s %s %s %s',
                        $expectedField['column_name'],
                        $expectedField['data_type'],
                        $length !== null ? sprintf('(%d)', $length) : '',
                        strpos($expectedField['column_type'], 'unsigned') !== false ? 'UNSIGNED' : '',
                        isset($expectedField['column_default']) ? 'DEFAULT "' . $expectedField['column_default'] . '"' : '',
                        $expectedField['is_nullable'] === 'NO' ? 'NOT NULL' : 'NULL',
                        empty($expectedField['collation_name']) ? '' : 'COLLATE ' . $expectedField['collation_name'],
                        empty($field['expected']['extra']) ? '' : $field['expected']['extra']
                    );
                    $allFields[] = $fieldSql;
                }
                $field['sql'] = __("% The command below is a suggestion and might be incorrect. Please ask if you are not sure what you are doing.") . "</br></br>" . sprintf(
                    "CREATE TABLE IF NOT EXISTS `%s` ( %s ) ENGINE=InnoDB DEFAULT CHARSET=utf8 COLLATE=utf8_bin;",
                        $table,
                        implode(', ', $allFields)
                );
            }
        }
        return $field;
    }

    public function getExpectedDBSchema()
    {
        try {
            return FileAccessTool::readJsonFromFile(ROOT . DS . 'db_schema.json');
        } catch (Exception $e) {
            return false;
        }
    }

    // TODO: Use CakePHP 3.X's Schema System
    /*
        $db = ConnectionManager::get('default');

        // Create a schema collection.
        $collection = $db->schemaCollection();

        // Get the table names
        $tables = $collection->listTables();

        // Get a single table (instance of Schema\TableSchema)
        $tableSchema = $collection->describe('posts');

    */
    public function getActualDBSchema(
        $tableColumnNames = array(
            'column_name',
            'is_nullable',
            'data_type',
            'character_maximum_length',
            'numeric_precision',
            // 'datetime_precision',    -- Only available on MySQL 5.6+
            'collation_name',
            'column_type',
            'column_default',
            'extra',
        )
    ){
        $dbActualSchema = array();
        $dbActualIndexes = array();
        if ($this->isMysql()) {
            $sqlGetTable = sprintf('SELECT TABLE_NAME FROM information_schema.tables WHERE table_schema = %s ORDER BY TABLE_NAME;', "'" . $this->getDataSource()->config['database'] . "'");
            $sqlResult = $this->query($sqlGetTable);
            $tables = Hash::extract($sqlResult, '{n}.tables.TABLE_NAME');
            foreach ($tables as $table) {
                $sqlSchema = sprintf(
                    "SELECT %s
                    FROM information_schema.columns
                    WHERE table_schema = '%s' AND TABLE_NAME = '%s'", implode(',', $tableColumnNames), $this->getDataSource()->config['database'], $table);
                $sqlResult = $this->query($sqlSchema);
                $sqlResult = array_column($sqlResult, 'columns');
                foreach ($sqlResult as $column_schema) {
                    $column_schema = array_change_key_case($column_schema,CASE_LOWER);
                    $dbActualSchema[$table][] = $column_schema;
                }
                $dbActualIndexes[$table] = $this->getDatabaseIndexes($this->getDataSource()->config['database'], $table);
            }
        } else {
            return array('Database/Postgres' => array('description' => __('Can\'t check database schema for Postgres database type')));
        }
        return ['schema' => $dbActualSchema, 'column' => $tableColumnNames, 'indexes' => $dbActualIndexes];
    }

    private function compareDBSchema($dbActualSchema, $dbExpectedSchema)
    {
        // Column that should be ignored while performing the comparison
        $allowedlistFields = array(
            'users' => array('external_auth_required', 'external_auth_key'),
        );
        $nonCriticalColumnElements = array('collation_name');
        $dbDiff = array();
        // perform schema comparison for tables
        foreach($dbExpectedSchema as $tableName => $columns) {
            if (!array_key_exists($tableName, $dbActualSchema)) {
                $dbDiff[$tableName][] = array(
                    'description' => __('Table `%s` does not exist', $tableName),
                    'error_type' => 'missing_table',
                    'expected_table' => $columns,
                    'column_name' => $tableName,
                    'is_critical' => true
                );
            } else {
                // perform schema comparison for table's columns
                $expectedColumnKeys = array();
                $keyedExpectedColumn = array();
                foreach($columns as $column) {
                    $expectedColumnKeys[] = $column['column_name'];
                    $keyedExpectedColumn[$column['column_name']] = $column;
                }
                $existingColumnKeys = array();
                $keyedActualColumn = array();
                foreach($dbActualSchema[$tableName] as $column) {
                    $existingColumnKeys[] = $column['column_name'];
                    $keyedActualColumn[$column['column_name']] = $column;
                }

                $additionalKeysInActualSchema = array_diff($existingColumnKeys, $expectedColumnKeys);
                foreach($additionalKeysInActualSchema as $additionalKeys) {
                    if (isset($allowedlistFields[$tableName]) && in_array($additionalKeys, $allowedlistFields[$tableName])) {
                        continue; // column is allowedlisted
                    }
                    $dbDiff[$tableName][] = array(
                        'description' => __('Column `%s` exists but should not', $additionalKeys),
                        'error_type' => 'additional_column',
                        'column_name' => $additionalKeys,
                        'is_critical' => false
                    );
                }
                foreach ($keyedExpectedColumn as $columnName => $column) {
                    if (isset($allowedlistFields[$tableName]) && in_array($columnName, $allowedlistFields[$tableName])) {
                        continue; // column is allowedlisted
                    }
                    if (isset($keyedActualColumn[$columnName])) {
                        $colDiff = array_diff_assoc($column, $keyedActualColumn[$columnName]);
                        if (count($colDiff) > 0) {
                            $colElementDiffs = array_keys(array_diff_assoc($column, $keyedActualColumn[$columnName]));
                            $isCritical = false;
                            foreach($colElementDiffs as $colElementDiff) {
                                if(!in_array($colElementDiff, $nonCriticalColumnElements)) {
                                    if ($colElementDiff == 'column_default') {
                                        $expectedValue = $column['column_default'];
                                        $actualValue = $keyedActualColumn[$columnName]['column_default'];
                                        if (preg_match(sprintf('@(\'|")+%s(\1)+@', $expectedValue), $actualValue) || (empty($expectedValue) && $actualValue === 'NULL')) { // some version of mysql quote the default value
                                            continue;
                                        } else {
                                            $isCritical = true;
                                            break;
                                        }
                                    } else {
                                        $isCritical = true;
                                        break;
                                    }
                                }
                            }
                            $dbDiff[$tableName][] = array(
                                'description' => __('Column `%s` is different', $columnName),
                                'column_name' => $column['column_name'],
                                'error_type' => 'column_different',
                                'actual' => $keyedActualColumn[$columnName],
                                'expected' => $column,
                                'is_critical' => $isCritical
                            );
                        }
                    } else {
                        $dbDiff[$tableName][] = array(
                            'description' => __('Column `%s` does not exist but should', $columnName),
                            'column_name' => $columnName,
                            'error_type' => 'missing_column',
                            'actual' => array(),
                            'expected' => $column,
                            'is_critical' => true
                        );
                    }
                }
            }
        }
        foreach (array_diff(array_keys($dbActualSchema), array_keys($dbExpectedSchema)) as $additionalTable) {
            $dbDiff[$additionalTable][] = array(
                'description' => __('Table `%s` is an additional table', $additionalTable),
                'column_name' => $additionalTable,
                'error_type' => 'additional_table',
                'is_critical' => false
            );
        }
        return $dbDiff;
    }

    /**
     * Returns `true` if given column for given table contains just unique values.
     *
     * @param string $tableName
     * @param string $columnName
     * @return bool
     */
    private function checkIfColumnContainsJustUniqueValues($tableName, $columnName)
    {
        $db = $this->getDataSource();
        $duplicates = $this->query(
            sprintf('SELECT %s, COUNT(*) c FROM %s GROUP BY %s HAVING COUNT(*) > 1;',
                $db->name($columnName), $db->name($tableName), $db->name($columnName))
        );
        return empty($duplicates);
    }

    private function generateSqlDropIndexQuery($tableName, $columnName)
    {
        return sprintf('DROP INDEX `%s` ON %s;',
            $columnName,
            $tableName
        );
    }

    private function generateSqlIndexQuery(array $dbExpectedSchema, $tableName, $columnName, $shouldBeUnique = false, $defaultIndexKeylength = 255)
    {
        $columnData = Hash::extract($dbExpectedSchema['schema'][$tableName], "{n}[column_name=$columnName]");
        if (empty($columnData)) {
            throw new Exception("Index in db_schema.json is defined for `$tableName.$columnName`, but this column is not defined.");
        }

        $columnData = $columnData[0];
        if ($columnData['data_type'] === 'varchar') {
            $keyLength = sprintf('(%s)', $columnData['character_maximum_length'] < $defaultIndexKeylength ? $columnData['character_maximum_length'] : $defaultIndexKeylength);
        } elseif ($columnData['data_type'] === 'text') {
            $keyLength = sprintf('(%s)', $defaultIndexKeylength);
        } else {
            $keyLength = '';
        }
        return sprintf('CREATE%s INDEX `%s` ON `%s` (`%s`%s);',
            $shouldBeUnique ? ' UNIQUE' : '',
            $columnName,
            $tableName,
            $columnName,
            $keyLength
        );
    }

    /**
     * @throws Exception
     */
    private function compareDBIndexes(array $actualIndex, array $expectedIndex, array $dbExpectedSchema)
    {
        $indexDiff = array();
        foreach ($expectedIndex as $tableName => $indexes) {
            if (!array_key_exists($tableName, $actualIndex)) {
                continue; // If table does not exist, it is covered by the schema diagnostic
            }
            $tableIndexDiff = array_diff(array_keys($indexes), array_keys($actualIndex[$tableName])); // check for missing indexes
            foreach ($tableIndexDiff as $columnDiff) {
                $shouldBeUnique = $indexes[$columnDiff];

                $message = __('Column `%s` should be indexed', $columnDiff);
                $indexDiff[$tableName][$columnDiff] = array(
                    'message' => $message,
                    'sql' => $this->generateSqlIndexQuery($dbExpectedSchema, $tableName, $columnDiff, $shouldBeUnique),
                );
            }
            $tableIndexDiff = array_diff(array_keys($actualIndex[$tableName]), array_keys($indexes)); // check for additional indexes
            foreach ($tableIndexDiff as $columnDiff) {
                $message = __('Column `%s` is indexed but should not', $columnDiff);
                $indexDiff[$tableName][$columnDiff] = array(
                    'message' => $message,
                    'sql' => $this->generateSqlDropIndexQuery($tableName, $columnDiff),
                );
            }
            foreach ($indexes as $column => $unique) {
                if (isset($actualIndex[$tableName][$column]) && $actualIndex[$tableName][$column] != $unique) {
                    if ($actualIndex[$tableName][$column]) {
                        $sql = $this->generateSqlDropIndexQuery($tableName, $column);
                        $sql .= '<br>' . $this->generateSqlIndexQuery($dbExpectedSchema, $tableName, $column, false);

                        $message = __('Column `%s` has unique index, but should be non unique', $column);
                        $indexDiff[$tableName][$column] = array(
                            'message' => $message,
                            'sql' => $sql,
                        );
                    } else {
                        $sql = $this->generateSqlDropIndexQuery($tableName, $column);
                        $sql .= '<br>' . $this->generateSqlIndexQuery($dbExpectedSchema, $tableName, $column, true);

                        $message = __('Column `%s` should be unique index', $column);
                        $indexDiff[$tableName][$column] = array(
                            'message' => $message,
                            'sql' => $sql,
                        );
                    }
                }
            }
        }
        return $indexDiff;
    }

    /**
     * Returns indexes for given schema and table in array, where key is column name and value is `true` if
     * index is index is unique, `false` otherwise.
     *
     * @param string $database
     * @param string $table
     * @return array
     */
    private function getDatabaseIndexes($database, $table)
    {
        $sqlTableIndex = sprintf(
            "SELECT DISTINCT TABLE_NAME, COLUMN_NAME, NON_UNIQUE FROM information_schema.statistics WHERE TABLE_SCHEMA = '%s' AND TABLE_NAME = '%s' ORDER BY COLUMN_NAME;",
            $database,
            $table
        );
        $sqlTableIndexResult = $this->query($sqlTableIndex);
        $output = [];
        foreach ($sqlTableIndexResult as $index) {
            $output[$index['statistics']['COLUMN_NAME']] = $index['statistics']['NON_UNIQUE'] == 0;
        }
        return $output;
    }

    public function writeableDirsDiagnostics(&$diagnostic_errors)
    {
        $writeableDirs = [
            '/tmp' => 0,
            APP . 'tmp' => 0,
            APP . 'files' => 0,
            APP . 'files' . DS . 'scripts' . DS . 'tmp' => 0,
            APP . 'tmp' . DS . 'csv_all' => 0,
            APP . 'tmp' . DS . 'csv_sig' => 0,
            APP . 'tmp' . DS . 'md5' => 0,
            APP . 'tmp' . DS . 'sha1' => 0,
            APP . 'tmp' . DS . 'snort' => 0,
            APP . 'tmp' . DS . 'suricata' => 0,
            APP . 'tmp' . DS . 'text' => 0,
            APP . 'tmp' . DS . 'xml' => 0,
            APP . 'tmp' . DS . 'files' => 0,
            APP . 'tmp' . DS . 'logs' => 0,
            APP . 'tmp' . DS . 'bro' => 0,
        ];

        $attachmentDir = Configure::read('MISP.attachments_dir');
        if ($attachmentDir && !isset($writeableDirs[$attachmentDir])) {
            unset($writeableDirs[APP . 'files']);
            if (!str_starts_with($attachmentDir, 's3://')) {
                $writeableDirs[$attachmentDir] = 0;
            }
        }

        $tmpDir = Configure::read('MISP.tmpdir');
        if ($tmpDir && !isset($writeableDirs[$tmpDir])) {
            $writeableDirs[$tmpDir] = 0;
        }

        foreach ($writeableDirs as $path => &$error) {
            if (!file_exists($path)) {
                // Try to create directory if not exists
                if (!mkdir($path, 0700, true)) {
                    $error = 1;
                }
            }
            if (!is_writable($path)) {
                $error = 2;
            }
            if ($error !== 0) {
                $diagnostic_errors++;
            }
        }
        return $writeableDirs;
    }

    public function writeableFilesDiagnostics(&$diagnostic_errors)
    {
        $writeableFiles = array(
            APP . 'Config' . DS . 'config.php' => 0,
            ROOT .  DS . '.git' . DS . 'ORIG_HEAD' => 0,
        );
        foreach ($writeableFiles as $path => &$error) {
            if (!file_exists($path)) {
                $error = 1;
                continue;
            }
            if (!is_writeable($path)) {
                $error = 2;
                $diagnostic_errors++;
            }
        }
        return $writeableFiles;
    }

    public function readableFilesDiagnostics(&$diagnostic_errors)
    {
        $readableFiles = array(
            APP . 'files' . DS . 'scripts' . DS . 'stixtest.py' => 0
        );
        foreach ($readableFiles as $path => &$error) {
            if (!is_readable($path)) {
                $error = 1;
                continue;
            }
        }
        return $readableFiles;
    }

    public function yaraDiagnostics(&$diagnostic_errors)
    {
        $scriptFile = APP . 'files' . DS . 'scripts' . DS . 'yaratest.py';
        try {
            $scriptResult = ProcessTool::execute([ProcessTool::pythonBin(), $scriptFile]);
            $scriptResult = JsonTool::decode($scriptResult);
        } catch (Exception $exception) {
            $this->logException('Failed to run yara diagnostics.', $exception);
            return array(
                'operational' => 0,
                'plyara' => 0,
                'test_run' => false
            );
        }
        return array('operational' => $scriptResult['success'], 'plyara' => $scriptResult['plyara'], 'test_run' => true);
    }

    public function stixDiagnostics(&$diagnostic_errors)
    {
        $expected = array(
            'stix' => '>=1.2.0.11', 'cybox' => '>=2.1.0.21', 'mixbox' => '>=1.0.5', 'maec' => '>=4.1.0.17',
            'stix2' => '>=3.0.1', 'pymisp' => '>=2.5.1', 'misp-stix' => '>=2026.12.10'
        );
        // check if the STIX and Cybox libraries are working using the test script stixtest.py
        $scriptFile = APP . 'files' . DS . 'scripts' . DS . 'stixtest.py';
        try {
            $scriptResult = ProcessTool::execute([ProcessTool::pythonBin(), $scriptFile]);
        } catch (Exception $exception) {
            $this->logException('Failed to run STIX diagnostics.', $exception);
            return [
                'operational' => 0,
                'invalid_version' => false,
                'test_run' => false
            ];
        }

        try {
            $scriptResult = JsonTool::decode($scriptResult);
        } catch (Exception $e) {
            $this->logException('Invalid JSON returned from stixtest', $e);
            return array(
                'operational' => -1,
                'invalid_version' => false,
                'stix' => array('expected' => $expected['stix']),
                'cybox' => array('expected' => $expected['cybox']),
                'mixbox' => array('expected' => $expected['mixbox']),
                'maec' => array('expected' => $expected['maec']),
                'stix2' => array('expected' => $expected['stix2']),
                'pymisp' => array('expected' => $expected['pymisp']),
                'misp-stix' => array('expected' => $expected['misp-stix'])
            );
        }
        $scriptResult['operational'] = $scriptResult['success'];
        if ($scriptResult['operational'] == 0) {
            $diagnostic_errors++;
        }
        $result = [
            'operational' => $scriptResult['operational'],
            'invalid_version' => false,
            'test_run' => true
        ];
        foreach ($expected as $package => $expectedVersion) {
            $result[$package]['version'] = $scriptResult[$package];
            $result[$package]['expected'] = $expectedVersion;
            if ($expectedVersion[0] === '>') {
                $result[$package]['status'] = version_compare($result[$package]['version'], trim($expectedVersion, '>=')) >= 0 ? 1 : 0;
            } else {
                $result[$package]['status'] = $result[$package]['version'] === $expectedVersion ? 1 : 0;
            }
            if ($result[$package]['status'] == 0) {
                $diagnostic_errors++;
                $result['invalid_version'] = true;
            }
        }
        return $result;
    }

    /**
     * @param int $diagnostic_errors
     * @return array
     */
    public function gpgDiagnostics(&$diagnostic_errors)
    {
        $output = ['status' => 0, 'version' => null];
        if (Configure::read('GnuPG.email') && Configure::read('GnuPG.homedir')) {
            try {
                $gpg = GpgTool::initializeGpg();
            } catch (Exception $e) {
                $this->logException("Error during initializing GPG.", $e, LOG_NOTICE);
                $output['status'] = 2;
            }
            if ($output['status'] === 0) {
                try {
                    $output['version'] = $gpg->getVersion();
                } catch (Exception $e) {
                    // ignore
                }

                try {
                    $gpg->addSignKey(Configure::read('GnuPG.email'), Configure::read('GnuPG.password'));
                } catch (Exception $e) {
                    $this->logException("Error during adding GPG signing key.", $e, LOG_NOTICE);
                    $output['status'] = 3;
                }
            }
            if ($output['status'] === 0) {
                try {
                    $gpg->sign('test', Crypt_GPG::SIGN_MODE_CLEAR);
                } catch (Exception $e) {
                    $this->logException("Error during GPG signing.", $e, LOG_NOTICE);
                    $output['status'] = 4;
                }
            }
        } else {
            $output['status'] = 1;
        }
        if ($output['status'] !== 0) {
            $diagnostic_errors++;
        }
        return $output;
    }

    public function zmqDiagnostics(&$diagnostic_errors)
    {
        if (!Configure::read('Plugin.ZeroMQ_enable')) {
            return 1;
        }
        $pubSubTool = $this->getPubSubTool();
        if (!Configure::read('Plugin.ZeroMQ_supervisor_managed')) {
            try {
                $isInstalled = $pubSubTool->checkIfPythonLibInstalled();
            } catch (Exception $e) {
                $this->logException('ZMQ is not properly installed.', $e, LOG_NOTICE);
                $diagnostic_errors++;
                return 2;
            }

            if (!$isInstalled) {
                $diagnostic_errors++;
                return 2;
            }
        }
        try {
            $status = $pubSubTool->statusCheck();
        } catch (Exception $e) {
            $this->logException('ZMQ is not running or not responding.', $e, LOG_NOTICE);
            $diagnostic_errors++;
            return 3;
        }
        if (!empty($status)) {
            return 0;
        }
        $diagnostic_errors++;
        return 3;
    }

    public function moduleDiagnostics(&$diagnostic_errors, $type = 'Enrichment')
    {
        $this->Module = ClassRegistry::init('Module');
        $diagnostic_errors++;
        if (Configure::read('Plugin.' . $type . '_services_enable')) {
            try {
                $result = $this->Module->getModules($type, true);
            } catch (Exception $e) {
                return $e->getMessage();
            }
            if (empty($result)) {
                return 2;
            }
            $diagnostic_errors--;
            return 0;
        }
        return 1;
    }

    public function proxyDiagnostics(&$diagnostic_errors)
    {
        $proxyStatus = 0;
        $proxy = Configure::read('Proxy');
        if (!empty($proxy['host'])) {
            try {
                $HttpSocket = $this->setupHttpSocket(null);
                $proxyResponse = $HttpSocket->get('https://www.github.com/');
            } catch (Exception $e) {
                $proxyStatus = 2;
            }
            if (empty($proxyResponse) || $proxyResponse->code > 399) {
                $proxyStatus = 2;
            }
        } else {
            $proxyStatus = 1;
        }
        if ($proxyStatus > 1) {
            $diagnostic_errors++;
        }
        return $proxyStatus;
    }

    /**
     * How many rows of the database-backed session store have expired.
     *
     * Only meaningful while Session.defaults is 'database' - the table is not
     * queried otherwise. The login path and the diagnostics page used to carry
     * this query verbatim, each reading the result its own way.
     *
     * @return int|null Null when the query answered nothing usable.
     */
    public function expiredSessionCount()
    {
        $result = $this->query('SELECT COUNT(id) AS session_count FROM cake_sessions WHERE expires < ' . time() . ';');
        if (!isset($result[0][0]['session_count'])) {
            return null;
        }
        return (int)$result[0][0]['session_count'];
    }

    public function sessionDiagnostics(&$diagnostic_errors = 0)
    {
        $sessionCount = null;
        $sessionHandler = null;

        switch (Configure::read('Session.defaults')) {
            case 'php':
                $sessionHandler = 'php_' .  ini_get('session.save_handler');
                switch ($sessionHandler) {
                    case 'php_files':
                        $diagnostic_errors++;
                        $errorCode = 2;
                        break;
                    case 'php_redis':
                        $errorCode = 0;
                        break;
                    default:
                        $diagnostic_errors++;
                        $errorCode = 8;
                        break;
                }
                break;
            case 'database':
                $sessionHandler = 'database';
                $sessionCount = $this->expiredSessionCount();
                $errorCode = $sessionCount === null ? 9 : 0;
                if ($sessionCount > 1000) {
                    $diagnostic_errors++;
                    $errorCode = 1;
                }
                break;
            default:
                $diagnostic_errors++;
                $errorCode =  8;
                break;
        }

        return [
            'handler' => $sessionHandler,
            'expired_count' => $sessionCount,
            'error_code' => $errorCode
        ];
    }

    /**
     * @param int $workerIssueCount
     * @return array
     * @throws ProcessException
     */
    public function workerDiagnostics(&$workerIssueCount)
    {
        $worker_array = array(
            'cache' => array('ok' => false),
            'default' => array('ok' => false),
            'email' => array('ok' => false),
            'prio' => array('ok' => false),
            'update' => array('ok' => false),
            'scheduler' => array('ok' => false)
        );

        try {
            $workers = $this->getWorkers();
        } catch (Exception $e) {
            $this->logException('Could not get list of workers.', $e);
            return $worker_array;
        }

        $currentUser = ProcessTool::whoami();
        $procAccessible = file_exists('/proc');
        foreach ($workers as $pid => $worker) {
            if (!is_numeric($pid)) {
                throw new Exception('Non numeric PID found.');
            }
            $entry = $worker['type'] === 'regular' ? $worker['queue'] : $worker['type'];
            $correctUser = ($currentUser === $worker['user']);
            if ($worker['user'] === '') {
                $correctUser = 'unknown';
            }
            if ($procAccessible) {
                $alive = $correctUser && file_exists("/proc/$pid");
            } else {
                $alive = 'N/A';
            }
            $ok = true;
            if (!$alive || $correctUser === false) {
                $ok = false;
                $workerIssueCount++;
            }
            $worker_array[$entry]['workers'][] = array(
                'pid' => $pid,
                'user' => $worker['user'],
                'alive' => $alive,
                'correct_user' => $correctUser,
                'ok' => $ok
            );
        }
        foreach ($worker_array as $k => $queue) {
            if (isset($queue['workers'])) {
                foreach ($queue['workers'] as $worker) {
                    if ($worker['ok']) {
                        $worker_array[$k]['ok'] = true; // If at least one worker is up, the queue can be considered working
                    }
                }
            }
            if ($k !== 'scheduler') {
                $worker_array[$k]['jobCount'] = $this->getBackgroundJobsTool()->getQueueSize($k);
            }
            if (!isset($queue['workers'])) {
                $workerIssueCount++;
                $worker_array[$k]['ok'] = false;
            }
        }
        $worker_array['proc_accessible'] = $procAccessible;
        $worker_array['controls'] = 1;
        if (Configure::check('MISP.manage_workers')) {
            $worker_array['controls'] = Configure::read('MISP.manage_workers');
        }

        if (Configure::read('SimpleBackgroundJobs.enabled')) {
            try {
                $worker_array['supervisord_status'] = $this->getBackgroundJobsTool()->getSupervisorStatus();
            } catch (Exception $exception) {
                $this->logException('Error getting supervisor status.', $exception);
                $worker_array['supervisord_status'] = false;
            }
        }

        return $worker_array;
    }

    public function backgroundJobsDiagnostics(&$diagnostic_errors)
    {
        $backgroundJobsStatus = $this->getBackgroundJobsTool()->getStatus();

        if ($backgroundJobsStatus > 0) {
            $diagnostic_errors++;
        }
        return $backgroundJobsStatus;
    }

    public function retrieveCurrentSettings($branch, $subString)
    {
        $settings = array();
        foreach ($this->serverSettings[$branch] as $settingName => $setting) {
            if (strpos($settingName, $subString) !== false) {
                $settings[$settingName] = $setting['value'];
                if (Configure::read('Plugin.' . $settingName)) {
                    $settings[$settingName] = Configure::read('Plugin.' . $settingName);
                }
                if (isset($setting['options'])) {
                    $settings[$settingName] = $setting['options'][$settings[$settingName]];
                }
            }
        }
        return $settings;
    }

    /**
     * Return PHP setting in basic unit (bytes).
     * @param string $setting
     * @return string|int|null
     */
    public function getIniSetting($setting)
    {
        $value = ini_get($setting);
        if ($value === '') {
            return null;
        }

        switch ($setting) {
            case 'memory_limit':
            case 'upload_max_filesize':
            case 'post_max_size':
                return (int)preg_replace_callback('/(-?\d+)(.?)/', function ($m) {
                    return $m[1] * pow(1024, strpos('BKMG', $m[2]));
                }, strtoupper($value));
            case 'max_execution_time':
                return (int)$value;
            default:
                return $value;
        }
    }

    public function killWorker($pid, $user)
    {
        if (!is_numeric($pid)) {
            throw new MethodNotAllowedException('Non numeric PID found!');
        }
        $this->ResqueStatus = new ResqueStatus\ResqueStatus(Resque::redis());
        $workers = $this->ResqueStatus->getWorkers();
        $this->Log = ClassRegistry::init('Log');
        if (isset($workers[$pid])) {
            $worker = $workers[$pid];
            if (substr_count(trim(shell_exec('ps -p ' . $pid)), PHP_EOL) > 0 ? true : false) {
                shell_exec('kill ' . $pid . ' > /dev/null 2>&1 &');
                $this->__logRemoveWorker($user, $pid, $worker['queue'], false);
            } else {
                $this->ResqueStatus->removeWorker($pid);
                $this->__logRemoveWorker($user, $pid, $worker['queue'], true);
            }
            $this->ResqueStatus->removeWorker($pid);
        }
    }

    public function killAllWorkers($user = false, $force = false)
    {
        $this->ResqueStatus = new ResqueStatus\ResqueStatus(Resque::redis());
        $workers = $this->ResqueStatus->getWorkers();
        $killed = array();
        foreach ($workers as $pid => $worker) {
            if (!is_numeric($pid)) {
                continue;
            }
            if (substr_count(trim(shell_exec('ps -p ' . $pid)), PHP_EOL) > 0) {
                shell_exec('kill ' . ($force ? ' -9 ' : '') . $pid . ' > /dev/null 2>&1 &');
                $this->ResqueStatus->removeWorker($pid);
                $this->__logRemoveWorker($user, $pid, $worker['queue'], false);
            } else {
                $this->ResqueStatus->removeWorker($pid);
                $this->__logRemoveWorker($user, $pid, $worker['queue'], true);
            }
        }
        return $killed;
    }

    public function workerRemoveDead($user = false)
    {
        $this->ResqueStatus = new ResqueStatus\ResqueStatus(Resque::redis());
        $workers = $this->ResqueStatus->getWorkers();
        $killed = array();
        foreach ($workers as $pid => $worker) {
            if (!is_numeric($pid)) {
                throw new MethodNotAllowedException('Non numeric PID found!');
            }
            $pidTest = file_exists('/proc/' . addslashes($pid));
            if (!$pidTest) {
                $this->ResqueStatus->removeWorker($pid);
                $this->__logRemoveWorker($user, $pid, $worker['queue'], true);
                if (empty($killed[$worker['queue']])) {
                    $killed[$worker['queue']] = 1;
                } else {
                    $killed[$worker['queue']] += 1;
                }
            }
        }
        return $killed;
    }

    private function __logRemoveWorker($user, $pid, $queue, $dead = false)
    {
        $this->Log = ClassRegistry::init('Log');
        $this->Log->create();
        if (empty($user)) {
            $user = array(
                'id' => 0,
                'Organisation' => array(
                    'name' => 'SYSTEM'
                ),
                'email' => 'SYSTEM'
            );
        }
        $type = $dead ? 'dead' : 'kill';
        $text = array(
            'dead' => array(
                'action' => 'remove_dead_workers',
                'title' => __('Removing a dead worker.'),
                'change' => sprintf(__('Removing dead worker data. Worker was of type %s with pid %s'), $queue, $pid)
            ),
            'kill' => array(
                'action' => 'stop_worker',
                'title' => __('Stopping a worker.'),
                'change' => sprintf(__('Stopping a worker. Worker was of type %s with pid %s'), $queue, $pid)
            )
        );
        $this->Log->saveOrFailSilently(array(
            'org' => $user['Organisation']['name'],
            'model' => 'User',
            'model_id' => $user['id'],
            'email' => $user['email'],
            'action' => $text[$type]['action'],
            'user_id' => $user['id'],
            'title' => $text[$type]['title'],
            'change' => $text[$type]['change']
        ));
    }

    /**
     * Returns an array with the events
     * @param array $server
     * @param $user - not used
     * @param array $passedArgs
     * @return array
     * @throws Exception
     */
    public function previewIndex(array $server, $user, array $passedArgs)
    {
        $validArgs = array_merge(array('sort', 'direction', 'page', 'limit'), $this->validEventIndexFilters);
        $urlParams = '';
        foreach ($validArgs as $v) {
            if (isset($passedArgs[$v])) {
                $urlParams .= '/' . $v . ':' . $passedArgs[$v];
            }
        }

        $relativeUri = '/events/index' . $urlParams;
        $response = $this->serverGetRequest($server, $relativeUri);
        $events = $response->json();
        $totalCount = $response->getHeader('X-Result-Count') ?: 0;

        foreach ($events as $k => $event) {
            if (!isset($event['Orgc'])) {
                $event['Orgc']['name'] = $event['orgc'];
            }
            if (!isset($event['Org'])) {
                $event['Org']['name'] = $event['org'];
            }
            if (!isset($event['EventTag'])) {
                $event['EventTag'] = array();
            }
            $events[$k] = array('Event' => $event);
        }

        return array($events, $totalCount);
    }

    /**
     * Returns an array with the event.
     * @param array $server
     * @param int $eventId
     * @return array
     * @throws Exception
     */
    public function previewEvent(array $server, $eventId)
    {
        $relativeUri = '/events/' . $eventId;
        $response = $this->serverGetRequest($server, $relativeUri);
        $event = $response->json();

        if (!isset($event['Event']['Orgc'])) {
            $event['Event']['Orgc']['name'] = $event['Event']['orgc'];
        }
        if (isset($event['Event']['Orgc'][0])) {
            $event['Event']['Orgc'] = $event['Event']['Orgc'][0];
        }
        if (!isset($event['Event']['Org'])) {
            $event['Event']['Org']['name'] = $event['Event']['org'];
        }
        if (isset($event['Event']['Org'][0])) {
            $event['Event']['Org'] = $event['Event']['Org'][0];
        }
        if (!isset($event['Event']['EventTag'])) {
            $event['Event']['EventTag'] = array();
        }

        return $event;
    }

    // Loops through all servers and checks which servers' push rules don't conflict with the given event.
    // returns the server objects that would allow the event to be pushed
    public function eventFilterPushableServers($event, $servers)
    {
        $eventTags = array();
        $validServers = array();
        foreach ($event['EventTag'] as $tag) {
            $eventTags[] = $tag['tag_id'];
        }
        foreach ($servers as $server) {
            $push_rules = json_decode($server['Server']['push_rules'], true);
            if (!empty($push_rules['tags']['OR'])) {
                $intersection = array_intersect($push_rules['tags']['OR'], $eventTags);
                if (empty($intersection)) {
                    continue;
                }
            }
            if (!empty($push_rules['tags']['NOT'])) {
                $intersection = array_intersect($push_rules['tags']['NOT'], $eventTags);
                if (!empty($intersection)) {
                    continue;
                }
            }
            if (!empty($push_rules['orgs']['OR'])) {
                $convertedRule = $this->convertUUIDsToIDs($push_rules['orgs']['OR']);
                if (!in_array($event['Event']['orgc_id'], $convertedRule)) {
                    continue;
                }
            }
            if (!empty($push_rules['orgs']['NOT'])) {
                $convertedRule = $this->convertUUIDsToIDs($push_rules['orgs']['NOT']);
                if (in_array($event['Event']['orgc_id'], $convertedRule)) {
                    continue;
                }
            }
            $validServers[] = $server;
        }
        return $validServers;
    }

    private function convertUUIDsToIDs($orgs): array
    {
        $orgIDs = [];
        $toConvert = [];
        foreach ($orgs as $org) {
            if (Validation::uuid($org)) {
                $toConvert[] = $org;
            } else {
                $orgIDs[] = $org;
            }
        }
        $converted = $this->Organisation->find('column', [
            'fields' => ['id'],
            'conditions' => [
                'uuid' => $toConvert,
            ],
        ]);
        $orgIDs = array_merge($orgIDs, $converted);
        return $orgIDs;
    }

    /**
     * Check installed PHP extensions and their versions.
     * @return array
     * @throws JsonException
     */
    public function extensionDiagnostics()
    {
        try {
            $composer = FileAccessTool::readJsonFromFile(APP . DS . 'composer.json');
            $extensions = [];
            $dependencies = [];
            foreach ($composer['require'] as $require => $foo) {
                if (str_starts_with($require, 'ext-')) {
                    $extensions[substr($require, 4)] = true;
                }
                else if (mb_strpos($require, '/') !== false) {  // external dependencies have namespaces, so a /
                    $dependencies[$require] = true;
                }
            }
            foreach ($composer['suggest'] as $suggest => $reason) {
                if (str_starts_with($suggest, 'ext-')) {
                    $extensions[substr($suggest, 4)] = $reason;
                }
                else if (mb_strpos($suggest, '/') !== false) {  // external dependencies have namespaces, so a /
                    $dependencies[$suggest] = $reason;
                }
            }
        } catch (Exception $e) {
            $this->logException('Could not load extensions from composer.json', $e, LOG_NOTICE);
            $extensions = ['redis' => '', 'gd' => '', 'ssdeep' => '', 'zip' => '', 'intl' => '']; // Default extensions
        }

        // check PHP extensions
        $results = ['cli' => false];
        foreach ($extensions as $extension => $reason) {
            $results['extensions'][$extension] = [
                'web_version' => phpversion($extension),
                'web_version_outdated' => false,
                'cli_version' => false,
                'cli_version_outdated' => false,
                'required' => $reason === true,
                'info' => $reason === true ? null : $reason,
            ];
        }
        if (is_readable(APP . DS . 'files' . DS . 'scripts' . DS . 'selftest.php')) {
            try {
                $execResult = ProcessTool::execute(['php', APP . DS . 'files' . DS . 'scripts' . DS . 'selftest.php', json_encode(array_keys($extensions))]);
            } catch (Exception $e) {
                // pass
            }
            if (!empty($execResult)) {
                $execResult = JsonTool::decodeArray($execResult);
                $results['cli']['phpversion'] = $execResult['phpversion'];
                foreach ($execResult['extensions'] as $extension => $loaded) {
                    $results['extensions'][$extension]['cli_version'] = $loaded;
                }
            }
        }

        // version check
        $minimalVersions = [
            'redis' => '2.2.8', // because of sAddArray method
        ];
        foreach ($minimalVersions as $extension => $version) {
            if (!isset($results['extensions'][$extension])) {
                continue;
            }
            $results['extensions'][$extension]['required_version'] = $version;
            foreach (['web', 'cli'] as $type) {
                if ($results['extensions'][$extension][$type . '_version']) {
                    $outdated = version_compare($results['extensions'][$extension][$type . '_version'], $version, '<');
                    $results['extensions'][$extension][$type . '_version_outdated'] = $outdated;
                }
            }
        }

        // check PHP dependencies, installed in the Vendor directory, just check presence of the folder
        if (class_exists('\Composer\InstalledVersions')) {
            foreach ($dependencies as $dependency => $reason) {
                try {
                    $version = \Composer\InstalledVersions::getVersion($dependency);
                } catch (Exception $e) {
                    $version = false;
                }
                $results['dependencies'][$dependency] = [
                    'version' => $version,
                    'version_outdated' => false,
                    'required' => $reason === true,
                    'info' => $reason === true ? null : $reason,
                ];
            }
        }

        return $results;
    }

    public function databaseEncodingDiagnostics(&$diagnostic_errors)
    {
        if (!isset($this->getDataSource()->config['encoding']) || strtolower($this->getDataSource()->config['encoding']) != 'utf8mb4 collate utf8mb4_unicode_ci') {
            $diagnostic_errors++;
            return false;
        }
        return true;
    }

    /**
     * @param string $newest
     * @return array
     * @throws JsonException
     */
    private function checkVersion($newest)
    {
        $version_array = $this->checkMISPVersion();
        $current = implode('.', $version_array);

        $upToDate = version_compare($current, substr($newest, 1));
        if ($newest === null && (Configure::read('MISP.online_version_check') || !Configure::check('MISP.online_version_check'))) {
            $upToDate = 'error';
        } elseif ($newest === null && (!Configure::read('MISP.online_version_check') && Configure::check('MISP.online_version_check'))) {
            $upToDate = 'disabled';
        } elseif ($upToDate === 0) {
            $upToDate = 'same';
        } else {
            $upToDate = $upToDate === -1 ? 'older' : 'newer';
        }
        return array('current' => 'v' . $current, 'newest' => $newest, 'upToDate' => $upToDate);
    }

    /**
     * Fetch latest MISP version from GitHub
     * @return array|false
     * @throws JsonException
     */
    private function checkRemoteVersion($HttpSocket)
    {
        try {
            $tags = GitTool::getLatestTags($HttpSocket);
        } catch (Exception $e) {
            $this->logException('Could not retrieve latest tags from GitHub', $e, LOG_NOTICE);
            return false;
        }
        // find the latest version tag in the v[major].[minor].[hotfix] format
        $latest_versions = [];
        foreach ($tags as $tag) {
            if (preg_match('/^v[0-9]+\.[0-9]+\.[0-9]+$/', $tag['name'])) {
                $tagname = substr($tag['name'], 1);
                $tagname = explode('.', $tagname);
                if (!isset($latest_versions[$tagname[0]][$tagname[1]])) {
                    $latest_versions[$tagname[0]][$tagname[1]] = $tagname[2];
                } elseif ((int)$tagname[2] > (int)$latest_versions[$tagname[0]][$tagname[1]]) {
                    $latest_versions[$tagname[0]][$tagname[1]] = $tagname[2];
                }    
            }
        }
        $version_array = $this->checkMISPVersion();
        $current = implode('.', $version_array);
        $latest_version_string = sprintf('v%s.%s.%s', $version_array['major'], $version_array['minor'], $latest_versions[$version_array['major']][$version_array['minor']]);
        $latest_major = 0;
        $latest_minor = 0;
        foreach ($latest_versions as $major => $minor) {
            if ($major > $latest_major) {
                $latest_major = $major;
            }
        }
        foreach ($latest_versions[$major] as $minor => $hotfix) {
            if ($minor > $latest_minor) {
                $latest_minor = $minor;
            }
        }
        $result = $this->checkVersion($latest_version_string);
        if ($latest_major > $version_array['major']) {
            $result['new_major'] = $latest_major;
        } else if ($latest_minor > $version_array['minor']) {
            $result['new_minor'] = $latest_major . '.' . $latest_minor;
        }
        return $result;
    }

    /**
     * @param bool $checkVersion
     * @return array
     * @throws JsonException
     */
    public function getCurrentGitStatus($checkVersion = false)
    {
        $latestCommit = false;

        if (Configure::read('MISP.online_version_check') || !Configure::check('MISP.online_version_check')) {
            $HttpSocket = $this->setupHttpSocket(null, null, 3);
            try {
                $latestCommit = GitTool::getLatestCommit($HttpSocket);
            } catch (Exception $e) {
                $this->logException('Could not retrieve version from GitHub', $e, LOG_NOTICE);
            }
        }

        $output = [
            'commit' => $this->checkMIPSCommit(),
            'branch' => $this->getCurrentBranch(),
            'latestCommit' => $latestCommit,
        ];
        if ($checkVersion) {
            $output['version'] = $latestCommit ? $this->checkRemoteVersion($HttpSocket) : $this->checkVersion(null);
        }
        return $output;
    }

    public function getCurrentBranch()
    {
        try {
            return GitTool::currentBranch();
        } catch (Exception $e) {
            $this->logException('Could not retrieve current Git branch', $e, LOG_NOTICE);
            return false;
        }
    }

    /**
     * Check if MISP update is possible.
     * @return bool
     */
    public function isUpdatePossible()
    {
        return $this->getCurrentBranch() !== false && is_writable(APP);
    }

    public function checkoutMain()
    {
        $mainBranch = '2.5';
        return exec('git checkout ' . $mainBranch);
    }

    public function getSubmodulesGitStatus()
    {
        try {
            $submodules = GitTool::submoduleStatus();
        } catch (Exception $e) {
            $this->logException('Could not fetch git submodules status', $e, LOG_NOTICE);
            return [];
        }
        $status = array();
        foreach ($submodules as $submodule) {
            if ($this->_isAcceptedSubmodule($submodule['name'])) {
                $status[$submodule['name']] = $this->getSubmoduleGitStatus($submodule['name'], $submodule['commit']);;
            }
        }
        return $status;
    }

    private function _isAcceptedSubmodule($submodule)
    {
        $accepted_submodules_names = array(
            'PyMISP',
            'app/files/misp-galaxy',
            'app/files/taxonomies',
            'app/files/misp-objects',
            'app/files/noticelists',
            'app/files/warninglists',
            'app/files/misp-decaying-models',
            'app/files/scripts/cti-python-stix2',
            'app/files/scripts/misp-opendata',
            'app/files/scripts/python-maec',
            'app/files/scripts/python-stix',
            'app/files/scripts/misp-stix'
        );
        return in_array($submodule, $accepted_submodules_names, true);
    }

    /**
     * @param string $submoduleName
     * @param string $superprojectSubmoduleCommitId
     * @return array
     * @throws Exception
     */
    private function getSubmoduleGitStatus($submoduleName, $superprojectSubmoduleCommitId)
    {
        $path = APP . '../' . $submoduleName;
        $submoduleName = (strpos($submoduleName, '/') >= 0 ? explode('/', $submoduleName) : $submoduleName);
        $submoduleName = end($submoduleName);

        $submoduleCurrentCommitId = GitTool::currentCommit($path);

        $currentTimestamp = GitTool::commitTimestamp($submoduleCurrentCommitId, $path);
        if ($submoduleCurrentCommitId !== $superprojectSubmoduleCommitId) {
            $remoteTimestamp = GitTool::commitTimestamp($superprojectSubmoduleCommitId, $path);
        } else {
            $remoteTimestamp = $currentTimestamp;
        }

        $status = array(
            'moduleName' => $submoduleName,
            'current' => $submoduleCurrentCommitId,
            'currentTimestamp' => $currentTimestamp,
            'remote' => $superprojectSubmoduleCommitId,
            'remoteTimestamp' => $remoteTimestamp,
            'upToDate' => 'error',
            'isReadable' => is_readable($path) && is_readable($path . '/.git'),
        );

        if (!empty($status['remote'])) {
            if ($status['remote'] === $status['current']) {
                $status['upToDate'] = 'same';
            } else if ($status['currentTimestamp'] < $status['remoteTimestamp']) {
                $status['upToDate'] = 'older';
            } else {
                $status['upToDate'] = 'younger';
            }
        }

        if ($status['isReadable'] && !empty($status['remoteTimestamp']) && !empty($status['currentTimestamp'])) {
            $date1 = new DateTime("@{$status['remoteTimestamp']}");
            $date2 = new DateTime("@{$status['currentTimestamp']}");
            $status['timeDiff'] = $date1->diff($date2);
        } else {
            $status['upToDate'] = 'error';
        }

        return $status;
    }

    public function updateSubmodule($user, $submodule_name=false)
    {
        $path = APP . '../';
        if ($submodule_name == false) {
            $command = sprintf('cd %s; git submodule sync 2>&1; git submodule update --init --recursive 2>&1', $path);
            exec($command, $output, $return_code);
            $output = implode("\n", $output);
            $res = array('status' => ($return_code==0 ? true : false), 'output' => $output);
            if ($return_code == 0) { // update all DB
                $res = array_merge($res, $this->updateDatabaseAfterPullRouter($submodule_name, $user));
            }
        } else if ($this->_isAcceptedSubmodule($submodule_name)) {
            $command = sprintf('cd %s; git submodule sync -- %s 2>&1; git submodule update --init --recursive -- %s 2>&1', $path, $submodule_name, $submodule_name);
            exec($command, $output, $return_code);
            $output = implode("\n", $output);
            $res = array('status' => ($return_code==0 ? true : false), 'output' => $output);
            if ($return_code == 0) { // update DB if necessary
                $res = array_merge($res, $this->updateDatabaseAfterPullRouter($submodule_name, $user));
            }
        } else {
            $res = array('status' => false, 'output' => __('Invalid submodule.'), 'job_sent' => false, 'sync_result' => __('unknown'));
        }
        return $res;
    }

    public function updateDatabaseAfterPullRouter($submodule_name, $user)
    {
        if (Configure::read('MISP.background_jobs')) {
            /** @var Job $job */
            $job = ClassRegistry::init('Job');
            $jobId = $job->createJob(
                $user,
                Job::WORKER_PRIO,
                'update_after_pull',
                __('Updating: ' . $submodule_name),
                'Update the database after PULLing the submodule(s).'
            );

            $this->getBackgroundJobsTool()->enqueue(
                BackgroundJobsTool::PRIO_QUEUE,
                BackgroundJobsTool::CMD_ADMIN,
                [
                    'updateAfterPull',
                    $submodule_name,
                    $jobId,
                    $user['id']
                ],
                true,
                $jobId
            );

            return array('job_sent' => true, 'sync_result' => __('unknown'));
        } else {
            $result = $this->updateAfterPull($submodule_name, $user['id']);
            return array('job_sent' => false, 'sync_result' => $result);
        }
    }

    public function updateAfterPull($submodule_name, $userId)
    {
        $user = $this->User->getAuthUser($userId);
        $result = array();
        if ($user['Role']['perm_site_admin']) {
            $updateAll = empty($submodule_name);
            if ($submodule_name == 'app/files/misp-galaxy' || $updateAll) {
                $this->Galaxy = ClassRegistry::init('Galaxy');
                $result[] = ($this->Galaxy->update() ? 'Update `' . h($submodule_name) . '` Successful.' : 'Update `'. h($submodule_name) . '` failed.') . PHP_EOL;
            }
            if ($submodule_name == 'app/files/misp-objects' || $updateAll) {
                $this->ObjectTemplate = ClassRegistry::init('ObjectTemplate');
                $result[] = ($this->ObjectTemplate->update($user, false, false) ? 'Update `' . h($submodule_name) . '` Successful.' : 'Update `'. h($submodule_name) . '` failed.') . PHP_EOL;
            }
            if ($submodule_name == 'app/files/noticelists' || $updateAll) {
                $this->Noticelist = ClassRegistry::init('Noticelist');
                $result[] = ($this->Noticelist->update() ? 'Update `' . h($submodule_name) . '` Successful.' : 'Update `'. h($submodule_name) . '` failed.') . PHP_EOL;
            }
            if ($submodule_name == 'app/files/taxonomies' || $updateAll) {
                $this->Taxonomy = ClassRegistry::init('Taxonomy');
                $result[] = ($this->Taxonomy->update() ? 'Update `' . h($submodule_name) . '` Successful.' : 'Update `'. h($submodule_name) . '` failed.') . PHP_EOL;
            }
            if ($submodule_name == 'app/files/warninglists' || $updateAll) {
                $this->Warninglist = ClassRegistry::init('Warninglist');
                $result[] = ($this->Warninglist->update() ? 'Update `' . h($submodule_name) . '` Successful.' : 'Update `'. h($submodule_name) . '` failed.') . PHP_EOL;
            }
        }
        return implode('\n', $result);
    }

    public function update(array $status, &$raw = [], array $settings = [])
    {
        $final = '';
        $workingDirectoryPrefix = 'cd $(git rev-parse --show-toplevel) && ';
        $cleanup_commands = array(
            // (>^-^)> [hacky]
            $workingDirectoryPrefix . 'git checkout app/composer.json 2>&1'
        );
        foreach ($cleanup_commands as $cleanup_command) {
            $final .= $cleanup_command . "\n\n";
            $returnCode = false;
            exec($cleanup_command, $output, $returnCode);
            $raw[] = array(
                'input' => $cleanup_command,
                'output' => $output,
                'status' => $returnCode,
            );
            $final .= implode("\n", $output) . "\n\n";
        }
        if (!empty($settings['branch'])) {
            $branchname = false;
            preg_match('/^[a-z0-9\_]+/i', $settings['branch'], $branchname);
            if (!empty($branchname)) {
                $branchname = $branchname[0];
                $checkout_command = $workingDirectoryPrefix . 'git checkout ' . escapeshellarg($branchname) . ' 2>&1';
                exec($checkout_command, $output, $returnCode);
                $raw[] = array(
                    'input' => $checkout_command,
                    'output' => $output,
                    'status' => $returnCode,
                );
                $status = $this->getCurrentGitStatus();
            }
        }
        // submodules come after the sync: fetching them during the pull uses their old remotes and can abort it
        $command1 = $workingDirectoryPrefix . 'git pull --no-recurse-submodules origin ' . escapeshellarg($status['branch']) . ' 2>&1';
        $commandSync = $workingDirectoryPrefix . 'git submodule sync 2>&1';
        $command2 = $workingDirectoryPrefix . 'git submodule update --init --recursive 2>&1';
        $final .= $command1 . "\n\n";
        $returnCode = false;
        exec($command1, $output, $returnCode);
        $raw[] = array(
            'input' => $command1,
            'output' => $output,
            'status' => $returnCode,
        );
        $final .= implode("\n", $output) . "\n\n=================================\n\n";

        $output = array();
        $final .= $commandSync . "\n\n";
        $returnCode = false;
        exec($commandSync, $output, $returnCode);
        $raw[] = array(
            'input' => $commandSync,
            'output' => $output,
            'status' => $returnCode,
        );
        $final .= implode("\n", $output) . "\n\n=================================\n\n";

        $output = array();
        $final .= $command2 . "\n\n";
        $returnCode = false;
        exec($command2, $output, $returnCode);
        $raw[] = array(
            'input' => $command2,
            'output' => $output,
            'status' => $returnCode,
        );
        $final .= implode("\n", $output);
        return $final;
    }

    public function fetchServer($id)
    {
        if (empty($id)) {
            return false;
        }
        $conditions = array('Server.id' => $id);
        if (!is_numeric($id)) {
            $conditions = array('OR' => array(
                'LOWER(Server.name)' => strtolower($id),
                'LOWER(Server.url)' => strtolower($id)
            ));
        }
        $server = $this->find('first', array(
            'conditions' => $conditions,
            'recursive' => -1
        ));
        return (empty($server)) ? false : $server;
    }

    public function restartWorkers($user=false)
    {
        if (Configure::read('MISP.background_jobs')) {
            $this->workerRemoveDead($user);
            $prepend = '';
            shell_exec($prepend . APP . 'Console' . DS . 'worker' . DS . 'start.sh > /dev/null 2>&1 &');
        }
        return true;
    }

    public function restartDeadWorkers($user=false)
    {
        if (Configure::read('MISP.background_jobs')) {
            $killed = $this->workerRemoveDead($user);
            foreach ($killed as $queue => $count) {
                for ($i = 0; $i < $count; $i++) {
                    $this->startWorker($queue);
                }
            }
        }
        return true;
    }

    public function restartWorker($pid)
    {
        if (Configure::read('MISP.background_jobs')) {
            $this->ResqueStatus = new ResqueStatus\ResqueStatus(Resque::redis());
            $workers = $this->ResqueStatus->getWorkers();
            $pid = intval($pid);
            if (!isset($workers[$pid])) {
                return __('Invalid worker.');
            }
            $currentWorker = $workers[$pid];
            $this->killWorker($pid, false);
            $this->startWorker($currentWorker['queue']);
            return true;
        }
        return __('Background workers not enabled.');
    }

    public function startWorker($queue)
    {
        $validTypes = array('default', 'email', 'scheduler', 'cache', 'prio', 'update');
        if (!in_array($queue, $validTypes)) {
            return __('Invalid worker type.');
        }
        if ($queue != 'scheduler') {
            shell_exec(APP . 'Console' . DS . 'cake CakeResque.CakeResque start --interval 5 --queue ' . $queue .' > /dev/null 2>&1 &');
        } else {
            shell_exec(APP . 'Console' . DS . 'cake CakeResque.CakeResque startscheduler -i 5 > /dev/null 2>&1 &');
        }
        return true;
    }

    public function cacheServerInitiator($user, $id = 'all', $jobId = false)
    {
        $redis = $this->setupRedis();
        if ($redis === false) {
            return 'Redis not reachable.';
        }
        $params = array(
            'conditions' => array('caching_enabled' => 1),
            'recursive' => -1
        );
        if ($id !== 'all') {
            $params['conditions']['Server.id'] = $id;
        } else {
            $redis->del('misp:server_cache:combined');
            $redis->del($redis->keys('misp:server_cache:event_uuid_lookup:*'));
        }
        $servers = $this->find('all', $params);
        if ($jobId) {
            $job = ClassRegistry::init('Job');
            $job->id = $jobId;
            if (!$job->exists()) {
                $jobId = false;
            }
        }
        $failed = [];
        foreach ($servers as $k => $server) {
            $message = 'Server ' . $server['Server']['id'] . ' cached.';
            try {
                $this->__cacheInstance($server, $redis, $jobId);
            } catch (RedisException $e) {
                $this->logException("Could not store the cache of server {$server['Server']['id']}.", $e);
                $failed[] = $server['Server']['id'];
                $message = 'Failed to cache server ' . $server['Server']['id'] . '.';
                $redis = $this->setupRedis();
                if ($redis === false) {
                    return 'Redis not reachable.';
                }
            }
            if ($jobId) {
                $job->saveField('progress', 100 * $k / count($servers));
                $job->saveField('message', $message);
            }
        }
        if (!empty($failed)) {
            return 'Could not store the cache of server ' . implode(', ', $failed) . '. See error logs for more details.';
        }
        return true;
    }

    /**
     * @param array $server
     * @param Redis $redis
     * @param int|false $jobId
     * @return bool
     * @throws JsonException
     */
    private function __cacheInstance($server, $redis, $jobId = false)
    {
        $serverId = $server['Server']['id'];
        $i = 0;
        $chunk_size = 50000;
        if ($jobId) {
            $job = ClassRegistry::init('Job');
            $job->id = $jobId;
        }

        $serverSync = new ServerSyncTool($server, $this->setupSyncRequest($server));
        $fastCaching = $serverSync->isSupported(ServerSyncTool::FEATURE_FAST_CACHING);
        $nextLastId = null;
        $count = 0;
        // delete the previous iterations, but skip the event uuid one as the uuid might exist on other instances too (should have thought about this when designing the cache, but alas, past me was a monkey too)
        $redis->del('misp:server_cache:' . $serverId);
        while (true) {
            if ($fastCaching) {
                try {
                    $return = $serverSync->getFastCache($nextLastId);
                } catch (Exception $e) {
                    $this->logException("Could not fetch fast cache from server {$serverSync->serverId()}.", $e);
                    break;
                }
                // Case-insensitive lookup: CakePHP preserves header field casing as received,
                // and the server sends 'X-MISP-Last-ID'. Direct array access with a lowercase
                // key silently returns null → (int) 0 → cursor never advances → infinite loop.
                $nextLastId = (int)$return->getHeader('X-MISP-Last-ID');
                $data = $return->body();
            } else {
                $i++;
                $rules = [
                    'returnFormat' => 'cache',
                    'includeEventUuid' => 1,
                    'page' => $i,
                    'limit' => $chunk_size,
                ];
                try {
                    $data = $serverSync->attributeSearch($rules)->body();
                } catch (Exception $e) {
                    $this->logException("Could not fetch cached attribute from server {$serverSync->serverId()}.", $e);
                    break;
                }
            }

            $data = trim($data);
            if (empty($data)) {
                break;
            }
            $data = explode(PHP_EOL, $data);
            if ($fastCaching) {
                $count += count($data);
            }
            $commands = function () use ($data, $serverId) {
                foreach ($data as $entry) {
                    list($value, $uuid) = explode(',', $entry);
                    if (!empty($value)) {
                        yield ['sAdd', 'misp:server_cache:' . $serverId, $value];
                        yield ['sAdd', 'misp:server_cache:combined', $value];
                        yield ['sAdd', 'misp:server_cache:event_uuid_lookup:' . $value, $serverId . '/' . $uuid];
                    }
                }
            };
            RedisTool::pipelineInBatches($redis, $commands());
            if ($jobId) {
                if ($fastCaching) {
                    $job->saveProgress($jobId, 'Server ' . $server['Server']['id'] . ': ' . $count . ' attributes cached.');
                } else {
                    $job->saveProgress($jobId, 'Server ' . $server['Server']['id'] . ': ' . ((($i -1) * $chunk_size) + count($data)) . ' attributes cached.');
                }
            }
        }
        $redis->set('misp:server_cache_timestamp:' . $serverId, time());
        return true;
    }

    /**
     * @param array $servers
     * @return array
     */
    public function attachServerCacheTimestamps(array $servers)
    {
        $redis = $this->setupRedis();
        if ($redis === false) {
            return $servers;
        }
        $redis->pipeline();
        foreach ($servers as $server) {
            $redis->get('misp:server_cache_timestamp:' . $server['Server']['id']);
        }
        $results = $redis->exec();
        foreach ($servers as $k => $v) {
            $servers[$k]['Server']['cache_timestamp'] = $results[$k];
        }
        return $servers;
    }



    /**
     * @param array $servers
     * @return array
     */
    public function attachRuleDescriptions(array $servers, array $collection): array
    {
        $syncOptions = ['pull', 'push'];
        $fieldOptions = ['tags', 'orgs'];

        if (!empty(Configure::read('MISP.enable_synchronisation_filtering_on_type'))) {
            $fieldOptions = array_merge($fieldOptions, ['type_attributes', 'type_objects']);
        }

        $typeOptions = [
            'OR'  => ['colour' => 'green', 'text' => 'allowed'],
            'NOT' => ['colour' => 'red',   'text' => 'blocked'],
        ];

        foreach ($servers as &$server) {
            $rules = [
                'push' => json_decode($server['Server']['push_rules'], true),
                'pull' => json_decode($server['Server']['pull_rules'], true),
            ];

            $ruleDescription = ['pull' => '', 'push' => ''];

            foreach ($syncOptions as $syncOption) {
                foreach ($fieldOptions as $fieldOption) {
                    foreach ($typeOptions as $typeOption => $typeData) {
                        if (!empty($rules[$syncOption][$fieldOption][$typeOption])) {
                            $ruleDescription[$syncOption] .=
                                '<span class="bold">' .
                                ucfirst($fieldOption) . ' ' . $typeData['text'] .
                                '</span>: <span class="' . $typeData['colour'] . '">';

                            foreach ($rules[$syncOption][$fieldOption][$typeOption] as $k => $temp) {
                                if ($k !== 0) {
                                    $ruleDescription[$syncOption] .= ', ';
                                }

                                if ($fieldOption === 'orgs') {
                                    if (!empty($collection[$fieldOption][$temp])) {
                                        $temp = $collection[$fieldOption][$temp] . ' (' . $temp . ')';
                                    }
                                } elseif ($syncOption === 'push') {
                                    if (!empty($collection[$fieldOption][$temp])) {
                                        $temp = $collection[$fieldOption][$temp];
                                    }
                                }

                                $ruleDescription[$syncOption] .= h($temp);
                            }

                            $ruleDescription[$syncOption] .= '</span><br>';
                        }
                    }
                }

                if ($syncOption === 'pull' && !empty($rules['pull']['url_params'])) {
                    $ruleDescription[$syncOption] .= sprintf(
                        "<span class='bold'>%s</span>: <pre class='jsonify'>%s</pre>",
                        __('URL params'),
                        h(json_encode(json_decode($rules['pull']['url_params']), JSON_PRETTY_PRINT))
                    );
                }
            }

            $server['RuleDescription'] = $ruleDescription;
        }

        unset($server);
        return $servers;
    }

    /**
     * @return Generator[string, array]
     */
    public function updateJSON()
    {
        foreach (['Galaxy', 'Noticelist', 'Warninglist', 'Taxonomy', 'ObjectTemplate', 'ObjectRelationship'] as $target) {
            $model = ClassRegistry::init($target);
            $start = microtime(true);
            $result = $model->update();
            $duration = microtime(true) - $start;
            yield $target => ['success' => $result !== false, 'result' => $result, 'duration' => $duration];
        }
    }

    public function resetRemoteAuthKey($id)
    {
        $server = $this->find('first', array(
            'recursive' => -1,
            'conditions' => array('Server.id' => $id)
        ));
        if (empty($server)) {
            return __('Invalid server');
        }
        $serverSync = new ServerSyncTool($server, $this->setupSyncRequest($server));

        try {
            $response = $serverSync->resetAuthKey();
        } catch (Exception $e) {
            $message = 'Could not reset the remote authentication key.';
            $this->loadLog()->createLogEntry('SYSTEM', 'error',  'Server', $id, 'Error: ' . $message);
            return $message;
        }
        if ($response->isOk()) {
            try {
                $response = $response->json();
            } catch (Exception $e) {
                $message = 'Invalid response received from the remote instance.';
                $this->logException($message, $e);
                $this->loadLog()->createLogEntry('SYSTEM', 'error',  'Server', $id, 'Error: ' . $message);
                return $message;
            }
            if (!empty($response['message'])) {
                $authkey = $response['message'];
            }
            if (substr($authkey, 0, 17) === 'Authkey updated: ') {
                $authkey = substr($authkey, 17, 57);
            }
            $server['Server']['authkey'] = $authkey;
            $this->save($server);
            return true;
        } else {
            return __('Could not reset the remote authentication key.');
        }
    }

    public function reprioritise($id = false, $direction = 'up')
    {
        $servers = $this->find('all', array(
            'recursive' => -1,
            'order' => array('Server.priority ASC', 'Server.id ASC')
        ));
        $success = true;
        if ($id) {
            foreach ($servers as $k => $server) {
                if ($server['Server']['id'] && $server['Server']['id'] == $id) {
                    if (
                        !($k === 0 && $direction === 'up') &&
                        !(empty($servers[$k+1]) && $direction === 'down')
                    ) {
                        $temp = $servers[$k];
                        $destination = $direction === 'up' ? $k-1 : $k+1;
                        $servers[$k] = $servers[$destination];
                        $servers[$destination] = $temp;
                    } else {
                        $success = false;
                    }
                }
            }
        }
        foreach ($servers as $k => $server) {
            $server['Server']['priority'] = $k + 1;
            $result = $this->save($server);
            $success = $success && $result;
        }
        return $success;
    }

    /**
     * @param array $server
     * @param string $relativeUri
     * @return HttpSocketResponseExtended
     * @throws Exception
     */
    private function serverGetRequest(array $server, $relativeUri)
    {
        $HttpSocket = $this->setupHttpSocket($server);
        $request = $this->setupSyncRequest($server);

        $uri = $server['Server']['url'] . $relativeUri;
        $response = $HttpSocket->get($uri, array(), $request);
        if ($response->code == 404) { // intentional !=
            throw new NotFoundException(__("Fetching the '%s' failed with HTTP error 404: Not Found", $uri));
        } else if ($response->code == 405) { // intentional !=
            $responseText = json_decode($response->body, true);
            if ($responseText !== null) {
                throw new Exception(__("Fetching the '%s' failed with HTTP error %s: %s", $uri, $response->code, $responseText['message']));
            }
        }

        if ($response->code != 200) { // intentional !=
            throw new Exception(__("Fetching the '%s' failed with HTTP error %s: %s", $uri, $response->code, $response->reasonPhrase));
        }

        return $response;
    }

    /**
     * @param int $id
     * @return array|null
     * @throws JsonException
     */
    public function getRemoteUser($id)
    {
        $server = $this->find('first', array(
            'conditions' => array('Server.id' => $id),
            'recursive' => -1
        ));
        if (empty($server)) {
            return null; // server not found
        }

        $serverSync = new ServerSyncTool($server, $this->setupSyncRequest($server));

        try {
            $response = $serverSync->userInfo();
            $user = $response->json();

            $results = [
                __('User') => $user['User']['email'],
                __('Organisation name') => $user['Organisation']['name'],
                __('Organisation UUID') => $user['Organisation']['uuid'],
                __('Role name') => $user['Role']['name'] ?? __('Unknown, outdated instance'),
                __('Sync flag') => isset($user['Role']['perm_sync']) ? ($user['Role']['perm_sync'] ? __('Yes') : __('No')) : __('Unknown, outdated instance'),
                __('Sync Internal flag') => isset($user['Role']['perm_sync_internal']) ? ($user['Role']['perm_sync_internal'] ? __('Yes') : __('No')) : __('Unknown, outdated instance'),
                __('Sync Authoritative flag') => isset($user['Role']['perm_sync_authoritative']) ? ($user['Role']['perm_sync_authoritative'] ? __('Yes') : __('No')) : __('Unknown, outdated instance'),
            ];
            if ($response->getHeader('X-Auth-Key-Expiration')) {
                $date = new DateTime($response->getHeader('X-Auth-Key-Expiration'));
                $results[__('Auth key expiration')] = $date->format('Y-m-d H:i:s');
            }
            return $results;
        } catch (HttpSocketHttpException $e) {
            $this->logException('Could not fetch remote user account.', $e);
            return ['error' => $e->getCode()];
        } catch  (Exception $e) {
            $this->logException('Could not fetch remote user account.', $e);
            $message = __('Could not fetch remote user account.');
            $this->loadLog()->createLogEntry('SYSTEM', 'error', 'Server', $id, 'Error: ' . $message);
            return ['error' => $message];
        }
    }

    public function __isset($name)
    {
        if ($name === 'serverSettings' || $name === 'command_line_functions') {
            return true;
        }
        return parent::__isset($name);
    }

    public function __get($name)
    {
        if ($name === 'serverSettings') {
            return $this->serverSettings = $this->generateServerSettings();
        } else if ($name === 'command_line_functions') {
            return $this->command_line_functions = $this->generateCommandLineFunctions();
        }
        return parent::__get($name);
    }

    /**
     * @return int Number of orphans removed.
     */
    public function removeOrphanedCorrelations()
    {
        $this->Correlation = ClassRegistry::init('Correlation');
        $orphansLeft = $this->Correlation->find('all', [
            'contain' => ['Attribute'],
            'conditions' => [
                'Attribute.id IS NULL'
            ],
            'fields' => ['Correlation.id', 'Correlation.attribute_id'],
        ]);
        if (empty($orphansLeft))  {
            return 0;
        }
        $orphansLeft = array_column($orphansLeft, 'Correlation');
        $orphansRight = $this->Correlation->find('column', [
            'conditions' => [
                '1_attribute_id' => array_column($orphansLeft, 'attribute_id'),
            ],
            'fields' => ['Correlation.id'],
        ]);
        $orphans = array_merge(
            array_column($orphansLeft, 'id'),
            $orphansRight
        );
        if (!empty($orphans)) {
            $this->Correlation->deleteAll([
                'Correlation.id' => $orphans
            ], false);
        }
        return count($orphans);
    }

    public function queryAvailableSyncFilteringRules(array $server)
    {
        $syncFilteringRules = [
            'error' => '',
            'data' => []
        ];

        $serverSync = new ServerSyncTool($server, $this->setupSyncRequest($server));

        try {
            $syncFilteringRules['data'] = $serverSync->getAvailableSyncFilteringRules()->json();
        } catch (Exception $e) {
            $syncFilteringRules['error'] = __('Connection failed. Error returned: %s', $e->getMessage());
            return $syncFilteringRules;
        }

        return $syncFilteringRules;
    }

    public function getAvailableSyncFilteringRules(array $user)
    {
        $this->Tag = ClassRegistry::init('Tag');
        $organisations = [];
        if ($user['Role']['perm_sharing_group'] || !Configure::read('Security.hide_organisation_index_from_users')) {
            $organisations = $this->Organisation->find('all', [
                'fields' => ['name', 'uuid'],
            ]);
            $organisations = array_map(function($org) {
                return ['name' => $org['Organisation']['name'], 'uuid' => $org['Organisation']['uuid']];
            }, $organisations);
        }
        $tags = $this->Tag->find('column', [
            'fields' => ['name'],
        ]);
        return [
            'organisations' => $organisations,
            'tags' => $tags,
        ];
    }

    /**
     * @param string|null $old Old (or current) encryption key.
     * @param string|null $new New encryption key. If empty, encrypted values will be decrypted.
     * @throws Exception
     */
    public function reencryptAuthKeys($old, $new)
    {
        $servers = $this->find('list', [
            'fields' => ['Server.id', 'Server.authkey'],
        ]);
        $toSave = [];
        foreach ($servers as $id => $authkey) {
            if (EncryptedValue::isEncrypted($authkey)) {
                try {
                    $authkey = BetterSecurity::decrypt(substr($authkey, 2), $old);
                } catch (Exception $e) {
                    throw new Exception("Could not decrypt auth key for server #$id", 0, $e);
                }
            }
            if (!empty($new)) {
                $authkey = EncryptedValue::ENCRYPTED_MAGIC . BetterSecurity::encrypt($authkey, $new);
            }
            $toSave[] = ['Server' => [
                'id' => $id,
                'authkey' => $authkey,
            ]];
        }
        if (empty($toSave)) {
            return true;
        }
        return $this->saveMany($toSave, ['validate' => false, 'fields' => ['authkey']]);
    }

    /**
     * @param string $encryptionKey
     * @return bool
     * @throws Exception
     */
    public function isEncryptionKeyValid($encryptionKey)
    {
        $servers = $this->find('list', [
            'fields' => ['Server.id', 'Server.authkey'],
        ]);
        foreach ($servers as $id => $authkey) {
            if (EncryptedValue::isEncrypted($authkey)) {
                try {
                    BetterSecurity::decrypt(substr($authkey, 2), $encryptionKey);
                } catch (Exception $e) {
                    throw new Exception("Could not decrypt auth key for server #$id", 0, $e);
                }
            }
        }
        return true;
    }

    /**
     * Return all Attribute and Object types
     */
    public function getAllTypes(): array
    {
        $allTypes = [];
        $this->Attribute = ClassRegistry::init('MispAttribute');
        $this->ObjectTemplate = ClassRegistry::init('ObjectTemplate');
        $objects = $this->ObjectTemplate->find('all', [
            'recursive' => -1,
            'fields' => ['uuid', 'name'],
            'group' => ['uuid', 'name'],
        ]);
        $allTypes = [
            'attribute' => array_unique(Hash::extract(Hash::extract($this->Attribute->categoryDefinitions, '{s}.types'), '{n}.{n}')),
            'object' => Hash::map($objects, '{n}.ObjectTemplate', function ($item) {
                return ['id' => $item['uuid'], 'name' => sprintf('%s (%s)', $item['name'], $item['uuid'])];
            })
        ];
        return $allTypes;
    }

    /**
     * Invalidate config.php from php opcode cache
     */
    private function opcacheResetConfig()
    {
        if (function_exists('opcache_invalidate')) {
            opcache_invalidate(APP . 'Config' . DS . 'config.php', true);
        }
    }

    /**
     * Generate just when required
     * @return array[]
     */
    private function generateServerSettings()
    {
        return array(
            'MISP' => array(
                'branch' => 1,
                'baseurl' => array(
                    'level' => 0,
                    'description' => __('The base url of the application (in the format https://www.mymispinstance.com or https://myserver.com/misp). Several features depend on this setting being correctly set to function.'),
                    'value' => '',
                    'errorMessage' => __('The currently set baseurl does not match the URL through which you have accessed the page. Disregard this if you are accessing the page via an alternate URL (for example via IP address).'),
                    'test' => 'testBaseURL',
                    'type' => 'string',
                    'null' => true
                ),
                'external_baseurl' => array(
                    'level' => 0,
                    'description' => __('The base url of the application (in the format https://www.mymispinstance.com) as visible externally/by other MISPs. MISP will encode this URL in sharing groups when including itself. If this value is not set, the baseurl is used as a fallback.'),
                    'value' => '',
                    'test' => 'testURL',
                    'type' => 'string',
                ),
                'live' => array(
                    'level' => 0,
                    'description' => __('Unless set to true, the instance will only be accessible by site admins.'),
                    'value' => false,
                    'test' => 'testLive',
                    'type' => 'boolean',
                ),
                'language' => array(
                    'level' => 0,
                    'description' => __('Select the language MISP should use. The default is english.'),
                    'value' => 'eng',
                    'test' => 'testLanguage',
                    'type' => 'string',
                    'optionsSource' => function () {
                        return $this->loadAvailableLanguages();
                    },
                    'afterHook' => 'cleanCacheFiles'
                ),
                'enable_themes' => array(
                    'level' => 0,
                    'description' => __('Enable themes for users of the instance. Currently this is used to allow users to opt-in to a the various preview/beta modes.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true,
                    'cli_only' => 1
                ),
                'default_theme' => array(
                    'level' => 2,
                    'description' => __('Set a default theme for the instance. This is mostly used for developer purposes for now, but will be more interesting in the future.'),
                    'value' => false,
                    'test' => 'testTheme',
                    'type' => 'string',
                    'optionsSource' => function () {
                        return $this->loadAvailableThemes();
                    },
                    'null' => true,
                    'cli_only' => 1
                ),
                'default_attribute_memory_coefficient' => array(
                    'level' => 1,
                    'description' => __('This values controls the internal fetcher\'s memory envelope when it comes to attributes. The number provided is the amount of attributes that can be loaded for each MB of PHP memory available in one shot. Consider lowering this number if your instance has a lot of attribute tags / attribute galaxies attached.'),
                    'value' => 50,
                    'test' => 'testForNumeric',
                    'type' => 'numeric',
                    'null' => true
                ),
                'default_event_memory_divisor' => array(
                    'level' => 1,
                    'description' => __('This value controls the divisor for attribute weighting when it comes to loading full events. Meaning that it will load coefficient / divisor number of attributes per MB of memory available. Consider raising this number if you have a lot of correlations or highly contextualised events (large number of event level galaxies/tags).'),
                    'value' => 3,
                    'test' => 'testForNumeric',
                    'type' => 'numeric',
                    'null' => true
                ),
                'object_fetch_hard_limit'=> [
                    'level' => 1,
                    'description' => __('This value controls the maximum number of objects that can be fetched in one shot via /objects/restSearch. If a query would exceed the given limit, it will iterate internally to build the result-set, so it will only effect the internals, however, it can resolve object restSearch failures due to high memory allocation to php.ini. Setting this to 0 will disable the cap altogether and revert to the old behaviour. Defaults to 0 (disabled).'),
                    'value' => 0,
                    'test' => 'testForNumeric',
                    'type' => 'numeric',
                    'null' => true
                ],
                'event_index_pull_chunk_size' => [
                    'level' => self::SETTING_RECOMMENDED,
                    'description' => __('When pulling from a remote server, the list of remote events is fetched and filtered down to the actual pull targets in pages of this many events rather than all at once. This bounds the memory used during the negotiation phase of a pull. Lower it to reduce memory usage on low-spec instances. Raising it reduces the number of requests, but increases the peak memory burden on BOTH this instance and the remote server being pulled from (which has to build a larger page in one shot) - be considerate when pulling from a shared or central hub instance and avoid setting this higher than needed. Defaults to 10000.'),
                    'value' => 10000,
                    'test' => 'testForNumeric',
                    'type' => 'numeric',
                    'null' => true
                ],
                'curl_request_timeout' => [
                    'level' => 1,
                    'description' => __('Control the default timeout in seconds of curl HTTP requests issued by MISP (during synchronisation, feed fetching, etc.)'),
                    'value' => 300,
                    'test' => 'testForNumeric',
                    'type' => 'numeric',
                    'null' => true
                ],
                'disable_sighting_loading' => [
                    'level' => 1,
                    'description' => __('If an instance has an extremely high number of sightings, including the sightings in the search algorithms can bring an instance to a grinding halt. Enable this setting to temporarily disable the search until the issue is remedied. This setting will also disable sightings from being attached via /events/view API calls.'),
                    'value' => false,
                    'test' => 'testBoolFalse',
                    'type' => 'boolean',
                    'null' => true
                ],
                'disable_event_locks' => [
                    'level' => 1,
                    'description' => __('Disable the event locks that are executed periodically when a user browses an event view. It can be useful to leave event locks enabled to warn users that someone else is editing the same event, but generally it\'s extremely verbose and can cause issues in certain setups, so it\'s recommended to disable this.'),
                    'value' => false,
                    'test' => 'testBoolTrue',
                    'type' => 'boolean',
                    'null' => true
                ],
                'correlation_engine' => [
                    'level' => 0,
                    'description' => __('Choose which correlation engine to use. MISP defaults to the default engine, maintaining all data in the database whilst enforcing ACL rules on any non site-admin user. This is recommended for any MISP instance with multiple organisations. If you are an endpoint MISP, consider switching to the much leaner and faster No ACL engine.'),
                    'value' => 'default',
                    'test' => 'testForCorrelationEngine',
                    'type' => 'string',
                    'null' => true,
                    'options' => [
                        'Default' => __('Default Correlation Engine'),
                        'NoAcl' => __('No ACL Engine'),
                        'OnDemand' => __('On Demand Correlation Engine (MySQL/MariaDB only)')
                    ],
                ],
                'correlation_limit' => [
                    'level' => 0,
                    'description' => __('Set a value for the maximum number of correlations a value should have before MISP will refuse to correlate it (extremely over-correlating values are rarely useful from a correlation perspective).'),
                    'value' => 20,
                    'test' => 'testForNumeric',
                    'type' => 'numeric',
                    'null' => true
                ],
                'correlation_chunk_size' => [
                    'level' => 0,
                    'description' => __('When correlating large events, set a number of attributes that MISP will fetch per round when recorrelating. Large chunk sizes will speed the iteration up on systems with plenty of available memory, at the cost of memory usage.'),
                    'value' => 5000,
                    'test' => 'testForNumeric',
                    'type' => 'numeric',
                    'null' => true
                ],
                'enable_advanced_correlations' => [
                    'level' => 0,
                    'description' => __('Enable some performance heavy correlations (currently CIDR correlation)'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ],
                'enable_automatic_garbage_collection' => [
                    'level' => 1,
                    'description' => __('Enable to execute an automatic garbage collection of temporary data such as export files. When enabled, on average every 100th query will check whether to garbage collect. Garbage collection can run at maximum once an hour.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true,
                ],
                'use_uuids_in_urls' => [
                    'level' => 1,
                    'description' => __('Changes the urls on the event index to /UUID instead of /ID.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true,
                ],
                'server_settings_skip_backup_rotate' => array(
                    'level' => 1,
                    'description' => __('Enable this setting to directly save the config.php file without first creating a temporary file and moving it to avoid concurrency issues. Generally not recommended, but useful when for example other tools modify/maintain the config.php file.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ),
                'python_bin' => array(
                    'level' => 1,
                    'description' => __('It is highly recommended to install all the python dependencies in a virtualenv. The recommended location is: %s/venv', ROOT),
                    'value' => false,
                    'null' => false,
                    'test' => 'testForBinExec',
                    'beforeHook' => 'beforeHookBinExec',
                    'type' => 'string',
                    'cli_only' => 1
                ),
                'ca_path' => array(
                    'level' => 1,
                    'description' => __('MISP will default to the bundled mozilla certificate bundle shipped with the framework, which is rather stale. If you wish to use an alternate bundle, just set this setting using the path to the bundle to use. This setting can only be modified via the CLI.'),
                    'value' => APP . 'Lib/cakephp/lib/Cake/Config/cacert.pem',
                    'null' => true,
                    'test' => 'testForCABundle',
                    'type' => 'string',
                    'cli_only' => 1
                ),
                'disable_auto_logout' => array(
                    'level' => 1,
                    'description' => __('In some cases, a heavily used MISP instance can generate unwanted blackhole errors due to a high number of requests hitting the server. Disable the auto logout functionality to ease the burden on the system.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ),
                'ssdeep_correlation_threshold' => array(
                    'level' => 1,
                    'description' => __('Set the ssdeep score at which to consider two ssdeep hashes as correlating [1-100]'),
                    'value' => 40,
                    'test' => 'testForEmpty',
                    'type' => 'numeric'
                ),
                'max_correlations_per_event' => array(
                    'level' => 1,
                    'description' => __('Sets the maximum number of correlations that can be fetched with a single event. For extreme edge cases this can prevent memory issues. The default value is 5k.'),
                    'value' => 5000,
                    'test' => 'testForNumeric',
                    'type' => 'numeric',
                    'null' => true
                ),
                'maintenance_message' => array(
                    'level' => 2,
                    'description' => __('The message that users will see if the instance is not live.'),
                    'value' => 'Great things are happening! MISP is undergoing maintenance, but will return shortly. You can contact the administration at $email.',
                    'errorMessage' => __('If this is not set the default value will be used.'),
                    'test' => 'testForEmpty',
                    'type' => 'string',
                ),
                'name' => array(
                    'level' => 3,
                    'description' => __('This setting is deprecated and can be safely removed.'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                ),
                'version' => array(
                    'level' => 3,
                    'description' => __('This setting is deprecated and can be safely removed.'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                ),
                'disable_cached_exports' => array(
                    'level' => 2,
                    'description' => __('Cached exports can take up a considerable amount of space and can be disabled instance wide using this setting. Even tough the feature is deprecated and will be removed in the future, you can still decide to enable it.'),
                    'value' => true,
                    'null' => true,
                    'test' => 'testDisableCache',
                    'type' => 'boolean',
                    'afterHook' => 'disableCacheAfterHook',
                ),
                'disable_threat_level' => array(
                    'level' => 1,
                    'description' => __('Disable displaying / modifications to the threat level altogether on the instance (deprecated field).'),
                    'value' => false,
                    'null' => true,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'header' => array(
                    'level' => 3,
                    'description' => __('This setting is deprecated and can be safely removed.'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                ),
                'footermidleft' => array(
                    'level' => 2,
                    'description' => __('Footer text prepending the "Powered by MISP" text.'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                ),
                'footermidright' => array(
                    'level' => 2,
                    'description' => __('Footer text following the "Powered by MISP" text.'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                ),
                'footerpart1' => array(
                    'level' => 3,
                    'description' => __('This setting is deprecated and can be safely removed.'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                ),
                'footerpart2' => array(
                    'level' => 3,
                    'description' => __('This setting is deprecated and can be safely removed.'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                ),
                'footer' => array(
                    'level' => 3,
                    'description' => __('This setting is deprecated and can be safely removed.'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                ),
                'footerversion' => array(
                    'level' => 3,
                    'description' => __('This setting is deprecated and can be safely removed.'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                ),
                'footer_logo' => array(
                    'level' => 2,
                    'description' => __('If set, this setting allows you to display a logo on the right side of the footer. Upload it as a custom image in the file management tool.'),
                    'value' => '',
                    'test' => 'testForCustomImage',
                    'type' => 'string',
                ),
                'home_logo' => array(
                    'level' => 2,
                    'description' => __('If set, this setting allows you to display a logo as the home icon. Upload it as a custom image in the file management tool.'),
                    'value' => '',
                    'test' => 'testForCustomImage',
                    'type' => 'string',
                ),
                'main_logo' => array(
                    'level' => 2,
                    'description' => __('If set, the image specified here will replace the main MISP logo on the login screen. Upload it as a custom image in the file management tool.'),
                    'value' => '',
                    'test' => 'testForCustomImage',
                    'type' => 'string',
                ),
                'org' => array(
                    'level' => 1,
                    'description' => __('The organisation tag of the hosting organisation. This is used in the e-mail subjects.'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                ),
                'host_org_id' => array(
                    'level' => 0,
                    'description' => __('The hosting organisation of this instance. If this is not selected then replication instances cannot be added.'),
                    'value' => '0',
                    'test' => 'testLocalOrgStrict',
                    'type' => 'numeric',
                    'optionsSource' => function () {
                        return $this->loadLocalOrganisations(true);
                    },
                ),
                'uuid' => array(
                    'level' => 0,
                    'description' => __('The MISP instance UUID. This UUID is used to identify this instance.'),
                    'value' => '0',
                    'errorMessage' => __('No valid UUID set'),
                    'test' => 'testUuid',
                    'type' => 'string'
                ),
                'logo' => array(
                    'level' => 3,
                    'description' => __('This setting is deprecated and can be safely removed.'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                ),
                'showorg' => array(
                    'level' => 0,
                    'description' => __('Setting this setting to \'false\' will hide all organisation names / logos.'),
                    'value' => '',
                    'test' => 'testBool',
                    'type' => 'boolean',
                ),
                'threatlevel_in_email_subject' => array(
                    'level' => 2,
                    'description' => __('Put the event threat level in the notification E-mail subject.'),
                    'value' => true,
                    'test' => 'testBool',
                    'type' => 'boolean',
                ),
                'email_subject_TLP_string' => array(
                    'level' => 2,
                    'description' => __('This is the TLP string for e-mails when email_subject_tag is not found.'),
                    'value' => 'tlp:amber',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                ),
                'email_subject_tag' => array(
                    'level' => 2,
                    'description' => __('If this tag is set on an event it\'s value will be sent in the E-mail subject. If the tag is not set the email_subject_TLP_string will be used.'),
                    'value' => 'tlp',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                ),
                'email_subject_include_tag_name' => array(
                    'level' => 2,
                    'description' => __('Include in name of the email_subject_tag in the subject. When false only the tag value is used.'),
                    'value' => true,
                    'test' => 'testBool',
                    'type' => 'boolean',
                ),
                'email_from_name' => [
                    'level' => 2,
                    'description' => __('Notification e-mail sender name.'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                ],
                'email_reply_to' => [
                    'level' => 2,
                    'description' => __('Reply to e-mail address for e-mails send from MISP instance.'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                ],
                'taxii_sync' => array(
                    'level' => 3,
                    'description' => __('This setting is deprecated and can be safely removed.'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                ),
                'taxii_client_path' => array(
                    'level' => 3,
                    'description' => __('This setting is deprecated and can be safely removed.'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                ),
                'background_jobs' => array(
                    'level' => 1,
                    'description' => __('Enables the use of MISP\'s background processing.'),
                    'value' => '',
                    'test' => 'testBoolTrue',
                    'type' => 'boolean',
                ),
                'attribute_async_lookup_enable' => [
                    'level' => self::SETTING_OPTIONAL,
                    'description' => __('Enable the asynchronous bulk IOC lookup API (/attributes/asyncLookup). Requires background jobs. Results follow the requesting user\'s attributes/restSearch visibility at the time the job runs.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true,
                ],
                'attribute_async_lookup_max_values' => [
                    'level' => self::SETTING_OPTIONAL,
                    'description' => __('Maximum number of values in one asynchronous lookup job (1 to 10000000).'),
                    'value' => 1000000,
                    'test' => 'testForPositiveInteger',
                    'type' => 'numeric',
                    'null' => true,
                ],
                'attribute_async_lookup_max_bytes' => [
                    'level' => self::SETTING_OPTIONAL,
                    'description' => __('Maximum request body size in bytes of an asynchronous lookup submission (1024 to 1073741824). PHP post_max_size and memory_limit must allow it.'),
                    'value' => 67108864,
                    'test' => 'testForPositiveInteger',
                    'type' => 'numeric',
                    'null' => true,
                ],
                'attribute_async_lookup_max_active_jobs' => [
                    'level' => self::SETTING_OPTIONAL,
                    'description' => __('Maximum number of queued or running asynchronous lookup jobs per user (1 to 100).'),
                    'value' => 3,
                    'test' => 'testForPositiveInteger',
                    'type' => 'numeric',
                    'null' => true,
                ],
                'attribute_async_lookup_max_jobs_per_org' => [
                    'level' => self::SETTING_OPTIONAL,
                    'description' => __('Maximum number of queued or running asynchronous lookup jobs per organisation (1 to 1000).'),
                    'value' => 10,
                    'test' => 'testForPositiveInteger',
                    'type' => 'numeric',
                    'null' => true,
                ],
                'attribute_async_lookup_max_jobs_total' => [
                    'level' => self::SETTING_OPTIONAL,
                    'description' => __('Maximum number of queued or running asynchronous lookup jobs on the instance, all users together (1 to 1000).'),
                    'value' => 20,
                    'test' => 'testForPositiveInteger',
                    'type' => 'numeric',
                    'null' => true,
                ],
                'attribute_async_lookup_ttl' => [
                    'level' => self::SETTING_OPTIONAL,
                    'description' => __('Seconds an asynchronous lookup job and its results are kept in Redis after submission (600 to 604800).'),
                    'value' => 86400,
                    'test' => 'testForPositiveInteger',
                    'type' => 'numeric',
                    'null' => true,
                ],
                'attribute_async_lookup_chunk_size' => [
                    'level' => self::SETTING_OPTIONAL,
                    'description' => __('Values an asynchronous lookup worker matches and commits at once (100 to 5000).'),
                    'value' => 1000,
                    'test' => 'testForPositiveInteger',
                    'type' => 'numeric',
                    'null' => true,
                ],
                'attribute_async_lookup_min_prefix_ipv4' => [
                    'level' => self::SETTING_OPTIONAL,
                    'description' => __('Shortest IPv4 CIDR prefix an asynchronous lookup accepts (8 to 32). Broader networks get the invalid reason cidr_too_broad.'),
                    'value' => 8,
                    'test' => 'testForPositiveInteger',
                    'type' => 'numeric',
                    'null' => true,
                ],
                'attribute_async_lookup_min_prefix_ipv6' => [
                    'level' => self::SETTING_OPTIONAL,
                    'description' => __('Shortest IPv6 CIDR prefix an asynchronous lookup accepts (16 to 128). Broader networks get the invalid reason cidr_too_broad.'),
                    'value' => 32,
                    'test' => 'testForPositiveInteger',
                    'type' => 'numeric',
                    'null' => true,
                ],
                'attribute_async_lookup_max_cidr_scans' => [
                    'level' => self::SETTING_OPTIONAL,
                    'description' => __('Distinct networks per asynchronous lookup job whose stored addresses and smaller stored networks are looked up (0 to 10000000). Each costs up to two index range reads of 10000 rows; CIDRs of further networks are marked incomplete and the job ends partial.'),
                    'value' => 1000,
                    'test' => 'testForPositiveInteger',
                    'type' => 'numeric',
                    'null' => true,
                ],
                'attachments_dir' => array(
                    'level' => 2,
                    'description' => __('Directory where attachments are stored. MISP will NOT migrate the existing data if you change this setting. The only safe way to change this setting is in config.php, when MISP is not running, and after having moved/copied the existing data to the new location. This directory must already exist and be writable and readable by the MISP application.'),
                    'value' => APP . '/files', # GUI display purpose only.
                    'null' => false,
                    'test' => 'testForWritableDir',
                    'type' => 'string',
                    'cli_only' => 1
                ),
                'attachments_bucketed' => [
                    'level' => 2,
                    'description' => __('By default, MISP stores attachments in a flat structure. Enabling this setting will store attachments in a bucketed structure based on event IDs. This can help improve performance on filesystems that struggle with large numbers of subdirectories in a single directory.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                ],
                'download_attachments_on_load' => array(
                    'level' => 2,
                    'description' => __('Always download attachments when loaded by a user in a browser. It is highly recommended to leave this setting on true, as otherwise opening an attachment can lead to the execution of malicious code via XSS.'),
                    'value' => true,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'cli_only' => true,
                ),
                'osuser' => array(
                    'level' => 0,
                    'description' => __('The Unix user MISP (php) is running as'),
                    'value' => 'www-data',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                ),
                'email' => array(
                    'level' => 0,
                    'description' => __('The e-mail address that MISP should use for all notifications'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                ),
                'disable_emailing' => array(
                    'level' => 0,
                    'description' => __('You can disable all e-mailing using this setting. When enabled, no outgoing e-mails will be sent by MISP.'),
                    'value' => false,
                    'null' => true,
                    'test' => 'testDisableEmail',
                    'type' => 'boolean',
                ),
                'publish_alerts_summary_only' => array(
                    'level' => 1,
                    'description' => __('This setting is deprecated. Please use `MISP.event_alert_metadata_only` instead.'),
                    'value' => false,
                    'null' => true,
                    'test' => 'testBool',
                    'type' => 'boolean',
                ),
                'contact' => array(
                    'level' => 1,
                    'description' => __('The e-mail address that MISP should include as a contact address for the instance\'s support team.'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                ),
                'dns' => array(
                    'level' => 3,
                    'description' => __('This setting is deprecated and can be safely removed.'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                ),
                'cveurl' => array(
                    'level' => 1,
                    'description' => __('Turn Vulnerability type attributes into links linking to the provided CVE lookup'),
                    'value' => 'https://vulnerability.circl.lu/vuln/',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'cli_only' => 1
                ),
                'cweurl' => array(
                    'level' => 1,
                    'description' => __('Turn Weakness type attributes into links linking to the provided CWE lookup'),
                    'value' => 'https://vulnerability.circl.lu/cwes/',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'cli_only' => 1
                ),
                'disablerestalert' => array(
                    'level' => 1,
                    'description' => __('This setting controls whether notification e-mails will be sent when an event is created via the REST interface. It might be a good idea to enable this setting when first setting up a link to another instance to avoid spamming your users during the initial pull. Quick recap: True = Emails are NOT sent, False = Emails are sent on events published via sync / REST.'),
                    'value' => true,
                    'test' => 'testBool',
                    'type' => 'boolean',
                ),
                'extended_alert_subject' => array(
                    'level' => 1,
                    'description' => __('Enabling this flag will allow the event description to be transmitted in the alert e-mail\'s subject. Be aware that this is not encrypted by GnuPG, so only enable it if you accept that part of the event description will be sent out in clear-text.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'forceHTTPSforPreLoginRequestedURL' => array(
                    'level' => self::SETTING_OPTIONAL,
                    'description' => __('If enabled, any requested URL before login will have their HTTP part replaced by HTTPS. This can be useful if MISP is running behind a reverse proxy responsible for SSL and communicating unencrypted with MISP.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'event_alert_metadata_only' => [
                    'level' => self::SETTING_OPTIONAL,
                    'description' => __('Send just event metadata (attributes and objects will be omitted) for event alert.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ],
                'default_event_distribution' => array(
                    'level' => 0,
                    'description' => __('The default distribution setting for events (0-4).'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'options' => [
                        '0' => __('Your organisation only'),
                        '1' => __('This community only'),
                        '2' => __('Connected communities'),
                        '3' => __('All communities'),
                        '4' => __('Sharing Group'),
                    ],
                ),
                'default_attribute_distribution' => array(
                    'level' => 0,
                    'description' => __('The default distribution setting for attributes, set it to \'event\' if you would like the attributes to default to the event distribution level. (0-3 or "event")'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'options' => array(
                        '0' => __('Your organisation only'),
                        '1' => __('This community only'),
                        '2' => __('Connected communities'),
                        '3' => __('All communities'),
                        'event' => __('Inherit from event')
                    ),
                ),
                'default_event_threat_level' => array(
                    'level' => 1,
                    'description' => __('The default threat level setting when creating events.'),
                    'value' => 4,
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'options' => array('1' => 'High', '2' => 'Medium', '3' => 'Low', '4' => 'undefined'),
                ),
                'default_event_tag_collection' => array(
                    'level' => 0,
                    'description' => __('The tag collection to be applied to all events created manually.'),
                    'value' => 0,
                    'test' => 'testTagCollections',
                    'type' => 'numeric',
                    'optionsSource' => function () {
                        return $this->loadTagCollections();
                    }
                ),
                'default_object_distribution' => array(
                    'level' => 1,
                    'description' => __('The default distribution setting for objects, set it to \'event\' if you would like the objects to default to the event distribution level. (0-3 or "event")'),
                    'value' => 'event',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'options' => array(
                        '0' => __('Your organisation only'),
                        '1' => __('This community only'),
                        '2' => __('Connected communities'),
                        '3' => __('All communities'),
                        'event' => __('Inherit from event')
                    ),
                ),
                'default_eventreport_distribution' => array(
                    'level' => 1,
                    'description' => __('The default distribution setting for event-reports, set it to \'event\' if you would like the event-reports to default to the event distribution level. (0-3 or "event")'),
                    'value' => 'event',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'options' => array(
                        '0' => __('Your organisation only'),
                        '1' => __('This community only'),
                        '2' => __('Connected communities'),
                        '3' => __('All communities'),
                        'event' => __('Inherit from event')
                    ),
                ),
                'default_analyst_data_distribution' => array(
                    'level' => 1,
                    'description' => __('The default distribution setting for analyst-data (notes, opinions, ...) (0-3)'),
                    'value' => '1',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'options' => array(
                        '0' => __('Your organisation only'),
                        '1' => __('This community only'),
                        '2' => __('Connected communities'),
                        '3' => __('All communities'),
                    ),
                ),
                'default_galaxy_distribution' => array(
                    'level' => 1,
                    'description' => __('The default distribution setting for Galaxies and Clusters (0-3)'),
                    'value' => '1',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'options' => array(
                        '0' => __('Your organisation only'),
                        '1' => __('This community only'),
                        '2' => __('Connected communities'),
                        '3' => __('All communities'),
                    ),
                ),
                'default_publish_alert' => array(
                    'level' => 0,
                    'description' => __('The default setting for publish alerts when creating users.'),
                    'value' => true,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ),
                'tagging' => array(
                    'level' => 1,
                    'description' => __('Enable the tagging feature of MISP. This is highly recommended.'),
                    'value' => '',
                    'test' => 'testBool',
                    'type' => 'boolean',
                ),
                'full_tags_on_event_index' => array(
                    'level' => 2,
                    'description' => __('Show the full tag names on the event index.'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'options' => array(0 => 'Minimal tags', 1 => 'Full tags', 2 => 'Shortened tags'),
                ),
                'disable_taxonomy_consistency_checks' => array(
                    'level' => 0,
                    'description' => __('*WARNING* This will disable taxonomy tags conflict checks when browsing attributes and objects, does not impact checks when adding tags. It can dramatically increase the performance when loading events with lots of tagged attributes or objects.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ),
                'welcome_text_top' => array(
                    'level' => 2,
                    'description' => __('Used on the login page, before the MISP logo'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                ),
                'welcome_text_bottom' => array(
                    'level' => 2,
                    'description' => __('Used on the login page, after the MISP logo'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                ),
                'welcome_logo' => array(
                    'level' => 2,
                    'description' => __('Used on the login page, to the left of the MISP logo, upload it as a custom image in the file management tool.'),
                    'value' => '',
                    'test' => 'testForCustomImage',
                    'type' => 'string',
                ),
                'welcome_logo2' => array(
                    'level' => 2,
                    'description' => __('Used on the login page, to the right of the MISP logo, upload it as a custom image in the file management tool.'),
                    'value' => '',
                    'test' => 'testForCustomImage',
                    'type' => 'string',
                ),
                'title_text' => array(
                    'level' => 2,
                    'description' => __('Used in the page title, after the name of the page'),
                    'value' => 'MISP',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                ),
                'take_ownership_xml_import' => array(
                    'level' => 2,
                    'description' => __('Allows users to take ownership of an event uploaded via the "Add MISP XML" button. This allows spoofing the creator of a manually imported event, also breaking possibly breaking the original intended releasability. Synchronising with an instance that has a different creator for the same event can lead to unwanted consequences.'),
                    'value' => '',
                    'test' => 'testBool',
                    'type' => 'boolean',
                ),
                'allow_users_override_locked_field_when_importing_events' => array(
                    'level' => 2,
                    'description' => __('Allows users to override the state of the `locked` field of an event uploaded via the "Import from MISP Export File" functionality. This allows unlocking manually imported event. Updates to these Events coming from synchronisation might be rejected since it will appear as these Events were originally created on this instance.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                ),
                'terms_download' => array(
                    'level' => 2,
                    'description' => __('Choose whether the terms and conditions should be displayed inline (false) or offered as a download (true)'),
                    'value' => '',
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'terms_file' => array(
                    'level' => 2,
                    'description' => __('The filename of the terms and conditions file. Make sure that the file is located in your MISP/app/files/terms directory'),
                    'value' => '',
                    'test' => 'testForTermsFile',
                    'type' => 'string'
                ),
                'showorgalternate' => array(
                    'level' => 2,
                    'description' => __('True enables the alternate org fields for the event index (source org and member org) instead of the traditional way of showing only an org field. This allows users to see if an event was uploaded by a member organisation on their MISP instance, or if it originated on an interconnected instance.'),
                    'value' => '',
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'unpublishedprivate' => array(
                    'level' => 2,
                    'description' => __('True will deny access to unpublished events to users outside the organization of the submitter except site admins.'),
                    'value' => '',
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'newUserText' => array(
                    'level' => 1,
                    'bigField' => true,
                    'description' => __('The message sent to the user after account creation (has to be sent manually from the administration interface). Use \\n for line-breaks. The following variables will be automatically replaced in the text: $password = a new temporary password that MISP generates, $username = the user\'s e-mail address, $misp = the url of this instance, $org = the organisation that the instance belongs to, as set in MISP.org, $contact = the e-mail address used to contact the support team, as set in MISP.contact. For example, "the password for $username is $password" would appear to a user with the e-mail address user@misp.org as "the password for user@misp.org is hNamJae81".'),
                    'value' => 'Dear new MISP user,\n\nWe would hereby like to welcome you to the $org MISP community.\n\n Use the credentials below to log into MISP at $misp, where you will be prompted to manually change your password to something of your own choice.\n\nUsername: $username\nPassword: $password\n\nIf you have any questions, don\'t hesitate to contact us at: $contact.\n\nBest regards,\nYour $org MISP support team',
                    'test' => 'testPasswordResetText',
                    'type' => 'string'
                ),
                'passwordResetText' => array(
                    'level' => 1,
                    'bigField' => true,
                    'description' => __('The message sent to the users when a password reset is triggered. Use \\n for line-breaks. The following variables will be automatically replaced in the text: $password = a new temporary password that MISP generates, $username = the user\'s e-mail address, $misp = the url of this instance, $contact = the e-mail address used to contact the support team, as set in MISP.contact. For example, "the password for $username is $password" would appear to a user with the e-mail address user@misp.org as "the password for user@misp.org is hNamJae81".'),
                    'value' => 'Dear MISP user,\n\nA password reset has been triggered for your account. Use the below provided temporary password to log into MISP at $misp, where you will be prompted to manually change your password to something of your own choice.\n\nUsername: $username\nYour temporary password: $password\n\nIf you have any questions, don\'t hesitate to contact us at: $contact.\n\nBest regards,\nYour $org MISP support team',
                    'test' => 'testPasswordResetText',
                    'type' => 'string'
                ),
                'forgotPasswordText' => [
                    'level' => 1,
                    'bigField' => true,
                    'description' => __('The message sent to the users when when they trigger a password reset. The following variables can be used in the message: $misp (misp baseurl), $ip (requestor IP), $reset_link (the link including the reset token for the user to carry out the reset).'),
                    'value' => 'Dear MISP user,\n\nyou have requested a password reset on the MISP instance at $misp. Click the link below to change your password.\n\n\$reset_link\n\nThe link above is only valid for 10 minutes, feel free to request a new one if it has expired.\n\nIf you haven\'t requested a password reset, reach out to your admin team and let them know that someone has attempted it in your stead.\n\nMake sure you keep the contents of this e-mail confidential, do NOT ever forward it as it contains a reset token that is equivalent of a password if acted upon. The IP used to trigger the request was: $ip\n\nBest regards,\nYour MISP admin team',
                    'test' => 'testForgotPasswordText',
                    'type' => 'string'
                ],
                'forgotPasswordTextNoEnc' => [
                    'level' => 1,
                    'bigField' => true,
                    'description' => __('The message sent to the users when when they trigger a password reset and no suitable encryption key is found for the user. The following variables can be used in the message: $misp (misp baseurl), $ip (requestor IP). By default no reset_link is sent when the message cannot be encrypted, but you can override this behaviour by also adding the following variable to the message: $reset_link (the link including the reset token for the user to carry out the reset).'),
                    'value' => 'Dear MISP user,\n\nyou have requested a password reset on the MISP instance at $misp, however, no valid encryption key was found for your user and thus we cannot deliver your reset token. Please get in touch with your org admin / with an instance site admin to ask for a reset.\n\nThe IP used to trigger the request was: $ip\n\nBest regards,\nYour MISP admin team',
                    'test' => 'testForgotPasswordTextNoEnc',
                    'type' => 'string'
                ],
                'enableEventBlocklisting' => array(
                    'level' => 1,
                    'description' => __('Since version 2.3.107 you can start blocklisting event UUIDs to prevent them from being pushed to your instance. This functionality will also happen silently whenever an event is deleted, preventing a deleted event from being pushed back from another instance.'),
                    'value' => true,
                    'type' => 'boolean',
                    'test' => 'testBool'
                ),
                'enableOrgBlocklisting' => array(
                    'level' => 1,
                    'description' => __('Blocklisting organisation UUIDs to prevent the creation of any event created by the blocklisted organisation.'),
                    'value' => true,
                    'type' => 'boolean',
                    'test' => 'testBool'
                ),
                'enableSightingBlocklisting' => array(
                    'level' => 1,
                    'description' => __('Blocklisting organisation UUIDs to prevent the creation of any sightings created by the blocklisted organisation.'),
                    'value' => true,
                    'type' => 'boolean',
                    'test' => 'testBool'
                ),
                'log_client_ip' => array(
                    'level' => 1,
                    'description' => __('If enabled, all log entries will include the IP address of the user.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'beforeHook' => 'ipLogBeforeHook'
                ),
                'log_client_ip_header' => array(
                    'level' => 1,
                    'description' => __('Customize which header field contains the client\'s IP address. This is generally used when you have a reverse proxy in front of your MISP instance, and applies to every use of the client IP: auth key IP restrictions, brute-force protection and logs. Prepend the variable with "HTTP_", for example "HTTP_X_FORWARDED_FOR". MISP uses the right-most address that does not belong to a trusted proxy, so set MISP.trusted_proxies as well.'),
                    'value' => 'REMOTE_ADDR',
                    'test' => 'testClientIpHeader',
                    'type' => 'string',
                    'null' => true,
                ),
                'trusted_proxies' => array(
                    'level' => 1,
                    'description' => __('The reverse proxies in front of your MISP instance, as a comma-separated list of IP addresses or CIDR ranges. When set, MISP.log_client_ip_header is honoured only for requests coming from these proxies, and their own entries are skipped when reading it.'),
                    'value' => '',
                    'type' => 'string',
                    'null' => true,
                ),
                'store_api_access_time' => array(
                    'level' => 1,
                    'description' => __('If enabled, MISP will capture a users\' last API access time following every successful authentication using API keys (as opposed to once max per hour by default). Stored as last_api_access time for the user.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                ),
                'log_auth' => array(
                    'level' => 1,
                    'description' => __('If enabled, MISP will log all successful authentications using API keys. The requested URLs are also logged.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                ),
                'log_skip_db_logs_completely' => array(
                    'level' => 0,
                    'description' => __('This functionality allows you to completely disable any logs from being saved in your SQL backend. This is HIGHLY advised against, you lose all the functionalities provided by the audit log subsystem along with the event history (as these are built based on the logs on the fly). Only enable this if you understand and accept the associated risks.'),
                    'value' => false,
                    'errorMessage' => __('Logging has now been disabled - your audit logs will not capture failed authentication attempts, your event history logs are not being populated and no system maintenance messages are being logged.'),
                    'test' => 'testBoolFalse',
                    'type' => 'boolean',
                    'null' => true,
                    'cli_only' => 1
                ),
                'log_skip_access_logs_in_application_logs' => [
                    'level' => 0,
                    'description' => __('Skip adding the access log entries to the /logs/ application logs. This is **HIGHLY** recommended as your instance will be logging these entries twice otherwise, however, for compatibility reasons for auditing we maintain this behaviour until confirmed otherwise.'),
                    'value' => false,
                    'errorMessage' => __('Access logs are logged twice. This is generally not recommended, make sure you update your tooling.'),
                    'test' => 'testBoolTrue',
                    'type' => 'boolean',
                    'null' => true
                ],
                'log_paranoid' => array(
                    'level' => 0,
                    'description' => __('If this functionality is enabled all page requests will be logged. Keep in mind this is extremely verbose and will become a burden to your database.'),
                    'value' => false,
                    'test' => 'testBoolFalse',
                    'type' => 'boolean',
                    'null' => true,
                    'cli_only' => 1
                ),
                'log_paranoid_api' => array(
                    'level' => 0,
                    'description' => __('If this functionality is enabled all API requests will be logged.'),
                    'value' => false,
                    'test' => 'testBoolFalse',
                    'type' => 'boolean',
                    'null' => true,
                    'cli_only' => 1
                ),
                'log_paranoid_skip_db' => array(
                    'level' => 0,
                    'description' => __('You can decide to skip the logging of the paranoid logs to the database. Logs will be just published to ZMQ or Kafka.'),
                    'value' => false,
                    'test' => 'testParanoidSkipDb',
                    'type' => 'boolean',
                    'null' => true
                ),
                'log_paranoid_include_post_body' => array(
                    'level' => 0,
                    'description' => __('If paranoid logging is enabled, include the POST body in the entries.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true,
                    'cli_only' => 1
                ),
                'log_paranoid_include_sql_queries' => [
                    'level' => 0,
                    'description' => __('If paranoid logging is enabled, include the SQL queries in the entries.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true,
                    'cli_only' => 1
                ],
                'log_user_ips' => array(
                    'level' => 0,
                    'description' => __('Log user IPs on each request. 30 day retention for lookups by IP to get the last authenticated user ID for the given IP, whilst on the reverse, indefinitely stores all associated IPs for a user ID.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ),
                'log_user_ips_authkeys' => [
                    'level' => self::SETTING_RECOMMENDED,
                    'description' => __('Log user IP and key usage on each API request. All logs for given keys are deleted after one year when this key is not used.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ],
                'log_errors_ndjson' => [
                    'level' =>  self::SETTING_RECOMMENDED,
                    'description' => __('Log errors in ndjson format additionally to error.log.)'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ],
                'log_errors_ndjson_path' => [
                    'level' =>  self::SETTING_RECOMMENDED,
                    'description' => __('Path for the ndjson error log file - defaults to ' . APP . 'tmp/logs/error.log.ndjson.'),
                    'value' => APP . 'tmp/logs/error.log.ndjson',
                    'test' => 'testNDJSONLogPath',
                    'type' => 'string',
                    'cli_only' => true,
                    'null' => true
                ],
                'disable_seen_ips_authkeys' => [
                    'level' => self::SETTING_RECOMMENDED,
                    'description' => __('Disable the storing of IP addresses used to make API calls with an AuthKey against this AuthKey in the database.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ],
                'log_new_audit' => [
                    'level' => self::SETTING_RECOMMENDED,
                    'description' => __('Enable new audit log system.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ],
                'log_new_audit_compress' => [
                    'level' => self::SETTING_OPTIONAL,
                    'description' => __('Compress log changes by brotli algorithm. This will reduce log database size.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ],
                'delegation' => array(
                    'level' => 1,
                    'description' => __('This feature allows users to create org only events and ask another organisation to take ownership of the event. This allows organisations to remain anonymous by asking a partner to publish an event for them.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ),
                'showCorrelationsOnIndex' => array(
                    'level' => 1,
                    'description' => __('When enabled, the number of correlations visible to the currently logged in user will be visible on the event index UI. This comes at a performance cost but can be very useful to see correlating events at a glance.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ),
                'showProposalsCountOnIndex' => array(
                    'level' => 1,
                    'description' => __('When enabled, the number of proposals for the events are shown on the index.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ),
                'showSightingsCountOnIndex' => array(
                    'level' => 1,
                    'description' => __('When enabled, the aggregate number of attribute sightings within the event becomes visible to the currently logged in user on the event index UI.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ),
                'showEventReportCountOnIndex' => array(
                    'level' => 1,
                    'description' => __('When enabled, the aggregate number of event reports for the event becomes visible to the currently logged in user on the event index UI.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ),
                'enableEventReportImageParsingRule' => array(
                    'level' => 1,
                    'description' => __('When enabled, Image parsing rule will be enabled and picture will be displayed in the rendered markdown. Even though the Content Security Policy directive might block pictures from outside, be carefull with that setting.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ),
                'collapse_attribute_in_object' => array(
                    'level' => 1,
                    'description' => __('When enabled, all Attributes contained inside an object will be automatically collapsed when viewing an Event.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ),
                'disableUserSelfManagement' => array(
                    'level' => 1,
                    'description' => __('When enabled only Org and Site admins can edit a user\'s profile.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => false,
                ),
                'disable_user_login_change' => array(
                    'level' => self::SETTING_RECOMMENDED,
                    'description' => __('When enabled only Site admins can change user email. This should be enabled if you manage user logins by external system.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => false,
                ),
                'disable_user_password_change' => array(
                    'level' => self::SETTING_RECOMMENDED,
                    'description' => __('When enabled only Site admins can change user password. This should be enabled if you manage user passwords by external system.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => false,
                ),
                'disable_user_add' => array(
                    'level' => self::SETTING_RECOMMENDED,
                    'description' => __('When enabled, Org Admins could not add new users. This should be enabled if you manage users by external system.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => false,
                ),
                'block_event_alert' => array(
                    'level' => 1,
                    'description' => __('Enable this setting to start blocking alert e-mails for events with a certain tag. Define the tag in MISP.block_event_alert_tag.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => false,
                ),
                'block_event_alert_tag' => array(
                    'level' => 1,
                    'description' => __('If the MISP.block_event_alert setting is set, alert e-mails for events tagged with the tag defined by this setting will be blocked.'),
                    'value' => 'no-alerts="true"',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'null' => false,
                ),
                'event_alert_republish_ban' => array(
                    'level' => 1,
                    'description' => __('Enable this setting to start blocking alert e-mails for events that have already been published since a specified amount of time. This threshold is defined by MISP.event_alert_republish_ban_threshold'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => false,
                ),
                'event_alert_republish_ban_threshold' => array(
                    'level' => 1,
                    'description' => __('If the MISP.event_alert_republish_ban setting is set, this setting will control how long no alerting by email will be done. Expected format: integer, in minutes'),
                    'value' => 5,
                    'test' => 'testForNumeric',
                    'type' => 'numeric',
                    'null' => false,
                ),
                'event_alert_republish_ban_refresh_on_retry' => array(
                    'level' => 1,
                    'description' => __('If the MISP.event_alert_republish_ban setting is set, this setting will control if a ban time should be reset if emails are tried to be sent during the ban.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => false,
                ),
                'user_email_notification_ban' => array(
                    'level' => 1,
                    'description' => __('Enable this setting to start blocking users to send too many e-mails notification since a specified amount of time. This threshold is defined by MISP.user_email_notification_ban_threshold'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => false,
                ),
                'user_email_notification_ban_time_threshold' => array(
                    'level' => 1,
                    'description' => __('If the MISP.user_email_notification_ban setting is set, this setting will control how long no notification by email will be done. Expected format: integer, in minutes'),
                    'value' => 120,
                    'test' => 'testForNumeric',
                    'type' => 'numeric',
                    'null' => false,
                ),
                'user_email_notification_ban_amount_threshold' => array(
                    'level' => 1,
                    'description' => __('If the MISP.user_email_notification_ban setting is set, this setting will control how many notification by email can be send for the timeframe defined in MISP.user_email_notification_ban_time_threshold. Expected format: integer'),
                    'value' => 10,
                    'test' => 'testForNumeric',
                    'type' => 'numeric',
                    'null' => false,
                ),
                'org_alert_threshold' => array(
                    'level' => 1,
                    'description' => __('Set a value to limit the number of email alerts that events can generate per creator organisation (for example, if an organisation pushes out 2000 events in one shot, only alert on the first 20).'),
                    'value' => 0,
                    'test' => 'testForNumeric',
                    'type' => 'numeric',
                    'null' => true,
                ),
                'block_old_event_alert' => array(
                    'level' => 1,
                    'description' => __('Enable this setting to start blocking alert e-mails for old events. The exact timing of what constitutes an old event is defined by MISP.block_old_event_alert_age.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => false,
                ),
                'block_old_event_alert_age' => array(
                    'level' => 1,
                    'description' => __('If the MISP.block_old_event_alert setting is set, this setting will control how old an event can be for it to be alerted on. The "timestamp" field of the event is used. Expected format: integer, in days'),
                    'value' => false,
                    'test' => 'testForNumeric',
                    'type' => 'numeric',
                    'null' => false,
                ),
                'block_old_event_alert_by_date' => array(
                    'level' => 1,
                    'description' => __('If the MISP.block_old_event_alert setting is set, this setting will control the threshold for the event.date field, indicating how old an event can be for it to be alerted on. The "date" field of the event is used. Expected format: integer, in days'),
                    'value' => false,
                    'test' => 'testForNumeric',
                    'type' => 'numeric',
                    'null' => false,
                ),
                'tmpdir' => array(
                    'level' => 1,
                    'description' => __('Please indicate the temp directory you wish to use for certain functionalities in MISP. By default this is set to %s and will be used among others to store certain temporary files extracted from imports during the import process.', APP . 'tmp'),
                    'value' => APP . 'tmp',
                    'test' => 'testForPath',
                    'type' => 'string',
                    'null' => true,
                    'cli_only' => 1
                ),
                'custom_css' => array(
                    'level' => 2,
                    'description' => __('If you would like to customise the CSS, simply drop a css file in the /var/www/MISP/app/webroot/css directory and enter the name here.'),
                    'value' => '',
                    'test' => 'testForStyleFile',
                    'type' => 'string',
                    'null' => true,
                ),
                'proposals_block_attributes' => array(
                    'level' => 0,
                    'description' => __('Enable this setting to allow blocking attributes from to_ids sensitive exports if a proposal has been made to it to remove the IDS flag or to remove the attribute altogether. This is a powerful tool to deal with false-positives efficiently.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => false,
                ),
                'incoming_tags_disabled_by_default' => array(
                    'level' => 1,
                    'description' => __('Enable this settings if new tags synced / added via incoming events from any source should not be selectable by users by default.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => false
                ),
                'completely_disable_correlation' => array(
                    'level' => 0,
                    'description' => __('*WARNING* This setting will completely disable the correlation on this instance and remove any existing saved correlations. Enabling this will trigger a full recorrelation of all data which is an extremely long and costly procedure. Only enable this if you know what you\'re doing.'),
                    'value' => false,
                    'test' => 'testBoolFalse',
                    'type' => 'boolean',
                    'null' => true,
                    'afterHook' => 'correlationAfterHook',
                ),
                'allow_disabling_correlation' => array(
                    'level' => 0,
                    'description' => __('*WARNING* This setting will give event creators the possibility to disable the correlation of individual events / attributes that they have created.'),
                    'value' => false,
                    'test' => 'testBoolFalse',
                    'type' => 'boolean',
                    'null' => true
                ),
                'show_server_correlations_for_all_users' => array(
                    'level' => 1,
                    'description' => __('This setting will reveal correlations from other remote servers visible to all users.'),
                    'value' => false,
                    'test' => 'testBoolFalse',
                    'type' => 'boolean',
                    'null' => true
                ),
                'redis_host' => array(
                    'level' => 0,
                    'description' => __('The host running the redis server to be used for generic MISP tasks such as caching. This is not to be confused by the redis server used by the background processing.'),
                    'value' => '127.0.0.1',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'cli_only' => true,
                ),
                'redis_port' => array(
                    'level' => 0,
                    'description' => __('The port used by the redis server to be used for generic MISP tasks such as caching. This is not to be confused by the redis server used by the background processing.'),
                    'value' => 6379,
                    'test' => 'testForNumeric',
                    'type' => 'numeric'
                ),
                'redis_database' => array(
                    'level' => 0,
                    'description' => __('The database on the redis server to be used for generic MISP tasks. If you run more than one MISP instance, please make sure to use a different database on each instance.'),
                    'value' => 13,
                    'test' => 'testForNumeric',
                    'type' => 'numeric'
                ),
                'redis_password' => array(
                    'level' => 0,
                    'description' => __('The password on the redis server (if any) to be used for generic MISP tasks.'),
                    'value' => '',
                    'test' => null,
                    'type' => 'string',
                    'redacted' => true
                ),
                'redis_serializer' => [
                    'level' => self::SETTING_OPTIONAL,
                    'description' => __('Redis serializer method. WARNING: Changing this setting will drop some cached data.'),
                    'value' => 'JSON',
                    'test' => null,
                    'type' => 'string',
                    'null' => true,
                    'options' => [
                        'JSON' => 'JSON',
                        'igbinary' => 'igbinary',
                    ],
                    'afterHook' => function () {
                        $keysToDelete = ['taxonomies_cache:*', 'misp:warninglist_cache', 'misp:wlc:*', 'misp:event_lock:*', 'misp:event_index:*', 'misp:dashboard:*'];
                        RedisTool::deleteKeysByPattern(RedisTool::init(), $keysToDelete);
                        return true;
                    },
                ],
                'event_view_filter_fields' => array(
                    'level' => 2,
                    'description' => __('Specify which fields to filter on when you search on the event view. Default values are : "id, uuid, value, comment, type, category, Tag.name"'),
                    'value' => 'id, uuid, value, comment, type, category, Tag.name',
                    'test' => null,
                    'type' => 'string',
                ),
                'manage_workers' => array(
                    'level' => 2,
                    'description' => __('Set this to false if you would like to disable MISP managing its own worker processes (for example, if you are managing the workers with a systemd unit).'),
                    'value' => true,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'deadlock_avoidance' => array(
                    'level' => 1,
                    'description' => __('Only enable this if you have some tools using MISP with extreme high concurrency. General performance will be lower as normal as certain transactional queries are avoided in favour of shorter table locks.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ),
                'updateTimeThreshold' => array(
                    'level' => 1,
                    'description' => __('Sets the minimum time before being able to re-trigger an update if the previous one failed. (safe guard to avoid starting the same update multiple time)'),
                    'value' => '7200',
                    'test' => 'testForNumeric',
                    'type' => 'numeric',
                    'null' => true
                ),
                'default_restsearch_limit' => array(
                    'level' => 1,
                    'description' => 'Default number of attributes returned for the given restSearch API. For the Event and Object scopes, a divisor is used to further limit the given value (dividing by 10 and 3 respectively). Can be overriden via the role configurations. Leave empty(0) to set it as unlimited.',
                    'value' => 0,
                    'errorMessage' => '',
                    'null' => true,
                    'type' => 'numeric'
                ),
                'attribute_filters_block_only' => array(
                    'level' => 1,
                    'description' => __('This is a performance tweak to change the behaviour of restSearch to use attribute filters solely for blocking. This means that a lookup on the event scope with for example the type field set will be ignored unless it\'s used to strip unwanted attributes from the results. If left disabled, passing [ip-src, ip-dst] for example will return any event with at least one ip-src or ip-dst attribute. This is generally not considered to be too useful and is a heavy burden on the database.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ),
                'attachment_scan_module' => [
                    'level' => self::SETTING_OPTIONAL,
                    'description' => __('Name of enrichment module that will be used for attachment malware scanning. This module must return av-signature or sb-signature object.'),
                    'value' => '',
                    'type' => 'string',
                    'null' => true,
                ],
                'attachment_scan_hash_only' => [
                    'level' => self::SETTING_OPTIONAL,
                    'description' => __('Send to attachment scan module just file hash. This can be useful if module sends attachment to remote service and you don\'t want to leak real data.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true,
                ],
                'attachment_scan_timeout' => [
                    'level' => self::SETTING_OPTIONAL,
                    'description' => __('How long to wait for scan results in seconds.'),
                    'value' => 30,
                    'test' => 'testForPositiveInteger',
                    'type' => 'numeric',
                    'null' => true,
                ],
                'warning_for_all' => [
                    'level' => self::SETTING_RECOMMENDED,
                    'description' => __('Enable warning list triggers regardless of the IDS flag value.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ],
                'hide_unknown_cluster' => [
                    'level' => self::SETTING_RECOMMENDED,
                    'description' => __('This will hide unknown cluster to all users expect those having the sync permission.'),
                    'value' => true,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ],
                'system_setting_db' => [
                    'level' => self::SETTING_RECOMMENDED,
                    'description' => __('Enable storing setting in database.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true,
                    'cli_only' => true,
                ],
                'menu_custom_right_link' => [
                    'level' => self::SETTING_OPTIONAL,
                    'description' => __('Custom right menu URL.'),
                    'value' => null,
                    'type' => 'string',
                    'null' => true,
                    'cli_only' => true,
                ],
                'menu_custom_right_link_html' => [
                    'level' => self::SETTING_OPTIONAL,
                    'description' => __('Custom right menu text (it is possible to use HTML).'),
                    'value' => null,
                    'type' => 'string',
                    'null' => true,
                    'cli_only' => true,
                ],
                'enable_synchronisation_filtering_on_type' => [
                    'level' => self::SETTING_OPTIONAL,
                    'description' => __('Allows server synchronisation connections to be filtered on Attribute type or Object name. Warning: This feature can potentially cause your synchronisation partners to receive incomplete versions of the events you are propagating on behalf of others. This means that even if they would be receiving the unfiltered version through another instance, your filtered version might be the one they receive on a first-come-first-serve basis.'),
                    'value' => false,
                    'test' => 'testBoolFalse',
                    'type' => 'boolean',
                    'null' => true,
                ],
                'download_gpg_from_homedir' => [
                    'level' => self::SETTING_OPTIONAL,
                    'description' => __('Fetch GPG instance key from GPG keyring. Be careful a user with the email address used for the instance key can override the instance key when using the keyring.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true,
                    'cli_only' => true,
                ],
                'enable_clusters_mirroring_from_attributes_to_event' => [
                    'level' => self::SETTING_OPTIONAL,
                    'description' => __('Add a checkbox when attaching a cluster to an Attribute which, when checked, will also create the same clusters on the attribute\'s event.'),
                    'value' => false,
                    'test' => 'testBoolFalse',
                    'type' => 'boolean',
                    'null' => true,
                ],
                'thumbnail_in_redis' => [
                    'level' => self::SETTING_OPTIONAL,
                    'description' => __('Store image thumbnails in Redis instead of file system.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true,
                ],
                'block_publishing_for_same_creator' => [
                    'level' => self::SETTING_OPTIONAL,
                    'description' => __('Enabling this setting will make MISP block event publishing in the case of the publisher being the same user as the event creator.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true,
                ],
                'self_update' => [
                    'level' => self::SETTING_CRITICAL,
                    'description' => __('Enable the GUI button for MISP self-update on the Diagnostics page.'),
                    'value' => true,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true,
                    'cli_only' => true,
                ],
                'online_version_check' => [
                    'level' => self::SETTING_CRITICAL,
                    'description' => __('Enable the online MISP version check when loading the Diagnostics page.'),
                    'value' => true,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true,
                    'cli_only' => true,
                ],
                'fetchAttributeLegacyStrategy' => [
                    'level' => self::SETTING_OPTIONAL,
                    'description' => __('Enabling this setting flip the attribute fetcher into using single joined queries rather than subqueries. This should be a performance downgrade for most, but could improve performance on older mysql versions.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true,
                ],
                'disable_baseurl_coercion' => [
                    'level' => self::SETTING_OPTIONAL,
                    'description' => __('Disable the automatic coercion of the baseurl for the framework. This is generally recommended against as it solves some potential redirect issues, but has been reported to help when running MISP in a subdirectory.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true,
                ]
            ),
            'GnuPG' => array(
                'branch' => 1,
                'binary' => array(
                    'level' => 2,
                    'description' => __('The location of the GnuPG executable. If you would like to use a different GnuPG executable than /usr/bin/gpg, you can set it here. If the default is fine, just keep the setting suggested by MISP.'),
                    'value' => '/usr/bin/gpg',
                    'test' => 'testForGPGBinary',
                    'type' => 'string',
                    'cli_only' => 1,
                    'null' => true
                ),
                'onlyencrypted' => array(
                    'level' => 0,
                    'description' => __('Allow (false) unencrypted e-mails to be sent to users that don\'t have a GnuPG key.'),
                    'value' => '',
                    'test' => 'testBool',
                    'type' => 'boolean',
                ),
                'bodyonlyencrypted' => array(
                    'level' => 2,
                    'description' => __('Allow (false) the body of unencrypted e-mails to contain details about the event.'),
                    'value' => '',
                    'test' => 'testBool',
                    'type' => 'boolean',
                ),
                'sign' => array(
                    'level' => 2,
                    'description' => __('Enable the signing of GnuPG emails. By default, GnuPG emails are signed'),
                    'value' => true,
                    'test' => 'testBool',
                    'type' => 'boolean',
                ),
                'email' => array(
                    'level' => 0,
                    'description' => __('The e-mail address that the instance\'s GnuPG key is tied to.'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                ),
                'password' => array(
                    'level' => 1,
                    'description' => __('The password (if it is set) of the GnuPG key of the instance.'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'redacted' => true
                ),
                'homedir' => array(
                    'level' => 0,
                    'description' => __('The location of the GnuPG homedir.'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                ),
                'obscure_subject' => array(
                    'level' => 2,
                    'description' => __('When enabled, the subject in signed and encrypted e-mails will not be sent in unencrypted form.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ),
                'key_fetching_disabled' => [
                    'level' => self::SETTING_OPTIONAL,
                    'description' => __('When disabled, user could not fetch his PGP key from CIRCL key server. Key fetching requires internet connection.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ],
            ),
            'SMIME' => array(
                'branch' => 1,
                'enabled' => array(
                    'level' => 2,
                    'description' => __('Enable S/MIME encryption. The encryption posture of the GnuPG.onlyencrypted and GnuPG.bodyonlyencrypted settings are inherited if S/MIME is enabled.'),
                    'value' => '',
                    'test' => 'testBool',
                    'type' => 'boolean',
                ),
                'email' => array(
                    'level' => 2,
                    'description' => __('The e-mail address that the instance\'s S/MIME key is tied to.'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                ),
                'cert_public_sign' => array(
                    'level' => 2,
                    'description' => __('The location of the public half of the signing certificate.'),
                    'value' => '/var/www/MISP/.smime/email@address.com.pem',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'cli_only' => 1,
                ),
                'key_sign' => array(
                    'level' => 2,
                    'description' => __('The location of the private half of the signing certificate.'),
                    'value' => '/var/www/MISP/.smime/email@address.com.key',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'cli_only' => 1,
                ),
                'password' => array(
                    'level' => 2,
                    'description' => __('The password (if it is set) of the S/MIME key of the instance.'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'redacted' => true
                ),
            ),
            'Proxy' => array(
                'branch' => 1,
                'host' => array(
                    'level' => 2,
                    'description' => __('The hostname of an HTTP proxy for outgoing sync requests. Leave empty to not use a proxy.'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'cli_only' => 1
                ),
                'port' => array(
                    'level' => 2,
                    'description' => __('The TCP port for the HTTP proxy.'),
                    'value' => '',
                    'test' => 'testForNumeric',
                    'type' => 'numeric',
                    'cli_only' => 1
                ),
                'method' => array(
                    'level' => 2,
                    'description' => __('The authentication method for the HTTP proxy. Currently supported are Basic or Digest. Leave empty for no proxy authentication.'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'cli_only' => 1
                ),
                'user' => array(
                    'level' => 2,
                    'description' => __('The authentication username for the HTTP proxy.'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'cli_only' => 1
                ),
                'password' => array(
                    'level' => 2,
                    'description' => __('The authentication password for the HTTP proxy.'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'redacted' => true,
                    'cli_only' => 1
                ),
            ),
            'Security' => array(
                'branch' => 1,
                'csp_enforce' => [
                    'level' => self::SETTING_CRITICAL,
                    'description' => __('Enforce CSP. Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. When disabled, violations will be just logged.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                ],
                'salt' => array(
                    'level' => 0,
                    'description' => __('The salt used for the hashed passwords. You cannot reset this from the GUI, only manually from the settings.php file. Keep in mind, this will invalidate all passwords in the database.'),
                    'value' => '',
                    'test' => 'testSalt',
                    'type' => 'string',
                    'editable' => false,
                    'redacted' => true
                ),
                'api_key_quick_lookup' => [
                    'level' => self::SETTING_CRITICAL,
                    'description' => __('Remember successful API key checks in redis for a short time, so that consecutive requests with the same key skip the costly password hash verification. Redis holds a keyed HMAC per API key, neither the key nor user data. The key is still looked up in the database on every request, so revoked, expired and deleted keys stop working at once. Enabled unless set to false.'),
                    'value' => true,
                    'null' => true,
                    'test' => 'testBool',
                    'type' => 'boolean',
                ],
                'api_key_quick_lookup_expiration' => [
                    'level' => self::SETTING_CRITICAL,
                    'description' => __('How long, in seconds, a successful API key check is remembered in redis when the api key quick lookup is enabled. A longer time means fewer password hash verifications for keys used now and then. It does not delay revocation: the key is checked against the database on every request. Defaults to 180.'),
                    'value' => 180,
                    'null' => true,
                    'test' => 'testForNumeric',
                    'type' => 'numeric',
                ],
                'alert_on_suspicious_logins' => [
                    'level' => 1,
                    'description' => __('When enabled, MISP will alert users of logins from new devices / suspicious logins. Please make sure that your logs table has additional indexes (on the user_id and action fields) for this not to be a performance bottleneck for now (expected to be resolved soon).'),
                    'value' => false,
                    'null' => true,
                    'test' => 'testBool',
                    'type' => 'boolean',
                ],
                'log_each_individual_auth_fail' => [
                    'level' => 1,
                    'description' => __('By default API authentication failures that happen within the same hour for the same key are omitted and a single log entry is generated. This allows administrators to more easily keep track of attackers that try to brute force API authentication, by reducing the noise generated by expired API keys. On the other hand, this makes little sense for internal MISP instances where detecting the misconfiguration of tools becomes more interesting, so if you fall into the latter category, enable this feature.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                ],
                'advanced_authkeys' => array(
                    'level' => 0,
                    'description' => __('Advanced authkeys will allow each user to create and manage a set of authkeys for themselves, each with individual expirations and comments. API keys are stored in a hashed state and can no longer be recovered from MISP. Users will be prompted to note down their key when creating a new authkey. You can generate a new set of API keys for all users on demand in the diagnostics page, or by triggering %s.', sprintf('<a href="%s/servers/serverSettings/diagnostics#advanced_authkey_update">%s</a>', $this->baseurl, __('the advanced upgrade'))),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                ),
                'advanced_authkeys_validity' => [
                    'level' => self::SETTING_OPTIONAL,
                    'description' => __('Maximal key lifetime in days. Use can limit that validity even more. Just newly created keys will be affected. When not set, key validity is not limited.'),
                    'value' => '',
                    'type' => 'numeric',
                    'test' => 'testForNumeric',
                    'null' => true,
                ],
                'authkey_keep_session' => [
                    'level' => self::SETTING_OPTIONAL,
                    'description' => __('When enabled, session is kept between API requests.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true,
                ],
                'auth_enforced' => [
                    'level' => self::SETTING_OPTIONAL,
                    'description' => __('This optionally can be enabled if an external auth provider is used. When set to true, it will disable the default form authentication.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                ],
                'rest_client_enable_arbitrary_urls' => array(
                    'level' => 0,
                    'description' => __('Enable this setting if you wish for users to be able to query any arbitrary URL via the rest client. Keep in mind that queries are executed by the MISP server, so internal IPs in your MISP\'s network may be reachable, so in most cases enabling this is not advised.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true,
                    'cli_only' => 1
                ),
                'rest_client_baseurl' => array(
                    'level' => 1,
                    'description' => __('If left empty, the baseurl of your MISP is used. However, in some instances (such as port-forwarded VM installations) this will not work. You can override the baseurl with a url through which your MISP can reach itself (typically https://127.0.0.1 would work).'),
                    'value' => false,
                    'test' => null,
                    'type' => 'string',
                    'cli_only' => 1
                ),
                'workflow_enable_arbitrary_urls' => array(
                    'level' => 0,
                    'description' => __('Enable this setting if you wish for users to be able to query any arbitrary URL via workflows. Keep in mind that queries are executed by the MISP server, so internal IPs in your MISP\'s network may be reachable. Only a compromised site-admin account could cause damage.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true,
                    'cli_only' => 1
                ),
                'eventreport_enable_arbitrary_urls' => array(
                    'level' => 0,
                    'description' => __('Enable this setting if you wish for users to be able to query any arbitrary URL via event report import from URL feature. Keep in mind that queries are executed by the MISP server or, for HTML imports, by the misp-modules host, so any internal IP reachable from either - including loopback and cloud metadata endpoints - becomes reachable by the requesting user. This is NOT limited to site admins: the import action requires only perm_add, which the default user role carries. Enable this only where every user holding perm_add is trusted with that network position.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true,
                    'cli_only' => 1
                ),
                'eventreport_max_fetch_size' => array(
                    'level' => 1,
                    'description' => __('Maximum size, in bytes, of a document fetched by the event report URL import. The document is held in memory and base64 encoded before being passed to the module, so the peak cost is roughly 2.5x this value. Set to 0 for no limit, which is not recommended - an unbounded read is reachable from a request of a couple of hundred bytes.'),
                    'value' => 26214400, // 25 MB - real threat reports routinely exceed 5
                    'test' => 'testForPositiveInteger',
                    'type' => 'numeric',
                    'null' => true
                ),
                'max_decompressed_size' => array(
                    'level' => 1,
                    'description' => __('Maximum size, in bytes, of compressed data once decompressed: request bodies sent to this instance (a larger one is refused with 413) and responses fetched from feeds and sync servers, including a zip feed\'s file (a larger one fails the fetch). Leave empty or 0 to use the PHP memory limit in force (no limit when that is -1, which is common for background workers). Large events need this at least as large as their JSON.'),
                    'value' => 0,
                    'test' => 'testForPositiveInteger',
                    'type' => 'numeric',
                    'null' => true
                ),
                'syslog' => array(
                    'level' => 0,
                    'description' => __('Enable this setting to pass all audit log entries directly to syslog. Keep in mind, this is verbose and will include user, organisation, event data.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ),
                'syslog_json_format' => array(
                    'level' => self::SETTING_OPTIONAL,
                    'description' => __('If enabled, syslog messages will be formatted in JSON rather than the custom format used by MISP historically.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ),
                'syslog_to_stderr' => array(
                    'level' => self::SETTING_OPTIONAL,
                    'description' => __('Write syslog messages also to standard error output.'),
                    'value' => true,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ),
                'syslog_ident' => array(
                    'level' => self::SETTING_OPTIONAL,
                    'description' => __('Syslog message identifier.'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'null' => true
                ),
                'do_not_log_authkeys' => array(
                    'level' => 0,
                    'description' => __('If enabled, any authkey will be replaced by asterisks in Audit log.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true,
                    'cli_only' => 1
                ),
                'mandate_ip_allowlist_advanced_authkeys' => array(
                    'level' => 2,
                    'description' => __('If enabled, setting an ip allowlist will be mandatory when adding or editing an advanced authkey.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ),
                'limit_site_admins_to_host_org' => array(
                    'level' => self::SETTING_RECOMMENDED,
                    'description' => __('If enabled, it will only be possible to assign site admin roles to users belonging to the instance\'s host org.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ),
                'disable_browser_cache' => array(
                    'level' => 0,
                    'description' => __('If enabled, HTTP headers that block browser cache will be send. Static files (like images or JavaScripts) will still be cached, but not generated pages.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true,
                ),
                'check_sec_fetch_site_header' => [
                    'level' => 0,
                    'description' => __('If enabled, any POST, PUT or AJAX request will only be allowed when Sec-Fetch-Site header is not defined or contains "same-origin".'),
                    'value' => false,
                    'test' => 'testSecFetchSiteHeader',
                    'type' => 'boolean'
                ],
                'force_https' => [
                    'level' => self::SETTING_OPTIONAL,
                    'description' => __('If enabled, MISP server will consider all requests as secure. This is usually useful when you run MISP behind reverse proxy that terminates HTTPS.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true,
                ],
                'otp_disabled' => [
                    'level' => self::SETTING_OPTIONAL,
                    'description' => __('Disable TOTP on this instance.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true,
                ],
                'otp_required' => array(
                    'level' => 2,
                    'description' => __('Require authentication with OTP. Users that do not have (T/H)OTP configured will be forced to create a token at first login.'),
                    'value' => false,
                    'test' => 'testBool',
                    'beforeHook' => 'otpBeforeHook',
                    'type' => 'boolean',
                    'null' => true
                ),
                'otp_issuer' => array(
                    'level' => 2,
                    'description' => __('If OTP is enabled, set the issuer string to an arbitrary value. Otherwise, MISP will default to "[MISP.org] MISP".'),
                    'value' => false,
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'null' => true
                ),
                'email_otp_enabled' => array(
                    'level' => 2,
                    'description' => __('Enable two step authentication with a OTP sent by email. Requires e-mailing to be enabled. It also applies to logins through authentication plugins and to browser sessions opened by CustomAuth or the Apache login; API requests are not affected.'),
                    'value' => false,
                    'test' => 'testBool',
                    'beforeHook' => 'email_otpBeforeHook',
                    'type' => 'boolean',
                    'null' => true
                ),
                'email_otp_length' => array(
                    'level' => 2,
                    'description' => __('Define the length of the OTP code sent by email'),
                    'value' => '6',
                    'type' => 'numeric',
                    'test' => 'testForNumeric',
                    'null' => true,
                ),
                'email_otp_validity' => array(
                    'level' => 2,
                    'description' => __('Define the validity (in minutes) of the OTP code sent by email'),
                    'value' => '5',
                    'type' => 'numeric',
                    'test' => 'testForNumeric',
                    'null' => true,
                ),
                'email_otp_text' => array(
                    'level' => 2,
                    'bigField' => true,
                    'description' => __('The message sent to the user when a new OTP is requested. Use \\n for line-breaks. The following variables will be automatically replaced in the text: $otp = the new OTP generated by MISP, $username = the user\'s e-mail address, $org the Organisation managing the instance, $misp = the url of this instance, $contact = the e-mail address used to contact the support team (as set in MISP.contact), $ip the IP used to complete the first step of the login and $validity the validity time in minutes.'),
                    'value' => 'Dear MISP user,\n\nYou have attempted to login to MISP ($misp) from $ip with username $username.\n\n Use the following OTP to log into MISP: $otp\n This code is valid for the next $validity minutes.\n\nIf you have any questions, don\'t hesitate to contact us at: $contact.\n\nBest regards,\nYour $org MISP support team',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'null' => true,
                ),
                'email_otp_exceptions' => array(
                    'level' => 2,
                    'bigField' => true,
                    'description' => __('A comma separated list of emails for which the OTP is disabled. Note that if you remove someone from this list, the OTP will only be asked at next login.'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'null' => true,
                ),
                'allow_self_registration' => array(
                    'level' => 1,
                    'description' => __('Enabling this setting will allow users to have access to the pre-auth registration form. This will create an inbox entry for administrators to review.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ),
                'allow_password_forgotten' => array(
                    'level' => 1,
                    'description' => __('Enabling this setting will allow users to request automated password reset tokens via mail and initiate a reset themselves. Requires MISP.baseurl or MISP.external_baseurl to be set. Users without an encryption key receive the reset link unencrypted, unless GnuPG.bodyonlyencrypted is enabled, in which case they cannot use this feature.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ),
                'pre_auth_flood_filter_enable' => array(
                    'level' => 1,
                    'description' => __('Cap the number of requests a single source address may make before it has authenticated. Every pre-auth surface does durable work before it knows who is calling - the password reset form writes an audit entry and queues a job, self-registration writes an inbox entry, and a REST call with no API key writes an authentication failure - so an anonymous flood costs storage on every request. Authenticated callers are never affected, including API keys and synchronisation. Leave this off unless the instance is exposed to the public internet; a shared egress address may need the threshold raised.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ),
                'pre_auth_flood_filter_threshold' => array(
                    'level' => 1,
                    'description' => __('The number of requests one source address may make in any 15 minute window before it has authenticated. Further requests are refused with a 429 until the window ends. Only used when Security.pre_auth_flood_filter_enable is on.'),
                    'value' => 100,
                    'test' => 'testForNumeric',
                    'type' => 'numeric',
                    'null' => true
                ),
                'self_registration_message' => array(
                    'level' => 1,
                    'bigField' => true,
                    'description' => __('The message sent shown to anyone trying to self-register.'),
                    'value' => 'If you would like to send us a registration request, please fill out the form below. Make sure you fill out as much information as possible in order to ease the task of the administrators.',
                    'test' => false,
                    'type' => 'string'
                ),
                'password_policy_length' => array(
                    'level' => 2,
                    'description' => __('Password length requirement. If it is not set or it is set to 0, then the default value is assumed (12).'),
                    'value' => '12',
                    'test' => 'testPasswordLength',
                    'type' => 'numeric',
                ),
                'password_policy_complexity' => array(
                    'level' => 2,
                    'description' => __('Password complexity requirement. Leave it empty for the default setting (3 out of 4, with either a digit or a special char) or enter your own regex. Keep in mind that the length is checked in another key. Default (simple 3 out of 4 or minimum 16 characters): /^((?=.*\d)|(?=.*\W+))(?![\n])(?=.*[A-Z])(?=.*[a-z]).*$|.{16,}/'),
                    'value' => '/^((?=.*\d)|(?=.*\W+))(?![\n])(?=.*[A-Z])(?=.*[a-z]).*$|.{16,}/',
                    'test' => 'testPasswordRegex',
                    'type' => 'string',
                ),
                'require_password_confirmation' => array(
                    'level' => 1,
                    'description' => __('Enabling this setting will require users to submit their current password on any edits to their profile (including a triggered password change). For administrators, the confirmation will be required when changing the profile of any user. Could potentially mitigate an attacker trying to change a compromised user\'s password in order to establish persistance, however, enabling this feature will be highly annoying to users.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ),
                'sanitise_attribute_on_delete' => array(
                    'level' => 1,
                    'description' => __('Enabling this setting will sanitise the contents of an attribute on a soft delete'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ),
                'hide_organisation_index_from_users' => array(
                    'level' => 1,
                    'description' => __('Enabling this setting will block the organisation index from being visible to anyone besides site administrators on the current instance. Keep in mind that users can still see organisations that produce data via events, proposals, event history log entries, etc.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ),
                'hide_organisations_in_sharing_groups' => [
                    'level' => self::SETTING_RECOMMENDED,
                    'description' => __('Enabling this setting will block the organisation list from being visible in sharing group besides user with sharing group permission.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ],
                'disable_local_feed_access' => array(
                    'level' => 0,
                    'description' => __('Disabling this setting will allow the creation/modification of local feeds (as opposed to network feeds). Enabling this setting will restrict feed sources to be network based only. When disabled, keep in mind that a malicious site administrator could get access to any arbitrary file on the system that the apache user has access to. Make sure that proper safe-guards are in place. This setting can only be modified via the CLI.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true,
                    'cli_only' => 1
                ),
                'allow_unsafe_apikey_named_param' => array(
                    'level' => 0,
                    'description' => __('Allows passing the API key via the named url parameter "apikey" - highly recommended not to enable this, but if you have some dodgy legacy tools that cannot pass the authorization header it can work as a workaround. Again, only use this as a last resort.'),
                    'value' => false,
                    'errorMessage' => __('You have enabled the passing of API keys via URL parameters. This is highly recommended against, do you really want to reveal APIkeys in your logs?...'),
                    'test' => 'testBoolFalse',
                    'type' => 'boolean',
                    'null' => true
                ),
                'allow_unsafe_cleartext_apikey_logging' => array(
                    'level' => 0,
                    'description' => __('Allows logging the API key (auth key) in clear text - highly recommended not to enable this.'),
                    'value' => false,
                    'errorMessage' => __('You have enabled the logging of API keys in clear text. This is highly recommended against, do you really want to reveal APIkeys in your logs?...'),
                    'test' => 'testBoolFalse',
                    'type' => 'boolean',
                    'null' => true,
                    'cli_only' => 1
                ),
                'allow_cors' => array(
                    'level' => 1,
                    'description' => __('Allow cross-origin requests to this instance, matching origins given in Security.cors_origins. Set to false to totally disable'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ),
                'cors_origins' => array(
                    'level' => 1,
                    'description' => __('Set the origins from which MISP will allow cross-origin requests. Useful for external integration. Comma separate if you need more than one.'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'null' => true
                ),
                'sync_audit' => array(
                    'level' => 1,
                    'description' => __('Enable this setting to create verbose logs of synced event data for debugging reasons. Logs are saved in your MISP directory\'s app/files/scripts/tmp/ directory.'),
                    'value' => false,
                    'test' => 'testBoolFalse',
                    'type' => 'boolean',
                    'null' => true
                ),
                'protected_event_require_exact_signature' => array(
                    'level' => 1,
                    'description' => __('Accept protected events (sync, feeds, signed uploads) only with a signature over their exact bytes. The older signature leaves whitespace inside values unsigned, so whoever relays an event can change it there; it stays accepted by default, and each use is logged as a notice in debug.log. Enable this once every instance you receive protected events from runs a MISP version that has this setting and every feed with protected events serves <uuid>.v2.asc signature files: protected events signed the older way are refused from then on.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ),
                'user_monitoring_enabled' => array(
                    'level' => 1,
                    'description' => __('Enables the functionality to monitor users - thereby enabling all logging functionalities for a single user. This functionality is intrusive and potentially heavy on the system - use it with care.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true,
                    'cli_only' => 1
                ),
                'username_in_response_header' => [
                    'level' => self::SETTING_OPTIONAL,
                    'description' => __('When enabled, logged in username will be included in X-Username HTTP response header. This is useful for request logging on webserver/proxy side.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ],
                'user_org_uuid_in_response_header' => [
                    'level' => self::SETTING_OPTIONAL,
                    'description' => __('When enabled, logged in user\'s organisation uuid will be included in X-UserOrgUUID HTTP response header.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ],
                'encryption_key' => [
                    'level' => self::SETTING_OPTIONAL,
                    'description' => __('Encryption key used to store sensitive data (like authkeys) in database encrypted. If empty, data are stored unencrypted. Requires PHP 7.1 or newer.'),
                    'value' => '',
                    'test' => function ($value) {
                        if (strlen($value) < 32) {
                            return __('Encryption key must be at least 32 chars long.');
                        }
                        return true;
                    },
                    'afterHook' => function ($setting, $new, $old) {
                        /** @var SystemSetting $systemSetting */
                        $systemSetting = ClassRegistry::init('SystemSetting');
                        $systemSetting->reencrypt($old, $new);

                        $this->reencryptAuthKeys($old, $new);

                        /** @var Cerebrate $cerebrate */
                        $cerebrate = ClassRegistry::init('Cerebrate');
                        $cerebrate->reencryptAuthKeys($old, $new);

                        ClassRegistry::init('UserSetting')->reencryptOidcRefreshTokens($old, $new);
                        ClassRegistry::init('UserSetting')->reencryptModuleApiKeys($old, $new);
                        return true;
                    },
                    'type' => 'string',
                    'null' => true,
                    'cli_only' => true,
                    'redacted' => true,
                ],
                'min_tls_version' => [
                    'level' => self::SETTING_OPTIONAL,
                    'description' => __('Minimal required TLS version when connecting to external resources.'),
                    'value' => '',
                    'type' => 'string',
                    'null' => true,
                    'options' => [
                        '' => __('All versions'),
                        'tlsv1_0' => 'TLSv1.0',
                        'tlsv1_1' => 'TLSv1.1',
                        'tlsv1_2' => 'TLSv1.2',
                        'tlsv1_3' => 'TLSv1.3',
                    ],
                ],
                'enable_svg_logos' => [
                    'level' => self::SETTING_OPTIONAL,
                    'description' => __('When enabled, SVG images are accepted as organisation logos and as event report pictures. SVG files are served with a sandboxing Content-Security-Policy so any script they carry cannot run in the browser; they still remain XML documents rather than bitmaps, so leave this disabled unless you need it.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ],
                'disable_instance_file_uploads' => [
                    'level' => self::SETTING_RECOMMENDED,
                    'description' => __('When enabled, the "Manage files" menu is disabled on the server settings. You can still copy files via ssh to the appropriate location and link them using MISP.settings.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true,
                    'cli_only' => true
                ],
                'disclose_user_emails' => array(
                    'level' => 0,
                    'description' => __('Enable this setting to allow for the user e-mail addresses to be shown to non site-admin users. Keep in mind that in broad communities this can be abused.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ),
            ),
            'SecureAuth' => array(
                'branch' => 1,
                'amount' => array(
                    'level' => 0,
                    'description' => __('The number of tries a user can try to login and fail before the bruteforce protection kicks in.'),
                    'value' => '',
                    'test' => 'testForNumeric',
                    'type' => 'numeric',
                ),
                'expire' => array(
                    'level' => 0,
                    'description' => __('The duration (in seconds) of how long the user will be locked out when the allowed number of login attempts are exhausted.'),
                    'value' => '',
                    'test' => 'testForNumeric',
                    'type' => 'numeric',
                ),
            ),
            'Session' => array(
                'branch' => 1,
                'autoRegenerate' => array(
                    'level' => 0,
                    'description' => __('Set to true to automatically regenerate sessions after x number of requests. This might lead to the user getting de-authenticated and is frustrating in general, so only enable it if you really need to regenerate sessions. (Not recommended)'),
                    'value' => false,
                    'test' => 'testBoolFalse',
                    'type' => 'boolean',
                ),
                'checkAgent' => array(
                    'level' => 0,
                    'description' => __('Set to true to check for the user agent string in each request. This can lead to occasional logouts (not recommended).'),
                    'value' => false,
                    'test' => 'testBoolFalse',
                    'type' => 'boolean',
                ),
                'defaults' => array(
                    'level' => 0,
                    'description' => __('The session type used by MISP. The default setting is php, which will use the session settings configured in php.ini for the session data (supported options: php, cake, cache). The recommended option is php and setting your PHP up to use redis sessions via your php.ini. Just add \'session.save_handler = redis\' and "session.save_path = \'tcp://localhost:6379\'" (replace the latter with your redis connection) to '),
                    'value' => '',
                    'test' => 'testForSessionDefaults',
                    'type' => 'string',
                    'optionsSource' => function () {
                        $options = ['php' => 'php', 'cake' => 'cake', 'cache' => 'cache'];
                        // No longer offered, but instances already on it keep it
                        if (Configure::read('Session.defaults') === 'database') {
                            $options['database'] = 'database';
                        }
                        return $options;
                    },
                ),
                'timeout' => array(
                    'level' => 0,
                    'description' => __('The timeout duration of sessions (in MINUTES). 0 does not mean infinite for the PHP session handler, instead sessions will invalidate immediately.'),
                    'value' => '',
                    'test' => 'testForNumeric',
                    'type' => 'numeric'
                ),
                'cookieTimeout' => array(
                    'level' => 0,
                    'description' => __('The expiration of the cookie (in MINUTES). The session timeout gets refreshed frequently, however the cookies do not. Generally it is recommended to have a much higher cookie_timeout than timeout.'),
                    'value' => '',
                    'test' => 'testForCookieTimeout',
                    'type' => 'numeric'
                ),
            ),
            'Plugin' => array(
                'branch' => 1,
                'Geolocation_enabled' => array(
                    'level' => 1,
                    'description' => __('When enabled, geolocation objects will display a map icon that shows the coordinates on an interactive map.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ),
                'Geolocation_url' => array(
                    'level' => 1,
                    'description' => __('The base URL of the tile server used for geolocation maps. Defaults to https://geo.circl.lu if not set.'),
                    'value' => 'https://geo.circl.lu',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'null' => true
                ),
                'RPZ_policy' => array(
                    'level' => 2,
                    'description' => __('The default policy action for the values added to the RPZ.'),
                    'value' => 1,
                    'test' => 'testForRPZBehaviour',
                    'type' => 'numeric',
                    'options' => array(0 => 'DROP', 1 => 'NXDOMAIN', 2 => 'NODATA', 3 => 'Local-Data', 4 => 'PASSTHRU', 5 => 'TCP-only'),
                ),
                'RPZ_walled_garden' => array(
                    'level' => 2,
                    'description' => __('The default walled garden used by the RPZ export if the Local-Data policy setting is picked for the export.'),
                    'value' => '127.0.0.1',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                ),
                'RPZ_serial' => array(
                    'level' => 2,
                    'description' => __('The serial in the SOA portion of the zone file. (numeric, best practice is yyyymmddrr where rr is the two digit sub-revision of the file. $date will automatically get converted to the current yyyymmdd, so $date00 is a valid setting). Setting it to $time will give you an unixtime-based serial (good then you need more than 99 revisions per day).'),
                    'value' => '$date00',
                    'test' => 'testForRPZSerial',
                    'type' => 'string',
                ),
                'RPZ_refresh' => array(
                    'level' => 2,
                    'description' => __('The refresh specified in the SOA portion of the zone file. (in seconds, or shorthand duration such as 15m)'),
                    'value' => '2h',
                    'test' => 'testForRPZDuration',
                    'type' => 'string',
                ),
                'RPZ_retry' => array(
                    'level' => 2,
                    'description' => __('The retry specified in the SOA portion of the zone file. (in seconds, or shorthand duration such as 15m)'),
                    'value' => '30m',
                    'test' => 'testForRPZDuration',
                    'type' => 'string',
                ),
                'RPZ_expiry' => array(
                    'level' => 2,
                    'description' => __('The expiry specified in the SOA portion of the zone file. (in seconds, or shorthand duration such as 15m)'),
                    'value' => '30d',
                    'test' => 'testForRPZDuration',
                    'type' => 'string',
                ),
                'RPZ_minimum_ttl' => array(
                    'level' => 2,
                    'description' => __('The minimum TTL specified in the SOA portion of the zone file. (in seconds, or shorthand duration such as 15m)'),
                    'value' => '1h',
                    'test' => 'testForRPZDuration',
                    'type' => 'string',
                ),
                'RPZ_ttl' => array(
                    'level' => 2,
                    'description' => __('The TTL of the zone file. (in seconds, or shorthand duration such as 15m)'),
                    'value' => '1w',
                    'test' => 'testForRPZDuration',
                    'type' => 'string',
                ),
                'RPZ_ns' => array(
                    'level' => 2,
                    'description' => __('Nameserver'),
                    'value' => 'localhost.',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                ),
                'RPZ_ns_alt' => array(
                    'level' => 2,
                    'description' => __('Alternate nameserver'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                ),
                'RPZ_email' => array(
                    'level' => 2,
                    'description' => __('The e-mail address specified in the SOA portion of the zone file.'),
                    'value' => 'root.localhost',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                ),
                'Kafka_enable' => array(
                    'level' => 2,
                    'description' => __('Enables or disables the Kafka pub feature of MISP. Make sure that you install the requirements for the plugin to work. Refer to the installation instructions for more information.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                ),
                'Kafka_brokers' => array(
                    'level' => 2,
                    'description' => __('A comma separated list of Kafka bootstrap brokers'),
                    'value' => 'kafka:9092',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                ),
                'Kafka_rdkafka_config' => array(
                    'level' => 2,
                    'description' => __('A path to an ini file with configuration options to be passed to rdkafka. Section headers in the ini file will be ignored.'),
                    'value' => '/etc/rdkafka.ini',
                    'test' => 'testForRdKafkaConfig',
                    'type' => 'string',
                    'cli_only' => true,
                    'null' => true
                ),
                'Kafka_include_attachments' => array(
                    'level' => 2,
                    'description' => __('Enable this setting to include the base64 encoded payloads of malware-samples/attachments in the output.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'Kafka_event_notifications_enable' => array(
                    'level' => 2,
                    'description' => __('Enables or disables the publishing of any event creations/edits/deletions.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'Kafka_event_notifications_topic' => array(
                    'level' => 2,
                    'description' => __('Topic for publishing event creations/edits/deletions.'),
                    'value' => 'misp_event',
                    'test' => 'testForEmpty',
                    'type' => 'string'
                ),
                'Kafka_event_publish_notifications_enable' => array(
                    'level' => 2,
                    'description' => __('If enabled it will publish to Kafka the event at the time that the event gets published in MISP. Event actions (creation or edit) will not be published to Kafka.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'Kafka_event_publish_notifications_topic' => array(
                    'level' => 2,
                    'description' => __('Topic for publishing event information on publish.'),
                    'value' => 'misp_event_publish',
                    'test' => 'testForEmpty',
                    'type' => 'string'
                ),
                'Kafka_object_notifications_enable' => array(
                    'level' => 2,
                    'description' => __('Enables or disables the publishing of any object creations/edits/deletions.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'Kafka_object_notifications_topic' => array(
                    'level' => 2,
                    'description' => __('Topic for publishing object creations/edits/deletions.'),
                    'value' => 'misp_object',
                    'test' => 'testForEmpty',
                    'type' => 'string'
                ),
                'Kafka_object_reference_notifications_enable' => array(
                    'level' => 2,
                    'description' => __('Enables or disables the publishing of any object reference creations/deletions.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'Kafka_object_reference_notifications_topic' => array(
                    'level' => 2,
                    'description' => __('Topic for publishing object reference creations/deletions.'),
                    'value' => 'misp_object_reference',
                    'test' => 'testForEmpty',
                    'type' => 'string'
                ),
                'Kafka_attribute_notifications_enable' => array(
                    'level' => 2,
                    'description' => __('Enables or disables the publishing of any attribute creations/edits/soft deletions.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'Kafka_attribute_notifications_topic' => array(
                    'level' => 2,
                    'description' => __('Topic for publishing attribute creations/edits/soft deletions.'),
                    'value' => 'misp_attribute',
                    'test' => 'testForEmpty',
                    'type' => 'string'
                ),
                'Kafka_shadow_attribute_notifications_enable' => array(
                    'level' => 2,
                    'description' => __('Enables or disables the publishing of any proposal creations/edits/deletions.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'Kafka_shadow_attribute_notifications_topic' => array(
                    'level' => 2,
                    'description' => __('Topic for publishing proposal creations/edits/deletions.'),
                    'value' => 'misp_shadow_attribute',
                    'test' => 'testForEmpty',
                    'type' => 'string'
                ),
                'Kafka_tag_notifications_enable' => array(
                    'level' => 2,
                    'description' => __('Enables or disables the publishing of any tag creations/edits/deletions as well as tags being attached to / detached from various MISP elements.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'Kafka_tag_notifications_topic' => array(
                    'level' => 2,
                    'description' => __('Topic for publishing tag creations/edits/deletions as well as tags being attached to / detached from various MISP elements.'),
                    'value' => 'misp_tag',
                    'test' => 'testForEmpty',
                    'type' => 'string'
                ),
                'Kafka_sighting_notifications_enable' => array(
                    'level' => 2,
                    'description' => __('Enables or disables the publishing of new sightings.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'Kafka_sighting_notifications_topic' => array(
                    'level' => 2,
                    'description' => __('Topic for publishing sightings.'),
                    'value' => 'misp_sighting',
                    'test' => 'testForEmpty',
                    'type' => 'string'
                ),
                'Kafka_user_notifications_enable' => array(
                    'level' => 2,
                    'description' => __('Enables or disables the publishing of new/modified users.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'Kafka_user_notifications_topic' => array(
                    'level' => 2,
                    'description' => __('Topic for publishing new/modified users.'),
                    'value' => 'misp_user',
                    'test' => 'testForEmpty',
                    'type' => 'string'
                ),
                'Kafka_organisation_notifications_enable' => array(
                    'level' => 2,
                    'description' => __('Enables or disables the publishing of new/modified organisations.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'Kafka_organisation_notifications_topic' => array(
                    'level' => 2,
                    'description' => __('Topic for publishing new/modified organisations.'),
                    'value' => 'misp_organisation',
                    'test' => 'testForEmpty',
                    'type' => 'string'
                ),
                'Kafka_audit_notifications_enable' => array(
                    'level' => 2,
                    'description' => __('Enables or disables the publishing of log entries. Keep in mind, this can get pretty verbose depending on your logging settings.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'Kafka_audit_notifications_topic' => array(
                    'level' => 2,
                    'description' => __('Topic for publishing log entries.'),
                    'value' => 'misp_audit',
                    'test' => 'testForEmpty',
                    'type' => 'string'
                ),
                'ZeroMQ_enable' => array(
                    'level' => 2,
                    'description' => __('Enables or disables the pub/sub feature of MISP. Make sure that you install the requirements for the plugin to work. Refer to the installation instructions for more information.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'afterHook' => 'zmqAfterHook',
                ),
                'ZeroMQ_supervisor_managed' => array(
                    'level' => 2,
                    'description' => __('Enable this setting if the ZeroMQ server is managed by supervisor.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'afterHook' => 'zmqAfterHook',
                    'cli_only' => true,
                ),
                'ZeroMQ_host' => array(
                    'level' => 2,
                    'description' => __('The host that the pub/sub feature will use.'),
                    'value' => '127.0.0.1',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'afterHook' => 'zmqAfterHook',
                ),
                'ZeroMQ_port' => array(
                    'level' => 2,
                    'description' => __('The port that the pub/sub feature will use.'),
                    'value' => 50000,
                    'test' => 'testForZMQPortNumber',
                    'type' => 'numeric',
                    'afterHook' => 'zmqAfterHook',
                ),
                'ZeroMQ_username' => array(
                    'level' => 2,
                    'description' => __('The username that client need to use to connect to ZeroMQ.'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'afterHook' => 'zmqAfterHook',
                ),
                'ZeroMQ_password' => array(
                    'level' => 2,
                    'description' => __('The password that client need to use to connect to ZeroMQ.'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'afterHook' => 'zmqAfterHook',
                    'redacted' => true
                ),
                'ZeroMQ_redis_host' => array(
                    'level' => 2,
                    'description' => __('Location of the Redis db used by MISP and the Python PUB script to queue data to be published.'),
                    'value' => 'localhost',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'cli_only' => true,
                    'afterHook' => 'zmqAfterHook',
                ),
                'ZeroMQ_redis_port' => array(
                    'level' => 2,
                    'description' => __('The port that Redis is listening on.'),
                    'value' => 6379,
                    'test' => 'testForPortNumber',
                    'type' => 'numeric',
                    'afterHook' => 'zmqAfterHook',
                ),
                'ZeroMQ_redis_password' => array(
                    'level' => 2,
                    'description' => __('The password, if set for Redis.'),
                    'value' => '',
                    'type' => 'string',
                    'afterHook' => 'zmqAfterHook',
                    'redacted' => true
                ),
                'ZeroMQ_redis_database' => array(
                    'level' => 2,
                    'description' => __('The database to be used for queuing messages for the pub/sub functionality.'),
                    'value' => 1,
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'afterHook' => 'zmqAfterHook',
                ),
                'ZeroMQ_redis_namespace' => array(
                    'level' => 2,
                    'description' => __('The namespace to be used for queuing messages for the pub/sub functionality.'),
                    'value' => 'mispq',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'afterHook' => 'zmqAfterHook',
                ),
                'ZeroMQ_include_attachments' => array(
                    'level' => 2,
                    'description' => __('Enable this setting to include the base64 encoded payloads of malware-samples/attachments in the output.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'ZeroMQ_event_notifications_enable' => array(
                    'level' => 2,
                    'description' => __('Enables or disables the publishing of any event creations/edits/deletions.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'ZeroMQ_object_notifications_enable' => array(
                    'level' => 2,
                    'description' => __('Enables or disables the publishing of any object creations/edits/deletions.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'ZeroMQ_object_reference_notifications_enable' => array(
                    'level' => 2,
                    'description' => __('Enables or disables the publishing of any object reference creations/deletions.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'ZeroMQ_attribute_notifications_enable' => array(
                    'level' => 2,
                    'description' => __('Enables or disables the publishing of any attribute creations/edits/soft deletions.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'ZeroMQ_tag_notifications_enable' => array(
                    'level' => 2,
                    'description' => __('Enables or disables the publishing of any tag creations/edits/deletions as well as tags being attached to / detached from various MISP elements.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'ZeroMQ_sighting_notifications_enable' => array(
                    'level' => 2,
                    'description' => __('Enables or disables the publishing of new sightings to the ZMQ pubsub feed.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'ZeroMQ_user_notifications_enable' => array(
                    'level' => 2,
                    'description' => __('Enables or disables the publishing of new/modified users to the ZMQ pubsub feed.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'ZeroMQ_organisation_notifications_enable' => array(
                    'level' => 2,
                    'description' => __('Enables or disables the publishing of new/modified organisations to the ZMQ pubsub feed.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'ZeroMQ_audit_notifications_enable' => array(
                    'level' => 2,
                    'description' => __('Enables or disables the publishing of log entries to the ZMQ pubsub feed. Keep in mind, this can get pretty verbose depending on your logging settings.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'ZeroMQ_warninglist_notifications_enable' => array(
                    'level' => 2,
                    'description' => __('Enables or disables the publishing of new/modified warninglist to the ZMQ pubsub feed.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'ElasticSearch_logging_enable' => array(
                    'level' => 2,
                    'description' => __('Enabled logging to an ElasticSearch instance'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'ElasticSearch_connection_string' => array(
                    'level' => 2,
                    'description' => __('The URL(s) at which to access ElasticSearch - comma separate if you want to have more than one.'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string'
                ),
                'ElasticSearch_log_index' => array(
                    'level' => 2,
                    'description' => __('The index in which to place logs'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string'
                ),
                'S3_enable' => array(
                    'level' => 2,
                    'description' => __('Enables or disables uploading of malware samples to S3 rather than to disk (WARNING: Get permission from amazon first!)'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'S3_aws_compatible' => array(
                    'level' => 2,
                    'description' => __('Use external AWS compatible system such as MinIO'),
                    'value' => false,
                    'errorMessage' => '',
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'S3_aws_ca' => array(
                    'level' => 2,
                    'description' => __('AWS TLS CA, set to empty to use CURL internal trusted certificates or path for custom trusted CA'),
                    'value' => '',
                    'errorMessage' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string'
                ),
                'S3_aws_validate_ca' => array(
                    'level' => 2,
                    'description' => __('Validate CA'),
                    'value' => true,
                    'errorMessage' => '',
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'S3_aws_endpoint' => array(
                    'level' => 2,
                    'description' => __('Uses external AWS compatible endpoint such as MinIO'),
                    'value' => '',
                    'errorMessage' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string'
                ),
                'S3_bucket_name' => array(
                    'level' => 2,
                    'description' => __('Bucket name to upload to, please make sure that the bucket exists. We will not create the bucket for you'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string'
                ),
                'S3_region' => array(
                    'level' => 2,
                    'description' => __('Region in which your S3 bucket resides'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string'
                ),
                'S3_aws_access_key' => array(
                    'level' => 2,
                    'description' => __('AWS key to use when uploading samples (WARNING: It\' highly recommended that you use EC2 IAM roles if at all possible)'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'redacted' => true
                ),
                'S3_aws_secret_key' => array(
                    'level' => 2,
                    'description' => __('AWS secret key to use when uploading samples'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'redacted' => true
                ),
                'Sightings_policy' => array(
                    'level' => 1,
                    'description' => __('This setting defines who will have access to seeing the reported sightings. The default setting is the event owner organisation alone (in addition to everyone seeing their own contribution) with the other options being Sighting reporters (meaning the event owner and any organisation that provided sighting data about the event) and Everyone (meaning anyone that has access to seeing the event / attribute).'),
                    'value' => 2,
                    'type' => 'numeric',
                    'options' => array(
                        0 => __('Event Owner Organisation'),
                        1 => __('Sighting reporters'),
                        2 => __('Everyone'),
                        3 => __('Event Owner + host org sightings'),
                    ),
                ),
                'Sightings_anonymise' => array(
                    'level' => 1,
                    'description' => __('Enabling the anonymisation of sightings will simply aggregate all sightings instead of showing the organisations that have reported a sighting. Users will be able to tell the number of sightings their organisation has submitted and the number of sightings for other organisations'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                ),
                'Sightings_anonymise_as' => array(
                    'level' => 1,
                    'description' => __('When pushing sightings to another server, report all sightings from this instance as this organisation. This effectively hides all sightings from this instance behind a single organisation to the outside world. Sightings pulled from this instance follow the Sightings_policy above.'),
                    'value' => '0',
                    'test' => 'testLocalOrg',
                    'type' => 'numeric',
                    'optionsSource' => function () {
                        return $this->loadLocalOrganisations();
                    },
                ),
                'Sightings_range' => array(
                    'level' => 1,
                    'description' => __('Set the range in which sightings will be taken into account when generating graphs. For example a sighting with a sighted_date of 7 years ago might not be relevant anymore. Setting given in number of days, default is 365 days'),
                    'value' => 365,
                    'test' => 'testForNumeric',
                    'type' => 'numeric'
                ),
                'Sightings_sighting_db_enable' => array(
                    'level' => 1,
                    'description' => __('Enable SightingDB integration.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'Sightings_enable_realtime_publish' => array(
                    'level' => 1,
                    'description' => __('By default, sightings will not be immediately pushed to connected instances, as this can have a heavy impact on the performance of sighting attributes. Enable realtime publishing to trigger the publishing of sightings immediately as they are added.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'CustomAuth_enable' => array(
                    'level' => 2,
                    'description' => __('Enable this functionality if you would like to handle the authentication via an external tool and authenticate with MISP using a custom header.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true,
                    'beforeHook' => 'customAuthBeforeHook'
                ),
                'CustomAuth_header' => array(
                    'level' => 2,
                    'description' => __('Set the header that MISP should look for here. If left empty it will default to the Authorization header.'),
                    'value' => 'AUTHORIZATION',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'null' => true
                ),
                'CustomAuth_use_header_namespace' => array(
                    'level' => 2,
                    'description' => __('Use a header namespace for the auth header - default setting is enabled'),
                    'value' => true,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ),
                'CustomAuth_header_namespace' => array(
                    'level' => 2,
                    'description' => __('The default header namespace for the auth header - default setting is HTTP_'),
                    'value' => 'HTTP_',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'null' => true
                ),
                'CustomAuth_required' => array(
                    'level' => 2,
                    'description' => __('If this setting is enabled then the only way to authenticate will be using the custom header. Alternatively, you can run in mixed mode that will log users in via the header if found, otherwise users will be redirected to the normal login page.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ),
                'CustomAuth_only_allow_source' => array(
                    'level' => 2,
                    'description' => __('If you are using an external tool to authenticate with MISP and would like to only allow the tool\'s url as a valid point of entry then set this field. '),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'null' => true
                ),
                'CustomAuth_name' => array(
                    'level' => 2,
                    'description' => __('The name of the authentication method, this is cosmetic only and will be shown on the user creation page and logs.'),
                    'value' => 'External authentication',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'null' => true
                ),
                'CustomAuth_disable_logout' => array(
                    'level' => 2,
                    'description' => __('Disable the logout button for users authenticate with the external auth mechanism.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'Benchmarking_enable' => [
                    'level' => 2,
                    'description' => __('Enable the benchmarking functionalities to capture information about execution times, SQL query loads and more per user and per endpoint.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ],
                'Benchmarking_log_query_metrics' => [
                    'level' => 2,
                    'description' => __('Enable the logging of SQL query metrics. This setting is required for all slow_log features to work.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ],
                'Benchmarking_slow_log_threshold' => [
                    'level' => 2,
                    'description' => __('The duration of a query to be considered a slow query. Default: 5000 (=5s)'),
                    'value' => 5000,
                    'test' => 'testForEmpty',
                    'type' => 'numeric'
                ],
                'Benchmarking_slow_query_retention' => [
                    'level' => 2,
                    'description' => __('The retention of slow query log entries in seconds. Default: 259200 (=3 days)'),
                    'value' => 259200,
                    'test' => 'testForEmpty',
                    'type' => 'numeric'
                ],
                'Enrichment_services_enable' => array(
                    'level' => 0,
                    'description' => __('Enable/disable the enrichment services'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'Enrichment_timeout' => array(
                    'level' => 1,
                    'description' => __('Set a timeout for the enrichment services'),
                    'value' => 10,
                    'test' => 'testForEmpty',
                    'type' => 'numeric'
                ),
                'Import_services_enable' => array(
                    'level' => 0,
                    'description' => __('Enable/disable the import services'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'Import_timeout' => array(
                    'level' => 1,
                    'description' => __('Set a timeout for the import services'),
                    'value' => 10,
                    'test' => 'testForEmpty',
                    'type' => 'numeric'
                ),
                'Import_services_url' => array(
                    'level' => 1,
                    'description' => __('The url used to access the import services. By default, it is accessible at http://127.0.0.1:6666'),
                    'value' => 'http://127.0.0.1',
                    'test' => 'testForEmpty',
                    'type' => 'string'
                ),
                'Import_services_port' => array(
                    'level' => 1,
                    'description' => __('The port used to access the import services. By default, it is accessible at 127.0.0.1:6666'),
                    'value' => '6666',
                    'test' => 'testForPortNumber',
                    'type' => 'numeric'
                ),
                'Export_services_url' => array(
                    'level' => 1,
                    'description' => __('The url used to access the export services. By default, it is accessible at http://127.0.0.1:6666'),
                    'value' => 'http://127.0.0.1',
                    'test' => 'testForEmpty',
                    'type' => 'string'
                ),
                'Export_services_port' => array(
                    'level' => 1,
                    'description' => __('The port used to access the export services. By default, it is accessible at 127.0.0.1:6666'),
                    'value' => '6666',
                    'test' => 'testForPortNumber',
                    'type' => 'numeric'
                ),
                'Export_services_enable' => array(
                    'level' => 0,
                    'description' => __('Enable/disable the export services'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'Export_timeout' => array(
                    'level' => 1,
                    'description' => __('Set a timeout for the export services'),
                    'value' => 10,
                    'test' => 'testForEmpty',
                    'type' => 'numeric'
                ),
                'Modules_allow_personal_credentials' => array(
                    'level' => 2,
                    'description' => __('Let users set their own credentials (API keys, account names, passwords) for the Enrichment, Import and Export modules they may use, in their module_api_keys user setting. Their module queries then use their own account instead of the instance one. When disabled, saved personal credentials are ignored.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'Gathering_services_url' => array(
                    'level' => 1,
                    'description' => __('URL of the misp-modules gathering service.'),
                    'value' => 'http://127.0.0.1',
                    'test' => 'testForEmpty',
                    'type' => 'string'
                ),
                'Gathering_services_port' => array(
                    'level' => 1,
                    'description' => __('Port of the misp-modules gathering service.'),
                    'value' => '6666',
                    'test' => 'testForPortNumber',
                    'type' => 'numeric'
                ),
                'Gathering_services_enable' => array(
                    'level' => 0,
                    'description' => __('Enable gathering modules as MISP feed sources.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'Gathering_max_archive_bytes' => array(
                    'level' => 1,
                    'description' => __('Maximum compressed gathering archive size in bytes.'),
                    'value' => 10737418240,
                    'test' => 'testForEmpty',
                    'type' => 'numeric'
                ),
                'Gathering_max_expanded_bytes' => array(
                    'level' => 1,
                    'description' => __('Maximum expanded gathering feed size in bytes.'),
                    'value' => 10737418240,
                    'test' => 'testForEmpty',
                    'type' => 'numeric'
                ),
                'Gathering_max_event_bytes' => array(
                    'level' => 1,
                    'description' => __('Maximum size of one file in a gathering archive in bytes.'),
                    'value' => 268435456,
                    'test' => 'testForEmpty',
                    'type' => 'numeric'
                ),
                'Gathering_generation_timeout' => array(
                    'level' => 1,
                    'description' => __('Maximum background gathering generation wait in seconds. Long collections should use feed background jobs.'),
                    'value' => 86400,
                    'test' => 'testForEmpty',
                    'type' => 'numeric'
                ),
                'Gathering_timeout' => array(
                    'level' => 1,
                    'description' => __('Execution timeout in seconds for gathering modules.'),
                    'value' => 150,
                    'test' => 'testForEmpty',
                    'type' => 'numeric'
                ),
                'Action_services_url' => array(
                    'level' => 1,
                    'description' => __('The url used to access the action services. By default, it is accessible at http://127.0.0.1:6666'),
                    'value' => 'http://127.0.0.1',
                    'test' => 'testForEmpty',
                    'type' => 'string'
                ),
                'Action_services_port' => array(
                    'level' => 1,
                    'description' => __('The port used to access the action services. By default, it is accessible at 127.0.0.1:6666'),
                    'value' => '6666',
                    'test' => 'testForPortNumber',
                    'type' => 'numeric'
                ),
                'Action_services_enable' => array(
                    'level' => 0,
                    'description' => __('Enable/disable the action services'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'Action_timeout' => array(
                    'level' => 1,
                    'description' => __('Set a timeout for the action services'),
                    'value' => 10,
                    'test' => 'testForEmpty',
                    'type' => 'numeric'
                ),
                'Enrichment_hover_enable' => array(
                    'level' => 0,
                    'description' => __('Enable/disable the hover over information retrieved from the enrichment modules'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'Enrichment_hover_popover_only' => array(
                    'level' => 0,
                    'description' => __('When enabled, users have to click on the magnifier icon to show the enrichment'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'Enrichment_hover_timeout' => array(
                    'level' => 1,
                    'description' => __('Set a timeout for the hover services'),
                    'value' => 5,
                    'test' => 'testForEmpty',
                    'type' => 'numeric'
                ),
                'Enrichment_services_url' => array(
                    'level' => 1,
                    'description' => __('The url used to access the enrichment services. By default, it is accessible at http://127.0.0.1:6666'),
                    'value' => 'http://127.0.0.1',
                    'test' => 'testForEmpty',
                    'type' => 'string'
                ),
                'Enrichment_services_port' => array(
                    'level' => 1,
                    'description' => __('The port used to access the enrichment services. By default, it is accessible at 127.0.0.1:6666'),
                    'value' => 6666,
                    'test' => 'testForPortNumber',
                    'type' => 'numeric'
                ),
                'Workflow_enable' => array(
                    'level' => 1,
                    'description' => __('Enable/disable workflow feature. [experimental]'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'Workflow_debug_url' => array(
                    'level' => 1,
                    'description' => __('Set the debug URL where info about workflow execution will be POSTed'),
                    'value' => 'http://127.0.0.1:27051',
                    'test' => 'testForEmpty',
                    'type' => 'string'
                ),
                'Cortex_services_url' => array(
                    'level' => 1,
                    'description' => __('The url used to access Cortex. By default, it is accessible at http://cortex-url'),
                    'value' => 'http://127.0.0.1',
                    'test' => 'testForEmpty',
                    'type' => 'string'
                ),
                'Cortex_services_port' => array(
                    'level' => 1,
                    'description' => __('The port used to access Cortex. By default, this is port 9000'),
                    'value' => 9000,
                    'test' => 'testForPortNumber',
                    'type' => 'numeric'
                ),
                'Cortex_services_enable' => array(
                    'level' => 0,
                    'description' => __('Enable/disable the Cortex services'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'Cortex_authkey' => array(
                    'level' => 1,
                    'description' => __('Set an authentication key to be passed to Cortex'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'null' => true
                ),
                'Cortex_timeout' => array(
                    'level' => 1,
                    'description' => __('Set a timeout for the Cortex services'),
                    'value' => 120,
                    'test' => 'testForEmpty',
                    'type' => 'numeric'
                ),
                'Cortex_ssl_verify_peer' => array(
                    'level' => 1,
                    'description' => __('Set to false to disable SSL verification. This is not recommended.'),
                    'value' => true,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ),
                'Cortex_ssl_verify_host' => array(
                    'level' => 1,
                    'description' => __('Set to false if you wish to ignore hostname match errors when validating certificates.'),
                    'value' => true,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ),
                'Cortex_ssl_allow_self_signed' => array(
                    'level' => 1,
                    'description' => __('Set to true to enable self-signed certificates to be accepted. This requires Cortex_ssl_verify_peer to be enabled.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ),
                'Cortex_ssl_cafile' => array(
                    'level' => 1,
                    'description' => __('Set to the absolute path of the Certificate Authority file that you wish to use for verifying SSL certificates.'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'null' => true
                ),
                'AI_services_enable' => array(
                    'level' => 0,
                    'description' => __('Enable/disable the AI services (the ai_connector misp-module). While disabled, no AI action is offered anywhere in the UI.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ),
                'AI_services_url' => array(
                    'level' => 1,
                    'description' => __('The url used to access the AI services. By default, it is accessible at http://127.0.0.1:6666'),
                    'value' => 'http://127.0.0.1',
                    'test' => 'testForEmpty',
                    'type' => 'string'
                ),
                'AI_services_port' => array(
                    'level' => 1,
                    'description' => __('The port used to access the AI services. By default, it is accessible at 127.0.0.1:6666'),
                    'value' => '6666',
                    'test' => 'testForPortNumber',
                    'type' => 'numeric'
                ),
                'AI_timeout' => array(
                    'level' => 1,
                    'description' => __('Timeout in seconds for a request from MISP to the AI services. It is also passed to the module as its overall time budget for the request.'),
                    'value' => 300,
                    'test' => 'testForNumeric',
                    'type' => 'numeric'
                ),
                'AI_ssl_verify_peer' => array(
                    'level' => 1,
                    'description' => __('Set to false to disable SSL verification when reaching the AI services. This is not recommended.'),
                    'value' => true,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ),
                'AI_ssl_verify_host' => array(
                    'level' => 1,
                    'description' => __('Set to false if you wish to ignore hostname match errors when validating the certificate of the AI services.'),
                    'value' => true,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ),
                'AI_ssl_allow_self_signed' => array(
                    'level' => 1,
                    'description' => __('Set to true to accept a self-signed certificate from the AI services. This requires AI_ssl_verify_peer to be enabled.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ),
                'AI_ssl_cafile' => array(
                    'level' => 1,
                    'description' => __('Set to the absolute path of the Certificate Authority file that you wish to use for verifying the SSL certificate of the AI services.'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'null' => true
                ),
                'AI_openai_api_base' => array(
                    'level' => 1,
                    'description' => __('Base URL of the OpenAI-compatible LLM endpoint the AI module talks to (Ollama, vLLM, OpenAI, ...). Passed to the module with every request.'),
                    'value' => 'http://127.0.0.1:11434/v1',
                    'test' => 'testForEmpty',
                    'type' => 'string'
                ),
                'AI_api_key' => array(
                    'level' => 2,
                    'description' => __('API key for the LLM endpoint, if it requires one. Passed to the module with every request and never shown once set.'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'null' => true,
                    'redacted' => true
                ),
                'AI_model_id' => array(
                    'level' => 1,
                    'description' => __('Identifier of the model to use at the LLM endpoint, for example gemma4:12b.'),
                    'value' => 'gemma4:12b',
                    'test' => 'testForEmpty',
                    'type' => 'string'
                ),
                'AI_temperature' => array(
                    'level' => 2,
                    'description' => __('Sampling temperature for the model. 0 gives the most deterministic output.'),
                    'value' => 0,
                    'test' => 'testForNumeric',
                    'type' => 'float',
                    'null' => true
                ),
                'AI_request_timeout' => array(
                    'level' => 2,
                    'description' => __('Timeout in seconds the AI module applies to each call it makes to the LLM endpoint.'),
                    'value' => 120,
                    'test' => 'testForNumeric',
                    'type' => 'numeric',
                    'null' => true
                ),
                'AI_suggest_limit' => array(
                    'level' => 2,
                    'description' => __('Maximum number of tags the AI module may recommend for an event, between 1 and 10.'),
                    'value' => 5,
                    'test' => $this->integerInRange(1, 10),
                    'type' => 'numeric',
                    'null' => true
                ),
                'AI_suggest_min_score' => array(
                    'level' => 2,
                    'description' => __('Recommended tags whose confidence score is below this value (0 to 1) are dropped.'),
                    'value' => 0,
                    'test' => $this->floatInRange(0, 1),
                    'type' => 'float',
                    'null' => true
                ),
                'AI_min_confidence' => array(
                    'level' => 2,
                    'description' => __('Indicators the AI module extracts from event reports with a confidence below this value (0 to 1) are dropped. Fewer, certain indicators beat many doubtful ones.'),
                    'value' => 0.9,
                    'test' => $this->floatInRange(0, 1),
                    'type' => 'float',
                    'null' => true
                ),
                'CustomAuth_custom_password_reset' => array(
                    'level' => 2,
                    'description' => __('Provide your custom authentication users with an external URL to the authentication system to reset their passwords.'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'null' => true
                ),
                'CustomAuth_custom_logout' => array(
                    'level' => 2,
                    'description' => __('Provide a custom logout URL for your users that will log them out using the authentication system you use.'),
                    'value' => '',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'null' => true
                ),
                'CyCat_enable' => [
                    'level' => 1,
                    'description' => __('Enable lookups for additional relations via CyCat.'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean',
                    'null' => true
                ],
                'CyCat_url' => [
                    'level' => 2,
                    'description' => __('URL to use for CyCat lookups, if enabled.'),
                    'value' => 'https://api.cycat.org',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'null' => true
                ],
            ),
            'SimpleBackgroundJobs' => [
                'branch' => 1,
                'enabled' => [
                    'level' => self::SETTING_CRITICAL,
                    'description' => __('Enables or disables background jobs with Supervisor backend. <span class="red bold">Please read %s before setting this to `true`.</span>', '<a href="https://github.com/MISP/MISP/blob/2.4/docs/background-jobs-migration-guide.md" target="_blank">' . __('this guide') . '</a>'),
                    'value' => false,
                    'test' => 'testBool',
                    'type' => 'boolean'
                ],
                'redis_host' => [
                    'level' => self::SETTING_CRITICAL,
                    'description' => __('The host running the redis server to be used for background jobs.'),
                    'value' => '127.0.0.1',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                    'cli_only' => true,
                ],
                'redis_port' => [
                    'level' => self::SETTING_CRITICAL,
                    'description' => __('The port used by the redis server to be used for background jobs.'),
                    'value' => 6379,
                    'test' => 'testForNumeric',
                    'type' => 'numeric'
                ],
                'redis_database' => [
                    'level' => self::SETTING_CRITICAL,
                    'description' => __('The database on the redis server to be used for background jobs. If you run more than one MISP instance, please make sure to use a different database or redis_namespace on each instance.'),
                    'value' => 1,
                    'test' => 'testForNumeric',
                    'type' => 'numeric'
                ],
                'redis_password' => [
                    'level' => self::SETTING_CRITICAL,
                    'description' => __('The password on the redis server (if any) to be used for background jobs.'),
                    'value' => '',
                    'test' => null,
                    'type' => 'string',
                    'redacted' => true
                ],
                'redis_namespace' => [
                    'level' => self::SETTING_CRITICAL,
                    'description' => __('The namespace to be used for the background jobs related keys.'),
                    'value' => 'background_jobs',
                    'test' => null,
                    'type' => 'string'
                ],
                'redis_serializer' => [
                    'level' => self::SETTING_OPTIONAL,
                    'description' => __('Redis serializer method. WARNING: Changing this setting in production will break your jobs.'),
                    'value' => 'JSON',
                    'test' => null,
                    'type' => 'string',
                    'null' => true,
                    'options' => [
                        'JSON' => 'JSON',
                        'igbinary' => 'igbinary',
                    ],
                    'afterHook' => function () {
                        $this->getBackgroundJobsTool()->restartWorkers();
                        return true;
                    },
                ],
                'max_job_history_ttl' => [
                    'level' => self::SETTING_CRITICAL,
                    'description' => __('The time in seconds the job statuses history will be kept.'),
                    'value' => 86400,
                    'test' => 'testForNumeric',
                    'type' => 'numeric'
                ],
                'supervisor_host' => [
                    'level' => self::SETTING_CRITICAL,
                    'description' => __('The host where the Supervisor XML-RPC API is running.'),
                    'value' => 'localhost',
                    'test' => 'testForEmpty',
                    'type' => 'string'
                ],
                'supervisor_port' => [
                    'level' => self::SETTING_CRITICAL,
                    'description' => __('The port where the Supervisor XML-RPC API is running.'),
                    'value' => 9001,
                    'test' => 'testForNumeric',
                    'type' => 'numeric'
                ],
                'supervisor_user' => [
                    'level' => self::SETTING_CRITICAL,
                    'description' => __('The user of the Supervisor XML-RPC API.'),
                    'value' => 'supervisor',
                    'test' => null,
                    'type' => 'string'
                ],
                'supervisor_password' => [
                    'level' => self::SETTING_CRITICAL,
                    'description' => __('The password of the Supervisor XML-RPC API.'),
                    'value' => '',
                    'test' => null,
                    'type' => 'string',
                    'redacted' => true
                ],
            ],
            'debug' => array(
                'level' => 0,
                'description' => __('The debug level of the instance, always use 0 for production instances.'),
                'value' => '',
                'test' => 'testDebug',
                'type' => 'numeric',
                'options' => array(0 => 'Debug off', 1 => 'Debug on', 2 => 'Debug + SQL dump'),
            ),
            'site_admin_debug' => array(
                'level' => 0,
                'description' => __('The debug level of the instance for site admins. This feature allows site admins to run debug mode on a live instance without exposing it to other users. The most verbose option of debug and site_admin_debug is used for site admins.'),
                'value' => '',
                'test' => 'testDebugAdmin',
                'type' => 'boolean',
                'null' => true
            ),
            'LinOTPAuth' => array(
                'branch' => 1,
                'enabled' => array(
                    'level' => 2,
                    'description' => __('Enable / Disable LinOTP'),
                    'value' => true,
                    'type' => 'boolean',
                ),
                'baseUrl' => array(
                    'level' => 2,
                    'description' => __('The default LinOTP URL.'),
                    'value' => 'https://<your-linotp-baseUrl>',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                ),
                'realm' => array(
                    'level' => 2,
                    'description' => __('The LinOTP realm to authenticate against.'),
                    'value' => 'lino',
                    'test' => 'testForEmpty',
                    'type' => 'string',
                ),
                'verifyssl' => array(
                    'level' => 2,
                    'description' => __('Set to false to skip SSL/TLS verify'),
                    'value' => true,
                    'test' => 'testBoolTrue',
                    'type' => 'boolean',
                ),
                'mixedauth' => array(
                    'level' => 2,
                    'description' => __('Set to true to enforce OTP usage'),
                    'value' => false,
                    'test' => 'testBoolFalse',
                    'type' => 'boolean',
                ),
            ),
        );
    }

    private function generateCommandLineFunctions()
    {
        return array(
            'console_admin_tasks' => array(
                'data' => array(
                    'Get setting' => 'MISP/app/Console/cake Admin getSetting [setting|all]',
                    'Set setting' => 'MISP/app/Console/cake Admin setSetting [setting] [value]',
                    'Get authkey' => 'MISP/app/Console/cake Admin getAuthkey [user_email]',
                    'Change authkey' => 'MISP/app/Console/cake User change_authkey [user_id|email] [authkey]',
                    'Set baseurl' => 'MISP/app/Console/cake Admin setSetting MISP.baseurl [baseurl]',
                    'Change password' => 'MISP/app/Console/cake User change_pw [email] [new_password] [--no_password_change]',
                    'Clear Bruteforce entries' => 'MISP/app/Console/cake Admin clearBruteforce [user_email]',
                    'Clean caches' => 'MISP/app/Console/cake Admin cleanCaches',
                    'Set database version' => 'MISP/app/Console/cake Admin setDatabaseVersion [version]',
                    'Run updates' => 'MISP/app/Console/cake Admin runUpdates',
                    'Update all JSON structures' => 'MISP/app/Console/cake Admin updateJSON',
                    'Update Galaxy definitions' => 'MISP/app/Console/cake Admin updateGalaxies',
                    'Update taxonomy definitions' => 'MISP/app/Console/cake Admin updateTaxonomies',
                    'Update object templates' => 'MISP/app/Console/cake Admin updateObjectTemplates [user_id]',
                    'Update Warninglists' => 'MISP/app/Console/cake Admin updateWarningLists',
                    'Update Noticelists' => 'MISP/app/Console/cake Admin updateNoticeLists',
                    'Set default role' => 'MISP/app/Console/cake Admin setDefaultRole [role_id]',
                    'Get IPs for user ID' => 'MISP/app/Console/cake User user_ips [user_id|email]',
                    'Get user ID for user IP' => 'MISP/app/Console/cake User ip_user [ip]',
                    'Generate correlation' => 'MISP/app/Console/cake Admin jobGenerateCorrelation [job_id]',
                    'Truncate correlation table' => 'MISP/app/Console/cake Admin truncateTable [user_id] [correlation_engine_name] [job_id]',
                    'Generate over-correlation occurrences' => 'MISP/app/Console/cake Admin jobGenerateOccurrences [job_id]',
                    'Purge correlation' => 'MISP/app/Console/cake Admin jobPurgeCorrelation [job_id]',
                    'Generate shadow attribute correlation' => 'MISP/app/Console/cake Admin jobGenerateShadowAttributeCorrelation [job_id]',
                    'Update MISP' => 'MISP/app/Console/cake Admin updateMISP',
                    'Update after pull' => 'MISP/app/Console/cake Admin updateAfterPull [submodule_name] [job_id] [user_id]',
                    'Job upgrade' => 'MISP/app/Console/cake Admin jobUpgrade24 [job_id] [user_id]',
                    'Prune update logs' => 'MISP/app/Console/cake Admin prune_update_logs [job_id] [user_id]',
                    'Recover since last successful update' => 'MISP/app/Console/cake Admin recoverSinceLastSuccessfulUpdate',
                    'Reset sync authkeys' => 'MISP/app/Console/cake Admin resetSyncAuthkeys [user_id]',
                    'Purge feed events' => 'MISP/app/Console/cake Admin purgeFeedEvents [user_id] [feed_id]',
                    'Dump current database schema' => 'MISP/app/Console/cake Admin dumpCurrentDatabaseSchema',
                    'Scan attachment' => 'MISP/app/Console/cake Admin scanAttachment [input] [attribute_id] [job_id]',
                    'Clean excluded correlations' => 'MISP/app/Console/cake Admin cleanExcludedCorrelations [job_id]',
                    'Run DB Script' => 'MISP/app/Console/cake Admin runDBScript [script_name]',
                ),
                'description' => __('Certain administrative tasks are exposed to the API, these help with maintaining and configuring MISP in an automated way / via external tools.'),
                'header' => __('Administering MISP via the CLI')
            ),
            'console_automation_tasks' => array(
                'data' => array(
                    'PullAll' => 'MISP/app/Console/cake Server pullAll [user_id] [full|update]',
                    'Pull' => 'MISP/app/Console/cake Server pull [user_id] [server_id] [full|update]',
                    'PushAll' => 'MISP/app/Console/cake Server pushAll [user_id]',
                    'Push' => 'MISP/app/Console/cake Server push [user_id] [server_id]',
                    'Push Taxii' => 'MISP/app/Console/cake Server push_taxii [user_id] [taxii_server_id|all] [job_id]',
                    'Cache server' => 'MISP/app/Console/cake server cacheServer [user_id] [server_id]',
                    'Cache all servers' => 'MISP/app/Console/cake server cacheServerAll [user_id]',
                    'List all feeds' => 'MISP/app/Console/cake Server listFeeds [json|table]',
                    'View feed' => 'MISP/app/Console/cake Server viewFeed [feed_id] [json|table]',
                    'Toggle feed fetching' => 'MISP/app/Console/cake Server toggleFeed [feed_id]',
                    'Toggle feed caching' => 'MISP/app/Console/cake Server toggleFeedCaching [feed_id]',
                    'Load default feed configurations' => 'MISP/app/Console/cake Server loadDefaultFeeds',
                    'Cache feeds for quick lookups' => 'MISP/app/Console/cake Server cacheFeed [user_id] [feed_id|all|csv|text|misp]',
                    'Fetch feeds as local data' => 'MISP/app/Console/cake Server fetchFeed [user_id] [feed_id|all|csv|text|misp]',
                    'Run enrichment' => 'MISP/app/Console/cake Event enrichment [user_id] [event_id] [json_encoded_module_list]',
                    'Test' => 'MISP/app/Console/cake Server test [server_id]',
                    'List' => 'MISP/app/Console/cake Server list',
                    'Enqueue pull' => 'MISP/app/Console/cake Server enqueuePull [timestamp] [user_id] [task_id]',
                    'Enqueue push' => 'MISP/app/Console/cake Server enqueuePush [timestamp] [task_id] [user_id]',
                    'Enqueue feed fetch' => 'MISP/app/Console/cake Server enqueueFeedFetch [timestamp] [user_id] [task_id]',
                    'Enqueue feed cache' => 'MISP/app/Console/cake Server enqueueFeedCache [timestamp] [user_id] [task_id]',
                    'Update sharing groups based on blueprints' => 'MISP/app/Console/cake Admin executeSGBlueprint [blueprint_id|all|attached|detached]'
                ),
                'description' => __('If you would like to automate tasks such as caching feeds or pulling from server instances, you can do it using the following command line tools. Simply execute the given commands via the command line / create cron jobs easily out of them.'),
                'header' => __('Automating certain console tasks')
            ),
            'event_management_tasks' => array(
                'data' => array(
                    'Publish event' => 'MISP/app/Console/cake Event publish [event_id] [pass_along] [job_id] [user_id]',
                    'Publish sightings' => 'MISP/app/Console/cake Event publish_sightings [event_id] [pass_along] [job_id] [user_id]',
                    'Publish Galaxy clusters' => 'MISP/app/Console/cake Event publish_galaxy_clusters [cluster_id] [job_id] [user_id] [pass_along]',
                    'Cache event' => 'MISP/app/Console/cake Event cache [user_id] [event_id] [export_type]',
                    'Cache bro' => 'MISP/app/Console/cake Event cachebro [user_id] [event_id]',
                    'Alert email' => 'MISP/app/Console/cake Event alertemail [user_id] [job_id] [event_id] [old_publish]',
                    'Contact email' => 'MISP/app/Console/cake Event contactemail [event_id] [message] [all] [user_id] [process_id]',
                    'Enqueue caching' => 'MISP/app/Console/cake Event enqueueCaching [timestamp]',
                    'Do publish' => 'MISP/app/Console/cake Event doPublish [event_id]',
                    'Run enrichment' => 'MISP/app/Console/cake Event enrichment [user_id] [event_id] [json_encoded_module_list]',
                    'Run attribute enrichment' => 'MISP/app/Console/cake Event attribute_enrichment [user_id] [attribute_id] [json_encoded_module_list] [job_id]',
                    'Process free text' => 'MISP/app/Console/cake Event processfreetext [input]',
                    'Process module result' => 'MISP/app/Console/cake Event processmoduleresult [input]',
                ),
                'description' => __('The events can be managed via the CLI in addition to the UI / API management tools'),
                'header' => __('Managing the events')
            ),
            'worker_management_tasks' => array(
                'data' => array(
                    'Get list of workers' => 'MISP/app/Console/cake Admin getWorkers [all|dead]',
                    'Show worker status' => 'MISP/app/Console/cake Worker status',
                    'Start a worker' => 'MISP/app/Console/cake Admin startWorker [queue_name]',
                    'Restart a worker' => 'MISP/app/Console/cake Admin restartWorker [worker_pid|worker_name]',
                    'Restart all workers' => 'MISP/app/Console/cake Admin restartWorkers',
                    'Restart dead workers' => 'MISP/app/Console/cake Worker restartDead',
                    'Kill a worker' => 'MISP/app/Console/cake Admin killWorker [worker_pid|worker_name]',
                ),
                'description' => __('The background workers can be managed via the CLI in addition to the UI / API management tools'),
                'header' => __('Managing the background workers')
            )
        );
    }

    /**
     * Get workers
     *
     * @return array
     */
    private function getWorkers(): array
    {
        if (!Configure::read('SimpleBackgroundJobs.enabled')) {
            try {
                $this->ResqueStatus = new ResqueStatus\ResqueStatus(Resque::redis());
            } catch (Exception $e) {
                // redis connection failed
                $this->logException("Failed to get Resque workers status.", $e);
                return [];
            }
            return $this->ResqueStatus->getWorkers();
        }

        $worker_array = [];
        $workers = $this->getBackgroundJobsTool()->getWorkers();

        foreach ($workers as $worker) {
            $worker_array[$worker->pid()] = [
                'queue' => $worker->queue(),
                'type' => 'regular', // for compatibility with Resque response
                'user' => $worker->user()
            ];
        }

        return $worker_array;
    }
}
