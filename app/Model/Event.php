<?php
App::uses('AppModel', 'Model');
App::uses('CakeEmail', 'Network/Email');
App::uses('AttachmentTool', 'Tools');
App::uses('ComplexTypeTool', 'Tools');
App::uses('DistributionLevel', 'Tools');
App::uses('TmpFileTool', 'Tools');
App::uses('LegacyStixIngest', 'Tools');
App::uses('SendEmailTemplate', 'Tools');
App::uses('ProcessTool', 'Tools');
App::uses('ValueConditionRewriter', 'Tools');
App::uses('ValueFacetTool', 'Tools');

/**
 * @property User $User
 * @property MispAttribute $Attribute
 * @property MispObject $Object
 * @property EventReport $EventReport
 * @property ShadowAttribute $ShadowAttribute
 * @property EventTag $EventTag
 * @property SharingGroup $SharingGroup
 * @property ThreatLevel $ThreatLevel
 * @property Sighting $Sighting
 * @property Organisation $Org
 * @property Organisation $Orgc
 * @property CryptographicKey $CryptographicKey
 * @property Note $Note
 * @property Opinion $Opinion
 * @property Relationship $Relationship
 */
class Event extends AppModel
{
    // Event distribution constants
    const DISTRIBUTION_ORGANISATION = 0,
        DISTRIBUTION_COMMUNITY = 1,
        DISTRIBUTION_CONNECTED = 2,
        DISTRIBUTION_ALL = 3,
        DISTRIBUTION_SHARING_GROUP = 4;

    const NO_PUSH_DISTRIBUTION = 'distribution',
        NO_PUSH_SERVER_RULES = 'push_rules';

    // Correlations read each way per event for the index's correlation count
    const INDEX_CORRELATION_LIMIT = 1000;

    // Objects read per event for the index's object count
    const INDEX_OBJECT_LIMIT = 1000;

    const EXTENDED_EVENT_TAXONOMY = 'extended-event',
        EXTENDED_EVENT_DEFAULT_TAG = 'extended-event:extended-analysis="automatic-expansion"';

    // Extensions offered as the target of an enrichment import
    const EXTENSION_CANDIDATES_LISTED = 10;

    const REST_SEARCH_ORDER_FIELDS = [
        'Event' => ['id', 'info', 'analysis', 'threat_level_id', 'distribution', 'timestamp', 'publish_timestamp'],
    ];

    public $actsAs = array(
        'AuditLog',
        'SysLogLogable.SysLogLogable' => array(
            'userModel' => 'User',
            'userKey' => 'user_id',
            'change' => 'full'),
        'Trim',
        'Containable',
        'EventWarning',
        'AnalystDataParent'
    );

    public $displayField = 'id';

    public $mispVersion = '2.4.0';

    private $__beforeSaveData = null;

    public $fieldDescriptions = array(
        'threat_level_id' => array('desc' => 'Risk levels: *low* means mass-malware, *medium* means APT malware, *high* means sophisticated APT malware or 0-day attack', 'formdesc' => 'Risk levels: low: mass-malware medium: APT malware high: sophisticated APT malware or 0-day attack'),
        'classification' => array('desc' => 'Set the Traffic Light Protocol classification. <ol><li><em>TLP:AMBER</em>- Share only within the organization on a need-to-know basis</li><li><em>TLP:GREEN:NeedToKnow</em>- Share within your constituency on the need-to-know basis.</li><li><em>TLP:GREEN</em>- Share within your constituency.</li></ol>'),
        'analysis' => array('desc' => 'Analysis Levels: *Initial* means the event has just been created, *Ongoing* means that the event is being populated, *Complete* means that the event\'s creation is complete', 'formdesc' => 'Analysis levels: Initial: event has been started Ongoing: event population is in progress Complete: event creation has finished'),
        'distribution' => array('desc' => 'Describes who will have access to the event.')
    );

    public $analysisDescriptions = array(
        0 => array('desc' => '*Initial* means the event has just been created', 'formdesc' => 'Event has just been created and is in an initial state'),
        1 => array('desc' => '*Ongoing* means that the event is being populated', 'formdesc' => 'The analysis is still ongoing'),
        2 => array('desc' => '*Complete* means that the event\'s creation is complete', 'formdesc' => 'The event creator considers the analysis complete')
    );

    public $distributionDescriptions = [
        self::DISTRIBUTION_ORGANISATION => [
            'desc' => 'This field determines the current distribution of the event',
            'formdesc' => "This setting will only allow members of your organisation on this server to see it.",
        ],
        self::DISTRIBUTION_COMMUNITY => [
            'desc' => 'This field determines the current distribution of the event',
            'formdesc' => "Organisations that are part of this MISP community will be able to see the event.",
        ],
        self::DISTRIBUTION_CONNECTED => [
            'desc' => 'This field determines the current distribution of the event',
            'formdesc' => "Organisations that are either part of this MISP community or part of a directly connected MISP community will be able to see the event.",
        ],
        self::DISTRIBUTION_ALL => [
            'desc' => 'This field determines the current distribution of the event',
            'formdesc' => "This will share the event with all MISP communities, allowing the event to be freely propagated from one server to the next.",
        ],
        self::DISTRIBUTION_SHARING_GROUP => [
            'desc' => 'This field determines the current distribution of the event',
            'formdesc' => "This distribution of this event will be handled by the selected sharing group.",
        ],
    ];

    public $distributionLevels = [
        self::DISTRIBUTION_ORGANISATION => 'Your organisation only',
        self::DISTRIBUTION_COMMUNITY => 'This community only',
        self::DISTRIBUTION_CONNECTED => 'Connected communities',
        self::DISTRIBUTION_ALL => 'All communities',
        self::DISTRIBUTION_SHARING_GROUP => 'Sharing group',
    ];

    public $analysisLevels = array(
        0 => 'Initial', 1 => 'Ongoing', 2 => 'Completed'
    );

    public $shortDist = array(0 => 'Organisation', 1 => 'Community', 2 => 'Connected', 3 => 'All', 4 => ' sharing Group');

    public $validFormats = array(
        'attack' => array('html', 'AttackExport', 'html'),
        'attack-sightings' => array('json', 'AttackSightingsExport', 'json'),
        'cache' => array('txt', 'CacheExport', 'cache'),
        'context' => array('html', 'ContextExport', 'html'),
        'context-markdown' => array('txt', 'ContextMarkdownExport', 'md'),
        'count' => array('txt', 'CountExport', 'txt'),
        'csv' => array('csv', 'CsvExport', 'csv'),
        'hashes' => array('txt', 'HashesExport', 'txt'),
        'hosts' => array('txt', 'HostsExport', 'txt'),
        'json' => array('json', 'JsonExport', 'json'),
        'kunai' => ['json', 'KunaiExport', 'json'],
        'netfilter' => array('txt', 'NetfilterExport', 'sh'),
        'opendata' => array('txt', 'OpendataExport', 'txt'),
        'rpz' => array('txt', 'RPZExport', 'rpz'),
        'snort' => array('txt', 'NidsSnortExport', 'rules'),
        'stix' => array('xml', 'Stix1Export', 'xml'),
        'stix2' => array('json', 'Stix2Export', 'json'),
        'suricata' => array('txt', 'NidsSuricataExport', 'rules'),
        'text' => array('text', 'TextExport', 'txt'),
        'xlsx' => array('xlsx', 'XlsxExport', 'xlsx'),
        'xml' => array('xml', 'XmlExport', 'xml'),
        'yara' => array('txt', 'YaraExport', 'yara'),
        'yara-json' => array('json', 'YaraExport', 'json')
    );

    public $possibleOptions = array(
        'eventid',
        'idList',
        'tags',
        'from',
        'to',
        'last',
        'to_ids',
        'includeAllTags', // include also non exportable tags, default `false`
        'includeAttachments',
        'event_uuid',
        'distribution',
        'sharing_group_id',
        'disableSiteAdmin',
        'metadata',
        'enforceWarninglist', // return just attributes that contains no warnings
        'sgReferenceOnly', // do not fetch additional information about sharing groups
        'flatten',
        'blockedAttributeTags',
        'blockedEventReportTags',
        'eventsExtendingUuid',
        'is_extended',
        'is_extension',
        'extended',
        'extending',
        'extensionList',
        'excludeGalaxy',
        // 'includeCustomGalaxyCluster', // not used
        'includeRelatedTags',
        'excludeLocalTags',
        'includeDecayScore',
        'includeScoresOnEvent',
        'includeSightingdb',
        'includeFeedCorrelations',
        'includeServerCorrelations',
        'includeWarninglistHits',
        'includeGranularCorrelations',
        'noEventReports', // do not include event report in event data
        'noShadowAttributes', // do not fetch proposals,
        'limit',
        'page',
        'order',
        'protected',
        'published',
        'orgc_id',
    );

    public $validate = array(
        'org_id' => array(
            'rule' => 'numeric',
            'required' => true,
            'allowEmpty' => false,
        ),
        'orgc_id' => array(
            'rule' => 'numeric',
            'required' => true,
            'allowEmpty' => false,
        ),
        'date' => array(
            'date' => array(
                'rule' => array('date'),
                'message' => 'Expected date format: YYYY-MM-DD',
                //'allowEmpty' => false,
                'required' => true,
                //'last' => false, // Stop validation after this rule
                //'on' => 'create', // Limit validation to 'create' or 'update' operations
            ),
        ),
        'threat_level_id' => array(
            'rule' => array('inList', array('1', '2', '3', '4')),
            'message' => 'Options : 1, 2, 3, 4 (for High, Medium, Low, Undefined)',
            'required' => true
        ),
        'distribution' => array(
            'not_empty_if_sg' => array(
                'rule' => array('inList', array('0', '1', '2', '3', '4')),
                'message' => 'Options : Your organisation only, This community only, Connected communities, All communities',
                //'allowEmpty' => false,
                'required' => true,
                //'last' => false, // Stop validation after this rule
                //'on' => 'create', // Limit validation to 'create' or 'update' operations
            )
        ),
        'sharing_group_id' => array(
            'rule' => array('sharingGroupRequired'),
            'message' => 'If the distribution is set to "Sharing Group", a sharing group has to be selected.',
            //'required' => true,
            //'allowEmpty' => true
        ),
        'analysis' => array(
            'rule' => array('inList', array('0', '1', '2')),
            'message' => 'Options : 0, 1, 2 (for Initial, Ongoing, Completed)',
            //'allowEmpty' => false,
            'required' => true,
            //'last' => false, // Stop validation after this rule
            //'on' => 'create', // Limit validation to 'create' or 'update' operations
        ),
        'info' => array(
            'valueNotEmpty' => array(
                'rule' => array('valueNotEmpty'),
                'required' => true
            ),
            'maxBytes' => array(
                'rule' => array('maxBytes', 65535),
                'message' => 'Event info cannot be longer than 65535 bytes.',
            ),
        ),
        'user_id' => array(
            'numeric' => array(
                'rule' => array('numeric')
            )
        ),
        'published' => array(
            'boolean' => array(
                'rule' => array('boolean'),
                //'message' => 'Your custom message here',
                //'allowEmpty' => false,
                //'required' => false,
                //'last' => false, // Stop validation after this rule
                //'on' => 'create', // Limit validation to 'create' or 'update' operations
            ),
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
            ),
        ),
        'extends_uuid' => array(
            'uuid' => array(
                'rule' => 'uuid',
                'message' => 'Please provide a valid UUID',
                'allowEmpty' => true
            )
        )
    );

    // The Associations below have been created with all possible keys, those that are not needed can be removed
    public $belongsTo = array(
        'User' => array(
            'className' => 'User',
            'foreignKey' => 'user_id',
            'conditions' => '',
            'fields' => '',
            'order' => ''
        ),
        'ThreatLevel' => array(
            'className' => 'ThreatLevel',
            'foreignKey' => 'threat_level_id'
        ),
        'Org' => array(
                'className' => 'Organisation',
                'foreignKey' => 'org_id'
        ),
        'Orgc' => array(
                'className' => 'Organisation',
                'foreignKey' => 'orgc_id'
        ),
        'SharingGroup' => array(
                'className' => 'SharingGroup',
                'foreignKey' => 'sharing_group_id'
        )
    );

    public $hasMany = array(
        'Attribute' => array(
            'className' => 'MispAttribute',
            'foreignKey' => 'event_id',
            'dependent' => true,    // cascade deletes
            'conditions' => '',
            'fields' => '',
            'order' => array('Attribute.category ASC', 'Attribute.type ASC'),
            'limit' => '',
            'offset' => '',
            'exclusive' => '',
            'finderQuery' => '',
            'counterQuery' => ''
        ),
        'ShadowAttribute' => array(
            'className' => 'ShadowAttribute',
            'foreignKey' => 'event_id',
            'dependent' => true,    // cascade deletes
            'conditions' => '',
            'fields' => '',
            'order' => array('ShadowAttribute.old_id DESC', 'ShadowAttribute.old_id DESC'),
            'limit' => '',
            'offset' => '',
            'exclusive' => '',
            'finderQuery' => '',
            'counterQuery' => ''
        ),
        'Object' => array(
            'className' => 'MispObject',
            'foreignKey' => 'event_id',
            'dependent' => true,
            'conditions' => '',
            'fields' => '',
            'order' => false,
            'limit' => '',
            'offset' => '',
            'exclusive' => '',
            'finderQuery' => '',
            'counterQuery' => ''
        ),
        'EventTag' => array(
            'className' => 'EventTag',
            'dependent' => true,
        ),
        'Sighting' => array(
            'className' => 'Sighting',
            'dependent' => true,
        ),
        'EventReport' => array(
            'className' => 'EventReport',
            'dependent' => true,
        ),
        'CryptographicKey' => [
            'foreignKey' => 'parent_id',
            'conditions' => [
                'parent_type' => 'Event'
            ],
            'dependent' => true
        ]
    );

    private $assetCache = [];

    /** @var array|null */
    private $eventBlockRule;

    public $fast_update = false;

    public function beforeDelete($cascade = true)
    {
        // blocklist the event UUID if the feature is enabled
        if (Configure::read('MISP.enableEventBlocklisting') !== false && empty($this->skipBlocklist)) {
            $this->EventBlocklist = ClassRegistry::init('EventBlocklist');
            $orgc = $this->Orgc->find('first', array('conditions' => array('Orgc.id' => $this->data['Event']['orgc_id']), 'recursive' => -1, 'fields' => array('Orgc.name')));
            $this->EventBlocklist->create();
            $this->EventBlocklist->save(array(
                'event_uuid' => $this->data['Event']['uuid'],
                'event_info' => $this->data['Event']['info'],
                'event_orgc' => $orgc['Orgc']['name'],
                'comment' => __('Automatically blocked by deleting event'),
            ));
        }
        if (!empty($this->data['Event']['id'])) {
            if ($this->pubToZmq('event')) {
                $pubSubTool = $this->getPubSubTool();
                $pubSubTool->event_save(array('Event' => $this->data['Event']), 'delete');
            }
            if (Configure::read('Plugin.Kafka_enable')) {
                $kafkaEventTopic = Configure::read('Plugin.Kafka_event_notifications_topic');
                if (Configure::read('Plugin.Kafka_event_notifications_enable') && !empty($kafkaEventTopic)) {
                    $kafkaPubTool = $this->getKafkaPubTool();
                    $kafkaPubTool->publishJson($kafkaEventTopic, array('Event' => $this->data['Event']), 'delete');
                }
                $kafkaPubTopic = Configure::read('Plugin.Kafka_event_publish_notifications_topic');
                if (!empty($this->data['Event']['published']) && Configure::read('Plugin.Kafka_event_publish_notifications_enable') && !empty($kafkaPubTopic)) {
                    $hostOrg = $this->Org->find('first', array('conditions' => array('name' => Configure::read('MISP.org')), 'fields' => array('id')));
                    if (!empty($hostOrg)) {
                        $user = array('org_id' => $hostOrg['Org']['id'], 'Role' => array('perm_sync' => 0, 'perm_audit' => 0, 'perm_site_admin' => 0), 'Organisation' => $hostOrg['Org']);
                        $params = array('eventid' => $this->data['Event']['id']);
                        if (Configure::read('Plugin.Kafka_include_attachments')) {
                            $params['includeAttachments'] = 1;
                        }
                        $fullEvent = $this->fetchEvent($user, $params);
                        if (!empty($fullEvent)) {
                            $kafkaPubTool = $this->getKafkaPubTool();
                            $kafkaPubTool->publishJson($kafkaPubTopic, $fullEvent[0], 'delete');
                        }
                    }
                }
            }

            $trigger_id = 'event-before-delete';
            if ($this->isTriggerCallable($trigger_id)) {
                $event = $this->data;
                $workflowErrors = [];
                $logging = [
                    'model' => 'Event',
                    'action' => 'delete',
                    'id' => $this->data['Event']['id'],
                    'message' => __('The workflow `%s` prevented the deletion of event (%s)', $trigger_id, $event['Event']['uuid']),
                ];
                $triggerData = $event;
                $workflowSuccess = $this->executeTrigger($trigger_id, $triggerData, $workflowErrors, $logging);
                if (!$workflowSuccess) {
                    return false;
                }
            }
        }

        try {
            $this->loadAttachmentTool()->deleteAll($this->id);
        } catch (Exception $e) {
            $this->logException('Delete of event file directory failed.', $e);
            throw new InternalErrorException('Delete of event file directory failed. Please report to administrator.');
        }
        $this->CryptographicKey->deleteAll(['CryptographicKey.parent_type' => 'Event', 'CryptographicKey.parent_id' => $this->id]);
    }

    public function beforeValidate($options = array())
    {
        $event = &$this->data['Event'];
        // analysis - setting correct vars
        if (isset($event['analysis'])) {
            switch ($event['analysis']) {
                case 'Initial':
                    $event['analysis'] = 0;
                    break;
                case 'Ongoing':
                    $event['analysis'] = 1;
                    break;
                case 'Completed':
                    $event['analysis'] = 2;
                    break;
            }
        } else {
            $event['analysis'] = 0;
        }

        if (!isset($event['threat_level_id'])) {
            $event['threat_level_id'] = Configure::read('MISP.default_event_threat_level') ?: 4;
        }

        // generate UUID if it doesn't exist
        if (!empty($event['uuid'])) {
            $event['uuid'] = strtolower($event['uuid']);
        }

        // Convert event ID to uuid if needed
        if (!empty($event['extends_uuid'])) {
            if (is_numeric($event['extends_uuid'])) {
                $extended_event = $this->find('first', array(
                    'recursive' => -1,
                    'conditions' => array('Event.id' => $event['extends_uuid']),
                    'fields' => array('Event.uuid')
                ));
                if (empty($extended_event)) {
                    $event['extends_uuid'] = '';
                    $this->invalidate('extends_uuid', 'Invalid event ID provided.');
                } else {
                    $event['extends_uuid'] = $extended_event['Event']['uuid'];
                }
            } else {
                $event['extends_uuid'] = strtolower($event['extends_uuid']);
            }
        }

        // generate timestamp if it doesn't exist
        if (empty($event['timestamp'])) {
            $event['timestamp'] = time();
        }

        if (isset($event['publish_timestamp']) && empty($event['publish_timestamp'])) {
            $event['publish_timestamp'] = 0;
        }

        if (empty($event['date'])) {
            $event['date'] = date('Y-m-d');
        }

        if (!isset($event['distribution']) || $event['distribution'] != 4) {
            $event['sharing_group_id'] = 0;
        }
    }

    public function beforeSave($options = [])
    {
        // generate UUID if not provided
        if (empty($this->data['Event']['uuid'])) {
            $this->data['Event']['uuid'] = CakeText::uuid();
        }
        // remember the stored distribution/SG so afterSave can tell whether
        // this save actually changed them and refresh the correlations if so
        $this->__beforeSaveData = null;
        if (!empty($this->data['Event']['id'])) {
            $stored = $this->find('first', [
                'recursive' => -1,
                'conditions' => ['Event.id' => $this->data['Event']['id']],
                'fields' => ['Event.distribution', 'Event.sharing_group_id'],
            ]);
            if (!empty($stored)) {
                $this->__beforeSaveData = $stored['Event'];
            }
        }

        $trigger_id = 'event-before-save';
        if ($this->isTriggerCallable($trigger_id)) {
            $event = $this->data;
            $workflowErrors = [];
            $logging = [
                'model' => 'Event',
                'action' => 'add',
                'id' => 0,
                'message' => __('The workflow `%s` prevented the saving of event (%s)', $trigger_id, $event['Event']['uuid']),
            ];
            $triggerData = $event;
            $workflowSuccess = $this->executeTrigger($trigger_id, $triggerData, $workflowErrors, $logging);
            if (!$workflowSuccess) {
                return false;
            }
        }

        return true;
    }

    public function afterSave($created, $options = array())
    {
        $event = $this->data['Event'];
        if (!Configure::read('MISP.completely_disable_correlation') && !$created) {
            if (
                empty($this->__beforeSaveData) ||
                (
                    isset($this->__beforeSaveData['distribution']) &&
                    $event['distribution'] != $this->__beforeSaveData['distribution']
                ) ||
                (
                    isset($this->__beforeSaveData['sharing_group_id']) &&
                    $event['sharing_group_id'] != $this->__beforeSaveData['sharing_group_id']
                )
            ) {
                $this->Attribute->Correlation->updateContainedCorrelations($event, 'event');
            }
        }
        $this->__beforeSaveData = null;
        if (empty($event['unpublishAction']) && empty($event['skip_zmq']) && $this->pubToZmq('event')) {
            $pubSubTool = $this->getPubSubTool();
            $eventForZmq = $this->quickFetchEvent($event['id']);
            if (!empty($event)) {
                $pubSubTool->event_save($eventForZmq, $created ? 'add' : 'edit');
            }
        }
        if (empty($event['unpublishAction']) && empty($event['skip_kafka'])) {
            $this->publishKafkaNotification('event', $this->quickFetchEvent($event['id']), $created ? 'add' : 'edit');
        }
        if ($this->isTriggerCallable('event-after-save')) {
            $event = $this->quickFetchEvent($event['id']);
            $workflowErrors = [];
            $logging = [
                'model' => 'Event',
                'action' => $created ? 'add' : 'edit',
                'id' => $event['Event']['id'],
            ];
            $triggerData = $event;
            $this->executeTrigger('event-after-save', $triggerData, $workflowErrors, $logging);
        }
    }

    public function attachTagsToEvents(array $events)
    {
        $tagsToFetch = array();
        foreach ($events as $event) {
            foreach ($event['EventTag'] as $et) {
                $tagsToFetch[$et['tag_id']] = $et['tag_id'];
            }
        }
        if (empty($tagsToFetch)) {
            return $events;
        }
        $tags = $this->EventTag->Tag->find('all', array(
            'conditions' => array('Tag.id' => $tagsToFetch),
            'recursive' => -1,
            'fields' => ['id', 'name', 'colour', 'is_galaxy'], // fetch just necessary columns
            'order' => false
        ));
        $tags = array_column(array_column($tags, 'Tag'), null, 'id');
        foreach ($events as &$event) {
            foreach ($event['EventTag'] as &$et) {
                $et['Tag'] = $tags[$et['tag_id']];
            }
        }
        return $events;
    }

    /**
     * @param int $event_id
     * @return array|bool|mixed|null
     * @throws Exception
     */
    public function touch($event_id)
    {
        return $this->unpublishEvent($event_id);
    }

    public function attachTagsToEventAndTouch($event_id, array $options, array $user, array &$tagAttached = [])
    {
        $tags = $options['tags'];
        $local = $options['local'];
        $relationship = $options['relationship_type'];
        $touchEvent = false;
        $success = false;
        $capturedTags = [];
        foreach ($tags as $tag_name) {
            $nothingToChange = false;
            $tag_id = $this->captureTagWithCache(
                [
                    'name' => $tag_name,
                ],
                $user,
                $capturedTags
            );
            $tag = [
                'id' => $tag_id,
                'local' => $local,
                'relationship_type' => $relationship,
            ];
            $attachSuccess = $this->EventTag->attachTagToEvent($event_id, $tag, $nothingToChange);
            if ($attachSuccess) {
                $tagAttached[] = $tag_name;
            }
            $success = $success || $attachSuccess;
            $touchEvent = $touchEvent || !$nothingToChange;
        }
        if ($touchEvent) {
           return $this->touch($event_id);
        }
        return $success;
    }

    public function detachTagsFromEventAndTouch($event_id, array $options, array &$tagDetached = [])
    {
        $tags = $options['tags'];
        $local = $options['local'];
        $touchEvent = false;
        $success = false;
        foreach ($tags as $tag_name) {
            $nothingToChange = false;
            $tag_id = $this->EventTag->Tag->lookupTagIdFromName($tag_name);
            if ($tag_id == -1) {
                $success = $success || true;
                continue;
            }
            $detachSuccess = $this->EventTag->detachTagFromEvent($event_id, $tag_id, $local, $nothingToChange);
            if ($detachSuccess) {
                $tagDetached[] = $tag_name;
            }
            $success = $success || $detachSuccess;
            $touchEvent = $touchEvent || !$nothingToChange;
        }
        if ($touchEvent) {
            return $this->touch($event_id);
        }
        return $success;
    }

    /**
     * Gets the logged in user + an array of events, attaches the correlation count to each
     * @param array $user
     * @param array $events
     * @param bool $excludeNonCorrelating Count only the related events that the
     *      event view can actually show a correlation for, within
     *      INDEX_CORRELATION_LIMIT correlations; `correlation_count_more` marks
     *      a count that stopped there
     * @return array
     */
    public function attachCorrelationCountToEvents(array $user, array $events, bool $excludeNonCorrelating = false)
    {
        $sgids = $this->SharingGroup->authorizedIds($user);
        if ($excludeNonCorrelating) {
            if (empty($sgids)) {
                $sgids = [-1];
            }
            $counts = $this->Attribute->Correlation->countRelatedEventsFor(
                $user,
                array_map('intval', array_column(array_column($events, 'Event'), 'id')),
                $sgids,
                self::INDEX_CORRELATION_LIMIT
            );
            foreach ($events as &$event) {
                list($count, $more) = $counts[(int)$event['Event']['id']] ?? [0, false];
                $event['Event']['correlation_count'] = $count;
                $event['Event']['correlation_count_more'] = $more;
            }
            return $events;
        }
        foreach ($events as &$event) {
            $event['Event']['correlation_count'] = $this->getRelatedEventCount($user, $event['Event']['id'], $sgids, $excludeNonCorrelating);
        }
        return $events;
    }

    public function attachSightingsCountToEvents(array $user, array $events)
    {
        $eventIds = array_column(array_column($events, 'Event'), 'id');
        $sightings = $this->Sighting->countForEvents($user, $eventIds);
        foreach ($events as $key => $event) {
            $events[$key]['Event']['sightings_count'] = $sightings[$event['Event']['id']] ?? 0;
        }
        return $events;
    }

    /**
     * Attaches two extra counters to each event of an index list:
     *  - `object_count`: number of (non-deleted) objects in the event
     *  - `attribute_count_no_objects`: number of (non-deleted) attributes that
     *    are NOT part of an object (object_id = 0).
     *
     * @param array $events
     * @return array
     */
    public function attachObjectAndAttributeCountToEvents(array $events)
    {
        $eventIds = array_column(array_column($events, 'Event'), 'id');
        if (empty($eventIds)) {
            return $events;
        }
        $events = $this->attachObjectCountToEvents($events);
        $attributeCounts = $this->Attribute->find('all', array(
            'fields' => array('Attribute.event_id', 'COUNT(Attribute.id) as count'),
            'conditions' => array('Attribute.event_id' => $eventIds, 'Attribute.deleted' => 0, 'Attribute.object_id' => 0),
            'recursive' => -1,
            'group' => array('Attribute.event_id'),
            'forceIndexHint' => $this->Attribute->looseAttributeIndex(),
        ));
        $attributeCounts = Hash::combine($attributeCounts, '{n}.Attribute.event_id', '{n}.0.count');
        foreach ($events as $key => $event) {
            $eventId = $event['Event']['id'];
            $events[$key]['Event']['attribute_count_no_objects'] = isset($attributeCounts[$eventId]) ? (int)$attributeCounts[$eventId] : 0;
        }
        return $events;
    }

    /**
     * Attaches `object_count`, the number of (non-deleted) objects, to each
     * event of an index list.
     *
     * @param array $events
     * @param int|null $limit Read at most this many objects per event;
     *      `object_count_more` marks a count that stopped there
     * @return array
     */
    public function attachObjectCountToEvents(array $events, $limit = null)
    {
        $eventIds = array_column(array_column($events, 'Event'), 'id');
        if (empty($eventIds)) {
            return $events;
        }
        if ($limit === null) {
            $objectCounts = $this->Object->find('all', array(
                'fields' => array('Object.event_id', 'COUNT(Object.id) as count'),
                'conditions' => array('Object.event_id' => $eventIds, 'Object.deleted' => 0),
                'recursive' => -1,
                'group' => array('Object.event_id'),
            ));
            $objectCounts = Hash::combine($objectCounts, '{n}.Object.event_id', '{n}.0.count');
        } else {
            $objectCounts = $this->__countUpTo($this->Object, $eventIds, $limit + 1);
        }
        foreach ($events as $key => $event) {
            $count = (int)($objectCounts[$event['Event']['id']] ?? 0);
            if ($limit !== null) {
                $events[$key]['Event']['object_count_more'] = $count > $limit;
                $count = min($count, $limit);
            }
            $events[$key]['Event']['object_count'] = $count;
        }
        return $events;
    }

    /**
     * Attaches `attributes_in_objects_only` to each event of an index list:
     * true when it has attributes but none outside an object, which the
     * event view's Attributes tab leaves out. One index probe per event that
     * has objects; the others are not looked at.
     *
     * @param array $events with `object_count` attached
     * @return array
     */
    public function attachAttributesInObjectsOnlyToEvents(array $events)
    {
        $eventIds = [];
        foreach ($events as $event) {
            if (!empty($event['Event']['attribute_count']) && !empty($event['Event']['object_count'])) {
                $eventIds[] = (int)$event['Event']['id'];
            }
        }
        $loose = empty($eventIds)
            ? []
            : $this->__countUpTo($this->Attribute, $eventIds, 1, ['Attribute.object_id' => 0]);
        foreach ($events as $key => $event) {
            $events[$key]['Event']['attributes_in_objects_only'] = ($loose[(int)$event['Event']['id']] ?? null) === 0;
        }
        return $events;
    }

    /**
     * @param Model $model Object or Attribute
     * @param array $eventIds
     * @param int $limit
     * @param array $conditions on top of the event and not deleted
     * @return array event id => non-deleted rows, at most $limit
     */
    private function __countUpTo(Model $model, array $eventIds, $limit, array $conditions = [])
    {
        $db = $model->getDataSource();
        $counts = [];
        foreach (array_chunk($eventIds, 50) as $chunk) {
            $branches = [];
            foreach ($chunk as $eventId) {
                $counts[$eventId] = 0;
                $branches[] = '(' . $db->buildStatement([
                    'fields' => [sprintf('%d AS %s', $eventId, $db->name('event_id'))],
                    'table' => $db->fullTableName($model),
                    'alias' => $model->alias,
                    'conditions' => [
                        $model->alias . '.event_id' => (int)$eventId,
                        $model->alias . '.deleted' => 0,
                    ] + $conditions,
                    'order' => null,
                    'group' => null,
                    'limit' => $limit,
                    'offset' => null,
                ], $model) . ')';
            }
            $rows = $db->fetchAll(
                sprintf(
                    'SELECT %s, COUNT(*) AS %s FROM (%s) AS %s GROUP BY %s',
                    $db->name('event_id'),
                    $db->name('n'),
                    implode(' UNION ALL ', $branches),
                    $db->name('capped'),
                    $db->name('event_id')
                ),
                [],
                ['cache' => false]
            );
            foreach ($rows as $row) {
                $row = ($row['capped'] ?? []) + ($row[0] ?? []);
                $counts[(int)$row['event_id']] = (int)$row['n'];
            }
        }
        return $counts;
    }

    public function attachProposalsCountToEvents($user, $events)
    {
        $eventIds = array_column(array_column($events, 'Event'), 'id');
        $proposals = $this->ShadowAttribute->find('all', array(
                'fields' => array('ShadowAttribute.event_id', 'count(distinct(ShadowAttribute.id)) as count'),
                'conditions' => array('event_id' => $eventIds, 'deleted' => 0),
                'recursive' => -1,
                'group' => array('event_id'),
                'order' => false,
        ));
        $proposals = Hash::combine($proposals, '{n}.ShadowAttribute.event_id', '{n}.0.count');
        foreach ($events as $key => $event) {
            $events[$key]['Event']['proposals_count'] = isset($proposals[$event['Event']['id']]) ? $proposals[$event['Event']['id']] : 0;
        }
        return $events;
    }

    /**
     * @param array $user
     * @param int $eventId
     * @param array $sgids
     * @param bool $excludeNonCorrelating Count only the related events that
     *      getRelatedAttributes() can actually return a correlation for - see
     *      Correlation::getRelatedEventIds()
     * @return int
     */
    public function getRelatedEventCount(array $user, $eventId, $sgids, bool $excludeNonCorrelating = false)
    {
        if (!isset($sgids) || empty($sgids)) {
            $sgids = array(-1);
        }
        return count($this->Attribute->Correlation->getRelatedEventIds($user, $eventId, $sgids, $excludeNonCorrelating));
    }

    private function getRelatedEvents($user, $eventId, $sgids)
    {
        if (!isset($sgids) || empty($sgids)) {
            $sgids = array(-1);
        }
        $relatedEventIds = $this->Attribute->Correlation->getRelatedEventIds($user, $eventId, $sgids);
        if (empty($relatedEventIds)) {
            return [];
        }
        // now look up the event data for these attributes
        // the correlation row's distribution columns are a snapshot and carry no
        // published flag, so scope the events themselves
        $conditions = $this->createEventConditions($user);
        $conditions['Event.id'] = $relatedEventIds;
        $relatedEvents =  $this->find(
            'all',
            [
                'conditions' => $conditions,
                'recursive' => -1,
                'order' => 'date DESC',
                'fields' => [
                    'id', 'date', 'threat_level_id', 'info', 'published', 'uuid', 'analysis', 'timestamp', 'distribution', 'org_id', 'orgc_id'
                ],
                'contain' => [
                    'Org' => [
                        'fields' => ['id', 'name', 'uuid']
                    ],
                    'Orgc' => [
                        'fields' => ['id', 'name', 'uuid']
                    ]
                ]
            ]
        );
        $fieldsToRearrange = array('Org', 'Orgc');
        foreach ($relatedEvents as $k => $relatedEvent) {
            foreach ($fieldsToRearrange as $field) {
                if (isset($relatedEvent[$field])) {
                    $relatedEvents[$k]['Event'][$field] = $relatedEvent[$field];
                    unset($relatedEvents[$k][$field]);
                }
            }
        }
        return $relatedEvents;
    }

    /**
     * Get related attributes for event
     * @param array $user
     * @param int|array $eventIds Event IDs
     * @return array
     */
    public function getRelatedAttributes(array $user, $eventIds)
    {
        if (!isset($this->Correlation)) {
            $this->Correlation = ClassRegistry::init('Correlation');
        }
        $sgids = $this->SharingGroup->authorizedIds($user);
        $relatedAttributes = $this->Correlation->getAttributesRelatedToEvent($user, $eventIds, $sgids);
        return $relatedAttributes;
    }

    /**
     * Correlation counts for an event, per attribute, object and
     * correlated event — the same correlations getRelatedAttributes()
     * returns, bounded by MISP.max_correlations_per_event like it.
     *
     * @param array $user
     * @param int $eventId
     * @return array
     */
    public function getCorrelationCounts(array $user, $eventId)
    {
        $related = $this->getRelatedAttributes($user, $eventId);
        $visible = [];
        if (!empty($related)) {
            $attributes = $this->Attribute->fetchAttributesSimple($user, [
                'conditions' => [
                    'Attribute.id' => array_keys($related),
                    'Attribute.event_id' => $eventId,
                    'Attribute.deleted' => 0,
                ],
                'fields' => ['Attribute.id', 'Attribute.uuid'],
                'contain' => [
                    'Event' => ['fields' => ['Event.id']],
                    'Object' => ['fields' => ['Object.uuid']],
                ],
            ]);
            foreach ($attributes as $attribute) {
                $visible[] = [
                    'id' => $attribute['Attribute']['id'],
                    'uuid' => $attribute['Attribute']['uuid'],
                    'object_uuid' => $attribute['Object']['uuid'] ?? null,
                ];
            }
        }
        App::uses('CorrelationCountTool', 'Tools');
        $counts = CorrelationCountTool::aggregate($related, $visible);
        $counts['limit'] = (int)(Configure::read('MISP.max_correlations_per_event') ?: 5000);
        return $counts;
    }

    /**
     * getCorrelationCounts() for attributes of other events drawn beside
     * this one, leaving out what correlates back into it.
     *
     * @param array $user
     * @param int $eventId
     * @param array $attributeUuids
     * @return array
     */
    public function getForeignCorrelationCounts(array $user, $eventId, array $attributeUuids)
    {
        [$related, $visible] = $this->foreignAttributeCorrelations($user, $eventId, $attributeUuids);
        App::uses('CorrelationCountTool', 'Tools');
        return CorrelationCountTool::aggregate($related, $visible);
    }

    /**
     * Correlations of attributes outside the event, into any event but it.
     *
     * @param array $user
     * @param int $eventId
     * @param array $attributeUuids
     * @return array [rows keyed by attribute id as getRelatedAttributes()
     *               shapes them, the attributes as ['id', 'uuid', 'object_uuid']]
     */
    private function foreignAttributeCorrelations(array $user, $eventId, array $attributeUuids)
    {
        $uuids = array_values(array_unique(array_filter($attributeUuids, 'is_string')));
        if (empty($uuids)) {
            return [[], []];
        }
        $attributes = $this->Attribute->fetchAttributesSimple($user, [
            'conditions' => [
                'Attribute.uuid' => $uuids,
                'Attribute.event_id !=' => $eventId,
                'Attribute.deleted' => 0,
            ],
            'fields' => ['Attribute.id', 'Attribute.uuid', 'Attribute.event_id'],
            'contain' => [
                'Event' => ['fields' => ['Event.id']],
                'Object' => ['fields' => ['Object.uuid']],
            ],
        ]);
        $byEvent = [];
        $visible = [];
        foreach ($attributes as $attribute) {
            $byEvent[$attribute['Attribute']['event_id']][] = $attribute['Attribute']['id'];
            $visible[] = [
                'id' => $attribute['Attribute']['id'],
                'uuid' => $attribute['Attribute']['uuid'],
                'object_uuid' => $attribute['Object']['uuid'] ?? null,
            ];
        }
        $sgids = $this->SharingGroup->authorizedIds($user);
        $related = [];
        foreach ($byEvent as $ownerId => $ids) {
            $rows = $this->Attribute->Correlation->getAttributeCorrelations($user, $ownerId, $sgids, $ids);
            foreach ($rows as $attributeId => $list) {
                $list = array_values(array_filter($list, function ($row) use ($eventId) {
                    return (string)$row['id'] !== (string)$eventId;
                }));
                if (!empty($list)) {
                    $related[$attributeId] = $list;
                }
            }
        }
        return [$related, $visible];
    }

    /**
     * The correlations getCorrelationCounts() and getForeignCorrelationCounts()
     * count, as pairs: a source attribute and the attribute it correlates
     * with elsewhere.
     *
     * @param array $user
     * @param int $eventId
     * @param array $attributeUuids only these attributes, the event's or drawn
     *              beside it from other events; all of the event's when empty
     * @param array $relatedEventIds only correlations into these events; all when empty
     * @return array 'pairs': list of ['source_uuid', 'Attribute', 'Event', 'Object'],
     *               Object null unless the user may read it; 'objects': those
     *               objects as MispObject::fetchGraphObjects() shapes them
     */
    public function getCorrelatedAttributes(array $user, $eventId, array $attributeUuids = [], array $relatedEventIds = [])
    {
        $none = ['pairs' => [], 'objects' => []];
        $wanted = array_flip(array_map('strval', $relatedEventIds));
        $pairs = [];
        $collect = function (array $related, array $sources) use ($wanted, &$pairs) {
            foreach ($sources as $source) {
                foreach ($related[$source['id']] ?? [] as $row) {
                    if (!empty($wanted) && !isset($wanted[(string)$row['id']])) {
                        continue;
                    }
                    $pairs[] = [$source['uuid'], $row['attribute_id']];
                }
            }
        };

        $related = $this->getRelatedAttributes($user, $eventId);
        if (!empty($related)) {
            $conditions = [
                'Attribute.id' => array_keys($related),
                'Attribute.event_id' => $eventId,
                'Attribute.deleted' => 0,
            ];
            if (!empty($attributeUuids)) {
                $conditions['Attribute.uuid'] = array_values($attributeUuids);
            }
            $sources = $this->Attribute->fetchAttributesSimple($user, [
                'conditions' => $conditions,
                'fields' => ['Attribute.id', 'Attribute.uuid'],
                'contain' => ['Event' => ['fields' => ['Event.id']], 'Object' => ['fields' => ['Object.id']]],
            ]);
            $collect($related, array_column($sources, 'Attribute'));
        }
        if (!empty($attributeUuids)) {
            [$foreign, $foreignSources] = $this->foreignAttributeCorrelations($user, $eventId, $attributeUuids);
            $collect($foreign, $foreignSources);
        }
        if (empty($pairs)) {
            return $none;
        }

        $targets = $this->Attribute->fetchAttributesSimple($user, [
            'conditions' => [
                'Attribute.id' => array_unique(array_column($pairs, 1)),
                'Attribute.deleted' => 0,
            ],
            'fields' => ['Attribute.id', 'Attribute.uuid', 'Attribute.type', 'Attribute.category', 'Attribute.value'],
            'contain' => [
                'Event' => ['fields' => ['Event.id', 'Event.uuid', 'Event.info']],
                'Object' => ['fields' => ['Object.id', 'Object.uuid', 'Object.name']],
            ],
        ]);
        $byId = [];
        $objectIds = [];
        foreach ($targets as $target) {
            $byId[$target['Attribute']['id']] = $target;
            if (!empty($target['Object']['id'])) {
                $objectIds[$target['Object']['id']] = true;
            }
        }
        $objects = empty($objectIds) ? [] : $this->Object->fetchGraphObjects($user, [
            'Object.id' => array_map('strval', array_keys($objectIds)),
        ]);

        $result = [];
        foreach ($pairs as [$sourceUuid, $targetId]) {
            if (!isset($byId[$targetId])) {
                continue;
            }
            $target = $byId[$targetId];
            $result[] = [
                'source_uuid' => $sourceUuid,
                'Attribute' => $target['Attribute'],
                'Event' => $target['Event'],
                'Object' => isset($objects[$target['Object']['uuid'] ?? '']) ? $target['Object'] : null,
            ];
        }
        return ['pairs' => $result, 'objects' => $objects];
    }

    /**
     * What the Pivot Explorer's event card draws for each of these events:
     * the index row, its tags and galaxy clusters, none of its content.
     *
     * @param array $user
     * @param array $eventIds
     * @return array keyed by event id
     */
    public function correlatedEventCards(array $user, array $eventIds)
    {
        if (empty($eventIds)) {
            return [];
        }
        $conditions = $this->createEventConditions($user);
        $conditions['AND'][] = ['Event.id' => array_values($eventIds)];
        $events = $this->find('all', [
            'conditions' => $conditions,
            'recursive' => -1,
            'fields' => [
                'Event.id', 'Event.uuid', 'Event.info', 'Event.date',
                'Event.published', 'Event.publish_timestamp',
                'Event.distribution', 'Event.attribute_count',
            ],
            'contain' => [
                'Orgc' => ['fields' => ['Orgc.name', 'Orgc.uuid']],
                'EventTag' => [
                    'fields' => [
                        'EventTag.event_id', 'EventTag.tag_id',
                        'EventTag.local', 'EventTag.relationship_type',
                    ],
                ],
            ],
        ]);
        $events = $this->attachTagsToEvents($events);
        $events = ClassRegistry::init('GalaxyCluster')
            ->attachClustersToEventIndex($user, $events, true);
        $events = $this->attachObjectCountToEvents($events);

        $cards = [];
        foreach ($events as $event) {
            $card = $event['Event'];
            $card['Orgc'] = $event['Orgc'];
            $card['Tag'] = [];
            foreach ($event['EventTag'] as $eventTag) {
                $card['Tag'][] = [
                    'name' => $eventTag['Tag']['name'],
                    'colour' => $eventTag['Tag']['colour'],
                    'is_galaxy' => $eventTag['Tag']['is_galaxy'],
                ];
            }
            $galaxies = [];
            foreach ($event['GalaxyCluster'] ?? [] as $cluster) {
                $type = $cluster['Galaxy']['type'] ?? $cluster['type'];
                $galaxies[$type]['type'] = $type;
                $galaxies[$type]['name'] = $cluster['Galaxy']['name'] ?? $type;
                $galaxies[$type]['GalaxyCluster'][] = [
                    'value' => $cluster['value'],
                    'tag_name' => $cluster['tag_name'],
                    'uuid' => $cluster['uuid'],
                ];
            }
            $card['Galaxy'] = array_values($galaxies);
            $cards[$card['id']] = $card;
        }
        return $cards;
    }

    /**
     * How many landing units an event's slice holds: each matching attribute
     * inside an object stands for that object, each other one for itself.
     *
     * @param array $user
     * @param int $eventId
     * @param array $options slice ('all'|'ids'|'network'), q, types, category,
     *                       ids (null|bool), exclude (object and attribute uuids)
     * @return array ['total' => units, 'by_type' and 'by_category' =>
     *               matching attributes, each ignoring its own narrowing]
     */
    public function cardElementCounts(array $user, $eventId, array $options)
    {
        $units = $this->Attribute->find('first', [
            'fields' => ['COUNT(DISTINCT NULLIF(Attribute.object_id, 0)) AS objects', 'SUM(Attribute.object_id = 0) AS free'],
        ] + $this->cardElementQuery($user, $eventId, $options));
        $result = ['total' => (int)$units[0]['objects'] + (int)$units[0]['free']];
        $groups = [
            'by_type' => ['types', 'Attribute.type', 'type'],
            'by_category' => ['category', 'Attribute.category', 'category'],
        ];
        foreach ($groups as $key => [$skip, $field, $column]) {
            $rows = $this->Attribute->find('all', [
                'fields' => [$field, 'COUNT(*) AS n'],
                'group' => [$field],
            ] + $this->cardElementQuery($user, $eventId, $options, $skip));
            $result[$key] = [];
            foreach ($rows as $row) {
                $result[$key][$row['Attribute'][$column]] = (int)$row[0]['n'];
            }
        }
        return $result;
    }

    /**
     * The slice cardElementCounts() counts: the objects holding a matching
     * attribute, with all their live attributes, and the matching attributes
     * outside any object.
     *
     * @param array $user
     * @param int $eventId
     * @param array $options as for cardElementCounts()
     * @return array 'attributes': free attributes; 'objects': as
     *               MispObject::fetchGraphObjects() shapes them; 'matched':
     *               the uuids of the attributes that matched
     */
    public function cardElements(array $user, $eventId, array $options)
    {
        $rows = $this->Attribute->find('all', [
            'fields' => ['Attribute.id', 'Attribute.uuid', 'Attribute.object_id'],
            'order' => ['Attribute.id'],
        ] + $this->cardElementQuery($user, $eventId, $options));
        $objectIds = [];
        $freeIds = [];
        $matched = [];
        foreach ($rows as $row) {
            $attribute = $row['Attribute'];
            $matched[] = $attribute['uuid'];
            if (empty($attribute['object_id'])) {
                $freeIds[] = $attribute['id'];
            } else {
                $objectIds[$attribute['object_id']] = true;
            }
        }
        $objects = empty($objectIds) ? [] : $this->Object->fetchGraphObjects($user, [
            'Object.id' => array_map('strval', array_keys($objectIds)),
            'Object.event_id' => $eventId,
        ]);
        $attributes = [];
        if (!empty($freeIds)) {
            $free = $this->Attribute->find('all', [
                'conditions' => ['Attribute.id' => $freeIds],
                'contain' => ['AttributeTag' => ['Tag']],
                'order' => ['Attribute.id'],
            ]);
            $orgId = $this->find('first', [
                'conditions' => ['Event.id' => $eventId],
                'fields' => ['Event.org_id'],
                'recursive' => -1,
            ])['Event']['org_id'];
            $attributes = $this->Object->graphAttributes($user, array_map(function ($row) {
                return $row['Attribute'] + ['AttributeTag' => $row['AttributeTag']];
            }, $free), $orgId);
        }
        return ['attributes' => $attributes, 'objects' => $objects, 'matched' => $matched];
    }

    /**
     * The live attributes of $eventId the user may read in one slice,
     * narrowed, with Event and Object joined. $skip leaves out one narrowing
     * ('types' or 'category'), for that facet's own counts.
     */
    private function cardElementQuery(array $user, $eventId, array $options, $skip = null)
    {
        $conditions = $this->Attribute->buildConditions($user);
        $conditions['AND'][] = ['Attribute.event_id' => $eventId, 'Attribute.deleted' => 0];
        $conditions['AND'][] = ['OR' => ['Attribute.object_id' => 0, 'Object.deleted' => 0]];
        if ($options['slice'] === 'ids') {
            $conditions['AND'][] = ['Attribute.to_ids' => 1];
        } elseif ($options['ids'] !== null) {
            $conditions['AND'][] = ['Attribute.to_ids' => $options['ids'] ? 1 : 0];
        }
        if ($options['slice'] === 'network') {
            App::uses('NetworkIndicators', 'Tools/PivotExplorer');
            $conditions['AND'][] = NetworkIndicators::conditions();
        }
        if ($options['q'] !== '') {
            $like = '%' . addcslashes($options['q'], '%_\\') . '%';
            // value1 and value2 are case-insensitive, the rest is not.
            $lower = mb_strtolower($like);
            $conditions['AND'][] = ['OR' => [
                'Attribute.value1 LIKE' => $like,
                'Attribute.value2 LIKE' => $like,
                'LOWER(Attribute.comment) LIKE' => $lower,
                'LOWER(Attribute.object_relation) LIKE' => $lower,
                'LOWER(Object.name) LIKE' => $lower,
            ]];
        }
        if (!empty($options['types']) && $skip !== 'types') {
            $conditions['AND'][] = ['Attribute.type' => $options['types']];
        }
        if ($options['category'] !== '' && $skip !== 'category') {
            $conditions['AND'][] = ['Attribute.category' => $options['category']];
        }
        if (!empty($options['exclude'])) {
            $conditions['AND'][] = ['Attribute.uuid !=' => $options['exclude']];
            $conditions['AND'][] = ['OR' => ['Attribute.object_id' => 0, 'Object.uuid !=' => $options['exclude']]];
        }
        return [
            // Callbacks are off: the value search is rewritten here, bounded
            // by the event so its unanchored LIKE is checked per row
            'conditions' => ClassRegistry::init('AttributeValue')
                ->rewriteConditions($conditions, 'Attribute', true),
            'joins' => [
                ['table' => 'events', 'alias' => 'Event', 'type' => 'INNER', 'conditions' => ['Event.id = Attribute.event_id']],
                ['table' => 'objects', 'alias' => 'Object', 'type' => 'LEFT', 'conditions' => ['Object.id = Attribute.object_id']],
            ],
            'recursive' => -1,
            'callbacks' => false,
            'order' => false,
        ];
    }

    /**
     * The events other than $eventId that carry these tags, on the event
     * itself or on one of its live attributes, as correlatedEventCards()
     * draws them, newest first.
     *
     * @param array $user
     * @param int $eventId
     * @param array $tagNames
     * @param string $mode 'and' for events carrying every tag, 'or' for any
     * @param int $limit
     * @return array ['total' => int, 'events' => list of cards], each card
     *               with 'matched' => [tag name => 'event'|'attribute']
     */
    public function taggedEventCards(array $user, $eventId, array $tagNames, $mode = 'and', $limit = 200)
    {
        $none = ['total' => 0, 'events' => []];
        $tagNames = array_values(array_unique(array_filter(array_map('strval', $tagNames), 'strlen')));
        if (empty($tagNames)) {
            return $none;
        }
        $Tag = $this->EventTag->Tag;
        $tags = $Tag->find('list', [
            'conditions' => array_merge($Tag->createConditions($user), ['Tag.name' => $tagNames]),
            'fields' => ['Tag.id', 'Tag.name'],
            'recursive' => -1,
        ]);
        if (empty($tags) || ($mode === 'and' && count(array_unique($tags)) < count($tagNames))) {
            return $none;
        }

        $matched = [];
        $eventTags = $this->EventTag->find('all', [
            'conditions' => ['EventTag.tag_id' => array_keys($tags)],
            'fields' => ['DISTINCT EventTag.event_id', 'EventTag.tag_id'],
            'recursive' => -1,
        ]);
        foreach ($eventTags as $row) {
            $matched[$row['EventTag']['event_id']][$tags[$row['EventTag']['tag_id']]] = 'event';
        }

        $conditions = [
            ['AttributeTag.tag_id' => array_keys($tags)],
            ['Attribute.deleted' => 0],
            ['OR' => ['Attribute.object_id' => 0, 'Object.deleted' => 0]],
        ];
        $acl = $this->Attribute->buildConditions($user);
        if (!empty($acl)) {
            $conditions[] = $acl;
        }
        $attributeTags = $this->Attribute->find('all', [
            'conditions' => ['AND' => $conditions],
            'fields' => ['DISTINCT Attribute.event_id', 'AttributeTag.tag_id'],
            'joins' => [
                [
                    'table' => 'attribute_tags',
                    'alias' => 'AttributeTag',
                    'type' => 'INNER',
                    'conditions' => ['AttributeTag.attribute_id = Attribute.id'],
                ],
                [
                    'table' => 'events',
                    'alias' => 'Event',
                    'type' => 'INNER',
                    'conditions' => ['Event.id = Attribute.event_id'],
                ],
                [
                    'table' => 'objects',
                    'alias' => 'Object',
                    'type' => 'LEFT',
                    'conditions' => ['Object.id = Attribute.object_id'],
                ],
            ],
            'recursive' => -1,
            'order' => [],
        ]);
        foreach ($attributeTags as $row) {
            $name = $tags[$row['AttributeTag']['tag_id']];
            $matched[$row['Attribute']['event_id']][$name] ??= 'attribute';
        }

        unset($matched[$eventId]);
        if ($mode === 'and') {
            $wanted = count($tagNames);
            $matched = array_filter($matched, function ($m) use ($wanted) {
                return count($m) === $wanted;
            });
        }
        if (empty($matched)) {
            return $none;
        }

        $conditions = $this->createEventConditions($user);
        $conditions['AND'][] = ['Event.id' => array_keys($matched)];
        $visible = $this->find('column', [
            'conditions' => $conditions,
            'fields' => ['Event.id'],
            'order' => ['Event.timestamp DESC', 'Event.id DESC'],
        ]);
        $ids = array_slice($visible, 0, $limit);
        $cards = $this->correlatedEventCards($user, $ids);
        $events = [];
        foreach ($ids as $id) {
            if (isset($cards[$id])) {
                $events[] = $cards[$id] + ['matched' => $matched[$id]];
            }
        }
        return ['total' => count($visible), 'events' => $events];
    }

    /**
     * Clean up an Event Array that was received by an XML request.
     * The structure needs to be changed a little bit to be compatible with what CakePHP expects
     *
     * This function receives the reference of the variable, so no return is required as it directly
     * modifies the original data.
     */
    private function cleanupEventArrayFromXML(&$data)
    {
        $objects = array('Attribute', 'ShadowAttribute', 'Object');
        foreach ($objects as $object) {
            // Workaround for different structure in XML/array than what CakePHP expects
            if (isset($data['Event'][$object]) && is_array($data['Event'][$object]) && count($data['Event'][$object])) {
                if (!array_is_list($data['Event'][$object])) {
                    // single attribute
                    $data['Event'][$object] = array(0 => $data['Event'][$object]);
                }
                $data['Event'][$object] = array_values($data['Event'][$object]);
            }
        }
        $objects = array('Org', 'Orgc', 'SharingGroup');
        foreach ($objects as $object) {
            if (isset($data['Event'][$object][0])) {
                $data['Event'][$object] = $data['Event'][$object][0];
            }
        }
        return $data;
    }

    /**
     * Returns list of server that event will be pushed.
     * @param array $event
     * @return array
     */
    public function listServerToPush(array $event)
    {
        $elevatedUser = array(
            'Role' => array(
                'perm_site_admin' => 1,
                'perm_sync' => 1,
                'perm_audit' => 0,
            ),
            'org_id' => $event['Event']['orgc_id']
        );
        // Fetch event with details
        $event = $this->fetchEvent($elevatedUser, ['eventid' => $event['Event']['id'], 'metadata' => true]);
        $event = $event[0];

        $this->Server = ClassRegistry::init('Server');
        $servers = $this->Server->find('all', [
            'conditions' => ['Server.push' => true],
            'recursive' => -1,
            'contain' => ['RemoteOrg', 'Organisation'],
            'order' => ['Server.priority ASC', 'Server.id ASC'],
        ]);

        $output = [];
        foreach ($servers as $server) {
            $isEventPushableToServer = $this->shouldBePushedToServer($event, $server, $reason);
            if ($isEventPushableToServer) {
                $result = true;
            } else {
                if ($reason === self::NO_PUSH_DISTRIBUTION) {
                    $result = 'The distribution level of this event blocks it from being pushed.';
                } elseif ($reason === self::NO_PUSH_SERVER_RULES) {
                    $result = 'The server rules blocks it from being pushed.';
                } else {
                    $result = $reason;
                }
            }
            $output[$server['Server']['name']] = $result;
        }
        return $output;
    }

    /**
     * Check if event can be pushed to remote server.
     *
     * @param array $event
     * @param array $server
     * @param string $reason If method returns false, this variable contains reason why event should not be pushed
     * @return bool
     */
    public function shouldBePushedToServer(array $event, array $server, &$reason)
    {
        if (!isset($server['Server']['internal'])) {
            throw new InvalidArgumentException('Invalid Server array provided.');
        }
        $this->Server = ClassRegistry::init('Server');

        // This check is probably redundant, because it should be checked in also in `checkDistributionForPush`
        // But keep it here just for sure
        if (!$server['Server']['internal'] && $event['Event']['distribution'] < self::DISTRIBUTION_CONNECTED) {
            $reason = self::NO_PUSH_DISTRIBUTION;
            return false;
        }

        if (empty($this->Server->eventFilterPushableServers($event, [$server]))) {
            $reason = self::NO_PUSH_SERVER_RULES;
            return false;
        }

        if (!$this->checkDistributionForPush($event, $server)) {
            $reason = self::NO_PUSH_DISTRIBUTION;
            return false;
        }

        return true;
    }

    /**
     * @param array $event
     * @param array $server
     * @param ServerSyncTool $serverSync
     * @return false|string
     * @throws HttpSocketJsonException
     * @throws JsonException
     * @throws Exception
     */
    public function uploadEventToServer(array $event, array $server, ServerSyncTool $serverSync)
    {
        $this->Server = ClassRegistry::init('Server');

        if (empty($event['Event']['published'])) {
            return 'The event is not published, which blocks it from being pushed.';
        }
        if (empty($this->Server->eventFilterPushableServers($event, [$server]))) {
            return 'The server rules blocks it from being pushed.';
        }
        if (!$this->checkDistributionForPush($event, $server, 'Event')) {
            return 'The distribution level of this event blocks it from being pushed.';
        }

        $push = $this->Server->checkVersionCompatibility($server, false, $serverSync);
        if (empty($push['canPush'])) {
            return 'The remote user is not a sync user - the upload of the event has been blocked.';
        }
        if (!empty($server['Server']['unpublish_event'])) {
            $event['Event']['published'] = 0;
        }
        try {
            // TODO: Replace by __updateEventForSync method in future
            $event = $this->__prepareForPushToServer($event, $server);
            if (is_numeric($event)) {
                throw new Exception("This should never happen.");
            }

            $response = $serverSync->pushEvent($event)->json();
            $serverSync->debug("Pushed event '{$event['Event']['uuid']}' to remote server as event with remote ID {$response['Event']['id']}");
        } catch (Crypt_GPG_KeyNotFoundException $e) {
            $errorMessage = sprintf(
                'Could not push event %s to remote server #%s. Reason: %s',
                $event['Event']['uuid'],
                $server['Server']['id'],
                $e->getMessage()
            );
            $this->logException($errorMessage, $e);
            $this->__logUploadResult($server, $event, $errorMessage);
            return false;
        } catch (Exception $e) {
            $errorMessage = $e->getMessage();
            if ($e instanceof HttpSocketHttpException && $e->getCode() === 403) {
                // Do not log errors that are expected
                $errorJson = $e->getResponse()->json();
                if (isset($errorJson['errors'])) {
                    $errorMessage = $errorJson['errors'];
                    if ($errorMessage === 'Event could not be saved: Event in the request not newer than the local copy.') {
                        return $errorMessage;
                    }
                }
            }
            $this->logException("Could not push event '{$event['Event']['uuid']}' to remote server #{$server['Server']['id']}", $e);
            $this->__logUploadResult($server, $event, $errorMessage);
            return false;
        }
        return 'Success';
    }

    private function __prepareForPushToServer($event, $server)
    {
        $serverId = $server['Server']['id'];
        if ($event['Event']['distribution'] == 4) {
            if (empty($event['SharingGroup']['roaming']) && empty($server['Server']['internal'])) {
                $serverFound = false;
                if (!empty($event['SharingGroup']['SharingGroupServer'])) {
                    foreach ($event['SharingGroup']['SharingGroupServer'] as $sgs) {
                        if ($sgs['server_id'] == $server['Server']['id']) {
                            $serverFound = true;
                        }
                    }
                }
                if (!$serverFound) {
                    $this->log("Error when pushing event {$event['Event']['uuid']} to remote server {$serverId}: server not found in sharing group.");
                    return 403;
                }
            }
            $orgFound = false;
            if (!empty($event['SharingGroup']['SharingGroupOrg'])) {
                foreach ($event['SharingGroup']['SharingGroupOrg'] as $org) {
                    if (isset($org['Organisation']) && $org['Organisation']['uuid'] === $server['RemoteOrg']['uuid']) {
                        $orgFound = true;
                    }
                }
            }
            if (!$orgFound) {
                $this->log("Error when pushing event {$event['Event']['uuid']} to remote server {$serverId}: org not found in sharing group.");
                return 403;
            }
        }
        $serverModel = ClassRegistry::init('Server');
        $server = $serverModel->eventFilterPushableServers($event, array($server));
        if (empty($server)) {
            $this->log("Error when pushing event {$event['Event']['uuid']} to remote server {$serverId}: event doesn't match sever push rules.");
            return 403;
        }
        $server = $server[0];
        if ($this->checkDistributionForPush($event, $server, 'Event')) {
            $event = $this->__updateEventForSync($event, $server);
        } else {
            $this->log("Error when pushing event {$event['Event']['uuid']} to remote server {$serverId}: event doesn't match distribution.");
            return 403;
        }
        return $event;
    }

    private function __rearrangeEventStructureForSync($event)
    {
        // rearrange things to be compatible with the Xml::fromArray()
        $objectsToRearrange = array(
            'Attribute',
            'Object',
            'Orgc',
            'SharingGroup',
            'EventTag',
            'Org',
            'ShadowAttribute',
            'EventReport',
            'CryptographicKey',
            'ThreatLevel',
            'Galaxy'
        );
        foreach ($objectsToRearrange as $o) {
            if (isset($event[$o])) {
                $event['Event'][$o] = $event[$o];
                unset($event[$o]);
            }
        }
        // cleanup the array from things we do not want to expose
        foreach (array('Org', 'org_id', 'orgc_id', 'proposal_email_lock', 'org', 'orgc') as $field) {
            unset($event['Event'][$field]);
        }
        return ['Event' => $event['Event']];
    }

    // since we fetch the event and filter on tags after / server, we need to cull all of the non exportable tags
    public function __removeNonExportableTags($data, $dataType, $server = [])
    {
        if (isset($data[$dataType . 'Tag'])) {
            if (!empty($data[$dataType . 'Tag'])) {
                foreach ($data[$dataType . 'Tag'] as $k => $tag) {
                    if (!$tag['Tag']['exportable'] || (!empty($tag['local']) && empty($server['Server']['internal']))) {
                        unset($data[$dataType . 'Tag'][$k]);
                    } else {
                        unset($tag['org_id']);
                        $data['Tag'][] = $tag['Tag'];
                    }
                }
            }
            unset($data[$dataType . 'Tag']);
        }
        return $data;
    }

    private function __prepareAttributesForSync($data,$server, $pushRules)
    {
        // prepare attribute for sync
        if (!empty($data['Attribute'])) {
            foreach ($data['Attribute'] as $key => $attribute) {
                if (
                    !empty(Configure::read('MISP.enable_synchronisation_filtering_on_type')) &&
                    !empty($pushRules['type_attributes']['NOT']) &&
                    in_array($attribute['type'], $pushRules['type_attributes']['NOT'])
                ) {
                    unset($data['Attribute'][$key]);
                    continue;
                }
                $data['Attribute'][$key] = $this->__updateAttributeForSync($attribute, $server);
                if (empty($data['Attribute'][$key])) {
                    unset($data['Attribute'][$key]);
                } else {
                    $data['Attribute'][$key] = $this->__removeNonExportableTags($data['Attribute'][$key], 'Attribute', $server);
                }
            }
            $data['Attribute'] = array_values($data['Attribute']);
        }
        return $data;
    }

    private function __prepareObjectsForSync($data,$server, $pushRules)
    {
        // prepare Object for sync
        if (!empty($data['Object'])) {
            foreach ($data['Object'] as $key => $object) {
                if (
                    !empty(Configure::read('MISP.enable_synchronisation_filtering_on_type')) &&
                    !empty($pushRules['type_objects']['NOT']) &&
                    in_array($object['template_uuid'], $pushRules['type_objects']['NOT'])
                ) {
                    unset($data['Object'][$key]);
                    continue;
                }
                $data['Object'][$key] = $this->__updateObjectForSync($object, $server);
                if (empty($data['Object'][$key])) {
                    unset($data['Object'][$key]);
                } else {
                    $data['Object'][$key] = $this->__prepareAttributesForSync($data['Object'][$key], $server, $pushRules);
                }
            }
            $data['Object'] = array_values($data['Object']);
        }
        return $data;
    }

    private function __prepareEventReportForSync($data, $server)
    {
        if (!empty($data['EventReport'])) {
            foreach ($data['EventReport'] as $key => $report) {
                $data['EventReport'][$key] = $this->__updateEventReportForSync($report, $server);
                if (empty($data['EventReport'][$key])) {
                    unset($data['EventReport'][$key]);
                } else {
                    $data['EventReport'][$key] = $this->__removeNonExportableTags($data['EventReport'][$key], 'EventReport', $server);
                }
            }
            $data['EventReport'] = array_values($data['EventReport']);
        }
        if (isset($data['EventReport']) && empty($data['EventReport'])) {
            unset($data['EventReport']);
        }
        return $data;
    }

    private function __updateEventForSync($event, $server)
    {
        $event = $this->__rearrangeEventStructureForSync($event);
        $event['Event'] = $this->__removeNonExportableTags($event['Event'], 'Event', $server);
        // Add the local server to the list of instances in the SG
        if (isset($event['Event']['SharingGroup']) && isset($event['Event']['SharingGroup']['SharingGroupServer'])) {
            foreach ($event['Event']['SharingGroup']['SharingGroupServer'] as &$s) {
                if ($s['server_id'] == 0) {
                    $s['Server'] = array(
                        'id' => 0,
                        'url' => $this->__getAnnounceBaseurl(),
                        'name' => $this->__getAnnounceBaseurl()
                    );
                }
            }
        }

        $pushRules = $this->jsonDecode($server['Server']['push_rules']);
        $event['Event'] = $this->__prepareAttributesForSync($event['Event'], $server, $pushRules);
        $event['Event'] = $this->__prepareObjectsForSync($event['Event'], $server, $pushRules);
        $event['Event'] = $this->__prepareEventReportForSync($event['Event'], $server, $pushRules);

        // Downgrade the event from connected communities to community only
        if (!$server['Server']['internal'] && $event['Event']['distribution'] == 2) {
            $event['Event']['distribution'] = 1;
        }

        return $event;
    }

    private function __updateObjectForSync($object, $server)
    {
        if (!$server['Server']['internal'] && $object['distribution'] < 2) {
            return false;
        }
        // Downgrade the object from connected communities to community only
        if (!$server['Server']['internal'] && $object['distribution'] == 2) {
            $object['distribution'] = 1;
        }
        // If the object has a sharing group attached, make sure it can be transferred
        if ($object['distribution'] == 4) {
            if (!$server['Server']['internal'] && $this->checkDistributionForPush(array('Object' => $object), $server, 'Object') === false) {
                return false;
            }
            // Add the local server to the list of instances in the SG
            if (isset($object['SharingGroup']['SharingGroupServer'])) {
                foreach ($object['SharingGroup']['SharingGroupServer'] as &$s) {
                    if ($s['server_id'] == 0) {
                        $s['Server'] = array(
                            'id' => 0,
                            'url' => $this->__getAnnounceBaseurl(),
                            'name' => $this->__getAnnounceBaseurl()
                        );
                    }
                }
            }
        }
        return $object;
    }

    public function __getAnnounceBaseurl()
    {
        $baseurl = '';
        if (!empty(Configure::read('MISP.external_baseurl'))) {
            $baseurl = Configure::read('MISP.external_baseurl');
        } else if (!empty(Configure::read('MISP.baseurl'))) {
            $baseurl = Configure::read('MISP.baseurl');
        }
        return $baseurl;
    }

    private function __updateAttributeForSync($attribute, $server)
    {
        // do not keep attributes that are private, nor cluster
        if (!$server['Server']['internal'] && $attribute['distribution'] < 2) {
            return false;
        }
        // Downgrade the attribute from connected communities to community only
        if (!$server['Server']['internal'] && $attribute['distribution'] == 2) {
            $attribute['distribution'] = 1;
        }

        // If the attribute has a sharing group attached, make sure it can be transferred
        if ($attribute['distribution'] == 4) {
            if (!$server['Server']['internal'] && $this->checkDistributionForPush(array('Attribute' => $attribute), $server, 'Attribute') === false) {
                return false;
            }
            // Add the local server to the list of instances in the SG
            if (!empty($attribute['SharingGroup']['SharingGroupServer'])) {
                foreach ($attribute['SharingGroup']['SharingGroupServer'] as &$s) {
                    if ($s['server_id'] == 0) {
                        $s['Server'] = array(
                            'id' => 0,
                            'url' => $this->__getAnnounceBaseurl(),
                            'name' => $this->__getAnnounceBaseurl()
                        );
                    }
                }
            }
        }
        // also add the encoded attachment
        if ($this->Attribute->typeIsAttachment($attribute['type'])) {
            $attribute['data'] = $this->Attribute->base64EncodeAttachment($attribute);
        }
        // Passing the attribute ID together with the attribute could cause the deletion of attributes after a publish/push
        // Basically, if the attribute count differed between two instances, and the instance with the lower attribute
        // count pushed, the old attributes with the same ID got overwritten. Unsetting the ID before pushing it
        // solves the issue and a new attribute is always created.
        unset($attribute['id']);
        // remove value1 and value2 from the output
        unset($attribute['value1']);
        unset($attribute['value2']);
        return $attribute;
    }

    private function __updateEventReportForSync($report, $server)
    {
        if (!$server['Server']['internal'] && $report['distribution'] < 2) {
            return false;
        }
        // check if remote version support event reports
        $eventReportSupportedByRemote = false;
        $uri = $server['Server']['url'] . '/eventReports/add';
        $HttpSocket = $this->setupHttpSocket($server, null);
        $request = $this->setupSyncRequest($server);
        try {
            $response = $HttpSocket->get($uri, false, $request);
            if ($response->isOk()) {
                $apiDescription = json_decode($response->body, true);
                $eventReportSupportedByRemote = !empty($apiDescription['description']);
            }
        } catch (Exception $e) {
            $this->Log = ClassRegistry::init('Log');
            $message = __('Remote version does not support event report.');
            $this->Log->createLogEntry('SYSTEM', $action, 'Server', $id, $message);
        }

        if (!$eventReportSupportedByRemote) {
            return [];
        }

        // Downgrade the object from connected communities to community only
        if (!$server['Server']['internal'] && $report['distribution'] == 2) {
            $report['distribution'] = 1;
        }
        // If the object has a sharing group attached, make sure it can be transferred
        if ($report['distribution'] == 4) {
            if (!$server['Server']['internal'] && $this->checkDistributionForPush(array('EventReport' => $report), $server, 'EventReport') === false) {
                return false;
            }
            // Add the local server to the list of instances in the SG
            if (isset($object['SharingGroup']['SharingGroupServer'])) {
                foreach ($object['SharingGroup']['SharingGroupServer'] as &$s) {
                    if ($s['server_id'] == 0) {
                        $s['Server'] = array(
                            'id' => 0,
                            'url' => $this->__getAnnounceBaseurl(),
                            'name' => $this->__getAnnounceBaseurl()
                        );
                    }
                }
            }
        }
        return $report;
    }

    /**
     * Download event metadata from remote server.
     *
     * @param int $eventId
     * @param array $server
     * @param bool $minimal Return just minimal event response
     * @return array|null Null when event doesn't exists on remote server
     * @throws Exception
     */
    public function downloadEventMetadataFromServer($eventId, $server, $minimal = false)
    {
        $serverSync = new ServerSyncTool($server, $this->setupSyncRequest($server));
        $data = $serverSync->eventIndex(['eventid' => $eventId, 'minimal' => $minimal ? '1' : '0'])->json();
        if (empty($data)) {
            return null;
        }
        // Old format used by old MISP version
        if (isset($data['id'])) {
            return $data;
        }
        return $data[0];
    }

    /**
     * @param array $event
     * @return bool
     */
    public function quickDelete(array $event)
    {
        $id = (int)$event['Event']['id'];
        $relations = array(
            array(
                'table' => 'attributes',
                'foreign_key' => 'event_id',
                'value' => $id
            ),
            array(
                'table' => 'shadow_attributes',
                'foreign_key' => 'event_id',
                'value' => $id
            ),
            array(
                'table' => 'event_tags',
                'foreign_key' => 'event_id',
                'value' => $id
            ),
            array(
                'table' => 'attribute_tags',
                'foreign_key' => 'event_id',
                'value' => $id
            ),
            array(
                'table' => 'sightings',
                'foreign_key' => 'event_id',
                'value' => $id
            ),
            array(
                'table' => 'event_delegations',
                'foreign_key' => 'event_id',
                'value' => $id
            ),
            array(
                'table' => 'objects',
                'foreign_key' => 'event_id',
                'value' => $id
            ),
            array(
                'table' => 'object_references',
                'foreign_key' => 'event_id',
                'value' => $id
            ),
            array(
                'table' => 'event_reports',
                'foreign_key' => 'event_id',
                'value' => $id
            ),
            array(
                'table' => 'event_graph',
                'foreign_key' => 'event_id',
                'value' => $id
            )
        );
        if (!Configure::read('MISP.completely_disable_correlation')) {
            $correlationTableName = $this->Attribute->Correlation->getTableName();
            array_push(
                $relations,
                array(
                    'table' => $correlationTableName,
                    'foreign_key' => 'event_id',
                    'value' => $id
                ),
                array(
                    'table' => $correlationTableName,
                    'foreign_key' => '1_event_id',
                    'value' => $id
                )
            );
        }

        // rows keyed by the event's reports or attributes rather than the event itself,
        // looked up before the raw deletes below remove their parents
        $reportIds = $this->EventReport->find('column', [
            'conditions' => ['EventReport.event_id' => $id],
            'fields' => ['EventReport.id'],
        ]);
        $AttachmentScan = $this->loadAttachmentScan();
        $scanTypes = ['attachment', 'malware-sample'];
        $scannedIds = [
            AttachmentScan::TYPE_ATTRIBUTE => $this->Attribute->find('column', [
                'conditions' => ['Attribute.event_id' => $id, 'Attribute.type' => $scanTypes],
                'fields' => ['Attribute.id'],
            ]),
            AttachmentScan::TYPE_SHADOW_ATTRIBUTE => $this->ShadowAttribute->find('column', [
                'conditions' => ['ShadowAttribute.event_id' => $id, 'ShadowAttribute.type' => $scanTypes],
                'fields' => ['ShadowAttribute.id'],
            ]),
        ];

        $db = $this->getDataSource();
        $db->begin();
        if (!empty($reportIds)) {
            $this->EventReport->EventReportTag->deleteAll(['EventReportTag.event_report_id' => $reportIds], false);
        }
        foreach ($scannedIds as $type => $ids) {
            if (!empty($ids)) {
                $AttachmentScan->deleteAll(['AttachmentScan.type' => $type, 'AttachmentScan.attribute_id' => $ids], false);
            }
        }
        ClassRegistry::init('FuzzyCorrelateSsdeep')->purge($id);
        ClassRegistry::init('Review')->forgetEvent($event['Event']);
        $connection = $db->getConnection();
        foreach ($relations as $relation) {
            $query = $connection->prepare('DELETE FROM ' . $db->name($relation['table']) . ' WHERE ' . $db->name($relation['foreign_key']) . ' = :value');
            $query->bindValue(':value', $relation['value'], PDO::PARAM_INT);
            $query->execute();
        }
        if (!$db->commit()) {
            return false;
        }
        $this->set($event);
        return $this->delete(null, false);
    }

    public function createEventConditions($user, $skip_own_event_rule = false)
    {
        $conditions = array();
        if (!$user['Role']['perm_site_admin']) {
            $sgids = $this->SharingGroup->authorizedIds($user);
            $unpublishedPrivate = Configure::read('MISP.unpublishedprivate');
            $conditions['AND']['OR'] = [
                [
                    'AND' => [
                        'Event.distribution BETWEEN 1 AND 3',
                        $unpublishedPrivate ? array('Event.published' => 1) : [],
                    ],
                ],
                [
                    'AND' => [
                        'Event.sharing_group_id' => $sgids,
                        'Event.distribution' => 4,
                        $unpublishedPrivate ? array('Event.published' => 1) : [],
                    ]
                ]
            ];
            if (!$skip_own_event_rule) {
                $conditions['AND']['OR'][] = ['Event.org_id' => $user['org_id']];
            }
        }
        return $conditions;
    }

    public function set_filter_wildcard(&$params, $conditions, $options)
    {
        $tempConditions = array();
        $tempConditions[] = array('Event.info LIKE' => $params['wildcard']);
        // One subquery for both value columns resolves the pattern once
        $attributeConditions = array(
            array('OR' => array(
                'Attribute.value1 LIKE' => $params['wildcard'],
                'Attribute.value2 LIKE' => $params['wildcard'],
            )),
            array('Attribute.comment LIKE' => $params['wildcard']),
        );
        foreach ($attributeConditions as $attributeCondition) {
            $subQueryOptions = array(
                'conditions' => $this->visibleElementConditions($options['user'], 'Attribute', $attributeCondition),
                'fields' => array('event_id')
            );
            $tempConditions[] = $this->subQueryGenerator($this->Attribute, $subQueryOptions, 'Event.id');
        }
        $tagIds = $this->EventTag->Tag->find('column', array(
            'recursive' => -1,
            'conditions' => array('Tag.name LIKE' => $params['wildcard']),
            'fields' => array('Tag.id')
        ));
        if (!empty($tagIds)) {
            $subQueryOptions = array(
                'conditions' => array(
                    'tag_id' => $tagIds,
                ),
                'fields' => array('event_id')
            );
            $tempConditions[] = $this->subQueryGenerator($this->EventTag, $subQueryOptions, 'Event.id');
            $tempConditions[] = $this->visibleAttributeTagSubquery($options['user'], $tagIds);
        }
        return $tempConditions;
    }

    public function set_filter_wildcard_attributes(&$params, $conditions, $options)
    {
        return array_merge(
            [['Event.info LIKE' => $params['wildcard']]],
            $this->wildcardAttributeConditions($params['wildcard'])
        );
    }

    /**
     * The wildcard's conditions on the attribute itself: its value, its
     * comment, and its own or its event's tags. Alternatives, to be OR'd.
     *
     * @param string $wildcard
     * @return array
     */
    public function wildcardAttributeConditions($wildcard)
    {
        $tempConditions = array();
        $attributeParams = array('value1', 'value2', 'comment');
        foreach ($attributeParams as $attributeParam) {
            $tempConditions[] = array('Attribute.' . $attributeParam . ' LIKE' => $wildcard);
        }
        $tagIds = $this->Attribute->AttributeTag->Tag->find('column', array(
            'recursive' => -1,
            'conditions' => array('Tag.name LIKE' => $wildcard),
            'fields' => array('Tag.id')
        ));
        if (!empty($tagIds)) {
            $subQueryOptions = array(
                'conditions' => array(
                    'tag_id' => $tagIds,
                ),
                'fields' => array('event_id')
            );
            $tempConditions[] = $this->subQueryGenerator($this->EventTag, $subQueryOptions, 'Attribute.event_id');
            $subQueryOptions = array(
                'conditions' => array(
                    'tag_id' => $tagIds,
                ),
                'fields' => array('attribute_id')
            );
            $tempConditions[] = $this->subQueryGenerator($this->Attribute->AttributeTag, $subQueryOptions, 'Attribute.id');
        }
        return $tempConditions;
    }

    /**
     * @param array $user
     * @param array $params
     * @param int $result_count
     * @param array|null $complexConditions the compiled `query` tree, from restSearch() only
     * @return array Event IDs, when `include_attribute_count` is enabled, then it is Event ID => Attribute count
     */
    public function filterEventIds($user, &$params = array(), &$result_count = 0, $complexConditions = null)
    {
        $conditions = $this->createEventConditions($user);
        if ($complexConditions !== null) {
            $conditions['AND'][] = $complexConditions;
        }
        if (isset($params['wildcard'])) {
            $temp = array();
            $options = array(
                'filter' => 'wildcard',
                'scope' => 'Event',
                'pop' => false,
                'context' => 'Event',
                'user' => $user
            );
            $conditions['AND'][] = array('OR' => $this->set_filter_wildcard($params, $temp, $options));
        } else {
            $simple_params = array(
                'Event' => array(
                    'eventid' => array('function' => 'set_filter_eventid', 'pop' => true),
                    'eventinfo' => array('function' => 'set_filter_eventinfo'),
                    'ignore' => array('function' => 'set_filter_ignore'),
                    'tags' => array('function' => 'set_filter_tags', 'pop' => true, 'skip_neg' => true),
                    'event_tags' => array('function' => 'set_filter_tags', 'pop' => true),
                    'from' => array('function' => 'set_filter_timestamp', 'pop' => true),
                    'to' => array('function' => 'set_filter_timestamp', 'pop' => true),
                    'date' => array('function' => 'set_filter_date', 'pop' => true),
                    'last' => array('function' => 'set_filter_timestamp', 'pop' => true),
                    'timestamp' => array('function' => 'set_filter_timestamp', 'pop' => true),
                    'event_timestamp' => array('function' => 'set_filter_timestamp', 'pop' => true),
                    'publish_timestamp' => array('function' => 'set_filter_timestamp', 'pop' => true),
                    'first_publication' => array('function' => 'set_filter_timestamp', 'pop' => true),
                    'org' => array('function' => 'set_filter_org', 'pop' => true),
                    'orgc_id' => array('function' => 'set_filter_orgc_id', 'pop' => true),
                    'org_id' => array('function' => 'set_filter_org_id', 'pop' => true),
                    'uuid' => array('function' => 'set_filter_uuid', 'pop' => true),
                    'published' => array('function' => 'set_filter_published', 'pop' => true),
                    'is_extended' => array('function' => 'set_filter_extended', 'pop' => true),
                    'is_extension' => array('function' => 'set_filter_extending', 'pop' => true),
                    'threat_level_id' => array('function' => 'set_filter_threat_level_id', 'pop' => true),
                    'sharinggroup' => array('function' => 'set_filter_sharing_group')
                ),
                'Object' => array(
                    'object_name' => array('function' => 'set_filter_object_name'),
                    'object_template_uuid' => array('function' => 'set_filter_object_template_uuid'),
                    'object_template_version' => array('function' => 'set_filter_object_template_version')
                ),
                'Attribute' => array(
                    'category' => array('function' => 'set_filter_simple_attribute'),
                    'type' => array('function' => 'set_filter_type'),
                    'object_relation' => array('function' => 'set_filter_simple_attribute'),
                    'tags' => array('function' => 'set_filter_tags', 'pop' => true, 'skip_neg' => true),
                    'ignore' => array('function' => 'set_filter_ignore'),
                    'deleted' => array('function' => 'set_filter_deleted'),
                    'to_ids' => array('function' => 'set_filter_to_ids'),
                    'comment' => array('function' => 'set_filter_comment'),
                    'sharinggroup' => array('function' => 'set_filter_sharing_group')
                )
            );
            foreach ($params as $param => $paramData) {
                foreach ($simple_params as $scope => $simple_param_scoped) {
                    if (isset($simple_param_scoped[$param]) && $paramData !== false) {
                        $options = array(
                            'filter' => $param,
                            'scope' => $scope,
                            'pop' => !empty($simple_param_scoped[$param]['pop']),
                            'context' => 'Event',
                            'user' => $user
                        );
                        if (!empty($simple_param_scoped[$param]['skip_neg'])) {
                            $options['skip_neg'] = true;
                        }
                        if ($scope === 'Event') {
                            $conditions = $this->{$simple_param_scoped[$param]['function']}($params, $conditions, $options);
                        } else {
                            $temp = array();
                            $temp = $this->{$simple_param_scoped[$param]['function']}($params, $temp, $options);
                            if (!empty($temp)) {
                                $subQueryOptions = array(
                                    'conditions' => $this->visibleElementConditions($user, $this->{$scope}->alias, $temp),
                                    'fields' => array(
                                        'event_id'
                                    )
                                );
                                $conditions['AND'][] = $this->subQueryGenerator($this->{$scope}, $subQueryOptions, 'Event.id');
                            }
                        }
                    }
                }
            }
            if (isset($params['value']) && $params['value'] !== false) {
                // Each reads the attributes in a subquery of its own, which a
                // second one around it would run per event
                $options = array(
                    'filter' => 'value',
                    'scope' => 'Attribute',
                    'pop' => false,
                    'context' => 'Event',
                    'user' => $user
                );
                $conditions = $this->set_filter_value($params, $conditions, $options);
            }
            if (!empty($params['value_cidr'])) {
                $options = array(
                    'filter' => 'value_cidr',
                    'scope' => 'Attribute',
                    'pop' => false,
                    'context' => 'Event',
                    'user' => $user
                );
                $conditions = $this->set_filter_value_cidr($params, $conditions, $options);
            }
            if (!empty($params['value_search'])) {
                $options = array(
                    'filter' => 'value_search',
                    'scope' => 'Attribute',
                    'pop' => false,
                    'context' => 'Event',
                    'user' => $user
                );
                $conditions = $this->set_filter_value_search($params, $conditions, $options);
            }
        }
        $find_params = array(
            'conditions' => $conditions,
            'recursive' => -1,
        );
        if (isset($params['order'])) {
            $find_params['order'] = $this->findOrder(
                $params['order'],
                'Event',
                self::REST_SEARCH_ORDER_FIELDS['Event']
            );
            // id breaks ties, in the last key's direction, so pages neither overlap nor skip
            if (!empty($find_params['order']) && !preg_grep('/^Event\.id /', $find_params['order'])) {
                $find_params['order'][] = 'Event.id ' . explode(' ', end($find_params['order']))[1];
            }
        }
        if (isset($params['limit'])) {
            // Get the count (but not the actual data) of results for paginators
            $result_count = $this->find('count', $find_params);
            $find_params['limit'] = $params['limit'];
            if (isset($params['page'])) {
                $find_params['page'] = $params['page'];
            } else if ((int)$params['limit'] > 0 && isset($params['offset'])) {
                $find_params['offset'] = $this->restSearchOffset($params, (int)$params['limit']);
            }
        }
        if (!empty($params['include_attribute_count'])) {
            $find_params['fields'] = array('Event.id', 'Event.attribute_count');
            $results = $this->find('list', $find_params);
        } else {
            $find_params['fields'] = array('Event.id');
            $results = $this->find('column', $find_params);
        }
        if (!isset($params['limit'])) {
            $result_count = count($results);
        }
        return $results;
    }

    public function fetchSimpleEventIds(array $user, $params = array())
    {
        $conditions = $this->createEventConditions($user);
        $conditions['AND'][] = $params['conditions'];
        $results = $this->find('column', array(
            'conditions' => $conditions,
            'fields' => array('Event.id')
        ));
        return $results;
    }

    /**
     * @param array $user
     * @param string|int $id Event ID or UUID
     * @param array $params
     * @return array|null
     */
    public function fetchSimpleEvent(array $user, $id, array $params = array())
    {
        $conditions = $this->createEventConditions($user);

        if (is_numeric($id)) {
            $conditions['AND'][]['Event.id'] = $id;
        } else if (Validation::uuid($id)) {
            $conditions['AND'][]['Event.uuid'] = $id;
        } else {
            return null;
        }
        if (isset($params['conditions'])) {
            $conditions['AND'][] = $params['conditions'];
        }
        $params['conditions'] = $conditions;
        $params['recursive'] = -1;
        return $this->find('first', $params);
    }

    /**
     * Move each attribute's is_galaxy tags into a ['Galaxy'] array (grouped by
     * galaxy, each carrying its GalaxyCluster list) and strip them from ['AttributeTag'] —
     * so the Overmind galaxy field renders the real galaxy name/icon
     * inside the event-view attribute and object tabs instead of falling back to the tag-derived name.
     *
     * @param array $attributes flat attributes, each with an 'AttributeTag' list
     * @param array $user
     * @return array same attributes, with 'Galaxy' set and galaxy tags removed
     */
    private function attributeGalaxiesFromTags(array $attributes, array $user)
    {
        // Gather galaxy tags across all attributes for a single lookup.
        $galaxyTags = [];
        foreach ($attributes as $attr) {
            foreach (($attr['AttributeTag'] ?? []) as $at) {
                if (!empty($at['Tag']['is_galaxy'])) {
                    $galaxyTags[$at['Tag']['id']] = $at['Tag']['name'];
                }
            }
        }

        $clustersByTagId = [];
        if (!empty($galaxyTags)) {
            $GalaxyCluster = ClassRegistry::init('GalaxyCluster');
            $clusters = $GalaxyCluster->getClustersByTags(
                $galaxyTags, $user, true, false
            );
            $clustersByTagId = array_column(
                array_column($clusters, 'GalaxyCluster'),
                null,
                'tag_id'
            );
        }

        foreach ($attributes as &$attr) {
            $galaxies = [];
            $remainingTags = [];
            foreach (($attr['AttributeTag'] ?? []) as $at) {
                $tagId = $at['Tag']['id'] ?? null;
                if (empty($at['Tag']['is_galaxy'])
                    || !isset($clustersByTagId[$tagId])
                ) {
                    $remainingTags[] = $at;
                    continue;
                }
                $cluster = $clustersByTagId[$tagId];
                $galaxyId = $cluster['Galaxy']['id'];
                $cluster['local'] = $at['local'] ?? false;
                $cluster['relationship_type'] = $at['relationship_type'] ?? null;
                $cluster['attribute_tag_id'] = $at['id'] ?? null;
                if (isset($galaxies[$galaxyId])) {
                    unset($cluster['Galaxy']);
                    $galaxies[$galaxyId]['GalaxyCluster'][] = $cluster;
                } else {
                    $galaxies[$galaxyId] = $cluster['Galaxy'];
                    unset($cluster['Galaxy']);
                    $galaxies[$galaxyId]['GalaxyCluster'] = [$cluster];
                }
            }
            $attr['AttributeTag'] = $remainingTags;
            $attr['Galaxy'] = array_values($galaxies);
        }
        unset($attr);

        return $attributes;
    }

    /**
     * Resolve the events that make up an extended / extending view.
     *
     * `extended` pulls in the events that extend the one being viewed (its
     * children), `extending` pulls in the event it extends (its parent). Both
     * may be on at once. The viewed event is always part of the set and always
     * comes first, so callers that colour-code the origin land on a stable
     * mapping.
     *
     * Only direct relatives are resolved — MISP's extension chain is not walked
     * recursively, mirroring fetchEvent()'s own extended handling.
     *
     * @param array $user
     * @param array $event     event with at least Event.id, Event.uuid and
     *                         Event.extends_uuid
     * @param bool|int[] $extended merge the events extending this one: all
     *                         of them, or only the ids listed
     * @param bool  $extending merge the event this one extends
     * @return array [
     *   'ids'    => int[] every event id in the view, viewed event first,
     *   'events' => [id => [
     *       'id', 'uuid', 'info', 'org_id', 'orgc_id', 'user_id',
     *       'Orgc' => ['id', 'name'],
     *       'role' => 'self'|'extension'|'extended',
     *   ]],
     * ]
     */
    public function getExtensionEventSet(
        array $user,
        array $event,
        $extended = false,
        $extending = false
    ) {
        $primaryId = (int)$event['Event']['id'];
        $set = [
            $primaryId => [
                'id' => $primaryId,
                'uuid' => $event['Event']['uuid'] ?? null,
                'info' => $event['Event']['info'] ?? null,
                'org_id' => $event['Event']['org_id'] ?? null,
                'orgc_id' => $event['Event']['orgc_id'] ?? null,
                'user_id' => $event['Event']['user_id'] ?? null,
                'Orgc' => $event['Orgc'] ?? [],
                'role' => 'self',
            ],
        ];

        $lookups = [];
        if ($extended && !empty($event['Event']['uuid'])) {
            $lookups['extension'] = [
                'Event.extends_uuid' => $event['Event']['uuid'],
            ];
            if (is_array($extended)) {
                $lookups['extension']['Event.id'] = $extended;
            }
        }
        if ($extending && !empty($event['Event']['extends_uuid'])) {
            $lookups['extended'] = [
                'Event.uuid' => $event['Event']['extends_uuid'],
            ];
        }

        foreach ($lookups as $role => $conditions) {
            $relatives = $this->fetchSimpleEvents(
                $user,
                ['conditions' => $conditions],
                true
            );
            foreach ($relatives as $relative) {
                $relativeId = (int)$relative['Event']['id'];
                if (isset($set[$relativeId])) {
                    continue;
                }
                $set[$relativeId] = [
                    'id' => $relativeId,
                    'uuid' => $relative['Event']['uuid'],
                    'info' => $relative['Event']['info'],
                    'org_id' => $relative['Event']['org_id'] ?? null,
                    'orgc_id' => $relative['Event']['orgc_id'] ?? null,
                    'user_id' => $relative['Event']['user_id'] ?? null,
                    'Orgc' => $relative['Orgc'] ?? [],
                    'role' => $role,
                ];
            }
        }

        return [
            'ids' => array_keys($set),
            'events' => $set,
        ];
    }

    /**
     * What in an event is shared more narrowly than the event itself: the
     * standalone attributes and the objects whose distribution is one of
     * DistributionLevel::narrowerThan() the event's, per level, among the rows
     * $user can see.
     *
     * @param array $user
     * @param array $event ['Event' => id, distribution]
     * @return array ['Attribute' => [level => count], 'Object' => [...]]
     */
    public function distributionOutliers(array $user, array $event)
    {
        App::uses('DistributionLevel', 'Tools');
        $narrower = DistributionLevel::narrowerThan($event['Event']['distribution']);
        if (empty($narrower)) {
            return ['Attribute' => [], 'Object' => []];
        }
        $eventId = (int)$event['Event']['id'];
        $isSiteAdmin = !empty($user['Role']['perm_site_admin']);
        $sgids = $isSiteAdmin ? [] : $this->SharingGroup->authorizedIds($user);
        $result = [];
        foreach (['Attribute' => $this->Attribute, 'Object' => $this->Object] as $alias => $model) {
            $conditions = [
                $alias . '.event_id' => $eventId,
                $alias . '.deleted' => 0,
                $alias . '.distribution' => $narrower,
            ];
            if ($alias === 'Attribute') {
                $conditions['Attribute.object_id'] = 0;
            }
            if (!$isSiteAdmin) {
                $conditions['AND'][0]['OR'] = [
                    ['AND' => [
                        $alias . '.distribution >' => 0,
                        $alias . '.distribution !=' => 4,
                    ]],
                    ['AND' => [
                        $alias . '.distribution' => 4,
                        $alias . '.sharing_group_id' => $sgids,
                    ]],
                    $this->eventOwnerSubquery($alias) . ' = ' . (int)$user['org_id'],
                ];
            }
            $rows = $model->find('all', [
                'conditions' => $conditions,
                'fields' => [$alias . '.distribution', 'COUNT(*) AS count'],
                'group' => [$alias . '.distribution'],
                'order' => false,
                'recursive' => -1,
            ]);
            $result[$alias] = [];
            foreach ($rows as $row) {
                $result[$alias][(int)$row[$alias]['distribution']] = (int)$row[0]['count'];
            }
            ksort($result[$alias]);
        }
        return $result;
    }

    /**
     * Fetch paginated standalone attributes (object_id=0)
     * for a given event, with distribution-based ACL. With
     * `flatten`, the attributes of its objects too, each
     * carrying ['Object' => ['id', 'name']].
     *
     * @param array $user
     * @param int   $eventId
     * @param array $options  Keys:
     *   - page (int, default 1)
     *   - limit (int, default 60)
     *   - sort (string, default 'timestamp')
     *   - direction (string, default 'desc')
     *   - deleted (int, 0=not-deleted, 1=both, 2=only-deleted)
     *   - flatten (bool) object attributes as rows of their own
     *   - category (string|null)
     *   - type (string|null)
     *   - toIDS (int|null, 1=yes, 2=no)
     *   - correlation, feed, warning, analystData (int|null, 1=has related
     *     events / feed hits / warninglist hits / analyst data, 2=has none)
     *   - seen (int|null, 1=has a first or last seen date, 2=has neither)
     *   - tags (string|string[]|null) exact tag names
     *   - galaxy (string|null) galaxy type, any of its clusters
     *   - org (string|null) creator org name of the event a row belongs to
     *   - searchFor (string|null) substring search over value, uuid and
     *     comment
     *   - eventIds (int[]|null) extended / extending view: every event whose
     *     attributes belong in the list. $eventId stays the primary one.
     *   - focus (string|null) attribute uuid: without an explicit page, open
     *     the page holding it
     * @return array ['Attribute' => [...], 'total' => int]
     */
    public function fetchPaginatedAttributes(
        array $user,
        $eventId,
        array $options = []
    ) {
        $page = max(1, (int)($options['page'] ?? 1));
        $limit = min(500, max(1, (int)($options['limit'] ?? 60)));
        $sort = $options['sort'] ?? 'timestamp';
        $direction = (
            isset($options['direction']) &&
            strtolower($options['direction']) === 'asc'
        ) ? 'ASC' : 'DESC';

        $allowedSortFields = [
            'id', 'uuid', 'type', 'category', 'value',
            'to_ids', 'timestamp', 'distribution', 'comment',
            'first_seen', 'last_seen', 'event_id',
        ];
        if (!in_array($sort, $allowedSortFields, true)) {
            $sort = 'timestamp';
        }

        // In an extended / extending view the list spans every event merged
        // into it. $eventId stays the primary one: enrichment (correlations,
        // feed hits) is still resolved against the event you are looking at.
        $eventIds = empty($options['eventIds'])
            ? [(int)$eventId]
            : array_values(array_unique(array_map(
                'intval', (array)$options['eventIds']
            )));

        // Creator org: only tells rows apart in an extended view, where the
        // merged events can come from different organisations.
        if (!empty($options['org'])) {
            $eventIds = $this->__eventIdsOfOrg($eventIds, $options['org']);
        }

        // Base conditions
        $conditions = [
            'Attribute.event_id' => $eventIds,
        ];
        if (empty($options['flatten'])) {
            $conditions['Attribute.object_id'] = 0;
        }

        // Deleted filter
        $deleted = (int)($options['deleted'] ?? 0);
        if ($deleted === 1) {
            $conditions['Attribute.deleted'] = [0, 1];
        } elseif ($deleted === 2) {
            $conditions['Attribute.deleted'] = 1;
        } else {
            $conditions['Attribute.deleted'] = 0;
        }
        if ($deleted !== 0 && !$user['Role']['perm_sync']) {
            // soft-deleted data is only shown to the event owner, as in fetchEvent()
            $ownDeleted = [
                'Attribute.deleted' => 1,
                $this->eventOwnerSubquery('Attribute') . ' = ' . (int)$user['org_id'],
            ];
            unset($conditions['Attribute.deleted']);
            $conditions[] = $deleted === 1
                ? ['OR' => ['Attribute.deleted' => 0, 'AND' => $ownDeleted]]
                : $ownDeleted;
        }

        // Optional filters
        if (!empty($options['category'])) {
            $conditions['Attribute.category'] = $options['category'];
        }
        if (!empty($options['type'])) {
            $conditions['Attribute.type'] = $options['type'];
        }
        if (isset($options['toIDS']) && $options['toIDS'] != 0) {
            $conditions['Attribute.to_ids'] =
                $options['toIDS'] == 2 ? 0 : 1;
        }
        if (isset($options['distribution']) && $options['distribution'] !== '') {
            $conditions['Attribute.distribution'] = (int)$options['distribution'];
        }
        if (!empty($options['searchFor'])) {
            // Same reach as the classic event view's filter had: a value, a UUID
            // or a comment, so a deep link onto one attribute resolves as
            // well as free text does. Appended at the top level, not under
            // 'AND' - the ACL block below writes $conditions['AND'][0]['OR']
            // by index and would overwrite anything sitting there.
            $needle = '%' . $options['searchFor'] . '%';
            $conditions[] = ['OR' => [
                'Attribute.value LIKE' => $needle,
                'Attribute.uuid LIKE' => $needle,
                'Attribute.comment LIKE' => $needle,
            ]];
        }

        $analystData = (int)($options['analystData'] ?? 0);
        if ($analystData === 1 || $analystData === 2) {
            $conditions[] = $this->Attribute->analystDataCondition(
                $user,
                $analystData === 1
            );
        }
        $narrower = (int)($options['narrower'] ?? 0);
        if ($narrower === 1 || $narrower === 2) {
            $conditions[] = $this->__narrowerAttributeCondition($eventId, $narrower === 1);
        }
        $seen = (int)($options['seen'] ?? 0);
        if ($seen === 1 || $seen === 2) {
            $conditions[] = $this->__seenCondition('Attribute', $seen === 1);
        }
        if (!empty($options['tags'])) {
            $conditions[] = $this->Attribute->tagCondition(
                $options['tags'], null, $eventIds
            );
        }
        if (!empty($options['galaxy'])) {
            $conditions[] = $this->Attribute->tagCondition(
                null, $options['galaxy'], $eventIds
            );
        }

        // Proposals filter. The toggle narrows the list down to what carries
        // a pending proposal instead of merely flagging it, so an attribute
        // without one drops out. Standalone "new attribute" proposals have no
        // attribute to match and are added as rows by __attachProposals().
        if (!empty($options['proposal'])) {
            $proposedIds = $this->proposedAttributeIds($eventIds);
            $conditions['Attribute.id'] =
                empty($proposedIds) ? [-1] : $proposedIds;
        }

        // Distribution-based ACL for non-site-admins
        $isSiteAdmin = $user['Role']['perm_site_admin'];
        if (!$isSiteAdmin) {
            $sgids = $this->SharingGroup->authorizedIds($user);
            $attributeCondSelect = $this->eventOwnerSubquery('Attribute');
            $conditions['AND'][0]['OR'] = [
                ['AND' => [
                    'Attribute.distribution >' => 0,
                    'Attribute.distribution !=' => 4,
                ]],
                ['AND' => [
                    'Attribute.distribution' => 4,
                    'Attribute.sharing_group_id' => $sgids,
                ]],
                $attributeCondSelect . ' = ' . (int)$user['org_id'],
            ];
            if (!empty($options['flatten'])) {
                // object attributes are only in the list when flattening, and
                // they still have to pass the object's own distribution ACL
                $objectCondSelect = $this->eventOwnerSubquery('Object');
                $objectAcl = $this->subQueryGenerator(
                    $this->Object,
                    [
                        'fields' => ['Object.id'],
                        'recursive' => -1,
                        'conditions' => [
                            'Object.event_id' => $eventIds,
                            'OR' => [
                                ['AND' => [
                                    'Object.distribution >' => 0,
                                    'Object.distribution !=' => 4,
                                ]],
                                ['AND' => [
                                    'Object.distribution' => 4,
                                    'Object.sharing_group_id' => $sgids,
                                ]],
                                $objectCondSelect . ' = ' . (int)$user['org_id'],
                            ],
                        ],
                    ],
                    'Attribute.object_id'
                );
                $conditions['AND'][] = [
                    'OR' => [
                        'Attribute.object_id' => 0,
                        $objectAcl[0],
                    ],
                ];
            }
        }

        // One resolve for the count, the page and the warninglist hits
        $conditions = $this->Attribute->loadAttributeValue()->rewriteConditions(
            $conditions, $this->Attribute->alias
        );

        // Warninglist filter. Kept last so the hit set is resolved against the
        // fully built (and ACL-restricted) condition set.
        if (!empty($options['warninglist'])) {
            $conditions['Attribute.id'] =
                $this->__attributeIdsMatchingWarninglist(
                    $conditions,
                    (int)$options['warninglist']
                );
        }

        // Yes/no filters on what __enrichAttributes() computes (1 = has, 2 =
        // has not). Same reason as above for resolving them last.
        $hitFilters = [];
        foreach (['warning', 'feed', 'correlation'] as $hitKey) {
            $hitValue = (int)($options[$hitKey] ?? 0);
            if ($hitValue === 1 || $hitValue === 2) {
                $hitFilters[$hitKey] = $hitValue === 1;
            }
        }
        if (!empty($hitFilters)) {
            $conditions['Attribute.id'] =
                $this->__attributeIdsMatchingHits(
                    $user, $eventId, $conditions, $hitFilters
                );
        }

        $fields = [
            'Attribute.id',
            'Attribute.type',
            'Attribute.category',
            'Attribute.value',
            'Attribute.to_ids',
            'Attribute.uuid',
            'Attribute.event_id',
            'Attribute.distribution',
            'Attribute.timestamp',
            'Attribute.comment',
            'Attribute.sharing_group_id',
            'Attribute.deleted',
            'Attribute.disable_correlation',
            'Attribute.first_seen',
            'Attribute.last_seen',
            'Attribute.object_id',
            'Attribute.object_relation',
        ];

        // Count total (for pagination metadata)
        $total = $this->Attribute->find('count', [
            'conditions' => $conditions,
            'recursive' => -1,
        ]);

        // Standalone proposals are rows of their own, so they belong in the
        // total: without them a page holding nothing else reports an empty
        // list while __attachProposals() is about to render them.
        if (!empty($options['proposal'])) {
            $total += $this->ShadowAttribute->find('count', [
                'conditions' => $this->__newProposalConditions(
                    $eventIds, $options
                ),
                'recursive' => -1,
            ]);
        }

        // A deep link onto one attribute opens the page holding it. The value
        // column is not one the lookup below can compare on.
        if (!empty($options['focus']) && empty($options['page']) && $sort !== 'value') {
            $page = $this->__pageHolding(
                $this->Attribute, $conditions, ['Attribute.uuid' => $options['focus']],
                $sort, $direction, $limit
            ) ?? $page;
        }

        // Fetch page
        $attributes = $this->Attribute->find('all', [
            'conditions' => $conditions,
            'fields' => $fields,
            'recursive' => -1,
            // The id as a tiebreaker: attributes saved in the same second
            // share a timestamp, and without it PostgreSQL returns them in
            // whatever physical order they happen to have - which changes
            // when a row is updated - where MySQL happens to keep insertion
            // order. Callers and tests read attributes[0] as "the first one".
            'order' => ['Attribute.' . $sort => $direction, 'Attribute.id' => 'ASC'],
            'limit' => $limit,
            'offset' => ($page - 1) * $limit,
        ]);

        // Flatten CakePHP nested format
        $flat = [];
        foreach ($attributes as $a) {
            $flat[] = $a['Attribute'];
        }

        // A row from an object names it
        $objectIds = array_unique(array_filter(array_map(
            'intval', array_column($flat, 'object_id')
        )));
        if (!empty($objectIds)) {
            $objectNames = $this->Object->find('list', [
                'conditions' => ['Object.id' => array_values($objectIds)],
                'fields' => ['Object.id', 'Object.name'],
                'recursive' => -1,
            ]);
            foreach ($flat as &$attribute) {
                $objectId = (int)$attribute['object_id'];
                if (isset($objectNames[$objectId])) {
                    $attribute['Object'] = [
                        'id' => $objectId,
                        'name' => $objectNames[$objectId],
                    ];
                }
            }
            unset($attribute);
        }

        // Bulk-load tags for fetched attributes
        if (!empty($flat)) {
            $attributeIds = array_column($flat, 'id');
            $ats = $this->Attribute->AttributeTag->find('all', [
                'conditions' => [
                    'AttributeTag.attribute_id' => $attributeIds,
                ],
                'fields' => [
                    'AttributeTag.id',
                    'AttributeTag.attribute_id',
                    'AttributeTag.tag_id',
                    'AttributeTag.local',
                    'AttributeTag.relationship_type',
                ],
                'recursive' => -1,
            ]);

            // Group by attribute_id
            $tagsByAttr = [];
            $tagIds = [];
            foreach ($ats as $at) {
                $row = $at['AttributeTag'];
                $tagsByAttr[$row['attribute_id']][] = $row;
                $tagIds[$row['tag_id']] = true;
            }

            // Fetch tag details in one query
            $tagsById = [];
            if (!empty($tagIds)) {
                $tags = $this->EventTag->Tag->find('all', [
                    'recursive' => -1,
                    'conditions' => [
                        'Tag.id' => array_keys($tagIds),
                    ],
                ]);
                foreach ($tags as $tag) {
                    $tagsById[$tag['Tag']['id']] = $tag['Tag'];
                }
            }

            // Attach to attributes
            foreach ($flat as &$attribute) {
                $attribute['AttributeTag'] = [];
                if (!empty($tagsByAttr[$attribute['id']])) {
                    foreach ($tagsByAttr[$attribute['id']] as $at) {
                        $tag = $tagsById[$at['tag_id']] ?? null;
                        if ($tag) {
                            $at['Tag'] = $tag;
                            $attribute['AttributeTag'][] = $at;
                        }
                    }
                }
            }
            unset($attribute);
        }

        // Move is_galaxy tags into an ['Galaxy'] array.
        $flat = $this->attributeGalaxiesFromTags($flat, $user);

        // Attach SharingGroup names for distribution==4
        $sgIdsNeeded = [];
        foreach ($flat as $attribute) {
            if (
                (int)$attribute['distribution'] === 4 &&
                !empty($attribute['sharing_group_id'])
            ) {
                $sgIdsNeeded[$attribute['sharing_group_id']] = true;
            }
        }
        if (!empty($sgIdsNeeded)) {
            $sgs = $this->SharingGroup->find('all', [
                'conditions' => [
                    'SharingGroup.id' => array_keys($sgIdsNeeded),
                ],
                'fields' => ['SharingGroup.id', 'SharingGroup.name'],
                'recursive' => -1,
            ]);
            $sgNames = [];
            foreach ($sgs as $sg) {
                $sgNames[$sg['SharingGroup']['id']] =
                    $sg['SharingGroup']['name'];
            }
            foreach ($flat as &$attribute) {
                if (
                    (int)$attribute['distribution'] === 4 &&
                    isset($sgNames[$attribute['sharing_group_id']])
                ) {
                    $attribute['SharingGroup'] = [
                        'name' => $sgNames[
                            $attribute['sharing_group_id']
                        ],
                    ];
                }
            }
            unset($attribute);
        }

        $enriched = $this->__enrichAttributes(
            $flat, $user, $eventId, $eventIds
        );
        $attributesOut = $enriched['attributes'];

        // Proposals (shadow attributes): when requested, attach pending
        // proposed edits/deletions inline on their target attribute and
        // surface standalone "new attribute" proposals as their own rows.
        // Done after enrichment so proposals don't pick up attribute-id
        // based correlations / sightings.
        if (!empty($options['proposal'])) {
            $attributesOut = $this->__attachProposals(
                $attributesOut, $eventIds, $page, $options
            );
        }

        return [
            'Attribute' => $attributesOut,
            'total' => (int)$total,
            'page' => $page,
            'limit' => $limit,
            'sightings_csv' =>
                $enriched['sightings_csv'],
        ];
    }

    /**
     * Ids of the attributes of $eventIds that carry a pending proposal, i.e.
     * a proposed edit or deletion (ShadowAttribute.old_id = attribute id).
     *
     * Standalone "new attribute" proposals (old_id = 0) target no attribute
     * and are deliberately left out.
     *
     * @param array $eventIds
     * @return array Attribute ids, empty when the events hold no proposal
     */
    public function proposedAttributeIds(array $eventIds)
    {
        return $this->ShadowAttribute->find('column', [
            'fields' => ['ShadowAttribute.old_id'],
            'conditions' => [
                'ShadowAttribute.event_id' => $eventIds,
                'ShadowAttribute.deleted' => 0,
                'ShadowAttribute.old_id !=' => 0,
            ],
            'unique' => true,
            'order' => false,
        ]);
    }

    /**
     * Ids of the objects of $eventIds holding at least one attribute with a
     * pending proposal — what the objects index shows while its Proposals
     * filter is on.
     *
     * $attrDeleted is the deleted scope of the attributes the index is about
     * to render. Passing it keeps the selection honest: a proposal on a
     * soft-deleted attribute must not pull in an object whose card will then
     * show no proposal at all, because that attribute is filtered out of it.
     *
     * @param array $eventIds
     * @param array $attrDeleted condition on Attribute.deleted
     * @return array Object ids, empty when there is none
     */
    public function objectIdsWithProposals(
        array $eventIds,
        array $attrDeleted = ['Attribute.deleted' => 0]
    ) {
        $proposedIds = $this->proposedAttributeIds($eventIds);
        if (empty($proposedIds)) {
            return [];
        }
        return $this->Attribute->find('column', [
            'fields' => ['Attribute.object_id'],
            'conditions' => [
                'Attribute.event_id' => $eventIds,
                'Attribute.id' => $proposedIds,
                'Attribute.object_id !=' => 0,
                $attrDeleted,
            ],
            'unique' => true,
            'order' => false,
        ]);
    }

    /**
     * The events of $eventIds whose soft-deleted rows $user may see: the ones
     * its organisation owns, or all of them for a sync user, as fetchEvent().
     *
     * @param array $user
     * @param array $eventIds
     * @return array Event ids
     */
    public function eventIdsShowingDeleted(array $user, array $eventIds)
    {
        if ($user['Role']['perm_sync']) {
            return $eventIds;
        }
        return $this->find('column', [
            'fields' => ['Event.id'],
            'conditions' => [
                'Event.id' => $eventIds,
                'Event.org_id' => $user['org_id'],
            ],
        ]);
    }

    /**
     * Ids of the objects of $eventIds holding at least one soft-deleted
     * attribute. The objects index needs them on top of the soft-deleted
     * objects themselves: a deleted attribute of a live object would
     * otherwise have nowhere left to show while the Deleted filter is on.
     *
     * @param array $eventIds
     * @return array Object ids, empty when there is none
     */
    public function objectIdsWithDeletedAttributes(array $eventIds)
    {
        return $this->Attribute->find('column', [
            'fields' => ['Attribute.object_id'],
            'conditions' => [
                'Attribute.event_id' => $eventIds,
                'Attribute.object_id !=' => 0,
                'Attribute.deleted' => 1,
            ],
            'unique' => true,
            'order' => false,
        ]);
    }

    /**
     * Ids of the attributes selected by $conditions that a given warninglist
     * flags.
     *
     * Warninglist matching cannot be expressed in SQL (lists are cidr / regex
     * / substring / hostname matchers evaluated in PHP), so the candidate set
     * is resolved first and the caller narrows its query down to the ids
     * returned here.
     *
     * @param array $conditions Attribute conditions of the caller's query
     * @param int $warninglistId
     * @return array Attribute ids; [-1] when nothing matches, so that the
     *               caller's query comes back empty rather than unfiltered
     */
    private function __attributeIdsMatchingWarninglist(
        array $conditions,
        $warninglistId
    ) {
        $candidates = $this->Attribute->find('all', [
            'conditions' => $conditions,
            'fields' => [
                'Attribute.id',
                'Attribute.type',
                'Attribute.value',
                'Attribute.to_ids',
            ],
            'recursive' => -1,
        ]);
        if (empty($candidates)) {
            return [-1];
        }

        $flat = [];
        foreach ($candidates as $candidate) {
            $flat[] = $candidate['Attribute'];
        }

        if (!isset($this->Warninglist)) {
            $this->Warninglist = ClassRegistry::init('Warninglist');
        }
        $this->Warninglist->attachWarninglistToAttributes($flat);

        $ids = [];
        foreach ($flat as $attribute) {
            if (empty($attribute['warnings'])) {
                continue;
            }
            foreach ($attribute['warnings'] as $warning) {
                if ((int)$warning['warninglist_id'] === $warninglistId) {
                    $ids[] = $attribute['id'];
                    break;
                }
            }
        }

        return empty($ids) ? [-1] : $ids;
    }

    /**
     * Ids of the attributes selected by $conditions whose warninglist, feed
     * and correlation hits match $wanted, a map of 'warning' / 'feed' /
     * 'correlation' => whether the attribute must have one.
     *
     * @param array $user
     * @param int $eventId primary event, the one correlations are seen from
     * @param array $conditions Attribute conditions of the caller's query
     * @param array $wanted
     * @return array Attribute ids; [-1] when nothing matches
     */
    private function __attributeIdsMatchingHits(
        array $user,
        $eventId,
        array $conditions,
        array $wanted
    ) {
        $ids = [];
        $this->__scanAttributeHits(
            $user, $eventId, $conditions, array_keys($wanted),
            function (array $attribute, array $hits) use ($wanted, &$ids) {
                foreach ($wanted as $key => $mustHave) {
                    if ($hits[$key] !== $mustHave) {
                        return;
                    }
                }
                $ids[] = $attribute['id'];
            }
        );
        return empty($ids) ? [-1] : $ids;
    }

    /**
     * Ids of the objects holding at least one attribute selected by
     * $conditions with a warninglist, feed or correlation hit, per kind.
     *
     * @param array $user
     * @param int $eventId primary event, the one correlations are seen from
     * @param array $conditions Attribute conditions
     * @param array $keys among 'warning', 'feed', 'correlation'
     * @return array key => object ids
     */
    private function __objectIdsWithHits(
        array $user,
        $eventId,
        array $conditions,
        array $keys
    ) {
        $objectIds = array_fill_keys($keys, []);
        $this->__scanAttributeHits(
            $user, $eventId, $conditions, $keys,
            function (array $attribute, array $hits) use ($keys, &$objectIds) {
                foreach ($keys as $key) {
                    if ($hits[$key]) {
                        $objectIds[$key][$attribute['object_id']] = true;
                    }
                }
            }
        );
        return array_map('array_keys', $objectIds);
    }

    /**
     * Walk the attributes selected by $conditions and hand each one, with its
     * warninglist / feed / correlation hits for the asked $keys, to $onRow.
     *
     * Like __attributeIdsMatchingWarninglist(), the hits are computed in PHP
     * (warninglists, the redis feed cache, the correlation ACL), so the
     * candidates are walked in id-ordered batches to keep memory bounded on a
     * very large event.
     *
     * @param array $user
     * @param int $eventId primary event, the one correlations are seen from
     * @param array $conditions Attribute conditions
     * @param array $keys among 'warning', 'feed', 'correlation'
     * @param callable $onRow function (array $attribute, array $hits)
     * @return void
     */
    private function __scanAttributeHits(
        array $user,
        $eventId,
        array $conditions,
        array $keys,
        callable $onRow
    ) {
        $keys = array_flip($keys);
        if (isset($keys['warning']) && !isset($this->Warninglist)) {
            $this->Warninglist = ClassRegistry::init('Warninglist');
        }
        $sgids = isset($keys['correlation'])
            ? $this->SharingGroup->authorizedIds($user)
            : [];

        $lastId = 0;
        do {
            $batchConditions = $conditions;
            $batchConditions['Attribute.id >'] = $lastId;
            $batch = $this->Attribute->find('all', [
                'conditions' => $batchConditions,
                'fields' => [
                    'Attribute.id',
                    'Attribute.object_id',
                    'Attribute.type',
                    'Attribute.value',
                    'Attribute.to_ids',
                    'Attribute.disable_correlation',
                ],
                'order' => ['Attribute.id' => 'ASC'],
                'limit' => 5000,
                'recursive' => -1,
            ]);
            if (empty($batch)) {
                break;
            }
            $flat = array_column($batch, 'Attribute');
            unset($batch);
            $lastId = (int)end($flat)['id'];

            if (isset($keys['warning'])) {
                $this->Warninglist->attachWarninglistToAttributes($flat);
            }
            if (isset($keys['feed'])) {
                $flat = $this->__attachFeedAndServerHits(
                    $flat, $user, $eventId
                );
            }
            $correlations = isset($keys['correlation'])
                ? $this->Attribute->Correlation->getAttributeCorrelations(
                    $user, $eventId, $sgids, array_column($flat, 'id')
                )
                : [];

            foreach ($flat as $attribute) {
                $onRow($attribute, [
                    'warning' => !empty($attribute['warnings']),
                    'feed' => !empty($attribute['Feed'])
                        || !empty($attribute['Server'])
                        || !empty($attribute['FeedHit']),
                    'correlation' => !empty($correlations[$attribute['id']]),
                ]);
            }
        } while (count($flat) === 5000);
    }

    /**
     * The events of $eventIds created by the organisation named $orgName.
     *
     * @param array $eventIds
     * @param string $orgName
     * @return array event ids; [-1] when none
     */
    private function __eventIdsOfOrg(array $eventIds, $orgName)
    {
        return $this->find('column', [
            'fields' => ['Event.id'],
            'conditions' => [
                'Event.id' => $eventIds,
                'Orgc.name' => $orgName,
            ],
            'joins' => [[
                'table' => 'organisations',
                'alias' => 'Orgc',
                'type' => 'INNER',
                'conditions' => ['Orgc.id = Event.orgc_id'],
            ]],
        ]) ?: [-1];
    }

    /**
     * Conditions selecting the standalone "new attribute" proposals of an
     * event view (ShadowAttribute.old_id = 0), narrowed by the same column
     * filters as the attribute list itself.
     *
     * Shared by the pagination total and __attachProposals() so the rows that
     * get rendered are exactly the rows that were counted.
     *
     * @param array $eventIds
     * @param array $options viewAttributes filters (category/type/searchFor)
     * @return array
     */
    private function __newProposalConditions(array $eventIds, array $options)
    {
        $conditions = [
            'ShadowAttribute.event_id' => $eventIds,
            'ShadowAttribute.old_id' => 0,
            'ShadowAttribute.deleted' => 0,
        ];
        // A standalone proposal proposes a *new* attribute, so it is not part
        // of what the deleted-only filter asks for. Selecting nothing here
        // keeps the total and the rendered rows in step either way.
        if ((int)($options['deleted'] ?? 0) === 2) {
            $conditions['ShadowAttribute.id'] = -1;
        }
        if (!empty($options['category'])) {
            $conditions['ShadowAttribute.category'] = $options['category'];
        }
        if (!empty($options['type'])) {
            $conditions['ShadowAttribute.type'] = $options['type'];
        }
        if (isset($options['toIDS']) && $options['toIDS'] != 0) {
            $conditions['ShadowAttribute.to_ids'] =
                $options['toIDS'] == 2 ? 0 : 1;
        }
        // A proposal carries no tag, hit or analyst data of its own, so a
        // filter asking for one leaves it out.
        $requiresSomething = !empty($options['tags'])
            || !empty($options['galaxy']);
        foreach (['correlation', 'feed', 'warning', 'analystData'] as $key) {
            if ((int)($options[$key] ?? 0) === 1) {
                $requiresSomething = true;
            }
        }
        if ($requiresSomething) {
            $conditions['ShadowAttribute.id'] = -1;
        }
        $seen = (int)($options['seen'] ?? 0);
        if ($seen === 1 || $seen === 2) {
            $conditions[] = $this->__seenCondition('ShadowAttribute', $seen === 1);
        }
        if (!empty($options['searchFor'])) {
            $needle = '%' . $options['searchFor'] . '%';
            $conditions[] = ['OR' => [
                'ShadowAttribute.value1 LIKE' => $needle,
                'ShadowAttribute.uuid LIKE' => $needle,
                'ShadowAttribute.comment LIKE' => $needle,
            ]];
        }
        return $conditions;
    }

    /**
     * Attach pending proposals to a page of attributes for the event view.
     *
     * - Proposed edits / deletions (ShadowAttribute.old_id = attribute id)
     *   are attached inline on their target attribute as ['ShadowAttribute'].
     * - Standalone "new attribute" proposals (ShadowAttribute.old_id = 0) are
     *   normalised into attribute-shaped rows (flagged is_proposal) and
     *   prepended to the list. They are only surfaced on page 1 so they are
     *   not duplicated across pagination.
     *
     * @param array $attributes Enriched, flat attribute rows for the page
     * @param int|string $eventId
     * @param int $page Current page number
     * @param array $options viewAttributes filters (category/type/searchFor)
     * @return array
     */
    /**
     * @param array $attributes
     * @param array $eventIds every event in the (possibly extended) view
     * @param int   $page
     * @param array $options
     * @return array
     */
    private function __attachProposals(array $attributes, array $eventIds, $page, array $options)
    {
        // Pending proposed edits / deletions for attributes on this page.
        $attrIds = array_column($attributes, 'id');
        $editsByAttr = [];
        if (!empty($attrIds)) {
            $edits = $this->ShadowAttribute->find('all', [
                'conditions' => [
                    'ShadowAttribute.old_id' => $attrIds,
                    'ShadowAttribute.event_id' => $eventIds,
                    'ShadowAttribute.deleted' => 0,
                ],
                'recursive' => -1,
            ]);
            foreach ($edits as $e) {
                $editsByAttr[$e['ShadowAttribute']['old_id']][] = $e['ShadowAttribute'];
            }
        }

        // Standalone proposed-new attributes (old_id = 0), first page only.
        $newProposals = [];
        if ((int)$page === 1) {
            $newProposals = $this->ShadowAttribute->find('all', [
                'conditions' => $this->__newProposalConditions(
                    $eventIds, $options
                ),
                'recursive' => -1,
                'order' => ['ShadowAttribute.timestamp DESC'],
            ]);
        }

        if (empty($editsByAttr) && empty($newProposals)) {
            return $attributes;
        }

        // Resolve proposer org names for everything we are about to render.
        $orgIds = [];
        foreach ($editsByAttr as $list) {
            foreach ($list as $sa) {
                $orgIds[$sa['org_id']] = true;
            }
        }
        foreach ($newProposals as $p) {
            $orgIds[$p['ShadowAttribute']['org_id']] = true;
        }
        $orgNames = [];
        if (!empty($orgIds)) {
            $orgModel = ClassRegistry::init('Organisation');
            $orgNames = $orgModel->find('list', [
                'conditions' => ['Organisation.id' => array_keys($orgIds)],
                'fields' => ['Organisation.id', 'Organisation.name'],
                'recursive' => -1,
            ]);
        }

        $decorate = function ($sa) use ($orgNames) {
            $sa['org_name'] = $orgNames[$sa['org_id']] ?? $sa['org_id'];
            return $sa;
        };

        // Attach inline edit / delete proposals.
        foreach ($attributes as &$attr) {
            if (!empty($editsByAttr[$attr['id']])) {
                $attr['ShadowAttribute'] = array_map($decorate, $editsByAttr[$attr['id']]);
            }
        }
        unset($attr);

        // Prepend standalone proposed-new attribute rows.
        $rows = [];
        foreach ($newProposals as $p) {
            $sa = $decorate($p['ShadowAttribute']);
            $rows[] = [
                'id' => $sa['id'],
                'event_id' => $sa['event_id'],
                'category' => $sa['category'],
                'type' => $sa['type'],
                'value' => $sa['value'],
                'to_ids' => $sa['to_ids'],
                'uuid' => $sa['uuid'],
                'comment' => $sa['comment'],
                'timestamp' => $sa['timestamp'],
                'first_seen' => $sa['first_seen'] ?? null,
                'last_seen' => $sa['last_seen'] ?? null,
                'deleted' => 0,
                'disable_correlation' => 0,
                'AttributeTag' => [],
                'ShadowAttribute' => [],
                'RelatedAttribute' => [],
                'Sighting' => [],
                'is_proposal' => true,
                'proposal_id' => $sa['id'],
                'proposal_type' => 'new',
                'proposal_org_id' => $sa['org_id'],
                'proposal_org_name' => $sa['org_name'],
            ];
        }

        return array_merge($rows, $attributes);
    }

    /**
     * Object conditions for the attribute filters of the objects index.
     *
     * category / type / tags / galaxy must all hold for one same attribute.
     * The yes/no filters ask whether any attribute of the object has the
     * property, so "No" keeps an object none of whose attributes has it.
     *
     * @param array $user
     * @param int $eventId primary event, the one correlations are seen from
     * @param array $eventIds
     * @param array $attrScope conditions on the attributes an object shows
     * @param array $options fetchPaginatedObjects() options
     * @return array conditions to add to the object query
     */
    /**
     * @param int $eventId
     * @return int[] the event's distribution and sharing group id
     */
    private function __eventDistribution($eventId)
    {
        $event = $this->find('first', [
            'conditions' => ['Event.id' => $eventId],
            'fields' => ['Event.distribution', 'Event.sharing_group_id'],
            'recursive' => -1,
        ]);
        return [
            (int)($event['Event']['distribution'] ?? 0),
            (int)($event['Event']['sharing_group_id'] ?? 0),
        ];
    }

    /**
     * Conditions on an element's own distribution that share it more
     * narrowly than its event, as EventOverviewTool::isNarrower() counts
     * them; null when the event leaves nothing narrower.
     *
     * @param string $alias Attribute or Object
     * @param int $eventDist
     * @param int $eventSg
     * @return array|null
     */
    private function __narrowerThanEvent($alias, $eventDist, $eventSg)
    {
        if ($eventDist === 0) {
            return null;
        }
        if ($eventDist === 4) {
            return ['OR' => [
                $alias . '.distribution' => 0,
                'AND' => [
                    $alias . '.distribution' => 4,
                    $alias . '.sharing_group_id !=' => $eventSg,
                ],
            ]];
        }
        return [$alias . '.distribution' => array_merge(range(0, $eventDist - 1), [4])];
    }

    /**
     * Attributes shared more narrowly than their event: by their own
     * distribution, or by inheriting it from a narrower object.
     *
     * @param int $eventId
     * @param bool $wanted false for the complement
     * @return array|string
     */
    private function __narrowerAttributeCondition($eventId, $wanted)
    {
        list($eventDist, $eventSg) = $this->__eventDistribution($eventId);
        $own = $this->__narrowerThanEvent('Attribute', $eventDist, $eventSg);
        if ($own === null) {
            return $wanted ? '1 = 0' : '1 = 1';
        }
        $inNarrowerObject = $this->subQueryGenerator(
            $this->Object,
            [
                'fields' => ['Object.id'],
                'conditions' => $this->__narrowerThanEvent('Object', $eventDist, $eventSg),
            ],
            'Attribute.object_id'
        )[0];
        $match = ['OR' => [
            $own,
            ['AND' => ['Attribute.distribution' => 5, $inNarrowerObject]],
        ]];
        return $wanted ? $match : ['NOT' => $match];
    }

    /**
     * A row carrying a first or a last seen date or, $dated false, neither.
     */
    private function __seenCondition($alias, $dated)
    {
        $either = ['OR' => [
            $alias . '.first_seen IS NOT NULL',
            $alias . '.last_seen IS NOT NULL',
        ]];
        return $dated ? $either : ['NOT' => $either];
    }

    private function __objectAttributeFilterConditions(
        array $user,
        $eventId,
        array $eventIds,
        array $attrScope,
        array $options
    ) {
        $holding = function (array $attrConditions, $negate = false) {
            return $this->subQueryGenerator(
                $this->Attribute,
                [
                    'fields' => ['Attribute.object_id'],
                    'conditions' => $attrConditions,
                ],
                'Object.id',
                $negate
            )[0];
        };
        $conditions = [];

        $matching = $attrScope;
        foreach (['category', 'type'] as $key) {
            if (!empty($options[$key])) {
                $matching['Attribute.' . $key] = $options[$key];
            }
        }
        if (!empty($options['tags'])) {
            $matching[] = $this->Attribute->tagCondition(
                $options['tags'], null, $eventIds
            );
        }
        if (!empty($options['galaxy'])) {
            $matching[] = $this->Attribute->tagCondition(
                null, $options['galaxy'], $eventIds
            );
        }
        if ($matching !== $attrScope) {
            $conditions[] = $holding($matching);
        }

        $yesNo = function ($key) use ($options) {
            $value = (int)($options[$key] ?? 0);
            return ($value === 1 || $value === 2) ? $value === 1 : null;
        };

        $toIds = $yesNo('toIDS');
        if ($toIds !== null) {
            $conditions[] = $holding(
                $attrScope + ['Attribute.to_ids' => 1],
                !$toIds
            );
        }

        $narrower = $yesNo('narrower');
        if ($narrower !== null) {
            list($eventDist, $eventSg) = $this->__eventDistribution($eventId);
            $objectOwn = $this->__narrowerThanEvent('Object', $eventDist, $eventSg);
            if ($objectOwn === null) {
                $conditions[] = $narrower ? '1 = 0' : '1 = 1';
            } else {
                $narrowerAttributes = $attrScope;
                $narrowerAttributes[] = $this->__narrowerThanEvent('Attribute', $eventDist, $eventSg);
                $match = ['OR' => [$objectOwn, $holding($narrowerAttributes)]];
                $conditions[] = $narrower ? $match : ['NOT' => $match];
            }
        }

        // Dated as the Timeline tab dates an object: by its own seen dates or
        // by any of the attributes it shows.
        $seen = $yesNo('seen');
        if ($seen !== null) {
            // A correlated scalar subquery rather than IN (...), which the
            // optimiser materialises over the whole attributes table: this
            // stays one object_id lookup per object of the event.
            $datedAttributes = $attrScope;
            $datedAttributes[] = 'Attribute.object_id = Object.id';
            $datedAttributes[] = $this->__seenCondition('Attribute', true);
            $holdsDated = '(' . $this->getDataSource()->buildStatement([
                'fields' => ['1'],
                'table' => $this->Attribute->table,
                'alias' => 'Attribute',
                'conditions' => $datedAttributes,
                'limit' => 1,
                'offset' => null,
                'joins' => [],
                'order' => null,
                'group' => null,
            ], $this->Attribute) . ') IS NOT NULL';
            $match = ['OR' => [
                $this->__seenCondition('Object', true),
                $holdsDated,
            ]];
            $conditions[] = $seen ? $match : ['NOT' => $match];
        }

        $analystData = $yesNo('analystData');
        if ($analystData !== null) {
            $ownData = $this->Attribute->analystDataCondition(
                $user, $analystData, 'Object', 'Object.uuid'
            );
            $attrScopeWithData = $attrScope;
            $attrScopeWithData[] = $this->Attribute->analystDataCondition(
                $user, true
            );
            $attributesData = $holding($attrScopeWithData, !$analystData);
            $conditions[] = '(' . $ownData
                . ($analystData ? ' OR ' : ' AND ')
                . $attributesData . ')';
        }

        $hitWanted = [];
        foreach (['warning', 'feed', 'correlation'] as $key) {
            if ($yesNo($key) !== null) {
                $hitWanted[$key] = $yesNo($key);
            }
        }
        if (!empty($hitWanted)) {
            $withHits = $this->__objectIdsWithHits(
                $user, $eventId, $attrScope, array_keys($hitWanted)
            );
            foreach ($hitWanted as $key => $mustHave) {
                if ($mustHave) {
                    $conditions[] = ['Object.id' => $withHits[$key] ?: [-1]];
                } elseif (!empty($withHits[$key])) {
                    $conditions[] = ['NOT' => ['Object.id' => $withHits[$key]]];
                }
            }
        }

        return $conditions;
    }

    /**
     * The page of a paginated list that holds one row, read under the list's
     * own conditions and order ($sort, then id ascending).
     *
     * @param Model $model the list's model
     * @param array $conditions the list's conditions
     * @param array $row conditions picking the row out of the list
     * @param string $sort
     * @param string $direction ASC or DESC
     * @param int $limit
     * @return int|null null when the row is not in the list
     */
    private function __pageHolding(Model $model, array $conditions, array $row, $sort, $direction, $limit)
    {
        $alias = $model->alias;
        $match = $conditions;
        $match[] = $row;
        $found = $model->find('first', [
            'conditions' => $match,
            'fields' => [$alias . '.id', $alias . '.' . $sort],
            'recursive' => -1,
        ]);
        $value = $found[$alias][$sort] ?? null;
        if ($value === null) {
            return null;
        }
        $before = $conditions;
        $before[] = ['OR' => [
            $alias . '.' . $sort . ($direction === 'DESC' ? ' >' : ' <') => $value,
            'AND' => [
                $alias . '.' . $sort => $value,
                $alias . '.id <' => $found[$alias]['id'],
            ],
        ]];
        $position = $model->find('count', ['conditions' => $before, 'recursive' => -1]);
        return intdiv($position, $limit) + 1;
    }

    /**
     * Fetch paginated objects for a given event, with
     * distribution-based ACL on both the object and its
     * nested attributes. Includes attribute tags and
     * proposals inline.
     *
     * @param array $user
     * @param int   $eventId
     * @param array $options  Keys:
     *   - page (int, default 1)
     *   - limit (int, default 60)
     *   - sort (string, default 'timestamp')
     *   - direction (string, default 'desc')
     *   - deleted (int, 0/1/2)
     *   - name (string|null) object template name filter
     *   - object (int|null) one object, by id
     *   - meta-category (string|null)
     *   - searchFor (string|null) substring search over the object's own
     *     uuid / name / comment and its attributes' values and uuids
     *   - category, type, tags, galaxy: an object stays when one of its
     *     attributes matches them all
     *   - toIDS, correlation, feed, warning, analystData (1=at least one of
     *     its attributes has it, 2=none has; analyst data counts the object's
     *     own as well)
     *   - seen (int|null, 1=the object or one of its attributes has a first
     *     or last seen date, 2=none has)
     *   - org (string|null) creator org name of the object's event
     *   - eventIds (int[]|null) extended / extending view: every event whose
     *     objects belong in the list
     *   - focus (string|null) attribute uuid: without an explicit page, open
     *     the page holding its object
     * @return array ['Object' => [...], 'total' => int]
     */
    public function fetchPaginatedObjects(
        array $user,
        $eventId,
        array $options = []
    ) {
        $page = max(1, (int)($options['page'] ?? 1));
        $limit = min(500, max(1, (int)($options['limit'] ?? 60)));
        $sort = $options['sort'] ?? 'timestamp';
        $direction = (
            isset($options['direction']) &&
            strtolower($options['direction']) === 'asc'
        ) ? 'ASC' : 'DESC';

        $allowedSortFields = [
            'id', 'uuid', 'name', 'meta-category',
            'timestamp', 'distribution', 'comment',
            'first_seen', 'last_seen',
        ];
        if (!in_array($sort, $allowedSortFields, true)) {
            $sort = 'timestamp';
        }

        $isSiteAdmin = $user['Role']['perm_site_admin'];

        // In an extended / extending view the list spans every event merged into it.
        $eventIds = empty($options['eventIds'])
            ? [(int)$eventId]
            : array_values(array_unique(array_map(
                'intval', (array)$options['eventIds']
            )));
        // Creator org: only tells objects apart in an extended view.
        if (!empty($options['org'])) {
            $eventIds = $this->__eventIdsOfOrg($eventIds, $options['org']);
        }

        // Object-level conditions
        $conditions = [
            'Object.event_id' => $eventIds,
        ];

        // Deleted filter. 2 is the index's Deleted toggle: it keeps only the
        // objects holding something soft-deleted — the object itself, or one
        // of its attributes, which would otherwise have nowhere left to show.
        //
        // The objects that survive are rendered whole ($attrDeleted), deleted
        // rows highlighted: a deleted object stripped of its live attributes,
        // or a live object down to its single deleted row, reads as data loss.
        //
        // Soft-deleted rows come only from the events whose deleted data the
        // user may see (eventIdsShowingDeleted()).
        $deleted = (int)($options['deleted'] ?? 0);
        $deletedEventIds = $deleted === 0
            ? [] : $this->eventIdsShowingDeleted($user, $eventIds);
        $attrDeleted = $deleted === 0
            ? ['Attribute.deleted' => 0]
            : ['OR' => [
                'Attribute.deleted' => 0,
                'Attribute.event_id' => $deletedEventIds ?: [-1],
            ]];
        if ($deleted === 1) {
            $conditions[] = ['OR' => [
                'Object.deleted' => 0,
                'Object.event_id' => $deletedEventIds ?: [-1],
            ]];
        } elseif ($deleted === 2) {
            $conditions['Object.event_id'] = $deletedEventIds ?: [-1];
            $objectIdsWithDeletedAttrs = empty($deletedEventIds)
                ? [] : $this->objectIdsWithDeletedAttributes($deletedEventIds);
            $conditions[] = ['OR' => [
                'Object.deleted' => 1,
                'Object.id' => empty($objectIdsWithDeletedAttrs)
                    ? [-1] : $objectIdsWithDeletedAttrs,
            ]];
        } else {
            $conditions['Object.deleted'] = 0;
        }

        // Proposals filter: keep only the objects holding an attribute with a
        // pending proposal, rather than flagging them inside the whole list.
        if (!empty($options['proposal'])) {
            $objectIdsWithProposals =
                $this->objectIdsWithProposals($eventIds, $attrDeleted);
            $conditions['Object.id'] = empty($objectIdsWithProposals)
                ? [-1] : $objectIdsWithProposals;
        }

        // Optional filters
        if (!empty($options['name'])) {
            $conditions['Object.name'] = $options['name'];
        }
        if (!empty($options['object'])) {
            $conditions[] = ['Object.id' => (int)$options['object']];
        }
        if (!empty($options['meta-category'])) {
            $conditions['Object.meta-category'] =
                $options['meta-category'];
        }
        if (isset($options['distribution']) && $options['distribution'] !== '') {
            $conditions['Object.distribution'] = (int)$options['distribution'];
        }

        $sgids = $this->SharingGroup->authorizedIds($user);
        // The attributes an object is judged on: the ones it shows.
        $attrScope = [
            'Attribute.event_id' => $eventIds,
            'Attribute.object_id !=' => 0,
            $attrDeleted,
        ];
        if (!$isSiteAdmin) {
            $attrScope[] = ['OR' => [
                ['AND' => [
                    'Attribute.distribution >' => 0,
                    'Attribute.distribution !=' => 4,
                ]],
                ['AND' => [
                    'Attribute.distribution' => 4,
                    'Attribute.sharing_group_id' => $sgids,
                ]],
                $this->eventOwnerSubquery('Attribute') . ' = ' . (int)$user['org_id'],
            ]];
        }
        foreach ($this->__objectAttributeFilterConditions(
            $user, $eventId, $eventIds, $attrScope, $options
        ) as $condition) {
            $conditions[] = $condition;
        }

        // Object distribution ACL for non-site-admins
        if (!$isSiteAdmin) {
            $objectCondSelect = $this->eventOwnerSubquery('Object');
            $conditions['AND'][0]['OR'] = [
                ['AND' => [
                    'Object.distribution >' => 0,
                    'Object.distribution !=' => 4,
                ]],
                ['AND' => [
                    'Object.distribution' => 4,
                    'Object.sharing_group_id' => $sgids,
                ]],
                $objectCondSelect . ' = ' . (int)$user['org_id'],
            ];
        }

        $objectFields = [
            'Object.id',
            'Object.name',
            'Object.meta-category',
            'Object.description',
            'Object.template_uuid',
            'Object.template_version',
            'Object.event_id',
            'Object.uuid',
            'Object.timestamp',
            'Object.distribution',
            'Object.sharing_group_id',
            'Object.comment',
            'Object.deleted',
            'Object.first_seen',
            'Object.last_seen',
        ];

        // If searchFor is set, keep the objects that match it themselves or
        // hold at least one matching attribute among those they show. Matching
        // a UUID on either side is what lets a deep link onto one object, or
        // onto one of its attributes, land on it. The attribute side is read
        // once, for both the count and the page.
        if (!empty($options['searchFor'])) {
            $needle = '%' . $options['searchFor'] . '%';
            $matchingObjectIds = $this->Attribute->find('column', [
                'fields' => ['Attribute.object_id'],
                'conditions' => $attrScope + [
                    'OR' => [
                        'Attribute.value1 LIKE' => $needle,
                        'Attribute.uuid LIKE' => $needle,
                    ],
                ],
                'unique' => true,
                'order' => false,
            ]);
            $conditions[] = ['OR' => [
                'Object.uuid LIKE' => $needle,
                'Object.name LIKE' => $needle,
                'Object.comment LIKE' => $needle,
                'Object.id' => empty($matchingObjectIds) ? [-1] : $matchingObjectIds,
            ]];
        }

        // Count total (for pagination metadata)
        $total = $this->Object->find('count', [
            'conditions' => $conditions,
            'recursive' => -1,
        ]);

        // A deep link onto one of an object's attributes opens the page holding the object
        if (!empty($options['focus']) && empty($options['page'])) {
            $focusObjectId = $this->Attribute->find('first', [
                'conditions' => $attrScope + ['Attribute.uuid' => $options['focus']],
                'fields' => ['Attribute.object_id'],
                'recursive' => -1,
            ]);
            if (!empty($focusObjectId)) {
                $page = $this->__pageHolding(
                    $this->Object, $conditions,
                    ['Object.id' => $focusObjectId['Attribute']['object_id']],
                    $sort, $direction, $limit
                ) ?? $page;
            }
        }

        // Fetch page of objects
        $objects = $this->Object->find('all', [
            'conditions' => $conditions,
            'fields' => $objectFields,
            'recursive' => -1,
            'order' => ['Object.' . $sort => $direction, 'Object.id' => 'ASC'],
            'limit' => $limit,
            'offset' => ($page - 1) * $limit,
        ]);

        if (empty($objects)) {
            return [
                'Object' => [],
                'total' => (int)$total,
                'page' => $page,
                'limit' => $limit,
            ];
        }

        // Collect object IDs for bulk loading of attributes
        $objectIds = [];
        $flat = [];
        foreach ($objects as $o) {
            $obj = $o['Object'];
            $obj['Attribute'] = [];
            $objectIds[] = $obj['id'];
            $flat[$obj['id']] = $obj;
        }

        $fieldOrder = $this->Object->fieldOrderByTemplate(
            array_column($flat, 'template_uuid')
        );

        // Fetch attributes for these objects with ACL, in the deleted scope
        // settled above.
        $attrConditions = [
            'Attribute.event_id' => $eventIds,
            'Attribute.object_id' => $objectIds,
            $attrDeleted,
        ];
        if (!$isSiteAdmin) {
            $attributeCondSelect = $this->eventOwnerSubquery('Attribute');
            $attrConditions['AND'][0]['OR'] = [
                ['AND' => [
                    'Attribute.distribution >' => 0,
                    'Attribute.distribution !=' => 4,
                ]],
                ['AND' => [
                    'Attribute.distribution' => 4,
                    'Attribute.sharing_group_id' => $sgids,
                ]],
                $attributeCondSelect . ' = ' . (int)$user['org_id'],
            ];
        }

        $attrFields = [
            'Attribute.id',
            'Attribute.type',
            'Attribute.category',
            'Attribute.value',
            'Attribute.to_ids',
            'Attribute.uuid',
            'Attribute.event_id',
            'Attribute.object_id',
            'Attribute.object_relation',
            'Attribute.distribution',
            'Attribute.timestamp',
            'Attribute.comment',
            'Attribute.sharing_group_id',
            'Attribute.deleted',
            'Attribute.disable_correlation',
            'Attribute.first_seen',
            'Attribute.last_seen',
        ];

        $attributes = $this->Attribute->find('all', [
            'conditions' => $attrConditions,
            'fields' => $attrFields,
            'recursive' => -1,
            'order' => ['Attribute.object_relation' => 'ASC', 'Attribute.id' => 'ASC'],
        ]);

        // Collect attribute IDs and group by object
        $allAttrIds = [];
        $attrsByObject = [];
        foreach ($attributes as $a) {
            $attr = $a['Attribute'];
            $allAttrIds[] = $attr['id'];
            $attrsByObject[$attr['object_id']][] = $attr;
        }

        // Bulk-load attribute tags
        $tagsByAttr = [];
        $tagsById = [];
        if (!empty($allAttrIds)) {
            $ats = $this->Attribute->AttributeTag->find('all', [
                'conditions' => [
                    'AttributeTag.attribute_id' => $allAttrIds,
                ],
                'fields' => [
                    'AttributeTag.id',
                    'AttributeTag.attribute_id',
                    'AttributeTag.tag_id',
                    'AttributeTag.local',
                    'AttributeTag.relationship_type',
                ],
                'recursive' => -1,
            ]);

            $tagIds = [];
            foreach ($ats as $at) {
                $row = $at['AttributeTag'];
                $tagsByAttr[$row['attribute_id']][] = $row;
                $tagIds[$row['tag_id']] = true;
            }

            if (!empty($tagIds)) {
                $tags = $this->EventTag->Tag->find('all', [
                    'recursive' => -1,
                    'conditions' => [
                        'Tag.id' => array_keys($tagIds),
                    ],
                ]);
                foreach ($tags as $tag) {
                    $tagsById[$tag['Tag']['id']] =
                        $tag['Tag'];
                }
            }
        }

        // Bulk-load proposals (shadow attributes) for attributes in these
        // objects — only when the caller asked for them (proposals toggle).
        $proposalsByAttr = [];
        if (!empty($allAttrIds) && !empty($options['proposal'])) {
            $proposals = $this->ShadowAttribute->find('all', [
                'conditions' => [
                    'ShadowAttribute.old_id' => $allAttrIds,
                    'ShadowAttribute.deleted' => 0,
                ],
                'recursive' => -1,
            ]);
            $orgIds = [];
            foreach ($proposals as $p) {
                $orgIds[$p['ShadowAttribute']['org_id']] = true;
            }
            $orgNames = [];
            if (!empty($orgIds)) {
                $orgModel = ClassRegistry::init('Organisation');
                $orgNames = $orgModel->find('list', [
                    'conditions' => ['Organisation.id' => array_keys($orgIds)],
                    'fields' => ['Organisation.id', 'Organisation.name'],
                    'recursive' => -1,
                ]);
            }
            foreach ($proposals as $p) {
                $sa = $p['ShadowAttribute'];
                $sa['org_name'] = $orgNames[$sa['org_id']] ?? $sa['org_id'];
                $proposalsByAttr[$sa['old_id']][] = $sa;
            }
        }

        // Assemble attributes into objects with tags
        // and proposals
        foreach ($flat as $objId => &$obj) {
            if (!empty($attrsByObject[$objId])) {
                foreach ($attrsByObject[$objId] as &$attr) {
                    // Attach tags
                    $attr['AttributeTag'] = [];
                    if (!empty($tagsByAttr[$attr['id']])) {
                        foreach ($tagsByAttr[$attr['id']] as $at) {
                            $tag = $tagsById[$at['tag_id']]
                                ?? null;
                            if ($tag) {
                                $at['Tag'] = $tag;
                                $attr['AttributeTag'][] = $at;
                            }
                        }
                    }
                    // Attach proposals
                    $attr['ShadowAttribute'] =
                        $proposalsByAttr[$attr['id']] ?? [];
                }
                unset($attr);
                // Highest ui-priority first else keeps the alphabetical order
                $rank = $fieldOrder[$obj['template_uuid']] ?? [];
                if (!empty($rank)) {
                    usort(
                        $attrsByObject[$objId],
                        function ($a, $b) use ($rank) {
                            return ($rank[$a['object_relation']] ?? PHP_INT_MAX)
                                <=> ($rank[$b['object_relation']] ?? PHP_INT_MAX);
                        }
                    );
                }
                $obj['Attribute'] = $attrsByObject[$objId];
            }
        }
        unset($obj);

        /*
         * References, in one query for the whole page rather than one per object:
         * the card header shows how many an object carries and what they point at.
         */
        $references = $this->Object->ObjectReference->find('all', [
            'recursive' => -1,
            'conditions' => [
                'ObjectReference.object_id' => $objectIds,
                'ObjectReference.deleted' => 0,
            ],
            'fields' => [
                'ObjectReference.id',
                'ObjectReference.uuid',
                'ObjectReference.object_id',
                'ObjectReference.referenced_id',
                'ObjectReference.referenced_uuid',
                'ObjectReference.referenced_type',
                'ObjectReference.relationship_type',
                'ObjectReference.comment',
            ],
            'order' => ['ObjectReference.id' => 'ASC'],
        ]);
        $referenceTargets = $this->Object->ObjectReference->describeTargets(
            $user, array_column($references, 'ObjectReference')
        );
        $referencesByObject = [];
        foreach ($references as $reference) {
            $row = $reference['ObjectReference'];
            $row['Target'] = $referenceTargets[$row['referenced_uuid']] ?? null;
            $referencesByObject[$row['object_id']][] = $row;
        }
        foreach ($flat as $objId => &$obj) {
            $obj['ObjectReference'] = $referencesByObject[$objId] ?? [];
        }
        unset($obj);

        // Move each object-attribute's is_galaxy tags into a ['Galaxy'] array
        $galaxyMap = [];
        $galaxyFlat = [];
        foreach ($flat as $objId => $obj) {
            foreach (($obj['Attribute'] ?? []) as $idx => $attr) {
                $galaxyMap[] = [$objId, $idx];
                $galaxyFlat[] = $attr;
            }
        }
        if (!empty($galaxyFlat)) {
            $galaxyFlat = $this->attributeGalaxiesFromTags($galaxyFlat, $user);
            foreach ($galaxyMap as $i => $pos) {
                $flat[$pos[0]]['Attribute'][$pos[1]] = $galaxyFlat[$i];
            }
        }

        // Attach SharingGroup names for distribution==4
        $sgIdsNeeded = [];
        foreach ($flat as $obj) {
            if (
                (int)$obj['distribution'] === 4 &&
                !empty($obj['sharing_group_id'])
            ) {
                $sgIdsNeeded[$obj['sharing_group_id']] = true;
            }
            foreach ($obj['Attribute'] as $attr) {
                if (
                    (int)$attr['distribution'] === 4 &&
                    !empty($attr['sharing_group_id'])
                ) {
                    $sgIdsNeeded[$attr['sharing_group_id']]
                        = true;
                }
            }
        }
        if (!empty($sgIdsNeeded)) {
            $sgs = $this->SharingGroup->find('all', [
                'conditions' => [
                    'SharingGroup.id' =>
                        array_keys($sgIdsNeeded),
                ],
                'fields' => [
                    'SharingGroup.id',
                    'SharingGroup.name',
                ],
                'recursive' => -1,
            ]);
            $sgNames = [];
            foreach ($sgs as $sg) {
                $sgNames[$sg['SharingGroup']['id']] =
                    $sg['SharingGroup']['name'];
            }
            foreach ($flat as &$obj) {
                if (
                    (int)$obj['distribution'] === 4 &&
                    isset($sgNames[$obj['sharing_group_id']])
                ) {
                    $obj['SharingGroup'] = [
                        'name' => $sgNames[
                            $obj['sharing_group_id']
                        ],
                    ];
                }
                foreach ($obj['Attribute'] as &$attr) {
                    if (
                        (int)$attr['distribution'] === 4 &&
                        isset(
                            $sgNames[$attr['sharing_group_id']]
                        )
                    ) {
                        $attr['SharingGroup'] = [
                            'name' => $sgNames[
                                $attr['sharing_group_id']
                            ],
                        ];
                    }
                }
                unset($attr);
            }
            unset($obj);
        }

        // Collect all nested attributes for bulk enrichment
        $allAttrs = [];
        foreach ($flat as $obj) {
            foreach ($obj['Attribute'] as $attr) {
                $allAttrs[$attr['id']] = $attr;
            }
        }

        if (!empty($allAttrs)) {
            $allAttrsFlat = array_values($allAttrs);
            $enriched = $this->__enrichAttributes(
                $allAttrsFlat, $user, $eventId
            );

            // Re-index by ID and redistribute into objects
            $byId = [];
            foreach ($enriched['attributes'] as $attr) {
                $byId[$attr['id']] = $attr;
            }
            foreach ($flat as &$obj) {
                foreach ($obj['Attribute'] as &$attr) {
                    if (isset($byId[$attr['id']])) {
                        $attr = $byId[$attr['id']];
                    }
                }
                unset($attr);
            }
            unset($obj);
        }

        // Analyst data on objects themselves
        $flatValues = array_values($flat);
        $flatValues = $this->Object
            ->attachAnalystDataBulk($flatValues);

        return [
            'Object' => $flatValues,
            'total' => (int)$total,
            'page' => $page,
            'limit' => $limit,
        ];
    }

    /**
     * Attach feed hits, and server hits for the users allowed to see them.
     *
     * @param array $attributes Flat array of attributes
     * @param array $user
     * @param int $eventId
     * @return array
     */
    private function __attachFeedAndServerHits(
        array $attributes,
        array $user,
        $eventId
    ) {
        if (!isset($this->Feed)) {
            $this->Feed = ClassRegistry::init('Feed');
        }
        $eventShell = ['Event' => ['id' => $eventId]];
        $attributes = $this->Feed->attachFeedCorrelations(
            $attributes, $user,
            $eventShell, false, 'Feed'
        );
        if (
            $user['Role']['perm_site_admin'] ||
            $user['org_id'] == Configure::read(
                'MISP.host_org_id'
            ) ||
            Configure::read(
                'MISP.show_server_correlations_for_all_users',
                false
            )
        ) {
            $attributes = $this->Feed
                ->attachFeedCorrelations(
                    $attributes, $user,
                    $eventShell, false, 'Server'
                );
        }
        return $attributes;
    }

    /**
     * Enrich a flat array of attributes with warninglist
     * hits, feed/server correlations, attribute
     * correlations, and sighting data.
     *
     * @param array $attributes Flat array of attributes
     * @param array $user
     * @param int   $eventId
     * @return array [
     *   'attributes' => [...enriched...],
     *   'sightings_csv' => [...]
     * ]
     */
    private function __enrichAttributes(
        array $attributes,
        array $user,
        $eventId,
        array $eventIds = []
    ) {
        if (empty($eventIds)) {
            $eventIds = [(int)$eventId];
        }
        if (empty($attributes)) {
            return [
                'attributes' => [],
                'sightings_csv' => [],
            ];
        }

        // Warninglist hits
        if (!isset($this->Warninglist)) {
            $this->Warninglist = ClassRegistry::init(
                'Warninglist'
            );
        }
        $this->Warninglist->attachWarninglistToAttributes(
            $attributes
        );

        $scanAttachments = $this->loadAttachmentScan()->isEnabled();
        foreach ($attributes as &$attribute) {
            if (($attribute['category'] ?? '') === 'Financial fraud') {
                $attribute = $this->Attribute->attachValidationWarnings($attribute);
            }
            if ($scanAttachments && ($attribute['type'] ?? '') === 'attachment') {
                $attribute['infected'] = $this->loadAttachmentScan()->isInfected(
                    AttachmentScan::TYPE_ATTRIBUTE, $attribute['id']
                );
            }
        }
        unset($attribute);

        $attributes = $this->__attachFeedAndServerHits(
            $attributes, $user, $eventId
        );

        if ($this->Attribute->Correlation->getCorrelationModelName() !== 'OnDemand') {
            $attributes = $this->Attribute->Correlation
                ->attachCorrelationExclusion($attributes);
        }

        // Attribute correlations
        $attributeIds = array_column($attributes, 'id');
        $sgids = $this->SharingGroup->authorizedIds($user);
        $correlations = $this->Attribute->Correlation
            ->getAttributeCorrelations(
                $user, $eventId, $sgids, $attributeIds
            );
        $correlatedOrgIds = [];
        foreach ($correlations as $related) {
            foreach ($related as $entry) {
                if (!empty($entry['org_id'])) {
                    $correlatedOrgIds[$entry['org_id']] = true;
                }
            }
        }
        $orgNames = empty($correlatedOrgIds) ? [] : $this->Orgc->find('list', [
            'conditions' => ['Orgc.id' => array_keys($correlatedOrgIds)],
            'fields' => ['Orgc.id', 'Orgc.name'],
            'recursive' => -1,
        ]);
        foreach ($attributes as &$attribute) {
            $related = $correlations[$attribute['id']] ?? [];
            foreach ($related as &$entry) {
                $entry['org_name'] = $orgNames[$entry['org_id'] ?? 0] ?? null;
            }
            unset($entry);
            $attribute['RelatedAttribute'] = $related;
        }
        unset($attribute);

        // Sighting data. In an extended view a row can belong to any event of
        // the set, so the statistics are asked for all of them at once.
        $orgIdByEvent = $this->find('list', [
            'conditions' => ['Event.id' => $eventIds],
            'fields' => ['Event.id', 'Event.org_id'],
            'recursive' => -1,
        ]);
        $sightingEvents = [];
        foreach ($eventIds as $sightingEventId) {
            $sightingEvents[] = ['Event' => [
                'id' => $sightingEventId,
                'org_id' => $orgIdByEvent[$sightingEventId] ?? null,
            ]];
        }
        $sightingsData = $this->Sighting->eventsStatistic(
            $sightingEvents,
            $user
        );
        foreach ($attributes as &$attribute) {
            $attribute['Sighting'] =
                $sightingsData['data'][$attribute['id']]
                ?? [];
        }
        unset($attribute);

        // Analyst data (notes, opinions, relationships)
        $attributes = $this->Attribute
            ->attachAnalystDataBulk($attributes);

        return [
            'attributes' => $attributes,
            'sightings_csv' => $sightingsData['csv'] ?? [],
        ];
    }

    /**
     * @param array $user
     * @param array $params
     * @param bool $includeOrgc
     * @return array
     */
    public function fetchSimpleEvents(array $user, array $params, $includeOrgc = false)
    {
        $conditions = $this->createEventConditions($user);
        $conditions['AND'][] = $params['conditions'];
        $params = array(
            'conditions' => $conditions,
            'recursive' => -1
        );
        if ($includeOrgc) {
            $params['contain'] = array('Orgc.name');
        }
        return $this->find('all', $params);
    }

    public function fetchEventIds($user, $options)
    {
        // restricting to non-private or same org if the user is not a site-admin.
        $conditions = $this->createEventConditions($user);
        $paramMapping = [
            'from' => 'Event.date >=',
            'to' => 'Event.date <=',
            'last' => 'Event.publish_timestamp >=',
            'timestamp' => 'Event.timestamp >=',
            'publish_timestamp' => 'Event.publish_timestamp >=',
            'first_publication' => 'Event.first_publication >=',
            'eventIdList' => 'Event.id',
        ];
        foreach ($paramMapping as $paramName => $paramLookup) {
            if (isset($options[$paramName])) {
                $conditions['AND'][] = [$paramLookup => $options[$paramName]];
            }
        }
        if (isset($options['list'])) {
            $params = array(
                'conditions' => $conditions,
                'fields' => ['Event.id'],
            );
            $results = $this->find('column', $params);
        } else {
            $params = array(
                'conditions' => $conditions,
                'recursive' => -1,
                'fields' => ['Event.id', 'Event.org_id', 'Event.distribution', 'Event.sharing_group_id'],
            );
            $results = $this->find('all', $params);
        }
        return $results;
    }

    /*
     * Unlike the other fetchers, this one foregoes any ACL checks.
     * the objective is simple: Fetch the given event with all related objects needed for the ZMQ output,
     * standardising on this function for fetching the event to be passed to the pubsub handler
     */
    public function quickFetchEvent($id)
    {
        $event = $this->find('first', array(
            'recursive' => -1,
            'conditions' => array('Event.id' => $id),
            'contain' => array(
                'Orgc' => array(
                    'fields' => array('Orgc.id', 'Orgc.uuid', 'Orgc.name')
                ),
                'EventTag' => array(
                    'Tag' => array('fields' => array('Tag.id', 'Tag.name', 'Tag.colour', 'Tag.exportable'))
                )
            )
        ));
        return $event;
    }

    /**
     * An event as the AI module receives it: the REST representation of
     * /events/view, as the given user sees it.
     *
     * @param array $user
     * @param int $id
     * @return array|null ['Event' => ...], or null when the event does not
     *         exist or is not visible to the user
     */
    public function fetchEventForAi(array $user, $id)
    {
        // Correlations are noise for a language model and can be large.
        $events = $this->fetchEvent($user, [
            'eventid' => (int)$id,
            'includeAllTags' => true,
            'includeEventCorrelations' => false,
        ]);
        if (empty($events[0])) {
            return null;
        }
        App::uses('JSONConverterTool', 'Tools');
        return JSONConverterTool::convert($events[0], !empty($user['Role']['perm_site_admin']), true);
    }

    /**
     * Whether the user may modify the event. Mirror of
     * ACLComponent::canModifyEvent() for model and worker code, where the
     * component is not available.
     *
     * @param array $user
     * @param array $event with an Event key holding orgc_id and user_id
     * @return bool
     */
    public function userCanModifyEvent(array $user, array $event)
    {
        if (!empty($user['Role']['perm_site_admin'])) {
            return true;
        }
        if ($this->isProtectedFromSyncUser($user, $event)) {
            return false;
        }
        if (!empty($user['Role']['perm_modify_org']) && $event['Event']['orgc_id'] == $user['org_id']) {
            return true;
        }
        if (!empty($user['Role']['perm_modify']) && $event['Event']['user_id'] == $user['id']) {
            return true;
        }
        return false;
    }

    /**
     * A sync user that is neither a site admin nor an internal sync user may
     * change a protected event only through events/edit with a valid
     * signature: every other write path refuses it.
     *
     * @param array $user
     * @param array $event with an Event key; `protected` is looked up when missing
     * @return bool
     */
    public function isProtectedFromSyncUser(array $user, array $event)
    {
        if (
            empty($user['Role']['perm_sync']) ||
            !empty($user['Role']['perm_site_admin']) ||
            !empty($user['Role']['perm_sync_internal'])
        ) {
            return false;
        }
        // Many callers load the event with a short field list.
        if (array_key_exists('protected', $event['Event'])) {
            return (bool)$event['Event']['protected'];
        }
        if (empty($event['Event']['id'])) {
            return true;
        }
        return $this->hasAny(['Event.id' => $event['Event']['id'], 'Event.protected' => 1]);
    }

    /**
     * @param array $user
     * @param array $event with an Event key
     * @throws ForbiddenException
     */
    public function assertNotProtectedFromSyncUser(array $user, array $event)
    {
        if ($this->isProtectedFromSyncUser($user, $event)) {
            throw new ForbiddenException(__('This event is protected: a sync user may change it only through events/edit with a valid signature.'));
        }
    }

    /**
     * Split the tag names of a module answer (results.Tag) into the two
     * ai-computer-assisted provenance names (Module::AI_PROVENANCE_TAGS,
     * matched case-insensitively, returned in their canonical spelling) and
     * the rest, in the module's order, blanks and duplicates dropped.
     *
     * @param array $tags [{name}, ...] or [name, ...]
     * @return array {provenance: [names], other: [names]}
     */
    public static function splitAiTagNames(array $tags)
    {
        App::uses('Module', 'Model');
        $canonical = [];
        foreach (Module::AI_PROVENANCE_TAGS as $name) {
            $canonical[mb_strtolower($name)] = $name;
        }
        $split = ['provenance' => [], 'other' => []];
        $seen = [];
        foreach ($tags as $tag) {
            $name = is_array($tag) ? ($tag['name'] ?? null) : $tag;
            if (!is_string($name) || trim($name) === '') {
                continue;
            }
            $name = trim($name);
            $key = mb_strtolower($name);
            if (isset($seen[$key])) {
                continue;
            }
            $seen[$key] = true;
            if (isset($canonical[$key])) {
                $split['provenance'][] = $canonical[$key];
            } else {
                $split['other'][] = $name;
            }
        }
        return $split;
    }

    /**
     * The sentence a summary message ends with when the run also tagged the
     * event, empty otherwise.
     *
     * @param array $result an aiSummarize() result
     * @return string
     */
    public static function aiTagsNote(array $result)
    {
        if (empty($result['tags']['attached']) && empty($result['tags']['replaced'])) {
            return '';
        }
        $note = ' ' . __('Event tagged %s.', implode(', ', $result['tags']['attached']));
        if (!empty($result['tags']['replaced'])) {
            $note .= ' ' . __('Replaced %s.', implode(', ', $result['tags']['replaced']));
        }
        return $note;
    }

    /**
     * The lower-cased `namespace:predicate=` prefix of a machine tag, or
     * null for a tag without a value. Two tags sharing the prefix are values
     * of the same predicate.
     *
     * @param string $name
     * @return string|null
     */
    public static function aiTagPredicatePrefix($name)
    {
        $equals = strpos($name, '=');
        $colon = strpos($name, ':');
        if ($equals === false || $colon === false || $colon > $equals) {
            return null;
        }
        return mb_strtolower(substr($name, 0, $equals + 1));
    }

    /**
     * Attach the tags of a module answer (results.Tag) to the event.
     *
     * The two provenance names go through Tag::captureAiProvenanceTags()
     * (rows guaranteed, no tag-editor permission needed). Both predicates of
     * the ai-computer-assisted taxonomy are exclusive and a fresh AI write
     * makes the event's AI content unreviewed again, so a sibling value
     * already on the event (say review-level="human-reviewed") is replaced,
     * not kept next to the new one. Any other name follows the normal rules:
     * captureTag() (creation needs perm_tag_editor, reserved tags refused)
     * and the taxonomy exclusivity check, as an accepted A3 suggestion does.
     * Idempotent: a tag already on the event is skipped. Does not unpublish;
     * the caller's write already did, or decides.
     *
     * @param array $user
     * @param int $eventId
     * @param array $results the module's results block
     * @param bool $local attach (and replace) as local tags
     * @return array {attached: [names], replaced: [names], skipped: [names], failed: {name: reason}}
     */
    public function aiAttachResultTags(array $user, $eventId, array $results, $local = false)
    {
        $eventId = (int)$eventId;
        $local = (bool)$local;
        $outcome = ['attached' => [], 'replaced' => [], 'skipped' => [], 'failed' => []];
        $split = self::splitAiTagNames(isset($results['Tag']) && is_array($results['Tag']) ? $results['Tag'] : []);
        if (empty($split['provenance']) && empty($split['other'])) {
            return $outcome;
        }
        $Tag = $this->EventTag->Tag;
        $ids = [];
        if (!empty($split['provenance'])) {
            foreach ($Tag->captureAiProvenanceTags($user) as $name => $id) {
                if (in_array($name, $split['provenance'], true)) {
                    $ids[$name] = $id;
                }
            }
        }
        foreach ($split['other'] as $name) {
            $ids[$name] = $Tag->captureTag(['name' => $name], $user);
        }
        $current = $this->EventTag->find('all', [
            'conditions' => ['EventTag.event_id' => $eventId],
            'contain' => ['Tag' => ['fields' => ['Tag.id', 'Tag.name']]],
            'fields' => ['EventTag.id', 'EventTag.tag_id', 'EventTag.local'],
            'recursive' => -1,
        ]);
        $eventTagNames = [];
        foreach ($current as $row) {
            if (!empty($row['Tag']['name'])) {
                $eventTagNames[] = $row['Tag']['name'];
            }
        }
        $Taxonomy = ClassRegistry::init('Taxonomy');
        $log = $this->loadLog();
        foreach ($ids as $name => $tagId) {
            if (!$tagId) {
                $outcome['failed'][$name] = __('the tag does not exist or is reserved for another organisation or user');
                continue;
            }
            if (in_array($name, $split['provenance'], true)) {
                $prefix = self::aiTagPredicatePrefix($name);
                foreach ($current as $row) {
                    $rowName = isset($row['Tag']['name']) ? $row['Tag']['name'] : '';
                    if ((int)$row['EventTag']['tag_id'] === (int)$tagId || (bool)$row['EventTag']['local'] !== $local) {
                        continue;
                    }
                    if ($prefix === null || self::aiTagPredicatePrefix($rowName) !== $prefix) {
                        continue;
                    }
                    if ($this->EventTag->detachTagFromEvent($eventId, $row['EventTag']['tag_id'], $local)) {
                        $outcome['replaced'][] = $rowName;
                        $eventTagNames = array_values(array_diff($eventTagNames, [$rowName]));
                        $log->createLogEntry(
                            $user,
                            'tag',
                            'Event',
                            $eventId,
                            sprintf('Removed%s tag (%s) "%s" from event (%s)', $local ? ' local' : '', $row['EventTag']['tag_id'], $rowName, $eventId),
                            sprintf('Replaced by the AI provenance tag "%s"', $name)
                        );
                    }
                }
            } elseif (!$Taxonomy->checkIfNewTagIsAllowedByTaxonomy($name, $eventTagNames)) {
                $outcome['failed'][$name] = __('refused by taxonomy exclusivity against the event\'s tags');
                continue;
            }
            $nothingToChange = false;
            if (!$this->EventTag->attachTagToEvent($eventId, ['id' => $tagId, 'local' => $local], $nothingToChange)) {
                $outcome['failed'][$name] = __('the tag could not be attached');
                continue;
            }
            if ($nothingToChange) {
                $outcome['skipped'][] = $name;
                continue;
            }
            $outcome['attached'][] = $name;
            $eventTagNames[] = $name;
            $log->createLogEntry(
                $user,
                'tag',
                'Event',
                $eventId,
                sprintf('Attached%s tag (%s) "%s" to event (%s)', $local ? ' local' : '', $tagId, $name, $eventId),
                sprintf('Event (%s) tagged as Tag (%s)%s by the AI module', $eventId, $tagId, $local ? ' locally' : '')
            );
        }
        return $outcome;
    }

    /**
     * A4 — ask the AI module for the indicators it reads out of the event's
     * reports (use-case infoextraction) and hand back what MISP would save:
     * the module's new attributes and objects, MISP core format, normalised
     * like any misp_standard import (handleMispFormatFromModuleResult(): the
     * module's comment, to_ids and Tag[] kept, category and distribution
     * filled). The two provenance tag rows are guaranteed here so the tags
     * on every element survive the save whoever the user is. Only
     * results.Attribute and results.Object are read; results.Event is the
     * module's processed copy and is ignored. Nothing is written.
     *
     * @param array $user
     * @param int $eventId
     * @param array|null $onlyReportUuids send only these reports (the workflow node's
     *        loop guard); null sends every report the user may read
     * @return array {Event: {...}, Attribute: [...], Object: [...], rejected: [{type, value, reason}], metadata: [...]}
     * @throws NotFoundException|ForbiddenException|MethodNotAllowedException|Exception with a user-facing message
     */
    public function aiExtractIndicators(array $user, $eventId, ?array $onlyReportUuids = null)
    {
        $event = $this->fetchSimpleEvent($user, $eventId);
        if (empty($event)) {
            throw new NotFoundException(__('Invalid event.'));
        }
        if (!$this->userCanModifyEvent($user, $event)) {
            throw new ForbiddenException(__('You do not have permission to modify this event.'));
        }
        $data = $this->fetchEventForAi($user, $eventId);
        if (empty($data)) {
            throw new NotFoundException(__('Invalid event.'));
        }
        $reports = 0;
        $kept = [];
        foreach (isset($data['Event']['EventReport']) ? $data['Event']['EventReport'] : [] as $report) {
            if (!empty($report['deleted'])) {
                continue;
            }
            if ($onlyReportUuids !== null && !in_array($report['uuid'] ?? '', $onlyReportUuids, true)) {
                continue;
            }
            $kept[] = $report;
            $reports++;
        }
        $data['Event']['EventReport'] = $kept;
        if ($reports === 0) {
            // The module would answer nothing and still burn an LLM call.
            throw new MethodNotAllowedException(__('The event has no report to extract indicators from.'));
        }
        $this->Module = ClassRegistry::init('Module');
        $metadata = [];
        $results = $this->Module->queryAI('infoextraction', $data, null, $metadata);
        $answer = ['results' => [
            'Attribute' => isset($results['Attribute']) && is_array($results['Attribute']) ? $results['Attribute'] : [],
            'Object' => isset($results['Object']) && is_array($results['Object']) ? $results['Object'] : [],
        ]];
        $resolved = $this->handleMispFormatFromModuleResult($answer);
        $resolved['Event'] = $event['Event'];
        $resolved['Attribute'] = isset($resolved['Attribute']) ? $resolved['Attribute'] : [];
        $resolved['Object'] = isset($resolved['Object']) ? $resolved['Object'] : [];
        $resolved['rejected'] = isset($metadata['rejected']) && is_array($metadata['rejected']) ? array_values($metadata['rejected']) : [];
        $resolved['metadata'] = $metadata;
        if (!empty($resolved['Attribute']) || !empty($resolved['Object'])) {
            $this->EventTag->Tag->captureAiProvenanceTags($user);
        }
        return $resolved;
    }

    /**
     * A4 — save an extraction (what aiExtractIndicators() returned, or the
     * subset a review kept) onto the event through the module-result path
     * every import module uses: tags captured per element, an element already
     * on the event recovered rather than duplicated, one unpublish.
     *
     * @param array $user
     * @param int $eventId
     * @param array $resolved {Attribute, Object, rejected?}
     * @return array {message: the saver's report, attributes, objects, rejected}
     */
    public function aiApplyExtraction(array $user, $eventId, array $resolved)
    {
        $counts = self::aiExtractionCounts($resolved);
        $message = $this->processModuleResultsData(
            $user,
            [
                'Attribute' => isset($resolved['Attribute']) ? $resolved['Attribute'] : [],
                'Object' => isset($resolved['Object']) ? $resolved['Object'] : [],
            ],
            (int)$eventId,
            'extracted by ai_connector'
        );
        return ['message' => (string)$message] + $counts;
    }

    /**
     * A4 — direct apply: query and save in one go (worker, workflow node,
     * REST). An empty answer writes nothing.
     *
     * @param array $user
     * @param int $eventId
     * @param array|null $onlyReportUuids see aiExtractIndicators()
     * @return array {message, attributes, objects, rejected}
     */
    public function aiExtractAndApply(array $user, $eventId, ?array $onlyReportUuids = null)
    {
        $resolved = $this->aiExtractIndicators($user, $eventId, $onlyReportUuids);
        if (empty($resolved['Attribute']) && empty($resolved['Object'])) {
            return ['message' => '', 'attributes' => 0, 'objects' => 0, 'rejected' => count($resolved['rejected'])];
        }
        return $this->aiApplyExtraction($user, $eventId, $resolved);
    }

    /**
     * A4 — background job when MISP.background_jobs is on (cake Event
     * aiSummarize <user> extract <event> <job>), inline otherwise.
     *
     * @param array $user
     * @param int $eventId
     * @return array {job_id} or the result of aiExtractAndApply()
     */
    public function aiExtractIndicatorsRouter(array $user, $eventId)
    {
        if (Configure::read('MISP.background_jobs')) {
            $job = ClassRegistry::init('Job');
            $jobId = $job->createJob(
                $user,
                Job::WORKER_DEFAULT,
                'ai_extract_indicators',
                'Event: ' . (int)$eventId,
                __('Waiting for the AI module.')
            );
            $this->getBackgroundJobsTool()->enqueue(
                BackgroundJobsTool::DEFAULT_QUEUE,
                BackgroundJobsTool::CMD_EVENT,
                ['aiSummarize', $user['id'], 'extract', (int)$eventId, $jobId],
                true,
                $jobId
            );
            return ['job_id' => $jobId];
        }
        return $this->aiExtractAndApply($user, $eventId);
    }

    /**
     * The report uuids named in extraction comments ("extracted by
     * ai_connector from EventReport <uuid>[, <uuid>]…", whatever follows).
     * Pure.
     *
     * @param array $comments attribute comments
     * @return array unique uuids, lower-cased
     */
    public static function aiParseExtractedReportUuids(array $comments)
    {
        $uuids = [];
        foreach ($comments as $comment) {
            if (!is_string($comment) || stripos($comment, 'extracted by ai_connector from EventReport') !== 0) {
                continue;
            }
            if (preg_match_all('/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i', $comment, $matches)) {
                foreach ($matches[0] as $uuid) {
                    $uuids[strtolower($uuid)] = true;
                }
            }
        }
        return array_keys($uuids);
    }

    /**
     * The reports of an event an extraction already ran on: every uuid an
     * attribute comment of the event cites (the workflow node's loop guard).
     *
     * @param int $eventId
     * @return array uuids
     */
    public function aiExtractedReportUuids($eventId)
    {
        $comments = $this->Attribute->find('column', [
            'conditions' => [
                'Attribute.event_id' => (int)$eventId,
                'Attribute.deleted' => 0,
                'Attribute.comment LIKE' => 'extracted by ai_connector from EventReport %',
            ],
            'fields' => ['Attribute.comment'],
        ]);
        return self::aiParseExtractedReportUuids($comments);
    }

    /**
     * Counts of an extraction: attributes (plain and inside objects), objects
     * and the candidates the module rejected. Pure.
     *
     * @param array $resolved {Attribute, Object, rejected}
     * @return array {attributes, objects, rejected}
     */
    public static function aiExtractionCounts(array $resolved)
    {
        $attributes = isset($resolved['Attribute']) && is_array($resolved['Attribute']) ? count($resolved['Attribute']) : 0;
        $objects = isset($resolved['Object']) && is_array($resolved['Object']) ? $resolved['Object'] : [];
        foreach ($objects as $object) {
            $attributes += isset($object['Attribute']) && is_array($object['Attribute']) ? count($object['Attribute']) : 0;
        }
        return [
            'attributes' => $attributes,
            'objects' => count($objects),
            'rejected' => isset($resolved['rejected']) && is_array($resolved['rejected']) ? count($resolved['rejected']) : 0,
        ];
    }

    /**
     * The sentence a direct apply answers with: what the module added, what
     * it dropped, and the saver's own report when something went wrong.
     *
     * @param array $result of aiExtractAndApply()
     * @return string
     */
    public static function aiExtractionMessage(array $result)
    {
        $attributes = (int)($result['attributes'] ?? 0);
        $objects = (int)($result['objects'] ?? 0);
        $rejected = (int)($result['rejected'] ?? 0);
        if ($attributes === 0 && $objects === 0) {
            $message = __('The AI module found no new indicator in the event\'s reports.');
        } else {
            $message = __n('%s indicator added by the AI module', '%s indicators added by the AI module', $attributes, $attributes);
            if ($objects) {
                $message .= ' ' . __n('(%s object)', '(%s objects)', $objects, $objects);
            }
            $message .= '.';
        }
        if ($rejected) {
            $message .= ' ' . __n('%s candidate rejected by the module.', '%s candidates rejected by the module.', $rejected, $rejected);
        }
        $saver = isset($result['message']) ? trim((string)$result['message']) : '';
        if ($saver !== '' && stripos($saver, 'could not be saved') !== false) {
            $message .= ' ' . $saver;
        }
        return $message;
    }

    /**
     * Summarise an event with the AI module: queued as a background job, or
     * run at once when background jobs are off.
     *
     * @param array $user
     * @param int $eventId
     * @return array ['job_id' => int] when queued, else what aiSummarize() returns
     * @throws Exception see aiSummarize()
     */
    public function aiSummarizeRouter(array $user, $eventId)
    {
        if (Configure::read('MISP.background_jobs')) {
            $job = ClassRegistry::init('Job');
            $jobId = $job->createJob(
                $user,
                Job::WORKER_DEFAULT,
                'ai_summarize_event',
                'Event: ' . (int)$eventId,
                __('Waiting for the AI module.')
            );
            $this->getBackgroundJobsTool()->enqueue(
                BackgroundJobsTool::DEFAULT_QUEUE,
                BackgroundJobsTool::CMD_EVENT,
                ['aiSummarize', $user['id'], 'event', (int)$eventId, $jobId],
                true,
                $jobId
            );
            return ['job_id' => $jobId];
        }
        return $this->aiSummarize($user, $eventId);
    }

    /**
     * Summarise an event with the AI module and attach the answer as a new
     * event report, as the given user: the read and edit checks are applied
     * here again so that a worker writes with the requesting user's rights,
     * and the report is added the way the UI adds one (the event is
     * unpublished).
     *
     * @param array $user
     * @param int $eventId
     * @return array ['report_id' => int, 'name' => string]
     * @throws NotFoundException|ForbiddenException|Exception with a user-facing message
     */
    public function aiSummarize(array $user, $eventId)
    {
        $event = $this->fetchSimpleEvent($user, $eventId);
        if (empty($event)) {
            throw new NotFoundException(__('Invalid event.'));
        }
        if (!$this->userCanModifyEvent($user, $event)) {
            throw new ForbiddenException(__('You do not have permission to modify this event.'));
        }
        $data = $this->fetchEventForAi($user, $eventId);
        if (empty($data)) {
            throw new NotFoundException(__('Invalid event.'));
        }
        $this->Module = ClassRegistry::init('Module');
        $results = $this->Module->queryAI('summarization_on_event', $data);
        $answer = isset($results['EventReport']) && is_array($results['EventReport']) ? $results['EventReport'] : [];
        if (empty($answer['content']) || !is_string($answer['content'])) {
            throw new Exception(__('The AI module returned no report.'));
        }
        $name = isset($answer['name']) && is_string($answer['name']) ? trim($answer['name']) : '';
        if ($name === '') {
            $name = __('AI summary of event %s', $eventId);
        }
        $name = mb_substr($name, 0, 255);
        $errors = $this->EventReport->addReport($user, [
            'name' => $name,
            'content' => $answer['content'],
            'distribution' => 5,
        ], $eventId);
        if (!empty($errors)) {
            throw new Exception(__('The AI summary could not be saved as a report: %s', json_encode($errors)));
        }
        // The module marks what it produced (the two ai-computer-assisted
        // tags for the event); the report save above already unpublished.
        $tags = $this->aiAttachResultTags($user, $eventId, $results);
        return ['report_id' => (int)$this->EventReport->id, 'name' => $name, 'tags' => $tags];
    }

    /**
     * Status of one AI tag suggestion (aiRecommendTags): why a row can or
     * cannot be accepted. Only AI_TAG_OK rows are attachable.
     */
    const AI_TAG_OK = 'ok',
        AI_TAG_PRESENT = 'present',
        AI_TAG_NEEDS_TAG_EDITOR = 'needs_tag_editor',
        AI_TAG_UNKNOWN_CLUSTER = 'unknown_cluster',
        AI_TAG_RESTRICTED = 'restricted',
        AI_TAG_LOCAL_ONLY = 'local_only',
        AI_TAG_EXCLUSIVE = 'exclusive';

    /**
     * User-facing reason for a suggestion status.
     *
     * @param string $status one of the AI_TAG_* constants
     * @return string
     */
    public static function aiTagStatusText($status)
    {
        switch ($status) {
            case self::AI_TAG_OK:
                return '';
            case self::AI_TAG_PRESENT:
                return __('already on the event');
            case self::AI_TAG_NEEDS_TAG_EDITOR:
                return __('unknown tag, creating it needs the tag editor permission');
            case self::AI_TAG_UNKNOWN_CLUSTER:
                return __('no galaxy cluster with this name');
            case self::AI_TAG_RESTRICTED:
                return __('tag reserved for another organisation or user');
            case self::AI_TAG_LOCAL_ONLY:
                return __('tag can only be attached as a local tag');
            case self::AI_TAG_EXCLUSIVE:
                return __('not allowed by taxonomy exclusivity');
        }
        return (string)$status;
    }

    /**
     * Pure classification of the AI module's tag suggestions against what the
     * instance holds: one row per distinct name (case-insensitive, first
     * spelling kept), in the module's order. No lookups happen here; the
     * caller supplies what it found.
     *
     * A galaxy-cluster name (`misp-galaxy:…`) is bound through its cluster:
     * with a cluster it is attachable even without a tag row (the attach
     * creates the tag from the cluster), without a cluster and without a tag
     * row it is refused rather than created as a bare galaxy-looking tag.
     *
     * @param array $names the suggested names, in order
     * @param array $tags existing tags keyed by lower-cased name:
     *        [id, name, colour, is_galaxy, local_only, usable]
     * @param array $clusters visible galaxy clusters keyed by lower-cased
     *        tag_name: [id, local_only]
     * @param array $eventTagNames names of the tags already on the event
     * @param bool $canCreate whether unknown tags may be created (perm_tag_editor)
     * @param bool $local whether the attach will be local
     * @param callable|null $exclusive fn(string $name, array $eventTagNames): bool,
     *        the taxonomy exclusivity check; null skips it
     * @return array rows: name, colour (null when unknown), exists, is_galaxy,
     *         cluster_id, tag_id, status, selectable, reason
     */
    public static function classifyAiTagSuggestions(array $names, array $tags, array $clusters, array $eventTagNames, $canCreate, $local, ?callable $exclusive = null)
    {
        App::uses('Tag', 'Model');
        $present = [];
        foreach ($eventTagNames as $eventTagName) {
            $present[mb_strtolower($eventTagName)] = true;
        }
        $rows = [];
        $seen = [];
        foreach ($names as $name) {
            if (!is_string($name)) {
                continue;
            }
            $name = trim($name);
            if ($name === '') {
                continue;
            }
            $key = mb_strtolower($name);
            if (isset($seen[$key])) {
                continue;
            }
            $seen[$key] = true;
            $tag = $tags[$key] ?? null;
            $cluster = $clusters[$key] ?? null;
            $row = [
                'name' => $tag ? $tag['name'] : $name,
                'colour' => $tag ? $tag['colour'] : null,
                'exists' => (bool)$tag,
                'is_galaxy' => $tag ? !empty($tag['is_galaxy']) : (bool)preg_match(Tag::RE_GALAXY, $name),
                'cluster_id' => $cluster ? (int)$cluster['id'] : null,
                'tag_id' => $tag ? (int)$tag['id'] : null,
                'status' => self::AI_TAG_OK,
            ];
            if (isset($present[$key])) {
                $row['status'] = self::AI_TAG_PRESENT;
            } elseif ($tag) {
                if (empty($tag['usable'])) {
                    $row['status'] = self::AI_TAG_RESTRICTED;
                } elseif (!empty($tag['local_only']) && !$local) {
                    $row['status'] = self::AI_TAG_LOCAL_ONLY;
                }
            } elseif ($cluster) {
                if (!empty($cluster['local_only']) && !$local) {
                    $row['status'] = self::AI_TAG_LOCAL_ONLY;
                }
            } elseif ($row['is_galaxy']) {
                $row['status'] = self::AI_TAG_UNKNOWN_CLUSTER;
            } elseif (!$canCreate) {
                $row['status'] = self::AI_TAG_NEEDS_TAG_EDITOR;
            }
            if ($row['status'] === self::AI_TAG_OK && $exclusive !== null && !$exclusive($row['name'], $eventTagNames)) {
                $row['status'] = self::AI_TAG_EXCLUSIVE;
            }
            $row['selectable'] = $row['status'] === self::AI_TAG_OK;
            $row['reason'] = self::aiTagStatusText($row['status']);
            $rows[] = $row;
        }
        return $rows;
    }

    /**
     * The counts of an aiAttachTags() run as one sentence.
     *
     * @param array $result what aiAttachTags() returned
     * @return string
     */
    public static function aiTagResultMessage(array $result)
    {
        $attached = (int)($result['attached'] ?? 0);
        $created = (int)($result['created'] ?? 0);
        $skipped = (int)($result['skipped'] ?? 0);
        $failed = (int)($result['failed'] ?? 0);
        $parts = [];
        $first = __n('%s tag attached', '%s tags attached', $attached, $attached);
        if ($created) {
            $first .= ' (' . __n('%s created', '%s created', $created, $created) . ')';
        }
        $parts[] = $first;
        if ($skipped) {
            $parts[] = __n('%s skipped (already present)', '%s skipped (already present)', $skipped, $skipped);
        }
        if ($failed) {
            $parts[] = __n('%s failed', '%s failed', $failed, $failed);
        }
        $message = implode(', ', $parts) . '.';
        if (!empty($result['local']) && $attached) {
            $message .= ' ' . __('Attached as local tags: you cannot modify this event.');
        }
        if (!empty($result['provenance']['attached'])) {
            $message .= ' ' . __('The event is marked ai-computer-assisted.');
        }
        if (!empty($result['provenance']['replaced'])) {
            $message .= ' ' . __('Replaced %s.', implode(', ', $result['provenance']['replaced']));
        }
        return $message;
    }

    /**
     * Classify tag names for an event as the given user: looks up the tag
     * rows, the galaxy clusters the user can see, the tags already on the
     * event and the taxonomy exclusivity, then hands over to
     * classifyAiTagSuggestions(). Colours of unknown tags are the ones a
     * quickAdd() would give them.
     *
     * @param array $user
     * @param array $event with an Event key holding the id
     * @param array $names
     * @param bool $local whether the attach will be local
     * @return array see classifyAiTagSuggestions()
     */
    public function aiClassifyTagNames(array $user, array $event, array $names, $local)
    {
        $eventId = (int)$event['Event']['id'];
        $Tag = $this->EventTag->Tag; // loads the Tag class for the regex below
        $keys = [];
        $galaxyKeys = [];
        foreach ($names as $name) {
            if (!is_string($name) || trim($name) === '') {
                continue;
            }
            $key = mb_strtolower(trim($name));
            $keys[$key] = true;
            if (preg_match(Tag::RE_GALAXY, $name)) {
                $galaxyKeys[$key] = true;
            }
        }
        $tags = [];
        if (!empty($keys)) {
            $found = $Tag->find('all', [
                'conditions' => ['LOWER(Tag.name)' => array_keys($keys)],
                'recursive' => -1,
                'fields' => ['Tag.id', 'Tag.name', 'Tag.colour', 'Tag.is_galaxy', 'Tag.local_only', 'Tag.org_id', 'Tag.user_id'],
            ]);
            foreach ($found as $tag) {
                $tag = $tag['Tag'];
                $tag['usable'] = !empty($user['Role']['perm_site_admin']) || (
                    in_array((int)$tag['org_id'], [0, (int)$user['org_id']], true) &&
                    in_array((int)$tag['user_id'], [0, (int)$user['id']], true)
                );
                $tags[mb_strtolower($tag['name'])] = $tag;
            }
        }
        $clusters = [];
        if (!empty($galaxyKeys)) {
            $GalaxyCluster = ClassRegistry::init('GalaxyCluster');
            $found = $GalaxyCluster->fetchGalaxyClusters($user, [
                'conditions' => ['LOWER(GalaxyCluster.tag_name)' => array_keys($galaxyKeys)],
                'fields' => ['GalaxyCluster.id', 'GalaxyCluster.tag_name', 'Galaxy.local_only'],
                'contain' => ['Galaxy'],
            ]);
            foreach ($found as $cluster) {
                $clusters[mb_strtolower($cluster['GalaxyCluster']['tag_name'])] = [
                    'id' => (int)$cluster['GalaxyCluster']['id'],
                    'local_only' => !empty($cluster['Galaxy']['local_only']),
                ];
            }
        }
        $eventTagNames = $this->EventTag->find('column', [
            'conditions' => ['EventTag.event_id' => $eventId],
            'contain' => 'Tag',
            'fields' => ['Tag.name'],
            'recursive' => -1,
        ]);
        $Taxonomy = ClassRegistry::init('Taxonomy');
        $exclusive = function ($name, array $tagNames) use ($Taxonomy) {
            return $Taxonomy->checkIfNewTagIsAllowedByTaxonomy($name, $tagNames);
        };
        $rows = self::classifyAiTagSuggestions(
            $names,
            $tags,
            $clusters,
            $eventTagNames,
            !empty($user['Role']['perm_tag_editor']),
            (bool)$local,
            $exclusive
        );
        foreach ($rows as $k => $row) {
            if ($row['colour'] === null) {
                $rows[$k]['colour'] = $Tag->tagColor($row['name']);
            }
        }
        return $rows;
    }

    /**
     * Ask the AI module for tags for an event and classify its answer
     * (A3, synchronous: the suggestions are previewed, nothing is saved).
     *
     * @param array $user
     * @param int $eventId
     * @param bool $local whether an accept would attach local tags
     * @return array {Tag: rows of classifyAiTagSuggestions(), provenance: the
     *         ai-computer-assisted names the module sent along}
     * @throws NotFoundException|Exception with a user-facing message
     */
    public function aiRecommendTags(array $user, $eventId, $local)
    {
        $event = $this->fetchSimpleEvent($user, $eventId);
        if (empty($event)) {
            throw new NotFoundException(__('Invalid event.'));
        }
        $data = $this->fetchEventForAi($user, $eventId);
        if (empty($data)) {
            throw new NotFoundException(__('Invalid event.'));
        }
        $this->Module = ClassRegistry::init('Module');
        $results = $this->Module->queryAI('tag_suggest', $data);
        // The two ai-computer-assisted names the module appends to a
        // non-empty answer are provenance, not suggestions: they are not
        // offered as rows; aiAttachTags() puts them on when a suggestion
        // is accepted.
        $split = self::splitAiTagNames(isset($results['Tag']) && is_array($results['Tag']) ? $results['Tag'] : []);
        return [
            'Tag' => $this->aiClassifyTagNames($user, $event, $split['other'], $local),
            'provenance' => $split['provenance'],
        ];
    }

    /**
     * Attach accepted AI tag suggestions to an event as the given user. The
     * names are classified again here, so what the client sends is bound by
     * the same rules as what it was shown: tags already on the event are
     * skipped, unknown tags are created (perm_tag_editor), galaxy-cluster
     * names are attached through their cluster, and a global attach
     * unpublishes the event once. The caller decides the local flag and the
     * tagging permission.
     *
     * @param array $user
     * @param array $event with an Event key holding the id
     * @param array $names accepted tag names
     * @param bool $local attach as local tags
     * @return array attached, created, skipped, failed, errors (name => reason), local
     * @throws Exception
     */
    public function aiAttachTags(array $user, array $event, array $names, $local)
    {
        $eventId = (int)$event['Event']['id'];
        $local = (bool)$local;
        $provenance = ['attached' => [], 'replaced' => [], 'skipped' => [], 'failed' => []];
        $result = ['attached' => 0, 'created' => 0, 'skipped' => 0, 'failed' => 0, 'errors' => [], 'local' => $local, 'provenance' => $provenance];
        // The provenance names are never suggestions (a client cannot pick
        // them); they go on below, once a suggestion is attached.
        $names = self::splitAiTagNames($names)['other'];
        $rows = $this->aiClassifyTagNames($user, $event, $names, $local);
        if (empty($rows)) {
            return $result;
        }
        $Tag = $this->EventTag->Tag;
        $Taxonomy = ClassRegistry::init('Taxonomy');
        $Galaxy = null;
        $log = $this->loadLog();
        $eventTagNames = $this->EventTag->find('column', [
            'conditions' => ['EventTag.event_id' => $eventId],
            'contain' => 'Tag',
            'fields' => ['Tag.name'],
            'recursive' => -1,
        ]);
        $unpublish = false;
        foreach ($rows as $row) {
            $name = $row['name'];
            if ($row['status'] === self::AI_TAG_PRESENT) {
                $result['skipped']++;
                continue;
            }
            if ($row['status'] !== self::AI_TAG_OK) {
                $result['failed']++;
                $result['errors'][$name] = $row['reason'];
                continue;
            }
            // Tags accepted together are bound by exclusivity too.
            if (!$Taxonomy->checkIfNewTagIsAllowedByTaxonomy($name, $eventTagNames)) {
                $result['failed']++;
                $result['errors'][$name] = self::aiTagStatusText(self::AI_TAG_EXCLUSIVE);
                continue;
            }
            if ($row['cluster_id'] !== null) {
                if ($Galaxy === null) {
                    $Galaxy = ClassRegistry::init('Galaxy');
                }
                try {
                    $outcome = $Galaxy->attachCluster($user, 'event', $event, $row['cluster_id'], $local);
                } catch (Exception $e) {
                    $result['failed']++;
                    $result['errors'][$name] = $e->getMessage();
                    continue;
                }
                if ($outcome === 'Cluster attached.') {
                    $result['attached']++;
                    if (!$row['exists']) {
                        $result['created']++;
                    }
                    $eventTagNames[] = $name;
                } elseif ($outcome === 'Cluster already attached.') {
                    $result['skipped']++;
                } else {
                    $result['failed']++;
                    $result['errors'][$name] = $outcome;
                }
                continue;
            }
            $tagId = $row['tag_id'];
            $created = false;
            if ($tagId === null) {
                $tagId = $Tag->quickAdd($name);
                if (!$tagId) {
                    $result['failed']++;
                    $result['errors'][$name] = __('the tag could not be created: %s', json_encode($Tag->validationErrors));
                    continue;
                }
                $created = true;
            }
            $nothingToChange = false;
            if (!$this->EventTag->attachTagToEvent($eventId, ['id' => $tagId, 'local' => $local], $nothingToChange)) {
                $result['failed']++;
                $result['errors'][$name] = __('the tag could not be attached');
                continue;
            }
            if ($nothingToChange) {
                $result['skipped']++;
                continue;
            }
            $result['attached']++;
            if ($created) {
                $result['created']++;
            }
            $eventTagNames[] = $name;
            if (!$local) {
                $unpublish = true;
            }
            $log->createLogEntry(
                $user,
                'tag',
                'Event',
                $eventId,
                sprintf('Attached%s tag (%s) "%s" to event (%s)', $local ? ' local' : '', $tagId, $name, $eventId),
                sprintf('Event (%s) tagged as Tag (%s)%s', $eventId, $tagId, $local ? ' locally' : '')
            );
        }
        if ($result['attached'] > 0) {
            // What the analyst accepted was AI-suggested: mark the event
            // (Module::AI_PROVENANCE_TAGS, same locality as the suggestions).
            App::uses('Module', 'Model');
            $result['provenance'] = $this->aiAttachResultTags($user, $eventId, ['Tag' => Module::AI_PROVENANCE_TAGS], $local);
        }
        if ($unpublish) {
            $this->unpublishEvent($event);
        }
        return $result;
    }

    //Once the data about the user is gathered from the appropriate sources, fetchEvent is called from the controller or background process.
    // Possible options:
    // eventid: single event ID
    // idList: array with event IDs
    // tags: string with the usual tag syntax
    // from: date string (YYYY-MM-DD)
    // to: date string (YYYY-MM-DD)
    // includeAllTags: true will include the tags that are marked as non-exportable
    // includeAttachments: true will attach the attachments to the attributes in the data field
    /**
     * An event's children come back in insertion order, on every engine: no
     * index hands it back unasked (the planner picks a different composite
     * per event size), and API consumers read attributes[0] as the first one.
     *
     * @param string $alias
     * @return string
     */
    private function childOrder($alias)
    {
        return $alias . '.id ASC';
    }

    public function fetchEvent($user, $options = array(), $useCache = false)
    {
        if (!isset($user['org_id'])) {
            throw new InvalidArgumentException('There was an error with the user account (missing `org_id` field).');
        }
        if (isset($options['Event.id'])) {
            $options['eventid'] = $options['Event.id'];
        }
        if (!isset($options['excludeLocalTags']) && !empty($user['Role']['perm_sync']) && empty($user['Role']['perm_site_admin'])) {
            $options['excludeLocalTags'] = 1;
        }
        if (!isset($options['includeEventCorrelations'])) {
            $options['includeEventCorrelations'] = true;
        }
        if (!isset($options['fetchFullClusters'])) {
            $options['fetchFullClusters'] = true;
        }
        if (!isset($options['fetchFullClusterRelationship'])) {
            $options['fetchFullClusterRelationship'] = false;
        }
        if (!isset($options['includeAnalystData'])) {
            $options['includeAnalystData'] = false;
        } else {
            $options['includeAnalystData'] = !empty($options['includeAnalystData']);
        }
        foreach ($this->possibleOptions as $opt) {
            if (!isset($options[$opt])) {
                $options[$opt] = null;
            }
        }
        $conditions = $this->createEventConditions($user);
        if ($options['eventid']) {
            $conditions['AND'][] = array("Event.id" => $options['eventid']);
        }
        if ($options['eventsExtendingUuid']) {
            if (!is_array($options['eventsExtendingUuid'])) {
                $options['eventsExtendingUuid'] = array($options['eventsExtendingUuid']);
            }
            foreach ($options['eventsExtendingUuid'] as $extendedEvent) {
                $extendedUuids = array();
                if (!Validation::uuid($extendedEvent)) {
                    $eventUuid = $this->find('first', array(
                        'recursive' => -1,
                        'conditions' => array('Event.id' => $extendedEvent),
                        'fields' => array('Event.uuid')
                    ));
                    if (!empty($eventUuid)) {
                        $extendedUuids[] = $eventUuid['Event']['uuid'];
                    }
                } else {
                    $extendedUuids[] = $extendedEvent;
                }
            }
            if (!empty($extendedUuids)) {
                $conditions['AND'][] = array('Event.extends_uuid' => $extendedUuids);
            } else {
                // We've set as a search pattern any event that extends an event and didn't find anything
                // valid, make sure we don't get everything thrown in our face that the user can see.
                $conditions['AND'][] = array('Event.id' => -1);
            }
        }
        $isSiteAdmin = $user['Role']['perm_site_admin'];
        if (isset($options['disableSiteAdmin']) && $options['disableSiteAdmin']) {
            $isSiteAdmin = false;
        }
        $conditionsAttributes = array();
        $conditionsObjects = array();
        $conditionsEventReport = array();

        $flatten = (bool)$options['flatten'];
        // restricting to non-private or same org if the user is not a site-admin.
        $sgids = $this->SharingGroup->authorizedIds($user);
        if (!$isSiteAdmin) {
            // if delegations are enabled, check if there is an event that the current user might see because of the request itself
            if (Configure::read('MISP.delegation')) {
                $delegatedEventIDs = $this->__cachedelegatedEventIDs($user, $useCache);
                $conditions['AND']['OR']['Event.id'] = $delegatedEventIDs;
            }
            $attributeCondSelect = $this->eventOwnerSubquery('Attribute');
            $objectCondSelect = $this->eventOwnerSubquery('Object');
            $eventReportCondSelect = $this->eventOwnerSubquery('EventReport');
            $conditionsAttributes['AND'][0]['OR'] = array(
                array('AND' => array(
                    'Attribute.distribution >' => 0,
                    'Attribute.distribution !=' => 4,
                )),
                array('AND' => array(
                    'Attribute.distribution' => 4,
                    'Attribute.sharing_group_id' => $sgids,
                )),
                $attributeCondSelect . ' = ' . (int)$user['org_id']
            );

            $objectAclCondition = array('OR' => array(
                array('AND' => array(
                    'Object.distribution >' => 0,
                    'Object.distribution !=' => 4,
                )),
                array('AND' => array(
                    'Object.distribution' => 4,
                    'Object.sharing_group_id' => $sgids,
                )),
                $objectCondSelect . ' = ' . (int)$user['org_id']
            ));
            $conditionsObjects['AND'][0] = $objectAclCondition;

            $conditionsEventReport['AND'][0]['OR'] = array(
                array('AND' => array(
                    'EventReport.distribution >' => 0,
                    'EventReport.distribution !=' => 4,
                )),
                array('AND' => array(
                    'EventReport.distribution' => 4,
                    'EventReport.sharing_group_id' => $sgids,
                )),
                $eventReportCondSelect . ' = ' . (int)$user['org_id']
            );
        }
        if (isset($options['distribution'])) {
            $conditions['AND'][] = array('Event.distribution' => $options['distribution']);
            $conditionsAttributes['AND'][] = array('Attribute.distribution' => $options['distribution']);
            $conditionsObjects['AND'][] = array('Object.distribution' => $options['distribution']);
            $conditionsEventReport['AND'][] = array('EventReport.distribution' => $options['distribution']);
        }
        if ($options['sharing_group_id']) {
            $conditions['AND'][] = array('Event.sharing_group_id' => $options['sharing_group_id']);
            $conditionsAttributes['AND'][] = array('Attribute.sharing_group_id' => $options['sharing_group_id']);
            $conditionsObjects['AND'][] = array('Object.sharing_group_id' => $options['sharing_group_id']);
            $conditionsEventReport['AND'][] = array('EventReport.sharing_group_id' => $options['sharing_group_id']);
        }
        if ($options['from']) {
            $conditions['AND'][] = array('Event.date >=' => $options['from']);
        }
        if ($options['to']) {
            $conditions['AND'][] = array('Event.date <=' => $options['to']);
        }
        if ($options['last']) {
            $conditions['AND'][] = array('Event.publish_timestamp >=' => $options['last']);
        }
        if ($options['event_uuid']) {
            $conditions['AND'][] = array('Event.uuid' => $options['event_uuid']);
        }
        if (isset($options['protected'])) {
            $conditions['AND'][] = array('Event.protected' => $options['protected']);
        }
        if (isset($options['published'])) {
            $conditions['AND'][] = array('Event.published' => $options['published']);
        }
        if (isset($options['is_extended'])) {
            $conditions = $this->set_filter_extended($options, $conditions, null);
        }
        if (isset($options['is_extension'])) {
            $conditions = $this->set_filter_extending($options, $conditions, null);
        }
        if ($options['orgc_id']) {
            $conditions['AND'][] = array('Event.orgc_id' => $options['orgc_id']);
        }
        if (!empty($options['includeRelatedTags'])) {
            $options['includeGranularCorrelations'] = 1;
        }
        if (isset($options['ignore']) && empty($options['ignore'])) {
            $conditions['AND'][] = array('Event.published' => 1);
            $conditionsAttributes['AND'][] = array('Attribute.to_ids' => 1);
        }
        $softDeletables = array('Attribute', 'Object', 'EventReport');
        if (isset($options['deleted'])) {
            if (!is_array($options['deleted'])) {
                $options['deleted'] = array($options['deleted']);
            }
            foreach ($options['deleted'] as $deleted_key => $deleted_value) {
                if ($deleted_value === 'only') {
                    $deleted_value = 1;
                }
                $options['deleted'][$deleted_key] = (int)$deleted_value;
            }
            if (!$user['Role']['perm_sync']) {
                foreach ($softDeletables as $softDeletable) {
                    if (in_array(0, $options['deleted'])) {
                        $deletion_subconditions = array(
                            sprintf('%s.deleted', $softDeletable) => 0
                        );
                    } else {
                        $deletion_subconditions = array(
                            '1=0'
                        );
                    }
                    ${'conditions' . $softDeletable . 's'}['AND'][] = array(
                        'OR' => array(
                            'AND' => array(
                                $this->eventOwnerSubquery($softDeletable) . ' = ' . (int)$user['org_id'],
                                "$softDeletable.deleted" => $options['deleted'],
                            ),
                            $deletion_subconditions
                        )
                    );
                }
            } else {
                // MySQL couldn't optimise query, so it is better just skip this condition
                $both = in_array(0, $options['deleted']) && in_array(1, $options['deleted']);
                if (!$both) {
                    foreach ($softDeletables as $softDeletable) {
                        ${'conditions' . $softDeletable . 's'}['AND'][] = [
                            "$softDeletable.deleted" => $options['deleted'],
                        ];
                    }
                }
            }
        } else {
            foreach ($softDeletables as $softDeletable) {
                ${'conditions' . $softDeletable . 's'}['AND'][$softDeletable . '.deleted'] = 0;
            }
        }
        $proposal_conditions = array('OR' => array('ShadowAttribute.deleted' => 0));
        if (isset($options['deleted_proposals'])) {
            if ($isSiteAdmin) {
                $proposal_conditions = array('OR' => array('ShadowAttribute.deleted' => 1));
            } else {
                $proposal_conditions['OR'][] = $this->eventOwnerSubquery('ShadowAttribute') . ' = ' . (int)$user['org_id'];
            }
        }
        if ($options['idList'] && !$options['tags']) {
            $conditions['AND'][] = array('Event.id' => $options['idList']);
        }
        // If we sent any tags along, load the associated tag names for each attribute
        if ($options['tags']) {
            $temp = $this->__generateCachedTagFilters($options['tags']);
            foreach ($temp as $rules) {
                $conditions['AND'][] = $rules;
            }
        }
        if (!empty($options['to_ids']) || $options['to_ids'] === 0) {
            $conditionsAttributes['AND'][] = array('Attribute.to_ids' => $options['to_ids']);
        }
        // Only these attributes and objects, each object with its attributes.
        if (isset($options['elementIds'])) {
            $attributeIds = array_values($options['elementIds']['attributes'] ?? []) ?: [-1];
            $objectIds = array_values($options['elementIds']['objects'] ?? []) ?: [-1];
            $conditionsAttributes['AND'][] = ['OR' => [
                'Attribute.id' => $attributeIds,
                'Attribute.object_id' => $objectIds,
            ]];
            $conditionsObjects['AND'][] = ['Object.id' => $objectIds];
        }

        // removing this for now, we export the to_ids == 0 attributes too, since there is a to_ids field indicating it in the .xml
        // $conditionsAttributes['AND'] = array('Attribute.to_ids =' => 1);
        // Same idea for the published. Just adjust the tools to check for this
        // $conditions['AND'][] = array('Event.published =' => 1);

        // do not expose all the data ...
        $fields = array('Event.id', 'Event.orgc_id', 'Event.org_id', 'Event.date', 'Event.threat_level_id', 'Event.info', 'Event.published', 'Event.uuid', 'Event.attribute_count', 'Event.analysis', 'Event.timestamp', 'Event.distribution', 'Event.proposal_email_lock', 'Event.user_id', 'Event.locked', 'Event.publish_timestamp', 'Event.first_publication', 'Event.sharing_group_id', 'Event.disable_correlation', 'Event.extends_uuid', 'Event.protected');
        $fieldsAtt = array('Attribute.id', 'Attribute.type', 'Attribute.category', 'Attribute.value1_id', 'Attribute.value2_id', 'Attribute.to_ids', 'Attribute.uuid', 'Attribute.event_id', 'Attribute.distribution', 'Attribute.timestamp', 'Attribute.created', 'Attribute.comment', 'Attribute.sharing_group_id', 'Attribute.deleted', 'Attribute.disable_correlation', 'Attribute.object_id', 'Attribute.object_relation', 'Attribute.first_seen', 'Attribute.last_seen');
        $fieldsShadowAtt = array('ShadowAttribute.id', 'ShadowAttribute.type', 'ShadowAttribute.category', 'ShadowAttribute.value1_id', 'ShadowAttribute.value2_id', 'ShadowAttribute.to_ids', 'ShadowAttribute.uuid', 'ShadowAttribute.event_uuid', 'ShadowAttribute.event_id', 'ShadowAttribute.old_id', 'ShadowAttribute.comment', 'ShadowAttribute.org_id', 'ShadowAttribute.proposal_to_delete', 'ShadowAttribute.timestamp', 'ShadowAttribute.first_seen', 'ShadowAttribute.last_seen');
        $fieldsOrg = array('id', 'name', 'uuid', 'local');
        $params = array(
            'conditions' => $conditions,
            'recursive' => 0,
            'fields' => $fields,
            'valueKeys' => ['value'],
            'contain' => array(
                'ThreatLevel' => array(
                        'fields' => array('ThreatLevel.name')
                ),
                'Attribute' => array(
                    'fields' => $fieldsAtt,
                    'conditions' => $conditionsAttributes,
                    'order' => $this->childOrder('Attribute'),
                ),
                'Object' => array(
                    'conditions' => $conditionsObjects,
                    'order' => $this->childOrder('Object'),
                ),
                'ShadowAttribute' => array(
                    'fields' => $fieldsShadowAtt,
                    'conditions' => $proposal_conditions,
                    'Org' => array('fields' => $fieldsOrg),
                    'order' => $this->childOrder('ShadowAttribute'),
                ),
                'EventTag' => array(
                    'order' => $this->childOrder('EventTag'),
                ),
                'EventReport' => array(
                    'conditions' => $conditionsEventReport,
                    'order' => $this->childOrder('EventReport'),
                    'EventReportTag',
                ),
                'CryptographicKey'
            )
        );
        if (!empty($options['excludeLocalTags'])) {
            $params['contain']['EventTag']['conditions'] = array(
                'EventTag.local' => 0
            );
        }
        if ($flatten) {
            if (!$isSiteAdmin) {
                // flattened object attributes still have to pass the object ACL that the
                // dropped Object contain would have enforced - that condition only. The
                // rest of the contain (soft-delete state, the distribution filters) says
                // which objects are listed, not which attributes may be seen.
                $objectAcl = $this->subQueryGenerator(
                    $this->Object,
                    array(
                        'fields' => array('Object.id'),
                        'recursive' => -1,
                        'conditions' => array(
                            'Object.id = Attribute.object_id',
                            $objectAclCondition,
                        ),
                    ),
                    'Attribute.object_id'
                );
                $params['contain']['Attribute']['conditions']['AND'][] = array(
                    'OR' => array(
                        'Attribute.object_id' => 0,
                        $objectAcl[0],
                    ),
                );
            }
            unset($params['contain']['Object']);
        }
        if ($options['noEventReports']) {
            unset($params['contain']['EventReport']);
        }
        if ($options['noShadowAttributes']) {
            unset($params['contain']['ShadowAttribute']);
        }
        if ($options['metadata']) {
            unset($params['contain']['Attribute']);
            unset($params['contain']['ShadowAttribute']);
            unset($params['contain']['Object']);
            unset($params['contain']['EventReport']);
        }
        if (!empty($options['limit'])) {
            $params['limit'] = $options['limit'];
        }
        if (!empty($options['page'])) {
            $params['page'] = $options['page'];
        }
        $this->includeAnalystData = $options['includeAnalystData'];
        $this->includeAnalystDataRecursive = $options['includeAnalystData'];
        if (!empty($options['order'])) {
            $params['order'] = $this->findOrder(
                $options['order'],
                'Event',
                ['id', 'info', 'analysis', 'threat_level_id', 'distribution', 'timestamp', 'publish_timestamp']
            );
            // id breaks ties as on the id query (filterEventIds), so a restSearch reply keeps the order its page was cut by
            if (!empty($params['order']) && !preg_grep('/^Event\.id /', $params['order'])) {
                $params['order'][] = 'Event.id ' . explode(' ', end($params['order']))[1];
            }
        } else {
            // No order asked for. MySQL answers an id lookup in id order off
            // the primary key; PostgreSQL answers in heap order, which an
            // UPDATE reshuffles.
            $params['order'] = $this->isMysql() ? false : 'Event.id ASC';
        }
        $results = $this->find('all', $params);
        if (empty($results)) {
            return array();
        }
        $sharingGroupReferenceOnly = (bool)$options['sgReferenceOnly'];
        $sharingGroupData = $sharingGroupReferenceOnly ? [] : $this->__cacheSharingGroupData($user, $useCache);

        // Initialize classes that will be necessary during event fetching
        if ((!empty($options['includeDecayScore']) || !empty($options['includeScoresOnEvent'])) && !isset($this->DecayingModel)) {
            $this->DecayingModel = ClassRegistry::init('DecayingModel');
        }
        if (
            $options['includeServerCorrelations'] &&
            (!$isSiteAdmin && $user['org_id'] != Configure::read('MISP.host_org_id') && !Configure::read('MISP.show_server_correlations_for_all_users'))
        ) {
            $options['includeServerCorrelations'] = false; // not permission to see server correlations
        }
        if (($options['includeFeedCorrelations'] || $options['includeServerCorrelations']) && !isset($this->Feed)) {
            $this->Feed = ClassRegistry::init('Feed');
        }
        if (($options['enforceWarninglist'] || $options['includeWarninglistHits']) && !isset($this->Warninglist)) {
            $this->Warninglist = ClassRegistry::init('Warninglist');
        }
        // Precache current user email
        $userEmails = empty($user['id']) ? [] : [$user['id'] => $user['email']];

        if (!$options['includeAllTags']) {
            $justExportableTags = true;
        } else {
            $justExportableTags = false;
        }
        $overrideLimit = !empty($options['overrideLimit']);

        if (!empty($options['allow_proposal_blocking']) && !Configure::read('MISP.proposals_block_attributes')) {
            $options['allow_proposal_blocking'] = false; // proposal blocking is not enabled
        }

        // A subset much smaller than its event reads its own tags and references
        // by id; otherwise the event's are read whole, which is cheaper.
        $loadedOnly = isset($options['elementIds'])
            && count($results[0]['Attribute'] ?? []) * 4 < (int)$results[0]['Event']['attribute_count'];
        if (!$options['metadata']) {
            $this->__attachAttributeTags($results, $options['excludeLocalTags'], $loadedOnly);
        }

        if (!$options['metadata'] && !$flatten) {
            $this->__attachReferences($results, $loadedOnly);
        }

        foreach ($results as &$event) {
            /*
            // REMOVING THIS FOR NOW - users should see data they own, even if they're not in the sharing group.
            if ($event['Event']['distribution'] == 4 && !in_array($event['Event']['sharing_group_id'], $sgids)) {
                $this->Log = ClassRegistry::init('Log');
                $this->Log->create();
                $this->Log->saveOrFailSilently(array(
                    'org' => $user['Organisation']['name'],
                    'model' => 'Event',
                    'model_id' => $event['Event']['id'],
                    'email' => $user['email'],
                    'action' => 'fetchEvent',
                    'user_id' => $user['id'],
                    'title' => 'User was able to fetch the event but not the sharing_group it belongs to',
                    'change' => ''
                ));
                unset($results[$eventKey]); // Current user cannot access sharing_group associated to this event
                continue;
            }
            */
            if ($options['includeWarninglistHits'] || $options['enforceWarninglist']) {
                $eventWarnings = $this->Warninglist->attachWarninglistToAttributes($event['Attribute']);
                $this->Warninglist->attachWarninglistToAttributes($event['ShadowAttribute']);
                $event['warnings'] = $eventWarnings;
            }
            $this->__attachTags($event, $justExportableTags);
            $this->__attachGalaxies($event, $user, $options['excludeGalaxy'], $options['fetchFullClusters'], $options['fetchFullClusterRelationship']);
            $this->__pruneUnknownClusters($event, $user);
            $event = $this->Orgc->attachOrgs($event, $fieldsOrg);
            if (!$sharingGroupReferenceOnly && $event['Event']['sharing_group_id']) {
                if (isset($sharingGroupData[$event['Event']['sharing_group_id']])) {
                    $event['SharingGroup'] = $sharingGroupData[$event['Event']['sharing_group_id']];
                }
            }

            // Include information about event creator user email. This information is included for:
            // - users from event creator org
            // - site admins
            // In export, this information will be included in `event_creator_email` field for auditors of event creator org and site admins.
            $sameOrg = $event['Event']['orgc_id'] === $user['org_id'];
            if ($sameOrg || $user['Role']['perm_site_admin']) {
                if (!isset($userEmails[$event['Event']['user_id']])) {
                    $userEmails[$event['Event']['user_id']] = $this->User->field('email', ['id' => $event['Event']['user_id']]);
                }

                $userEmail = $userEmails[$event['Event']['user_id']];
                if ($sameOrg && $user['Role']['perm_audit'] || $user['Role']['perm_site_admin']) {
                    $event['Event']['event_creator_email'] = $userEmail;
                }
                $event['User']['email'] = $userEmail;
            }
            // Let's find all the related events and attach it to the event itself
            if ($options['includeEventCorrelations']) {
                $event['RelatedEvent'] = $this->getRelatedEvents($user, $event['Event']['id'], $sgids);
            }
            // Let's also find all the relations for the attributes - this won't be in the xml export though
            if (!empty($options['includeGranularCorrelations'])) {
                $event['RelatedAttribute'] = $this->getRelatedAttributes($user, $event['Event']['id']);
                if (!empty($options['includeRelatedTags'])) {
                    $event = $this->includeRelatedTags($event, $options);
                }
            }
            if (!empty($options['includeScoresOnEvent'])) {
                // $event = $this->DecayingModel->attachBaseScoresToEvent($user, $event);
                $event = $this->DecayingModel->attachScoresToEvent($user, $event);
            }
            $shadowAttributeByOldId = [];
            if (!empty($event['ShadowAttribute'])) {
                if ($isSiteAdmin && $options['includeFeedCorrelations']) {
                    $event['ShadowAttribute'] = $this->Feed->attachFeedCorrelations($event['ShadowAttribute'], $user, $event['Event'], $overrideLimit);
                }
                if ($options['includeServerCorrelations']) {
                    $event['ShadowAttribute'] = $this->Feed->attachFeedCorrelations($event['ShadowAttribute'], $user, $event['Event'], $overrideLimit, 'Server');
                }

                if ($options['includeAttachments']) {
                    foreach ($event['ShadowAttribute'] as &$sa) {
                        if ($this->ShadowAttribute->typeIsAttachment($sa['type'])) {
                            $encodedFile = $this->ShadowAttribute->base64EncodeAttachment($sa);
                            $sa['data'] = $encodedFile;
                        }
                    }
                    unset($sa);
                }

                foreach ($event['ShadowAttribute'] as $sa) {
                    $shadowAttributeByOldId[$sa['old_id']][] = $sa;
                }
                // Assign just shadow attributes that are linked to event (that means they have old_id set to `0`)
                $event['ShadowAttribute'] = $shadowAttributeByOldId[0] ?? [];
            }
            if (!empty($event['Attribute'])) {
                if ($options['includeFeedCorrelations']) {
                    $event['Attribute'] = $this->Feed->attachFeedCorrelations($event['Attribute'], $user, $event['Event'], $overrideLimit);
                }
                if ($options['includeServerCorrelations']) {
                    $event['Attribute'] = $this->Feed->attachFeedCorrelations($event['Attribute'], $user, $event['Event'], $overrideLimit, 'Server');
                }
                $event = $this->__filterBlockedAttributesByTags($event, $options, $user);
                $event = $this->__filterBlockedEventReportsByTags($event, $options, $user);
                if (!$sharingGroupReferenceOnly) {
                    $event['Attribute'] = $this->__attachSharingGroups($event['Attribute'], $sharingGroupData);
                }

                if (!empty($options['includeGranularCorrelations']) && $this->Attribute->Correlation->getCorrelationModelName() !== 'OnDemand') {
                    $event['Attribute'] = $this->Attribute->Correlation->attachCorrelationExclusion($event['Attribute']);
                }
                if (!empty($options['includeAnalystData'])) {
                    $event['Attribute'] = $this->Attribute->attachAnalystDataBulk($event['Attribute']);
                }

                // move all object attributes to a temporary container
                $tempObjectAttributeContainer = array();
                foreach ($event['Attribute'] as $key => &$attribute) {
                    if ($options['enforceWarninglist'] && !empty($attribute['warnings'])) {
                        unset($event['Attribute'][$key]);
                        continue;
                    }
                    if ($attribute['category'] === 'Financial fraud') {
                        $attribute = $this->Attribute->attachValidationWarnings($attribute);
                    }
                    if ($options['includeAttachments'] && $this->Attribute->typeIsAttachment($attribute['type'])) {
                        $encodedFile = $this->Attribute->base64EncodeAttachment($attribute);
                        $attribute['data'] = $encodedFile;
                    }
                    if (!empty($options['includeDecayScore'])) {
                        if (isset($event['EventTag'])) { // include EventTags for score computation
                            $attribute['EventTag'] = $event['EventTag'];
                        }
                        $attribute = $this->DecayingModel->attachScoresToAttribute($user, $attribute);
                        if (isset($event['EventTag'])) { // remove included EventTags
                            unset($attribute['EventTag']);
                        }
                    }
                    // If a shadowattribute can be linked to an attribute, link it to it
                    // This is to differentiate between proposals that were made to an attribute for modification and between proposals for new attributes
                    $attribute['ShadowAttribute'] = $shadowAttributeByOldId[$attribute['id']] ?? [];
                    if (!empty($options['allow_proposal_blocking'])) {
                        foreach ($attribute['ShadowAttribute'] as $sa) {
                            if ($sa['proposal_to_delete'] || $sa['to_ids'] == 0) {
                                unset($event['Attribute'][$key]);
                                continue 2;
                            }
                        }
                    }
                    if (!$flatten && $attribute['object_id'] != 0) {
                        $tempObjectAttributeContainer[$attribute['object_id']][] = $attribute;
                        unset($event['Attribute'][$key]);
                    }
                }
                $event['Attribute'] = array_values($event['Attribute']);
                unset($attribute);
            }
            if (!empty($event['Object'])) {
                if (!$sharingGroupReferenceOnly) {
                    $event['Object'] = $this->__attachSharingGroups($event['Object'], $sharingGroupData);
                }
                foreach ($event['Object'] as &$objectValue) {
                    if (isset($tempObjectAttributeContainer[$objectValue['id']])) {
                        $objectValue['Attribute'] = $tempObjectAttributeContainer[$objectValue['id']];
                    }
                }
                if (!empty($options['includeAnalystData'])) {
                    $event['Object'] = $this->Object->attachAnalystDataBulk($event['Object']);
                }
                unset($tempObjectAttributeContainer);
            }
            if (!empty($event['EventReport'])) {
                if (!$sharingGroupReferenceOnly) {
                    $event['EventReport'] = $this->__attachSharingGroups($event['EventReport'], $sharingGroupData);
                }
                if (!empty($options['includeAnalystData'])) {
                    $event['EventReport'] = $this->EventReport->attachAnalystDataBulk($event['EventReport']);
                }
            }
            if (empty($options['metadata']) && empty($options['noSightings'])) {
                if (empty(Configure::read('MISP.disable_sighting_loading'))) {
                    $event['Sighting'] = $this->Sighting->attachToEvent($event, $user);
                }
            }
            if ($options['includeSightingdb']) {
                $this->Sightingdb = ClassRegistry::init('Sightingdb');
                $event = $this->Sightingdb->attachToEvent($event, $user);
            }
        }
        if ($options['extended']) {
            foreach ($results as $k => $result) {
                $results[$k] = $this->__mergeExtensions($user, $result, $options);
            }
        }
        if ($options['extending']) {
            foreach ($results as $k => $result) {
                $results[$k] = $this->__mergeExtensions($user, $result, $options);
            }
        }
        if ($options['extensionList']) {
            foreach ($results as $k => $result) {
                $results[$k] = $this->__fetchEventsExtendingEvent($user, $result, $options);
            }
        }
        return $results;
    }

    /**
     * Attach galaxy clusters to event and attributes.
     * @param array $event
     * @param array $user
     * @param bool $excludeGalaxy
     * @param bool $fetchFullCluster
     */
    private function __attachGalaxies(array &$event, array $user, $excludeGalaxy, $fetchFullCluster, $fetchFullRelationship=false)
    {
        $galaxyTags = [];
        $event['Galaxy'] = [];
        if (!$excludeGalaxy && isset($event['EventTag'])) {
            foreach ($event['EventTag'] as $eventTag) {
                if ($eventTag['Tag']['is_galaxy']) {
                    $galaxyTags[$eventTag['Tag']['id']] = $eventTag['Tag']['name'];
                }
            }
        }
        if (isset($event['Attribute'])) {
            foreach ($event['Attribute'] as &$attribute) {
                $attribute['Galaxy'] = [];
                if (!$excludeGalaxy && isset($attribute['AttributeTag'])) {
                    foreach ($attribute['AttributeTag'] as $attributeTag) {
                        if ($attributeTag['Tag']['is_galaxy']) {
                            $galaxyTags[$attributeTag['Tag']['id']] = $attributeTag['Tag']['name'];
                        }
                    }
                }
            }
        }
        if ($excludeGalaxy || empty($galaxyTags)) {
            return;
        }

        $this->GalaxyCluster = ClassRegistry::init('GalaxyCluster');
        $clusters = $this->GalaxyCluster->getClustersByTags($galaxyTags, $user, true, $fetchFullCluster, $fetchFullRelationship);
        if (empty($clusters)) {
            return;
        }

        $clustersByTagIds = array_column(array_column($clusters, 'GalaxyCluster'), null, 'tag_id');
        unset($clusters);
        if (isset($event['EventTag'])) {
            foreach ($event['EventTag'] as $eventTag) {
                if (!$eventTag['Tag']['is_galaxy']) {
                    continue;
                }
                $tagId = $eventTag['Tag']['id'];
                if (isset($clustersByTagIds[$tagId])) {
                    $cluster = $clustersByTagIds[$tagId];
                    $galaxyId = $cluster['Galaxy']['id'];
                    $cluster['event_tag_id'] = $eventTag['id'];
                    $cluster['local'] = $eventTag['local'] ?? false;
                    $cluster['relationship_type'] = !empty($eventTag['relationship_type']) ? $eventTag['relationship_type'] : false;
                    if (isset($event['Galaxy'][$galaxyId])) {
                        unset($cluster['Galaxy']);
                        $event['Galaxy'][$galaxyId]['GalaxyCluster'][] = $cluster;
                    } else {
                        $event['Galaxy'][$galaxyId] = $cluster['Galaxy'];
                        unset($cluster['Galaxy']);
                        $event['Galaxy'][$galaxyId]['GalaxyCluster'] = [$cluster];
                    }
                }
            }
            $event['Galaxy'] = array_values($event['Galaxy']);
        }
        if (isset($event['Attribute'])) {
            foreach ($event['Attribute'] as &$attribute) {
                if (isset($attribute['AttributeTag'])) {
                    foreach ($attribute['AttributeTag'] as $attributeTag) {
                        if (isset($attributeTag['Tag']['is_galaxy']) && !$attributeTag['Tag']['is_galaxy']) {
                            continue;
                        }
                        $tagId = $attributeTag['Tag']['id'];
                        if (isset($clustersByTagIds[$tagId])) {
                            $cluster = $clustersByTagIds[$tagId];
                            $galaxyId = $cluster['Galaxy']['id'];
                            $cluster['attribute_tag_id'] = $attributeTag['id'];
                            $cluster['local'] = $attributeTag['local'] ?? false;
                            $cluster['relationship_type'] = !empty($attributeTag['relationship_type']) ? $attributeTag['relationship_type'] : false;
                            if (isset($attribute['Galaxy'][$galaxyId])) {
                                unset($cluster['Galaxy']);
                                $attribute['Galaxy'][$galaxyId]['GalaxyCluster'][] = $cluster;
                            } else {
                                $attribute['Galaxy'][$galaxyId] = $cluster['Galaxy'];
                                unset($cluster['Galaxy']);
                                $attribute['Galaxy'][$galaxyId]['GalaxyCluster'] = [$cluster];
                            }
                        }
                    }
                    $attribute['Galaxy'] = array_values($attribute['Galaxy']);
                }
            }
        }
    }

    private function __pruneUnknownClusters(array &$event, array $user)
    {
        if (!(Configure::read('MISP.hide_unknown_cluster') ?? true) || $user['Role']['perm_sync']) {
            return;
        }
        foreach ($event['EventTag'] as $i => $eventTag) {
            if ($eventTag['Tag']['is_galaxy']) {
                if (preg_match($this->EventTag->Tag::RE_CUSTOM_GALAXY, $eventTag['Tag']['name'])) {
                    unset($event['EventTag'][$i]);
                }
            }
        }
    }

    private function __cacheRelatedEventTags($eventTagCache, array $relatedAttribute, $excludeLocalTags)
    {
        if (!isset($eventTagCache[$relatedAttribute['id']])) {
            $params = array(
                'contain' => array(
                    'Tag' => array(
                        'fields' => array(
                            'Tag.id', 'Tag.name', 'Tag.colour', 'Tag.numerical_value'
                        )
                    )
                ),
                'recursive' => -1,
                'conditions' => array(
                    'EventTag.event_id' => $relatedAttribute['id']
                )
            );
            if ($excludeLocalTags) {
                $params['conditions']['EventTag.local'] = 0;
            }
            $eventTags = $this->EventTag->find('all', $params);
            $eventTagCache[$relatedAttribute['id']] = [];
            foreach ($eventTags as $et) {
                if (!isset($eventTagCache[$relatedAttribute['id']][$et['Tag']['id']])) {
                    $eventTagCache[$relatedAttribute['id']][$et['Tag']['id']] = $et['Tag'];
                }
            }
        }
        return $eventTagCache;
    }

    private function includeRelatedTags(array $event, array $options)
    {
        $eventTagCache = array();
        $excludeLocalTags = !empty($options['excludeLocalTags']);
        foreach ($event['RelatedAttribute'] as $attributeId => $relatedAttributes) {
            $tags = [];
            foreach ($relatedAttributes as $relatedAttribute) {
                $eventTagCache = $this->__cacheRelatedEventTags($eventTagCache, $relatedAttribute, $excludeLocalTags);
                foreach ($eventTagCache[$relatedAttribute['id']] as $tagId => $tag) {
                    $tags[$tagId]= $tag;
                }
                $params = array(
                    'contain' => array(
                        'Tag' => array(
                            'fields' => array(
                                'Tag.id', 'Tag.name', 'Tag.colour', 'Tag.numerical_value'
                            )
                        )
                    ),
                    'recursive' => -1,
                    'conditions' => array(
                        'AttributeTag.attribute_id' => $relatedAttribute['attribute_id']
                    )
                );
                if ($excludeLocalTags) {
                    $params['conditions']['AttributeTag.local'] = 0;
                }
                $attributeTags = $this->Attribute->AttributeTag->find('all', $params);
                foreach ($attributeTags as $at) {
                    $tags[$at['Tag']['id']] = $at['Tag'];
                }
            }
            if (!empty($tags)) {
                $attributePos = false;
                foreach ($event['Attribute'] as $k => $attribute) {
                    if ($attribute['id'] == $attributeId) {
                        $attributePos = $k;
                        break;
                    }
                }
                $event['Attribute'][$attributePos]['RelatedTags'] = array_values($tags);
            }
        }
        return $event;
    }

    /**
     * @param array $user
     * @param array $event
     * @param array $options
     * @return array
     * @throws Exception
     */
    private function __fetchEventsExtendingEvent(array $user, array $event, array $options)
    {
        $extensions = $this->fetchEvent($user, [
            'eventsExtendingUuid' => $event['Event']['uuid'],
            'sgReferenceOnly' => $options['sgReferenceOnly'],
            'metadata' => 1
        ]);
        $extensionList = [];
        foreach ($extensions as $extension) {
            $extensionList[] = [
                'id' => $extension['Event']['id'],
                'uuid' => $extension['Event']['uuid'],
                'info' => $extension['Event']['info'],
                'Orgc' => [
                    'id' => $extension['Orgc']['id'],
                    'uuid' => $extension['Orgc']['uuid'],
                    'name' => $extension['Orgc']['name']
                ]
            ];
        }
        $event['Event']['ExtendedBy'] = $extensionList;
        return $event;
    }

    /**
     * @param array $user
     * @param array $event
     * @param array $options
     * @return array
     * @throws Exception
     */
    private function __mergeExtensions(array $user, array $event, array $options)
    {
        $fetchOptions = [
            'includeEventCorrelations' => $options['includeEventCorrelations'],
            'includeWarninglistHits' => $options['includeWarninglistHits'],
            'noShadowAttributes' => $options['noShadowAttributes'],
            'noEventReports' => !$options['noEventReports'],
            'noSightings' => isset($options['noSightings']) ? $options['noSightings'] : null,
            'sgReferenceOnly' => $options['sgReferenceOnly'],
            'includeAnalystData' => $options['includeAnalystData'],
        ];
        if (!empty($options['extending'])) {
            $fetchOptions['event_uuid'] = $event['Event']['extends_uuid'];
        } else {
            $fetchOptions['eventsExtendingUuid'] = $event['Event']['uuid'];
        }
        $extensions = $this->fetchEvent($user, $fetchOptions);
        foreach ($extensions as $extensionEvent) {
            $eventMeta = array(
                'id' => $extensionEvent['Event']['id'],
                'info' => $extensionEvent['Event']['info'],
                'orgc_id' => $extensionEvent['Event']['orgc_id'],
                'user_id' => $extensionEvent['Event']['user_id'],
                'Orgc' => array(
                    'id' => $extensionEvent['Orgc']['id'],
                    'name' => $extensionEvent['Orgc']['name'],
                    'uuid' => $extensionEvent['Orgc']['uuid'],
                ),
            );
            $event['Event']['extensionEvents'][$eventMeta['id']] = $eventMeta;
            $thingsToMerge = array('Attribute', 'Object', 'ShadowAttribute', 'Galaxy', 'EventReport');
            foreach ($thingsToMerge as $thingToMerge) {
                if (!isset($event[$thingToMerge])) {
                    $event[$thingToMerge] = [];
                }
                if (!isset($extensionEvent[$thingToMerge])) {
                    $extensionEvent[$thingToMerge] = [];
                }
                $event[$thingToMerge] = array_merge($event[$thingToMerge], $extensionEvent[$thingToMerge]);
            }
            // Merge event reports if requested
            if (!$options['noEventReports'] && isset($event['EventReport'])) {
                $event['EventReport'] = array_merge($event['EventReport'], $extensionEvent['EventReport']);
            }
            // Merge just tags that are not already in main event
            foreach ($extensionEvent['EventTag'] as $eventTag) {
                foreach ($event['EventTag'] as $eT) {
                    if ($eT['Tag']['id'] == $eventTag['Tag']['id']) {
                        continue 2; // tag already exists, skip
                    }
                }
                $event['EventTag'][] = $eventTag;
            }
            if ($options['includeEventCorrelations']) {
                // Merge just related events that are not already in main event
                foreach ($extensionEvent['RelatedEvent'] as $relatedEvent) {
                    foreach ($event['RelatedEvent'] as $rE) {
                        if ($rE['Event']['id'] == $relatedEvent['Event']['id']) {
                            continue 2; // event already exists, skip
                        }
                    }
                    $event['RelatedEvent'][] = $relatedEvent;
                }
            }
            if ($options['includeWarninglistHits']) {
                // Merge just event warninglist that are not already in main event
                foreach ($extensionEvent['warnings'] as $warninglistId => $warning) {
                    if (!isset($event['warnings'][$warninglistId])) {
                        $event['warnings'][$warninglistId] = $warning;
                    }
                }
            }
        }
        return $event;
    }

    private function __attachSharingGroups($data, $sharingGroupData)
    {
        foreach ($data as $k => $v) {
            if ($v['distribution'] == 4) {
                if (isset($sharingGroupData[$v['sharing_group_id']])) {
                    $data[$k]['SharingGroup'] = $sharingGroupData[$v['sharing_group_id']];
                } else {
                    unset($data[$k]); // current user could not fetch the sharing_group
                }
            }
        }
        return $data;
    }

    // Filter the attributes within an event based on the tag filter block rules
    private function __filterBlockedAttributesByTags($event, $options, $user)
    {
        if (!empty($options['blockedAttributeTags'])) {
            foreach ($options['blockedAttributeTags'] as $key => $blockedTag) {
                if (!is_numeric($blockedTag)) {
                    $options['blockedAttributeTags'][$key] = $this->EventTag->Tag->lookupTagIdFromName($blockedTag);
                } else {
                    $options['blockedAttributeTags'][$key] = $blockedTag;
                }
            }
        }
        if (!empty($user['Server']['push_rules'])) {
            $push_rules = json_decode($user['Server']['push_rules'], true);
            if (!empty($push_rules['tags']['NOT'])) {
                if (empty($options['blockedAttributeTags'])) {
                    $options['blockedAttributeTags'] = array();
                }
                $options['blockedAttributeTags'] = array_merge($options['blockedAttributeTags'], $push_rules['tags']['NOT']);
            }
        }
        if (!empty($options['blockedAttributeTags'])) {
            if (!empty($event['Attribute'])) {
                $event['Attribute'] = $this->__filterBlockedAttributesFromContainer($event['Attribute'], $options['blockedAttributeTags']);
            }
        }
        return $event;
    }

    // Filter the event-reports within an event based on the tag filter block rules
    private function __filterBlockedEventReportsByTags($event, $options, $user)
    {
        if (!empty($options['blockedEventReportTags'])) {
            foreach ($options['blockedEventReportTags'] as $key => $blockedTag) {
                if (!is_numeric($blockedTag)) {
                    $options['blockedEventReportTags'][$key] = $this->EventReport->EventReportTag->Tag->lookupTagIdFromName($blockedTag);
                } else {
                    $options['blockedEventReportTags'][$key] = $blockedTag;
                }
            }
        }
        if (!empty($user['Server']['push_rules'])) {
            $push_rules = json_decode($user['Server']['push_rules'], true);
            if (!empty($push_rules['tags']['NOT'])) {
                if (empty($options['blockedEventReportTags'])) {
                    $options['blockedEventReportTags'] = [];
                }
                $options['blockedEventReportTags'] = array_merge($options['blockedEventReportTags'], $push_rules['tags']['NOT']);
            }
        }
        if (!empty($options['blockedEventReportTags'])) {
            if (!empty($event['EventReport'])) {
                $event['EventReport'] = $this->__filterBlockedEventReportsFromContainer($event['EventReport'], $options['blockedEventReportTags']);
            }
        }
        return $event;
    }

    // accepts an attribute array and a list of blocked tags. Returns the attribute array with the blocked attributes cleaned out.
    private function __filterBlockedAttributesFromContainer($container, $blockedTags)
    {
        // looked up per attribute tag, and a tag pattern can block thousands of ids
        $blockedTags = $this->__tagIdSet($blockedTags);
        foreach ($container as $key => $attribute) {
            if (!empty($attribute['AttributeTag'])) {
                foreach ($attribute['AttributeTag'] as $at) {
                    if (isset($blockedTags[$at['tag_id']])) {
                        unset($container[$key]);
                        break;
                    }
                }
            }
        }
        $container = array_values($container);
        return $container;
    }

    // accepts an event-report array and a list of blocked tags. Returns the event-report array with the blocked reports cleaned out.
    private function __filterBlockedEventReportsFromContainer($container, $blockedTags)
    {
        $blockedTags = $this->__tagIdSet($blockedTags);
        foreach ($container as $key => $eventReport) {
            if (!empty($eventReport['EventReportTag'])) {
                foreach ($eventReport['EventReportTag'] as $ev) {
                    if (isset($blockedTags[$ev['tag_id']])) {
                        unset($container[$key]);
                        break;
                    }
                }
            }
        }
        $container = array_values($container);
        return $container;
    }

    /**
     * @param array $tagIds
     * @return array the numeric ids as keys; anything else never matches a tag id
     */
    private function __tagIdSet(array $tagIds)
    {
        $set = [];
        foreach ($tagIds as $tagId) {
            if (is_numeric($tagId)) {
                // canonical form, as the database compares it: '08482' is tag 8482
                $set[(string)($tagId + 0)] = true;
            }
        }
        return $set;
    }

    public function set_filter_sharing_group(&$params, $conditions, $options)
    {
        if (!empty($params['sharinggroup'])) {
            $params['sharinggroup'] = $this->convert_filters($params['sharinggroup']);
            if ($options['scope'] === 'Attribute') {
                $conditions = $this->generic_add_filter($conditions, $params['sharinggroup'], ['Event.sharing_group_id', 'Attribute.sharing_group_id']);
            } else {
                $conditions = $this->generic_add_filter($conditions, $params['sharinggroup'], 'Event.sharing_group_id');
            }
        }
        return $conditions;
    }

    public function set_filter_orgc_id(&$params, $conditions, $options)
    {
        if (!empty($params['orgc_id'])) {
            $orgFilter = ['OR' => $params['orgc_id']];
            $conditions = $this->generic_add_filter($conditions, $orgFilter, 'Event.orgc_id');
        }
        return $conditions;
    }

    public function set_filter_org_id(&$params, $conditions, $options)
    {
        if (!empty($params['org_id'])) {
            $orgFilter = ['OR' => $params['org_id']];
            $conditions = $this->generic_add_filter($conditions, $orgFilter, 'Event.org_id');
        }
        return $conditions;
    }

    public function set_filter_org(&$params, $conditions, $options)
    {
        if (!empty($params['org'])) {
            $params['org'] = $this->convert_filters($params['org']);
            if (!empty($params['org']['OR'])) {
                foreach ($params['org']['OR'] as $k => $org) {
                    if (!is_numeric($org)) {
                        $existingOrg = $this->Orgc->find('first', array(
                            'recursive' => -1,
                            'conditions' => array(
                                'OR' => array(
                                    'Orgc.name' => $org,
                                    'Orgc.uuid' => $org
                                )
                            ),
                            'fields' => array('Orgc.id')
                        ));
                        if (empty($existingOrg)) {
                            $params['org']['OR'][$k] = -1;
                        } else {
                            $params['org']['OR'][$k] = $existingOrg['Orgc']['id'];
                        }
                    }
                }
            }
            if (!empty($params['org']['NOT'])) {
                $temp = array();
                foreach ($params['org']['NOT'] as $org) {
                    if (!is_numeric($org)) {
                        $existingOrg = $this->Orgc->find('first', array(
                            'recursive' => -1,
                            'conditions' => array(
                                'OR' => array(
                                    'Orgc.name' => $org,
                                    'Orgc.uuid' => $org
                                )
                            ),
                            'fields' => array('Orgc.id')
                        ));
                        if (!empty($existingOrg)) {
                            $temp[] = $existingOrg['Orgc']['id'];
                        }
                    } else {
                        $temp[] = $org;
                    }
                }
                if (!empty($temp)) {
                    $params['org']['NOT'] = $temp;
                } else {
                    unset($params['org']['NOT']);
                }
            }
            $conditions = $this->generic_add_filter($conditions, $params['org'], 'Event.orgc_id');
        }
        return $conditions;
    }

    public function set_filter_eventid(&$params, $conditions, $options)
    {
        if (!empty($params['eventid']) && $params['eventid'] !== 'all') {
            $params['eventid'] = $this->convert_filters($params['eventid']);
            $keys = array(
                'uuid' => 'Event.uuid',
                'id' => 'Event.id'
            );
            $id_params = array();
            foreach ($params['eventid'] as $operand => $list) {
                foreach ($list as $id) {
                    if ($operand === 'OR') {
                        $id_params['AND']['OR'][$keys[Validation::uuid($id) ? 'uuid' : 'id']][] = $id;
                    } else if ($operand === 'AND') {
                        $id_params['AND']['AND'][$keys[Validation::uuid($id) ? 'uuid' : 'id']][] = $id;
                    } else {
                        $id_params['AND']['NOT'][$keys[Validation::uuid($id) ? 'uuid' : 'id']][] = $id;
                    }
                }
            }
            $conditions['AND'][] = $id_params;
        }
        return $conditions;
    }

    public function set_filter_eventinfo(&$params, $conditions, $options)
    {
        if (!empty($params['eventinfo'])) {
            $params['eventinfo'] = $this->convert_filters($params['eventinfo']);
            $conditions = $this->generic_add_filter($conditions, $params['eventinfo'], 'Event.info');
        }
        return $conditions;
    }

    public function set_filter_uuid(&$params, $conditions, $options)
    {
        if ($options['scope'] === 'Event') {
            if (!empty($params['uuid'])) {
                $params['uuid'] = $this->convert_filters($params['uuid']);
                if (!empty($params['uuid']['OR'])) {
                    $subQueryOptions = array(
                        'conditions' => $this->visibleElementConditions(
                            $options['user'],
                            'Attribute',
                            array('Attribute.uuid' => $params['uuid']['OR'])
                        ),
                        'fields' => array('event_id')
                    );
                    $attributeSubquery = $this->subQueryGenerator($this->Attribute, $subQueryOptions, 'Event.id');
                    $conditions['AND'][] = array(
                        'OR' => array(
                            'Event.uuid' => $params['uuid']['OR'],
                            $attributeSubquery
                        )
                    );
                }
                if (!empty($params['uuid']['NOT'])) {
                    $subQueryOptions = array(
                        'conditions' => $this->visibleElementConditions(
                            $options['user'],
                            'Attribute',
                            array('Attribute.uuid' => $params['uuid']['NOT'])
                        ),
                        'fields' => array('event_id')
                    );
                    $attributeSubquery = $this->subQueryGenerator($this->Attribute, $subQueryOptions, 'Event.id');
                    $conditions['AND'][] = array(
                        'NOT' => array(
                            'Event.uuid' => $params['uuid']['NOT'],
                            $attributeSubquery
                        )
                    );
                }
            }
        } else {
            $conditions = $this->{$options['scope']}->set_filter_uuid($params, $conditions, $options);
        }
        return $conditions;
    }

    public function set_filter_mixed_id(&$params, $conditions, $options)
    {
        if (!empty($params['mixed_id'])) {
            $params['mixed_id'] = $this->convert_filters($params['mixed_id']);
            if (!empty($options['scope']) && $options['scope'] === 'Event') {
                $conditions = $this->generic_add_filter($conditions, $params['uuid'], 'Event.uuid');
            }
            if (!empty($options['scope']) && $options['scope'] === 'Attribute') {
                $conditions = $this->generic_add_filter($conditions, $params['uuid'], 'Attribute.uuid');
            }
        }
        return $conditions;
    }

    public function set_filter_deleted(&$params, $conditions, $options)
    {
        $conditional_for_filter = null;
        if (isset($params['deleted'])) {
            if (empty($options['scope'])) {
                $scope = 'Attribute';
            } else {
                $scope = $options['scope'];
            }
            $deleted = $this->convert_filters($params['deleted']);
            $conditions = $this->generic_add_filter($conditions, $deleted, $scope . '.deleted', $conditional_for_filter);
        }
        return $conditions;
    }

    public function set_filter_to_ids(&$params, $conditions, $options)
    {
        if (isset($params['to_ids'])) {
            if ($params['to_ids'] === 'exclude') {
                $params['to_ids'] = 0;
            }
            $conditions['AND']['Attribute.to_ids'] = $params['to_ids'];
        }
        return $conditions;
    }

    public function set_filter_ignore(&$params, $conditions, $options)
    {
        if (empty($params['ignore'])) {
            if (empty($options['scope'])) {
                $scope = 'Attribute';
            } else {
                $scope = $options['scope'];
            }
            if ($scope === 'Attribute') {
                $conditions['AND']['Attribute.to_ids'] = 1;
            } else {
                $conditions['AND']['Event.published'] = 1;
            }
        }
        return $conditions;
    }

    public function set_filter_published(&$params, $conditions, $options)
    {
        if (isset($params['published']) && $params['published'] !== [true, false]) {
            $conditions['AND']['Event.published'] = $params['published'];
        }
        return $conditions;
    }


    public function set_filter_extended(&$params, $conditions, $options)
    {
        if (!isset($params['is_extended'])) {
            return $conditions;
        }

        $extended = null;
        //If is_extended is an array, it means that the user is filtering for both extended and not extended events
        if (is_array($params['is_extended']) && in_array(1, $params['is_extended']) && in_array(0, $params['is_extended'])) {
            return $conditions;
        //Accept if is_extended is [0] or [1] and converting it to boolean
        } else if (is_array($params['is_extended']) && (in_array(1, $params['is_extended'] ) || in_array(0, $params['is_extended']))) {
            $extended = filter_var($params['is_extended'][0], FILTER_VALIDATE_BOOLEAN);
        } else {
            $extended = filter_var($params['is_extended'], FILTER_VALIDATE_BOOLEAN);
        }

        //Step 1 - Extract the UUIDs of the events that are extended and remove duplicates
        $targetUuids = array_unique($this->find('column', array(
            'fields' => array('Event.extends_uuid'),
            'conditions' => array('Event.extends_uuid !=' => ''),
            'recursive' => -1
        )));

        //If there is no event with extends_uuid(extending), there is basically no event extended
        if (empty($targetUuids)) {
            $conditions['AND'][] = array('Event.id' => -1);
            return $conditions;
        }

        //Step 2 - Extract the UUIDs and ids of all events
        $allEvents = $this->find('list', array(
            'fields' => array('Event.uuid', 'Event.id'),
            'recursive' => -1
        ));

        //Step 3 - Fetch the events that are extended or not extended
        $linkedEventIds = array();
        if ($extended) {
            foreach ($targetUuids as $uuid) {
                if (isset($allEvents[$uuid])) {
                    $linkedEventIds[] = $allEvents[$uuid];
                }
            }
        } else {
            foreach ($allEvents as $uuid => $id) {
                if (!in_array($uuid, $targetUuids, true)) {
                    $linkedEventIds[] = $id;
                }
            }
        }

        if (empty($linkedEventIds)) {
            $conditions['AND'][] = array('Event.id' => -1);
        } else {
            $conditions['AND'][] = array('Event.id' => $linkedEventIds);
        }

        return $conditions;
    }



    public function set_filter_extending(&$params, $conditions, $options)
    {
        if (!isset($params['is_extension'])) {
            return $conditions;
        }

        $extending = null;
        //If extended is an array, it means that the user is filtering for both extended and not extended events
        if (is_array($params['is_extension']) && in_array(1, $params['is_extension']) && in_array(0, $params['is_extension'])) {
            return $conditions;
        //Accept if extended is [0] or [1] and converting it to boolean
        } else if (is_array($params['is_extension']) && (in_array(1, $params['is_extension'] ) || in_array(0, $params['is_extension']))) {
            $extending = filter_var($params['is_extension'][0], FILTER_VALIDATE_BOOLEAN);
        } else{
            $extending = filter_var($params['is_extension'], FILTER_VALIDATE_BOOLEAN);
        }

        if ($extending) {
            $conditions['AND'][] = array('Event.extends_uuid !=' => '');
        } else {
            $conditions['AND'][] = array('Event.extends_uuid' => '');
        }
        return $conditions;
    }


    public function set_filter_threat_level_id(&$params, $conditions, $options)
    {
        if (isset($params['threat_level_id'])) {
            $conditions['AND']['Event.threat_level_id'] = $params['threat_level_id'];
        }
        return $conditions;
    }

    public function set_filter_tags(&$params, $conditions, $options)
    {
        if (!empty($params['tags']) || !empty($params['event_tags'])) {
            $conditions = $this->Attribute->set_filter_tags($params, $conditions, $options);
        }
        return $conditions;
    }

    public function set_filter_type(&$params, $conditions, $options)
    {
        if (!empty($params[$options['filter']])) {
            $params[$options['filter']] = $this->convert_filters($params[$options['filter']]);
            if (!empty(Configure::read('MISP.attribute_filters_block_only'))) {
                if ($options['context'] === 'Event' && !empty($params[$options['filter']]['OR'])) {
                    unset($params[$options['filter']]['OR']);
                }
            }
            if (!empty($params[$options['filter']])) {
                foreach (['OR', 'NOT'] as $operator) {
                    if (
                        !empty($params[$options['filter']][$operator]) &&
                        (
                            in_array('email-src', $params[$options['filter']][$operator]) ||
                            in_array('email-dst', $params[$options['filter']][$operator])
                        ) && (
                            !in_array('email', $params[$options['filter']][$operator])
                        )
                    ) {
                        $params[$options['filter']][$operator][] = 'email';
                    }
                }
            }
            $conditions = $this->generic_add_filter($conditions, $params[$options['filter']], 'Attribute.' . $options['filter']);
        }
        return $conditions;
    }


    public function set_filter_simple_attribute(&$params, $conditions, $options)
    {
        if (!empty($params[$options['filter']])) {
            $params[$options['filter']] = $this->convert_filters($params[$options['filter']]);
            if (!empty(Configure::read('MISP.attribute_filters_block_only'))) {
                if ($options['context'] === 'Event' && !empty($params[$options['filter']]['OR'])) {
                    unset($params[$options['filter']]['OR']);
                }
            }
            $conditions = $this->generic_add_filter($conditions, $params[$options['filter']], 'Attribute.' . $options['filter']);
        }
        return $conditions;
    }

    public function set_filter_attribute_id(&$params, $conditions, $options)
    {
        if (!empty($params[$options['filter']])) {
            $params[$options['filter']] = $this->convert_filters($params[$options['filter']]);
            $conditions = $this->generic_add_filter($conditions, $params[$options['filter']], 'Attribute.' . $options['filter']);
        }
        return $conditions;
    }

    /**
     * @param string $value
     * @return string
     */
    private static function compressIpv6($value)
    {
        if (strpos($value, ':') && $converted = inet_pton($value)) {
            return inet_ntop($converted);
        }
        return $value;
    }

    public function set_filter_value(&$params, $conditions, $options)
    {
        if (!empty($params['value'])) {
            $params[$options['filter']] = $this->convert_filters($params['value']);
            if ($options['context'] !== 'Attribute') {
                // An object's attributes are in its event, so its value subquery takes the bound too
                $eventIds = $this->eventIdBound($params);
                foreach (['OR', 'AND', 'NOT'] as $operand) {
                    if (!empty($params[$options['filter']][$operand])) {
                        $values = $params[$options['filter']][$operand];
                        $conditions = $this->add_value_filter_subquery($conditions, $operand, $values, $options, $eventIds);
                        unset($params[$options['filter']][$operand]);
                    }
                }
            } else {
                foreach (['OR', 'AND', 'NOT'] as $operand) {
                    if (!empty($params[$options['filter']][$operand])) {
                        $params[$options['filter']][$operand] = $this->searchedValues((array)$params[$options['filter']][$operand]);
                    }
                }
                $conditions = $this->generic_add_filter($conditions, $params['value'], ['Attribute.value1', 'Attribute.value2']);
            }

        }
        return $conditions;
    }

    /**
     * The values a value filter looks for: each given one, its refanged form
     * if it reads as defanged, and IPv6 addresses the way they are stored.
     *
     * @param array $values
     * @return array
     */
    private function searchedValues(array $values)
    {
        $searched = [];
        foreach (ComplexTypeTool::searchValues($values) as $v) {
            if (filter_var($v, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
                $v = $this->compressIpv6($v);
            }
            $searched[] = $v;
        }
        return $searched;
    }

    /**
     * Attributes whose value1 or value2 is an address or CIDR overlapping one
     * of the filter's: inside it or holding it.
     *
     * @param array $params
     * @param array $conditions
     * @param array $options
     * @return array
     * @throws BadRequestException For a term that is not an address or CIDR.
     */
    public function set_filter_value_cidr(&$params, $conditions, $options)
    {
        if (empty($params['value_cidr'])) {
            return $conditions;
        }
        $filter = $this->convert_filters($params['value_cidr']);
        $ranges = [];
        foreach (['OR', 'AND', 'NOT'] as $operand) {
            foreach ((array)($filter[$operand] ?? []) as $term) {
                $range = is_scalar($term) ? ValueFacetTool::ipRange(trim((string)$term)) : null;
                if ($range === null) {
                    throw new BadRequestException(__(
                        'Invalid value_cidr filter: `%s` is not an IP address or CIDR block.',
                        is_scalar($term) ? (string)$term : JsonTool::encode($term)
                    ));
                }
                $ranges[$operand][] = $range;
            }
        }
        $AttributeValue = $this->Attribute->loadAttributeValue();
        if ($options['context'] === 'Attribute') {
            if (!empty($ranges['OR'])) {
                $conditions['AND'][] = $AttributeValue->cidrCondition($ranges['OR'], 'Attribute');
            }
            foreach ($ranges['AND'] ?? [] as $range) {
                $conditions['AND'][] = $AttributeValue->cidrCondition([$range], 'Attribute');
            }
            if (!empty($ranges['NOT'])) {
                $conditions['AND'][] = $AttributeValue->cidrCondition($ranges['NOT'], 'Attribute', true);
            }
            return $conditions;
        }
        $eventIds = $this->eventIdBound($params);
        $match = function (array $ranges) use ($AttributeValue) {
            return $AttributeValue->cidrCondition($ranges, 'Attribute');
        };
        foreach (['OR', 'AND', 'NOT'] as $operand) {
            if (!empty($ranges[$operand])) {
                $conditions = $this->add_value_filter_subquery($conditions, $operand, $ranges[$operand], $options, $eventIds, $match);
            }
        }
        return $conditions;
    }

    /**
     * Attributes whose value1 or value2 holds one of the search texts: from
     * the start of a word on MySQL, anywhere on PostgreSQL.
     *
     * @param array $params
     * @param array $conditions
     * @param array $options
     * @return array
     * @throws BadRequestException For a term that is not a search text.
     */
    public function set_filter_value_search(&$params, $conditions, $options)
    {
        if (empty($params['value_search'])) {
            return $conditions;
        }
        $filter = $this->convert_filters($params['value_search']);
        $texts = [];
        foreach (['OR', 'AND', 'NOT'] as $operand) {
            foreach ((array)($filter[$operand] ?? []) as $term) {
                if (!is_scalar($term) || (string)$term === '' || !mb_check_encoding((string)$term, 'UTF-8')) {
                    throw new BadRequestException(__(
                        'Invalid value_search filter: `%s` is not a search text.',
                        is_scalar($term) ? (string)$term : JsonTool::encode($term)
                    ));
                }
                $texts[$operand][] = (string)$term;
            }
        }
        $AttributeValue = $this->Attribute->loadAttributeValue();
        $eventIds = $this->eventIdBound($params);
        $bounded = $eventIds !== null;
        if ($options['context'] === 'Attribute') {
            if (!empty($texts['OR'])) {
                $conditions['AND'][] = $AttributeValue->searchCondition($texts['OR'], 'Attribute', false, $bounded);
            }
            foreach ($texts['AND'] ?? [] as $text) {
                $conditions['AND'][] = $AttributeValue->searchCondition([$text], 'Attribute', false, $bounded);
            }
            if (!empty($texts['NOT'])) {
                $conditions['AND'][] = $AttributeValue->searchCondition($texts['NOT'], 'Attribute', true, $bounded);
            }
            return $conditions;
        }
        $match = function (array $texts) use ($AttributeValue, $bounded) {
            return $AttributeValue->searchCondition($texts, 'Attribute', false, $bounded);
        };
        foreach (['OR', 'AND', 'NOT'] as $operand) {
            if (!empty($texts[$operand])) {
                $conditions = $this->add_value_filter_subquery($conditions, $operand, $texts[$operand], $options, $eventIds, $match);
            }
        }
        return $conditions;
    }

    /**
     * The events an eventid filter limits the search to, when it lists a few
     * of them by id. A value condition tied to them reads the dictionary per
     * attribute rather than scanning it ahead of the search.
     *
     * @param array $params
     * @return int[]|null
     */
    public function eventIdBound(array $params)
    {
        if (empty($params['eventid']) || $params['eventid'] === 'all') {
            return null;
        }
        $filter = $this->convert_filters($params['eventid']);
        if (empty($filter['OR']) || count($filter['OR']) > ValueConditionRewriter::BOUND) {
            return null;
        }
        $ids = [];
        foreach ($filter['OR'] as $id) {
            if (!is_int($id) && !ctype_digit((string)$id)) {
                return null;
            }
            $ids[] = (int)$id;
        }
        return $ids;
    }

    private function add_value_filter_subquery(
      $conditions,
      $operand,
      $values,
      $options,
      $eventIds = null,
      ?callable $match = null
    ) {
        $match = $match ?? function (array $values) {
            $values = $this->searchedValues($values);
            $sub_filter = ['OR' => $values];
            $subconditions_value1 = $this->generic_add_filter([], $sub_filter, ['Attribute.value1']);
            $sub_filter = ['OR' => $values];
            $subconditions_value2 = $this->generic_add_filter([], $sub_filter, ['Attribute.value2']);
            return [
                'OR' => [
                    ...$subconditions_value1['AND'],
                    ...$subconditions_value2['AND'],
                ],
            ];
        };
        $scope = $eventIds === null ? [] : ['Attribute.event_id' => $eventIds];
        $lookup_field = null;
        $field = null;
        switch ($options['context']) {
            case 'Object':
                $lookup_field = 'Object.id';
                $field = 'object_id';
                // Redundant, but it lets a selective value be read before the objects
                $scope['Attribute.object_id !='] = 0;
                break;
            case 'Event':
                $lookup_field = 'Event.id';
                $field = 'event_id';
                break;
            default:
                return $conditions;
        }
        switch ($operand) {
            case 'OR':
            case 'NOT':
                $subquery_options = [
                  'conditions' => $this->visibleElementConditions($options['user'], 'Attribute', $scope + $match($values)),
                  'fields' => [
                    $field,
                  ],
                ];
                $subQuery = $this->subQueryGenerator(
                  $this->Attribute,
                  $subquery_options,
                  $lookup_field,
                  $operand === 'NOT'
                );
                $conditions['AND'][] = $subQuery;
                if ($operand === 'NOT' && $options['context'] === 'Object') {
                    // An object matches through its attributes, also when negated
                    $conditions['AND'][] = $this->subQueryGenerator(
                      $this->Attribute,
                      ['conditions' => ['Attribute.object_id !=' => 0], 'fields' => [$field]],
                      $lookup_field
                    );
                }
                break;
            case 'AND':
                foreach ($values as $v) {
                    $subquery_options = [
                      'conditions' => $this->visibleElementConditions($options['user'], 'Attribute', $scope + $match([$v])),
                      'fields' => [
                        $field,
                      ],
                    ];
                    $subQuery = $this->subQueryGenerator(
                      $this->Attribute,
                      $subquery_options,
                      $lookup_field
                    );
                    $conditions['AND'][] = $subQuery;
                }
                break;
        }

        return $conditions;
    }

    /**
     * Narrows a subquery on attributes or objects to the elements the user can
     * see, by the rules of MispAttribute::buildConditions(). The outer query
     * has already checked that the event holding them is visible.
     *
     * @param array $user
     * @param string $alias Attribute or Object
     * @param array $conditions on the element
     * @return array
     */
    public function visibleElementConditions(array $user, $alias, array $conditions)
    {
        if ($user['Role']['perm_site_admin']) {
            return $conditions;
        }
        $sgIds = $this->SharingGroup->authorizedIds($user);
        $rules = [$this->elementDistributionRules($alias, $sgIds)];
        if ($alias === 'Attribute') {
            $rules[] = ['OR' => [
                'Attribute.object_id' => 0,
                $this->subQueryGenerator($this->Object, [
                    'fields' => ['Object.id'],
                    'conditions' => $this->elementDistributionRules('Object', $sgIds),
                ], 'Attribute.object_id'),
            ]];
        }
        // fetchEvent() hands soft-deleted elements to sync users that ask
        if (!$user['Role']['perm_sync']) {
            $rules[] = [$alias . '.deleted' => 0];
        }
        $ownEvents = $this->subQueryGenerator($this, [
            'alias' => 'OwnEvent',
            'fields' => ['OwnEvent.id'],
            'conditions' => ['OwnEvent.org_id' => $user['org_id']],
        ], $alias . '.event_id');
        return [$conditions, ['OR' => [$ownEvents, ['AND' => $rules]]]];
    }

    /**
     * Events holding an attribute that the user can see and that carries one
     * of the tags.
     *
     * @param array $user
     * @param array $tagIds
     * @return array
     */
    public function visibleAttributeTagSubquery(array $user, array $tagIds)
    {
        return $this->subQueryGenerator($this->Attribute->AttributeTag, [
            'fields' => ['AttributeTag.event_id'],
            'conditions' => $this->visibleAttributeTagConditions($user, $tagIds),
        ], 'Event.id');
    }

    /**
     * Ids of the events holding an attribute that the user can see and that
     * carries one of the tags.
     *
     * @param array $user
     * @param array $tagIds
     * @return array
     */
    public function visibleAttributeTagEventIds(array $user, array $tagIds)
    {
        return $this->Attribute->AttributeTag->find('column', [
            'fields' => ['AttributeTag.event_id'],
            'conditions' => $this->visibleAttributeTagConditions($user, $tagIds),
            'unique' => true,
        ]);
    }

    /**
     * @param array $user
     * @param array $tagIds
     * @return array conditions on AttributeTag
     */
    private function visibleAttributeTagConditions(array $user, array $tagIds)
    {
        $conditions = ['AttributeTag.tag_id' => $tagIds];
        if (!$user['Role']['perm_site_admin']) {
            // Driven by the tag rows, one primary key probe each: driven by the
            // attributes, MariaDB walked every attribute of every visible event
            $conditions[] = $this->subQueryGenerator($this->Attribute, [
                'fields' => ['Attribute.id'],
                'conditions' => $this->visibleElementConditions(
                    $user, 'Attribute', ['Attribute.id = AttributeTag.attribute_id']
                ),
            ], 'AttributeTag.attribute_id');
        }
        return $conditions;
    }

    /**
     * @param string $alias
     * @param array $sgIds
     * @return array
     */
    private function elementDistributionRules($alias, array $sgIds)
    {
        return ['OR' => [
            $alias . '.distribution' => [1, 2, 3, 5],
            'AND' => [
                $alias . '.distribution' => 4,
                $alias . '.sharing_group_id' => $sgIds,
            ],
        ]];
    }

    /**
     * A correlated subquery reading the owning event's org_id, spelled for this
     * connection.
     *
     * Four call sites used to carry this twice - once bare for MySQL and once
     * quoted and schema-qualified for PostgreSQL. name() spells the quoting on
     * either engine, so the only thing left to decide is whether the connection
     * names a schema at all, which is a configuration question rather than an
     * engine one. The qualification is needed because the driver does not reach
     * inside a hand-written condition string to add it.
     *
     * @param string $alias The model alias whose event_id is being joined on.
     * @return string
     */
    private function eventOwnerSubquery($alias)
    {
        return $this->correlatedLookup('events', 'org_id', $alias, 'event_id');
    }

    public function set_filter_object_name(&$params, $conditions, $options) {
        if (!empty($params['object_name'])) {
            $params['object_name'] = $this->convert_filters($params['object_name']);
            $conditions = $this->generic_add_filter($conditions, $params['object_name'], 'Object.name');

        }
        return $conditions;
    }

    public function set_filter_object_template_uuid(&$params, $conditions, $options)
    {
        if (!empty($params['object_template_uuid'])) {
            $params['object_template_uuid'] = $this->convert_filters($params['object_template_uuid']);
            $conditions = $this->generic_add_filter($conditions, $params['object_template_uuid'], 'Object.template_uuid');

        }
        return $conditions;
    }

    public function set_filter_object_template_version(&$params, $conditions, $options)
    {
        if (!empty($params['object_template_version'])) {
            $params['object_template_version'] = $this->convert_filters($params['object_template_version']);
            $conditions = $this->generic_add_filter($conditions, $params['object_template_version'], 'Object.template_version');

        }
        return $conditions;
    }

    public function set_filter_comment(&$params, $conditions, $options)
    {
        if (!empty($params['comment'])) {
            $params['comment'] = $this->convert_filters($params['comment']);
            $conditions = $this->generic_add_filter($conditions, $params['comment'], 'Attribute.comment');
        }
        return $conditions;
    }

    public function set_filter_seen(&$params, $conditions, $options)
    {
        $f = $options['scope'] . '.' . $options['filter'];
        $conditions = $this->Attribute->setTimestampSeenConditions($params[$options['filter']], $conditions, $f);
        return $conditions;
    }

    /**
     * @param array $params
     * @param array $conditions
     * @param array $options
     * @return array
     */
    public function set_filter_timestamp(&$params, $conditions, $options)
    {
        if ($options['filter'] === 'from') {
            if (is_numeric($params['from'])) {
                $conditions['AND']['Event.date >='] = date('Y-m-d', $params['from']);
            } else {
                $conditions['AND']['Event.date >='] = $params['from'];
            }
        } elseif ($options['filter'] === 'to') {
            if (is_numeric($params['to'])) {
                $conditions['AND']['Event.date <='] = date('Y-m-d', $params['to']);
            } else {
                $conditions['AND']['Event.date <='] = $params['to'];
            }
        } else {
            if (empty($options['scope'])) {
                $scope = 'Attribute';
            } else {
                $scope = $options['scope'];
            }
            $filters = array(
                'timestamp' => array(
                    $scope . '.timestamp'
                ),
                'publish_timestamp' => array(
                    'Event.publish_timestamp'
                ),
                'last' => array(
                    'Event.publish_timestamp'
                ),
                'event_timestamp' => array(
                    'Event.timestamp'
                ),
                'attribute_timestamp' => array(
                    'Attribute.timestamp'
                ),
                'attribute_created' => array(
                    'Attribute.created'
                ),
            );
            foreach ($filters[$options['filter']] as $f) {
                $conditions = $this->Attribute->setTimestampConditions($params[$options['filter']], $conditions, $f);
                if (!empty($options['pop'])) {
                    unset($params[$options['filter']]);
                }
            }
            // Attributes from before MISP 3.0 hold 0: no creation time to match.
            if ($options['filter'] === 'attribute_created') {
                $conditions['AND'][] = array('Attribute.created >' => 0);
            }
        }
        return $conditions;
    }

    public function set_filter_date(&$params, $conditions, $options)
    {
        $timestamp = $this->Attribute->setTimestampConditions($params[$options['filter']], $conditions, 'Event.date', true);
        if (!is_array($timestamp)) {
            $conditions['AND']['Event.date >='] = date('Y-m-d', $timestamp);
        } else {
            $conditions['AND']['Event.date >='] = date('Y-m-d', $timestamp[0]);
            $conditions['AND']['Event.date <='] = date('Y-m-d', $timestamp[1]);
        }
        return $conditions;
    }

    public function sendAlertEmailRouter($id, $user, $oldpublish = null)
    {
        if (Configure::read('MISP.block_old_event_alert')) {
            $oldest = time() - (Configure::read('MISP.block_old_event_alert_age') * 86400);
            $oldest_date = time() - (Configure::read('MISP.block_old_event_alert_by_date') * 86400);
            $event = $this->find('first', array(
                    'conditions' => array('Event.id' => $id),
                    'recursive' => -1,
                    'fields' => array('Event.timestamp', 'Event.date')
            ));
            if (empty($event)) {
                return false;
            }
            if (!empty(Configure::read('MISP.block_old_event_alert_age')) && is_numeric(Configure::read('MISP.block_old_event_alert_age'))) {
                if (intval($event['Event']['timestamp']) < $oldest) {
                    return true;
                }
            }
            if (!empty(Configure::read('MISP.block_old_event_alert_by_date')) && is_numeric(Configure::read('MISP.block_old_event_alert_by_date'))) {
                if (strtotime($event['Event']['date']) < $oldest_date) {
                    return true;
                }
            }
        }
        if (Configure::read('MISP.block_event_alert') && Configure::read('MISP.block_event_alert_tag') && !empty(Configure::read('MISP.block_event_alert_tag'))) {
            $noAlertTag = Configure::read('MISP.block_event_alert_tag');
            $tagLen = strlen($noAlertTag);
            $event = $this->fetchEvent($user, array('eventid' => $id, 'includeAllTags' => true));
            if (empty($event)) {
                return false;
            }
            foreach ($event[0]['EventTag'] as $k => $tag) {
                if (strcasecmp($noAlertTag, $tag['Tag']['name']) == 0) {
                    return true;
                }
            }
        }
        if (Configure::read('MISP.disable_emailing')) {
            $this->Log = ClassRegistry::init('Log');
            $this->Log->create();
            $this->Log->saveOrFailSilently(array(
                    'org' => 'SYSTEM',
                    'model' => 'Event',
                    'model_id' => $id,
                    'email' => $user['email'],
                    'action' => 'publish',
                    'title' => 'E-mail alerts not sent out during publishing. Reason: Emailing is currently disabled on this instance.',
                    'change' => null,
            ));
            return true;
        }
        $banStatus = $this->getEventRepublishBanStatus($id);
        $banStatusUser = $this->User->checkNotificationBanStatus($user);
        if ($banStatus['active'] || $banStatusUser['active']) {
            $logMessage = $banStatus['active'] ? $banStatus['message'] : $banStatusUser['message'];
            $banError = $banStatus['error'] || $banStatusUser['error'];
            $this->Log = ClassRegistry::init('Log');
            $this->Log->create();
            $this->Log->saveOrFailSilently(array(
                    'org' => 'SYSTEM',
                    'model' => 'Event',
                    'model_id' => $id,
                    'email' => $user['email'],
                    'action' => 'publish',
                    'title' => __('E-mail alerts not sent out during publishing'),
                    'change' => $logMessage,
            ));
            return !$banError;
        }
        if (Configure::read('MISP.background_jobs')) {
            /** @var Job $job */
            $job = ClassRegistry::init('Job');
            $jobId = $job->createJob($user, Job::WORKER_EMAIL, 'publish_alert_email', "Event: $id", 'Sending...');

            $args = [
                'alertemail',
                $user['id'],
                $jobId,
                $id,
            ];
            if ($oldpublish !== null) {
                $args[] = $oldpublish;
            }

            $this->getBackgroundJobsTool()->enqueue(
                BackgroundJobsTool::EMAIL_QUEUE,
                BackgroundJobsTool::CMD_EVENT,
                $args,
                true,
                $jobId
            );

            return true;
        } else {
            return $this->sendAlertEmail($id, $user, $oldpublish);
        }
    }

    /**
     * @param int $id
     * @param array $senderUser Not used anymore.
     * @param int|null $oldpublish Timestamp of old publishing.
     * @param int|null $jobId
     * @return bool
     * @throws Exception
     */
    public function sendAlertEmail($id, array $senderUser, $oldpublish = null, $jobId = null)
    {
        $event = $this->find('first', [
           'conditions' => ['Event.id' => $id],
           'recursive' => -1,
        ]);
        if (empty($event)) {
            throw new NotFoundException('Invalid Event.');
        }

        // Initialise the Job class if we have a background process ID
        // This will keep updating the process's progress bar
        if ($jobId) {
            $this->Job = ClassRegistry::init('Job');
        }

        $this->NotificationLog = ClassRegistry::init('NotificationLog');
        if (!$this->NotificationLog->check($event['Event']['orgc_id'], 'publish')) {
            if ($jobId) {
                $this->Job->saveStatus($jobId, true, __('Mails blocked by org alert threshold.'));
            }
            return true;
        }
        $userConditions = array('autoalert' => 1);
        $usersWithAccess = $this->User->getUsersWithAccess(
            $owners = array(
                $event['Event']['orgc_id'],
                $event['Event']['org_id']
            ),
            $event['Event']['distribution'],
            $event['Event']['sharing_group_id'],
            $userConditions
        );

        $userCount = count($usersWithAccess);
        $metadataOnly = Configure::read('MISP.event_alert_metadata_only') || Configure::read('MISP.publish_alerts_summary_only');
        foreach ($usersWithAccess as $k => $user) {
            // Fetch event for user that will receive alert e-mail to respect all ACLs
            $eventForUser = $this->fetchEvent($user, [
                'eventid' => $id,
                'includeAllTags' => true,
                'includeEventCorrelations' => true,
                'noEventReports' => true,
                'noSightings' => true,
                'metadata' => $metadataOnly,
            ]);
            if (empty($eventForUser)) {
                $this->Job->saveProgress($jobId, null, $k / $userCount * 100);
                $this->loadLog()->createLogEntry($senderUser, 'alert', 'User', $user['id'], __('Something went wrong with alerting user #%s about event #%s. Sending was blocked due to insufficient access to the given event.'));
                continue;
            }
            $eventForUser = $eventForUser[0];
            if ($this->User->UserSetting->checkPublishFilter($user, $eventForUser)) {
                $body = $this->prepareAlertEmail($eventForUser, $user, $oldpublish);
                $this->User->sendEmail(['User' => $user], $body, false, null);
            }
            if ($jobId) {
                $this->Job->saveProgress($jobId, null, $k / $userCount * 100);
            }
        }

        if ($jobId) {
            $this->Job->saveStatus($jobId, true, __('Mails sent.'));
        }
        return true;
    }

    /**
     * @param array $event
     * @param array $user E-mail receiver
     * @param int|null $oldpublish Timestamp of previous publishing.
     * @return SendEmailTemplate
     * @throws CakeException
     */
    public function prepareAlertEmail(array $event, array $user, $oldpublish = null)
    {
        if (Configure::read('MISP.extended_alert_subject')) {
            $subject = preg_replace("/\r|\n/", "", $event['Event']['info']);
            if (mb_strlen($subject) > 58) {
                $subject = mb_substr($subject, 0, 55) . '... - ';
            } else {
                $subject .= " - ";
            }
        } else {
            $subject = '';
        }

        if (Configure::read('MISP.threatlevel_in_email_subject') === false) {
            $threatLevel = '';
        } else {
            $threatLevel = $event['ThreatLevel']['name'] . " - ";
        }

        $subjMarkingString = $this->getEmailSubjectMarkForEvent($event);
        $subject = "[" . Configure::read('MISP.org') . " MISP] Event {$event['Event']['id']} - $subject$threatLevel" . strtoupper($subjMarkingString);

        $template = new SendEmailTemplate('alert');
        $template->set('event', $event);
        $template->set('user', $user);
        $template->set('oldPublishTimestamp', $oldpublish);
        $template->set('baseurl', $this->__getAnnounceBaseurl());
        $template->set('distributionLevels', $this->distributionLevels);
        $template->set('analysisLevels', $this->analysisLevels);
        $template->set('tlp', $subjMarkingString);
        $template->set('title', Configure::read('MISP.title_text'));
        $template->subject($subject);
        $template->referenceId("event-alert|{$event['Event']['id']}");

        $unsubscribeLink = $this->__getAnnounceBaseurl() . '/users/unsubscribe/' . $this->User->unsubscribeCode($user);
        $template->set('unsubscribe', $unsubscribeLink);
        $template->listUnsubscribe($unsubscribeLink);
        return $template;
    }

    /**
     * @param int $id Event ID
     * @param string $message Message that user want to send to event creator
     * @param bool $creator_only Should be contacted just event creator or all user from org owning given event?
     * @param array $user User that wanna know more
     * @return bool True if all e-mails was send correctly.
     * @throws Exception
     */
    public function sendContactEmail($id, $message, $creator_only, array $user)
    {
        // fetch the event as user that requested more information. So if creators will reply to that email, no data
        // that requestor could not access would be leaked.
        $event = $this->fetchEvent($user, [
            'eventid' => $id,
            'includeAllTags' => true,
            'includeEventCorrelations' => true,
        ]);
        if (empty($event)) {
            throw new NotFoundException('Invalid Event.');
        }
        $event = $event[0];

        if (!$creator_only) {
            // Insert extra field here: alertOrg or something, then foreach all the org members
            // limit this array to users with contactalerts turned on!
            $orgMembers = array();
            $this->User->recursive = 0;
            $temp = $this->User->find('all', array(
                    'fields' => array('email', 'gpgkey', 'certif_public', 'contactalert', 'id', 'org_id', 'disabled'),
                    'conditions' => array('disabled' => 0, 'User.org_id' => $event['Event']['orgc_id']),
                    'recursive' => -1
            ));
            foreach ($temp as $tempElement) {
                if ($tempElement['User']['contactalert'] || $tempElement['User']['id'] == $event['Event']['user_id']) {
                    array_push($orgMembers, $tempElement);
                }
            }
        } else {
            $temp = $this->User->find('first', array(
                    'conditions' => array(
                        'User.id' => $event['Event']['user_id'],
                        'User.disabled' => 0,
                        'User.org_id' => $event['Event']['orgc_id'],
                    ),
                    'fields' => array('User.email', 'User.gpgkey', 'User.certif_public', 'User.id', 'User.disabled'),
                    'recursive' => -1
            ));
            if (!empty($temp)) {
                $orgMembers = array($temp);
            }
        }
        if (empty($orgMembers)) {
            return false;
        }
        $tplColorString = $this->getEmailSubjectMarkForEvent($event);
        $subject = "[" . Configure::read('MISP.org') . " MISP] Need info about event $id - " . strtoupper($tplColorString);
        $result = true;
        foreach ($orgMembers as $eventReporter) {
            $requestor = !empty($user['User']) ? $user : ['User' => $user];
            $reporterForEmailTemplate = !empty($eventReporter['User']) ? $eventReporter['User'] : $eventReporter;
            $body = $this->prepareContactAlertEmail($requestor, $reporterForEmailTemplate, $message, $event);
            $result = $this->User->sendEmail($eventReporter, $body, false, $subject, ['User' => $user]) && $result;
        }
        return $result;
    }

    /**
     * @param array $user
     * @param array $eventReporter
     * @param string $message
     * @param array $event
     * @return SendEmailTemplate
     */
    private function prepareContactAlertEmail(array $user, array $eventReporter, $message, array $event)
    {
        $template = new SendEmailTemplate('alert_contact');
        $template->set('event', $event);
        $template->set('requestor', $user);
        $template->set('message', $message);
        $template->set('user', $eventReporter);
        $template->set('baseurl', $this->__getAnnounceBaseurl());
        $template->set('distributionLevels', $this->distributionLevels);
        $template->set('analysisLevels', $this->analysisLevels);
        $template->set('contactAlert', true);
        $template->set('tlp', $this->getEmailSubjectMarkForEvent($event));
        return $template;
    }

    /**
     * @param array $element
     * @param array $user
     * @param bool|false $server
     * @return array
     */
    public function captureSGForElement($element, $user, $server=false)
    {
        if (isset($element['SharingGroup'])) {
            $sg = $this->SharingGroup->captureSG($element['SharingGroup'], $user, $server);
            unset($element['SharingGroup']);
        } elseif (isset($element['sharing_group_id'])) {
            $sg = $this->SharingGroup->authorisedIdFromInput($user, $element['sharing_group_id']);
        } else {
            $sg = false;
        }
        if ($sg===false) {
            $sg = 0;
            $element['distribution'] = 0;
        }
        $element['sharing_group_id'] = $sg;
        return $element;
    }

    /**
     * Is the creator organisation that _add() will store the user's own? With $fromXml, __captureObjects()
     * takes it from `Orgc`, else from `orgc`, and only otherwise keeps `orgc_id`.
     * @param array $event
     * @param array $user
     * @param bool $fromXml
     * @return bool
     */
    private function __isOwnCreatorOrg(array $event, array $user, $fromXml)
    {
        if ($fromXml && (isset($event['Orgc']) || isset($event['orgc']))) {
            $org = $event['Orgc'] ?? $event['orgc'];
            if (!is_array($org)) {
                return $org === $user['Organisation']['name'];
            }
            if (empty($org['uuid'])) {
                return ($org['name'] ?? null) === $user['Organisation']['name'];
            }
            return strtolower((string)$org['uuid']) === strtolower($user['Organisation']['uuid']);
        }
        return !isset($event['orgc_id']) || $event['orgc_id'] == $user['org_id'];
    }

    /**
     * When we receive an event via REST, we might end up with organisations, sharing groups, tags that we do not know
     * or which we need to update. All of that is controlled in this method.
     * @param array $event
     * @param array $user
     * @param array|false $server
     * @return array
     * @throws Exception
     */
    private function __captureObjects(array $event, array $user, $server=false)
    {
        // First we need to check whether the event or any attributes are tied to a sharing group and whether the user is even allowed to create the sharing group / is part of it
        if (isset($event['distribution']) && $event['distribution'] == 4) {
            $event = $this->captureSGForElement($event, $user, $server);
        }

        if (!empty($event['Attribute'])) {
            foreach ($event['Attribute'] as $k => $a) {
                unset($event['Attribute'][$k]['id']);
                if (isset($a['distribution']) && $a['distribution'] == 4) {
                    $event['Attribute'][$k] = $this->captureSGForElement($a, $user, $server);
                }
            }
        }
        if (!empty($event['Object'])) {
            foreach ($event['Object'] as $k => $o) {
                if (isset($o['distribution']) && $o['distribution'] == 4) {
                    $event['Object'][$k] = $this->captureSGForElement($o, $user, $server);
                }
                if (!empty($o['Attribute'])) {
                    foreach ($o['Attribute'] as $k2 => $a) {
                        if (isset($a['distribution']) && $a['distribution'] == 4) {
                            $event['Object'][$k]['Attribute'][$k2] = $this->captureSGForElement($a, $user, $server);
                        }
                    }
                }
            }
        }

        // first we want to see how the creator organisation is encoded
        // The options here are either by passing an organisation object along or simply passing a string along
        if (isset($event['Orgc'])) {
            $event['orgc_id'] = $this->Orgc->captureOrg($event['Orgc'], $user);
            unset($event['Orgc']);
        } elseif (isset($event['orgc'])) {
            $event['orgc_id'] = $this->Orgc->captureOrg($event['orgc'], $user);
            unset($event['orgc']);
        } else {
            $event['orgc_id'] = $user['org_id'];
        }

        $event_tag_ids = array();
        $capturedTags = []; // cache captured tag
        $eventTags = [];
        if (!Tag::userCanAttachTags($user)) {
            unset($event['EventTag'], $event['Tag']);
        }
        if (isset($event['EventTag'])) {
            if (isset($event['EventTag']['id'])) {
                $event['EventTag'] = array($event['EventTag']);
            }
            foreach ($event['EventTag'] as $tag) {
                $tagId = $this->captureTagWithCache($tag['Tag'], $user, $capturedTags);
                if ($tagId && !in_array($tagId, $event_tag_ids)) {
                    $eventTags[] = array(
                        'tag_id' => $tagId,
                        'local' => isset($tag['local']) ? $tag['local'] : false,
                        'relationship_type' => isset($tag['relationship_type']) ? $tag['relationship_type'] : '',
                    );
                    $event_tag_ids[] = $tagId;
                }
            }
        }
        if (isset($event['Tag'])) {
            if (isset($event['Tag']['name'])) {
                $event['Tag'] = array($event['Tag']);
            }
            foreach ($event['Tag'] as $tag) {
                $tag_id = $this->captureTagWithCache($tag, $user, $capturedTags);
                if ($tag_id && !in_array($tag_id, $event_tag_ids)) {
                    $eventTags[] = [
                        'tag_id' => $tag_id,
                        'local' => isset($tag['local']) ? $tag['local'] : false,
                        'relationship_type' => isset($tag['relationship_type']) ? $tag['relationship_type'] : '',
                    ];
                    $event_tag_ids[] = $tag_id;
                }
            }
            unset($event['Tag']);
        }
        $event['EventTag'] = $eventTags;

        if (!empty($event['Attribute'])) {
            $event['Attribute'] = $this->__captureAttributeTags($event['Attribute'], $user, $capturedTags);
        }
        if (!empty($event['Object'])) {
            foreach ($event['Object'] as $k => $object) {
                if (!empty($object['Attribute'])) {
                    $event['Object'][$k]['Attribute'] = $this->__captureAttributeTags($object['Attribute'], $user, $capturedTags);
                }
            }
        }
        return $event;
    }

    /**
     * @param array $tag
     * @param array $user
     * @param array $capturedTags
     * @return false|int
     * @throws Exception
     */
    public function captureTagWithCache(array $tag, array $user, array &$capturedTags)
    {
        $tag['name'] = LegacyStixIngest::current()->tagName($tag['name']);
        $tagName = $tag['name'];
        if (isset($capturedTags[$tagName])) {
            $tagId = $capturedTags[$tagName];
        } else {
            $tagId = $this->Attribute->AttributeTag->Tag->captureTag($tag, $user);
            if ($tagId) {
                $tagId = (int)$tagId;
                $capturedTags[$tagName] = $tagId;
            }
        }
        return $tagId;
    }

    /**
     * Capture tags for attributes and replace tags just by IDs
     * @param array $attributes
     * @param array $user
     * @param array $capturedTags
     * @return array
     * @throws Exception
     */
    private function __captureAttributeTags(array $attributes, array $user, array &$capturedTags)
    {
        if (!Tag::userCanAttachTags($user)) {
            foreach ($attributes as $k => $a) {
                unset($attributes[$k]['AttributeTag'], $attributes[$k]['Tag']);
            }
            return $attributes;
        }
        foreach ($attributes as $k => $a) {
            $attributeTags = [];
            if (isset($a['AttributeTag'])) {
                if (isset($a['AttributeTag']['id'])) {
                    $a['AttributeTag'] = array($a['AttributeTag']);
                }
                foreach ($a['AttributeTag'] as $tag) {
                    $attributeTags[] = array(
                        'tag_id' => $this->captureTagWithCache($tag['Tag'], $user, $capturedTags),
                        'local' => isset($tag['local']) ? $tag['local'] : 0,
                        'relationship_type' => isset($tag['relationship_type']) ? $tag['relationship_type'] : '',
                    );
                }
            }
            if (isset($a['Tag'])) {
                if (isset($a['Tag']['name'])) {
                    $a['Tag'] = array($a['Tag']);
                }
                foreach ($a['Tag'] as $tag) {
                    $tagId = $this->captureTagWithCache($tag, $user, $capturedTags);
                    if ($tagId) {
                        $attributeTags[] = [
                            'tag_id' => $tagId,
                            'local' => isset($tag['local']) ? $tag['local'] : false,
                            'relationship_type' => isset($tag['relationship_type']) ? $tag['relationship_type'] : '',
                        ];
                    }
                }
                unset($attributes[$k]['Tag']);
            }
            $attributes[$k]['AttributeTag'] = $attributeTags;
        }
        return $attributes;
    }

    /**
     * @param array $event
     * @return bool
     */
    private function checkEventBlockRules(array $event)
    {
        if (!isset($this->eventBlockRule)) {
            $this->AdminSetting = ClassRegistry::init('AdminSetting');
            $setting = $this->AdminSetting->getSetting('eventBlockRule');
            $this->eventBlockRule = $setting ? json_decode($setting, true) : false;
        }
        if (empty($this->eventBlockRule)) {
            return true;
        }
        if (!empty($this->eventBlockRule['tags'])) {
            if (!is_array($this->eventBlockRule['tags'])) {
                $this->eventBlockRule['tags'] = [$this->eventBlockRule['tags']];
            }
            $eventTags = Hash::extract($event, 'Event.Tag.{n}.name');
            if (empty($eventTags)) {
                $eventTags = Hash::extract($event, 'Event.EventTag.{n}.Tag.name');
            }
            if (!empty($eventTags)) {
                foreach ($this->eventBlockRule['tags'] as $blockTag) {
                    if (in_array($blockTag, $eventTags)) {
                        return false;
                    }
                }
            }
        }
        return true;
    }

    /**
     * @param array $user
     * @param string $data
     * @param bool $isXml
     * @param bool $takeOwnership
     * @param bool $publish
     * @return array[]
     * @throws Exception
     */
    public function addMISPExportFile(array $user, $data, $isXml = false, $takeOwnership = false, $publish = false, $allowLockOverride = false, $fingerprint = false)
    {
        if (empty($data)) {
            throw new Exception("File is empty");
        }

        if ($isXml) {
            App::uses('Xml', 'Utility');
            // The uploaded file's *content* is a document, never a locator.
            // Xml::build() would otherwise treat a body of `/etc/passwd` or
            // `http://10.0.0.1/` as something to read or fetch and then import,
            // and its readFile guard does not cover the https branch (operator
            // precedence). Refuse anything that is not a document first.
            if (strpos($data, '<') === false) {
                throw new Exception("File does not contain an XML document");
            }
            $dataArray = Xml::toArray(Xml::build($data, ['readFile' => false]));
        } else {
            $dataArray = $this->jsonDecode($data);
            if (isset($dataArray['response'][0])) {
                foreach ($dataArray['response'] as $k => $temp) {
                    $dataArray['Event'][] = $temp['Event'];
                    unset($dataArray['response'][$k]);
                }
            }
        }
        // In case we receive an event that is not encapsulated in a response. This should never happen (unless it's a copy+paste fail),
        // but just in case, let's clean it up anyway.
        if (isset($dataArray['Event'])) {
            $dataArray['response']['Event'] = $dataArray['Event'];
            unset($dataArray['Event']);
        } elseif (!isset($dataArray['response'])){
            // Accept an event not containing the `Event` key
            $dataArray['response']['Event'] = $dataArray;
        }
        if (!isset($dataArray['response']) || !isset($dataArray['response']['Event'])) {
            $exception = $isXml ? __('This is not a valid MISP XML file.') : __('This is not a valid MISP JSON file.');
            throw new Exception($exception);
        }
        $dataArray = $this->updateXMLArray($dataArray);
        $eventsToAdd = isset($dataArray['response']['Event'][0]) ? $dataArray['response']['Event'] : [$dataArray['response']['Event']];
        $results = array();
        $validationIssues = array();
        foreach ($eventsToAdd as $event) {
            if ($takeOwnership) {
                $event['orgc_id'] = $user['org_id'];
                unset($event['Orgc']);
            }
            $event = array('Event' => $event);
            $created_id = 0;
            if (!empty($allowLockOverride) && !empty(Configure::read('MISP.allow_users_override_locked_field_when_importing_events'))) {
                if (!isset($event['Event']['locked'])) {
                    $event['Event']['locked'] = 1;
                }
            } else {
                $event['Event']['locked'] = 1;
            }
            $event['Event']['published'] = $publish;
            $event = $this->updatedLockedFieldForAllAnalystData($event);
            $result = $this->_add($event, true, $user, '', null, false, null, $created_id, $validationIssues, $fingerprint);
            $results[] = [
                'info' => $event['Event']['info'],
                'result' => $result,
                'id' => $created_id,
                'validationIssues' => $validationIssues,
            ];
        }
        return $results;
    }

    private function updatedLockedFieldForAllAnalystData(array $event): array
    {
        $event = $this->updatedLockedFieldForAnalystData($event, 'Event');
        if (!empty($event['Event']['Attribute'])) {
            for ($i=0; $i < count($event['Event']['Attribute']); $i++) {
                $event['Event']['Attribute'][$i] = $this->updatedLockedFieldForAnalystData($event['Event']['Attribute'][$i]);
            }
        }
        if (!empty($event['Event']['Object'])) {
            for ($i=0; $i < count($event['Event']['Object']); $i++) {
                 if (isset($event['Event']['Object'][$i])) {
                    $event['Event']['Object'][$i] = $this->updatedLockedFieldForAnalystData($event['Event']['Object'][$i]);
                }
                if (!empty($event['Event']['Object'][$i])) {
                    if (!empty($event['Event']['Object'][$i]['Attribute'])) {
                        for ($j=0; $j < count($event['Event']['Object'][$i]['Attribute']); $j++) {
                            $event['Event']['Object'][$i]['Attribute'][$j] = $this->updatedLockedFieldForAnalystData($event['Event']['Object'][$i]['Attribute'][$j]);
                        }
                    }
                }
            }
        }
        if (!empty($event['Event']['EventReport'])) {
            for ($i=0; $i < count($event['Event']['EventReport']); $i++) {
                $event['Event']['EventReport'][$i] = $this->updatedLockedFieldForAnalystData($event['Event']['EventReport'][$i]);
            }
        }
        return $event;
    }

    private function updatedLockedFieldForAnalystData(array $data, $model=false): array
    {
        $this->AnalystData = ClassRegistry::init('AnalystData');
        if (!empty($model)) {
            $data = $data[$model];
        }
        foreach ($this->AnalystData::ANALYST_DATA_TYPES as $type) {
            if (!empty($data[$type])) {
                for ($i=0; $i < count($data[$type]); $i++) {
                    $data[$type][$i]['locked'] = true;
                    foreach ($this->AnalystData::ANALYST_DATA_TYPES as $childType) {
                        if (!empty($data[$type][$i][$childType])) {
                            for ($j=0; $j < count($data[$type][$i][$childType]); $j++) {
                                $data[$type][$i][$childType][$j]['locked'] = true;
                                $data[$type][$i][$childType][$j] = $this->updatedLockedFieldForAnalystData($data[$type][$i][$childType][$j]);
                            }
                        }
                    }
                }
            }
        }
        if (!empty($model)) {
            $data = [$model => $data];
        }
        return $data;
    }

    /**
     * Low level function to add an Event based on an Event $data array.
     *
     * @param array $data
     * @param bool $fromXml
     * @param array $user
     * @param int $org_id
     * @param int|null $passAlong Server ID or null
     * @param bool $fromPull
     * @param int|null $jobId
     * @param int $created_id
     * @param array $validationErrors
     * @param string|bool $fingerprint Of the key that verified a protected event's signature, or true when the caller trusts the input
     * @param array|null $feed Feed the event was fetched from
     * @return bool|int|string True when new event was created, int when event with the same uuid already exists, string when validation errors
     * @throws Exception
     */
    public function _add(array &$data, $fromXml, array $user, $org_id = 0, $passAlong = null, $fromPull = false, $jobId = null, &$created_id = 0, &$validationErrors = array(), $fingerprint = false, $feed = null)
    {
        if (Configure::read('MISP.enableEventBlocklisting') !== false && isset($data['Event']['uuid'])) {
            if (!isset($this->EventBlocklist)) {
                $this->EventBlocklist = ClassRegistry::init('EventBlocklist');
            }
            if ($this->EventBlocklist->isBlocked($data['Event']['uuid'])) {
                return 'Blocked by blocklist';
            }
        }
        if (!$this->checkEventBlockRules($data)) {
            return 'Blocked by event block rules';
        }
        $breakOnDuplicate = !empty($data['Event']['breakOnDuplicate']);
        if (empty($data['Event']['Attribute']) && empty($data['Event']['Object']) && !empty($data['Event']['published']) && empty($data['Event']['EventReport'])) {
            $validationErrors['Event'] = 'Received a published event that was empty. Event add process blocked.';
            $this->loadLog()->createLogEntry($user, 'add', 'Event', 0, $validationErrors['Event']);
            return json_encode($validationErrors);
        }

        // Check if the event was signed and if the signature is valid
        if ($fromXml && !empty($data['Event']['protected'])) {
            // Do we have any keys passed in the protected event?
            if (empty($data['Event']['CryptographicKey'])) {
                throw new MethodNotAllowedException(__('Cannot add a protected event without any valid attached public keys.'));
            }
            // Did we receive signed data? If so the fingerprint should be set.
            if (empty($fingerprint)) {
                throw new MethodNotAllowedException(__('Cannot add a protected event via the API, without the input being signed properly.'));
            }
            // Does any of the event\'s keys match the fingerprint?
            $listed = array_column($data['Event']['CryptographicKey'], 'fingerprint');
            if ($fingerprint !== true && !in_array($fingerprint, $listed, true)) {
                throw new MethodNotAllowedException(__('Cannot add the protected event, whilst the input was signed, the signing key was not found in the event\'s approved list of fingerprints..'));
            }
        }

        $this->create();
        // force check userid and orgname to be from yourself
        $data['Event']['user_id'] = $user['id'];

        if ($fromPull) {
            $data['Event']['org_id'] = $org_id;
        } else {
            $data['Event']['org_id'] = $user['Organisation']['id'];
        }
        // set these fields if the event is freshly created and not pushed from another instance.
        // Moved out of if (!$fromXML), since we might get a restful event without the orgc/timestamp set
        if (!isset($data['Event']['orgc_id']) && !isset($data['Event']['orgc'])) {
            $data['Event']['orgc_id'] = $data['Event']['org_id'];
        }
        if (!$user['Role']['perm_sync'] && !$user['Role']['perm_site_admin'] && !$this->__isOwnCreatorOrg($data['Event'], $user, $fromXml)) {
            throw new MethodNotAllowedException('Event cannot be created as you are not a member of the creator organisation.');
        }
        if (!Configure::check('MISP.enableOrgBlocklisting') || Configure::read('MISP.enableOrgBlocklisting') !== false) {
            if (!isset($data['Event']['Orgc']['uuid'])) {
                $orgc = $data['Event']['orgc_id'];
            } else {
                $orgc = $data['Event']['Orgc']['uuid'];
            }
            if (!isset($this->OrgBlocklist)) {
                $this->OrgBlocklist = ClassRegistry::init('OrgBlocklist');
            }
            if ($this->OrgBlocklist->isBlocked($orgc)) {
                $this->OrgBlocklist->saveEventBlocked($orgc);
                return 'blocked';
            }
        }
        if ($passAlong) {
            $this->Server = ClassRegistry::init('Server');
            $server = $this->Server->find('first', array(
                'conditions' => array(
                    'Server.id' => $passAlong
                ),
                'recursive' => -1,
                'fields' => array(
                    'Server.name',
                    'Server.id',
                    'Server.unpublish_event',
                    'Server.publish_without_email',
                    'Server.internal',
                    'Server.url',
                    'Server.remote_org_id',
                )
            ));
        } else {
            $server['Server']['internal'] = false;
        }
        if ($fromXml) {
            // Workaround for different structure in XML/array than what CakePHP expects
            $data = $this->cleanupEventArrayFromXML($data);
            // the event_id field is not set (normal) so make sure no validation errors are thrown
            // LATER do this with   $this->validator()->remove('event_id');
            unset($this->Attribute->validate['event_id']); // otherwise gives bugs because event_id is not set
            unset($this->Attribute->validate['value']['uniqueValue']); // unset this - we are saving a new event, there are no values to compare against and event_id is not set in the attributes
        }
        unset($data['Event']['id']);
        if (
            (Configure::read('MISP.block_publishing_for_same_creator') && !$user['Role']['perm_sync']) ||
            (isset($data['Event']['published']) && $data['Event']['published'] && $user['Role']['perm_publish'] == 0)
        ) {
            if (isset($data['Event']['published']) && $data['Event']['published']) {
                $this->loadLog()->createLogEntry($user, 'add', 'Event', 0, 'Event will not be published');
            }
            $data['Event']['published'] = 0;
        }
        if (isset($data['Event']['uuid'])) {
            // check if the uuid already exists
            $existingEvent = $this->find('first', [
                'conditions' => ['Event.uuid' => $data['Event']['uuid']],
                'contain' => ['CryptographicKey'],
                'fields' => ['Event.id'],
                'recursive' => -1,
            ]);
            if ($existingEvent) {
                // RESTful, set response location header so client can find right URL to edit
                if ($fromPull) {
                    return false;
                }
                if ($fromXml) {
                    $created_id = $existingEvent['Event']['id'];
                }
                return $existingEvent['Event']['id'];
            }
        }
        if ($fromXml) {
            $data['Event'] = $this->__captureObjects($data['Event'], $user, $server);
        }
        $fieldList = array(
            'org_id',
            'orgc_id',
            'date',
            'threat_level_id',
            'analysis',
            'info',
            'user_id',
            'published',
            'uuid',
            'timestamp',
            'first_publication',
            'distribution',
            'sharing_group_id',
            'locked',
            'disable_correlation',
            'extends_uuid',
            'protected'
        );
        $saveResult = $this->save(array('Event' => $data['Event']), array('fieldList' => $fieldList));
        if ($saveResult) {
            if ($jobId) {
                /** @var EventLock $eventLock */
                if (!isset($this->EventLock)) {
                    $this->EventLock = ClassRegistry::init('EventLock');
                }
                $this->EventLock->insertLockBackgroundJob($this->id, $jobId);
            }

            if ($passAlong) {
                if ($server['Server']['publish_without_email'] == 0) {
                    $st = "enabled";
                } else {
                    $st = "disabled";
                }
                $logTitle = 'Event pulled from Server (' . $server['Server']['id'] . ') - "' . $server['Server']['name'] . '" - Notification by mail ' . $st;
                $this->loadLog()->createLogEntry($user, 'add', 'Event', $saveResult['Event']['id'], $logTitle);
            }
            if (!empty($data['Event']['EventTag'])) {
                $toSave = [];
                foreach ($data['Event']['EventTag'] as $et) {
                    unset($et['id'], $et[$this->EventTag->alias]);
                    $et['event_id'] = $this->id;
                    $toSave[] = $et;
                }
                if (!$this->EventTag->saveMany($toSave, ['validate' => true])) {
                    $this->log("Could not save tags when capturing event with ID {$this->id}.", LOG_WARNING);
                } else if (!empty($this->EventTag->validationErrors)) {
                    $this->log("Could not save some tags when capturing event with ID {$this->id}: " . json_encode($this->EventTag->validationErrors), LOG_WARNING);
                }
            }
            $parentEvent = $this->find('first', array(
                'conditions' => array('Event.id' => $this->id),
                'recursive' => -1
            ));

            $this->dedupAttributesForCorrelation($data);

            if (!empty($data['Event']['Attribute'])) {
                $attributeHashes = [];
                foreach ($this->Attribute->primedChunks($data['Event']['Attribute']) as $attributes) {
                    foreach ($attributes as $attribute) {
                        if (!empty($attribute['deleted'])) {
                            $this->Attribute->captureAttribute($attribute, $this->id, $user, 0, null, $parentEvent);
                        } else {
                            $attributeHash = sha1($attribute['value'] . '|' . $attribute['type'] . '|' . $attribute['category'], true);
                            if (!isset($attributeHashes[$attributeHash])) { // do not save duplicate values
                                $attributeHashes[$attributeHash] = true;
                                $this->Attribute->captureAttribute($attribute, $this->id, $user, 0, null, $parentEvent);
                            }
                        }
                    }
                }
                unset($attributeHashes);
            }

            if (!empty($data['Event']['Object'])) {
                $referencesToCapture = [];
                foreach (array_chunk($data['Event']['Object'], MispAttribute::PRIME_CHUNK) as $objects) {
                    $primed = $this->Attribute->primeValues($this->Object->objectAttributes($objects));
                    try {
                        foreach ($objects as $object) {
                            $result = $this->Object->captureObject($object, $this->id, $user, false, $breakOnDuplicate, $parentEvent);
                            if (isset($object['ObjectReference'])) {
                                foreach ($object['ObjectReference'] as $objectRef) {
                                    $objectRef['source_uuid'] = $object['uuid'];
                                    $referencesToCapture[] = $objectRef;
                                }
                            }
                        }
                    } finally {
                        $this->Attribute->releaseValues($primed);
                    }
                }
                foreach ($referencesToCapture as $referenceToCapture) {
                    $result = $this->Object->ObjectReference->captureReference(
                        $referenceToCapture,
                        $this->id
                    );
                    if ($result !== true) {
                        $title = "Could not save object reference when capturing event with ID {$this->id}";
                        $this->loadLog()->validationError($user, 'add', 'ObjectReference', $title, $result, $referenceToCapture);
                    }
                }
            }
            if (!empty($data['Event']['EventReport'])) {
                foreach ($data['Event']['EventReport'] as $report) {
                    $result = $this->EventReport->captureReport($user, $report, $this->id, $server);
                }
            }

            // capture new keys, update existing, remove those no longer in the pushed data
            if (!empty($data['Event']['CryptographicKey'])) {
                $this->CryptographicKey->captureCryptographicKeyUpdate(
                    $user,
                    $data['Event']['CryptographicKey'],
                    $this->id,
                    'Event'
                );
            }

            // zeroq: check if sightings are attached and add to event
            if (isset($data['Sighting']) && !empty($data['Sighting'])) {
                $this->Sighting->captureSightings($data['Sighting'], null, $this->id, $user);
            }

            $this->captureAnalystData($user, $data['Event'], 'Event', $saveResult['Event']['uuid']);
            if ($fromXml) {
                $created_id = $this->id;
            }
            $workflowResult = $this->afterAddWorkflow($this->id, $fromPull, $server, $feed);
            if (is_array($workflowResult)) {
                return implode(', ', $workflowResult);
            }
            if (!empty($data['Event']['published']) && 1 == $data['Event']['published']) {
                // do the necessary actions to publish the event (email, upload,...)
                if (('true' != Configure::read('MISP.disablerestalert')) && (empty($server) || empty($server['Server']['publish_without_email']))) {
                    $this->sendAlertEmailRouter($this->id, $user);
                }

                $this->publishRouter($this->id, $passAlong, $user);
            }
            if (empty($data['Event']['locked']) && !empty(Configure::read('MISP.default_event_tag_collection'))) {
                $this->TagCollection = ClassRegistry::init('TagCollection');
                $tagCollection = $this->TagCollection->fetchTagCollection($user, array('conditions' => array('TagCollection.id' => Configure::read('MISP.default_event_tag_collection'))));
                if (!empty($tagCollection)) {
                    $tag_id_list = array();
                    foreach ($tagCollection[0]['TagCollectionTag'] as $tagCollectionTag) {
                        $tag_id_list[] = $tagCollectionTag['tag_id'];
                    }
                    foreach ($tag_id_list as $tag_id) {
                        $tag = $this->EventTag->Tag->find('first', array(
                            'conditions' => array('Tag.id' => $tag_id),
                            'recursive' => -1,
                            'fields' => array('Tag.name')
                        ));
                        if (!empty($tag)) {
                            $found = $this->EventTag->find('first', array(
                                'conditions' => array(
                                    'event_id' => $this->id,
                                    'tag_id' => $tag_id
                                ),
                                'recursive' => -1,
                            ));
                            if (empty($found)) {
                                $this->EventTag->create();
                                if ($this->EventTag->save(array('event_id' => $this->id, 'tag_id' => $tag_id))) {
                                    $this->loadLog()->createLogEntry($user, 'tag', 'Event', $this->id, 'Attached tag (' . $tag_id . ') "' . $tag['Tag']['name'] . '" to event (' . $this->id . ')', 'Event (' . $this->id . ') tagged as Tag (' . $tag_id . ')');
                                }
                            }
                        }
                    }
                }
            }
            if ($jobId) {
                $this->EventLock->deleteBackgroundJobLock($this->id, $jobId);
            }

            return true;
        } else {
            $validationErrors['Event'] = $this->validationErrors;
            return json_encode($validationErrors);
        }
    }

    private function addAttributeToCorrelationDedupTable(array &$value_table, int|null $object_id, int $attribute_id, array $attribute, array $compositeTypes): void
    {
        $values = [];
        // we need to build our little internal value table with composite types in mind
        if (in_array($attribute['type'], $compositeTypes)) {
            $values = explode('|', $attribute['value']);
        } else {
            $values = [$attribute['value']];
        }
        foreach ($values as $value) {
            if (is_array($value)) {
                throw new MethodNotAllowedException(__('Attribute value is an array, which is not allowed: [%s]', implode(', ', $attribute['value'])));
            }
            $value = hash('sha256', $attribute['value']);
            if (!isset($value_table[$value])) {
                $value_table[$value] = ['v' => $attribute['value'], 'data' => [['o' => $object_id, 'a' => $attribute_id]]];
            } else {
                $value_table[$value]['data'][] = ['o' => $object_id, 'a' => $attribute_id, 'v' => $attribute['value']];
            }
        }
    }

    // deduplicate event for attributes with multiple correlations
    private function dedupAttributesForCorrelation(array &$event): bool
    {
        $limit = (Configure::read('MISP.correlation_limit') ?? 20);
        $value_table = [];
        $compositeTypes = $this->Attribute->getCompositeTypes();
        if (!empty($event['Event']['Object'])) {
            foreach ($event['Event']['Object'] as $object_id => $object) {
                if (!empty($object['Attribute'])) {
                    foreach ($object['Attribute'] as $attribute_id => $attribute) {
                        $this->addAttributeToCorrelationDedupTable($value_table, $object_id, $attribute_id, $attribute, $compositeTypes);
                    }
                }
            }
        }

        if (!empty($event['Event']['Attribute'])) {
            foreach ($event['Event']['Attribute'] as $attribute_id => $attribute) {
                $this->addAttributeToCorrelationDedupTable($value_table, null, $attribute_id, $attribute, $compositeTypes);
            }
        }

        foreach ($value_table as $value => $elements) {
            if (count($elements['data']) > ($limit)) {
                $this->Attribute->Correlation->OverCorrelatingValue->block($elements['v']);
                foreach ($elements['data'] as $i => $element) {
                    if (isset($element['o']) && $element['o'] !== null) {
                        $event['Event']['Object'][$element['o']]['Attribute'][$element['a']]['skip_overcorrelation_unblock'] = true;
                        if ($i > $limit) {
                            $event['Event']['Object'][$element['o']]['Attribute'][$element['a']]['skip_correlation'] = true;
                        }
                    } else {
                        $event['Event']['Attribute'][$element['a']]['skip_overcorrelation_unblock'] = true;
                        if ($i > $limit) {
                            $event['Event']['Attribute'][$element['a']]['skip_correlation'] = true;
                        }
                    }
                }
            }
        }
        return true;
    }

    /**
     * @param int $eventId
     * @param bool $fromPull
     * @param array $server Server the event was pulled from, if any
     * @param array|null $feed Feed the event was fetched from, if any
     * @return true|array
     */
    private function afterAddWorkflow($eventId, $fromPull, array $server, $feed)
    {
        $fromRemote = $fromPull || !empty($feed['Feed']['id']);
        $triggerId = $fromRemote ? 'event-after-save-new-from-pull' : 'event-after-save-new';
        if (!$this->isTriggerCallable($triggerId)) {
            return true;
        }

        $userForWorkflow = $this->User->getAuthUser(Configure::read('CurrentUserId'), true);
        $userForWorkflow['Role']['perm_site_admin'] = 1;

        $fullSavedEvent = $this->fetchEvent($userForWorkflow, [
            'eventid' => $eventId,
            'includeAttachments' => 1
        ])[0];
        if (!empty($server['Server']['id'])) {
            $fullSavedEvent['_server'] = [
                'id' => $server['Server']['id'],
                'name' => $server['Server']['name'],
                'url' => $server['Server']['url'],
                'internal' => $server['Server']['internal'],
                'remote_org_id' => $server['Server']['remote_org_id'],
            ];
        }
        if (!empty($feed['Feed']['id'])) {
            $fullSavedEvent['_feed'] = [
                'id' => $feed['Feed']['id'],
                'name' => $feed['Feed']['name'] ?? null,
                'provider' => $feed['Feed']['provider'] ?? null,
            ];
        }
        $workflowErrors = [];
        $logging = [
            'model' => 'Event',
            'action' => 'add',
            'id' => $eventId,
        ];
        $success = $this->executeTrigger($triggerId, $fullSavedEvent, $workflowErrors, $logging);
        if (!$success) {
            return $workflowErrors;
        }
        return true;
    }

    /**
     * @param array $event Stored event row, without the model alias
     * @param int|string $id The event id or uuid a caller asked _edit() to change
     * @return bool
     */
    private function __isSameEvent(array $event, $id)
    {
        if (is_string($id) && Validation::uuid($id)) {
            return strtolower($id) === strtolower($event['uuid']);
        }
        return (is_int($id) || (is_string($id) && ctype_digit($id))) && (int)$id === (int)$event['id'];
    }

    /**
     * Drops the nested parts of an edit that name a stored part of the event
     * the user cannot see: the editors match on uuid and event alone.
     *
     * @param array $event Submitted event, without the model alias
     * @param array $user
     * @param array $stored Stored event row, without the model alias
     */
    private function __dropHiddenParts(array &$event, array $user, array $stored)
    {
        $seesAll = $user['Role']['perm_site_admin'] || $stored['org_id'] == $user['org_id'];
        $uuids = [];
        $dropped = $this->__filterNestedParts($event, function ($type, $uuid) use ($seesAll, &$uuids) {
            // The database compares a number or a padded string more loosely than isset() below
            if (!is_string($uuid) || (!$seesAll && !preg_match('/^[0-9a-f-]{36}$/Di', $uuid))) {
                return false;
            }
            $uuids[$type][] = $uuid;
            return true;
        });
        if (!$seesAll && !empty($uuids)) {
            $hidden = $this->__hiddenPartUuids($uuids, $user, $stored);
            $dropped = array_merge($dropped, $this->__filterNestedParts($event, function ($type, $uuid) use ($hidden) {
                return !isset($hidden[$type][strtolower($uuid)]);
            }));
        }
        if (!empty($dropped)) {
            $this->loadLog()->createLogEntry($user, 'warning', 'Event', $stored['id'],
                'Event edit: parts with an invalid UUID or not visible to the user were ignored',
                implode(', ', array_slice($dropped, 0, 100))
            );
        }
    }

    /**
     * @param array $event Submitted event, without the model alias
     * @param callable $keep Gets the type and uuid of each part that has a uuid
     * @return string[] The parts removed
     */
    private function __filterNestedParts(array &$event, callable $keep)
    {
        $dropped = [];
        $filter = function (array &$parent, $type) use ($keep, &$dropped) {
            if (empty($parent[$type]) || !is_array($parent[$type])) {
                return;
            }
            foreach ($parent[$type] as $k => $part) {
                if (isset($part['uuid']) && !$keep($type, $part['uuid'])) {
                    $dropped[] = $type . ' ' . json_encode($part['uuid']);
                    unset($parent[$type][$k]);
                }
            }
        };
        foreach (['Attribute', 'Object', 'EventReport'] as $type) {
            $filter($event, $type);
        }
        if (!empty($event['Object']) && is_array($event['Object'])) {
            foreach ($event['Object'] as &$object) {
                if (is_array($object)) {
                    $filter($object, 'Attribute');
                    $filter($object, 'ObjectReference');
                }
            }
            unset($object);
        }
        return $dropped;
    }

    /**
     * @param array $uuids Submitted uuids by type
     * @param array $user
     * @param array $stored Stored event row, without the model alias
     * @return array Lowercase uuids of the stored parts hidden from the user, as keys, by type
     */
    private function __hiddenPartUuids(array $uuids, array $user, array $stored)
    {
        $hiddenRows = function ($type, $field, array $conditions) use ($user, $stored) {
            $model = $this->{$type};
            return $model->find('column', [
                'conditions' => [
                    "$type.event_id" => $stored['id'],
                    $conditions,
                    ['OR' => [
                        'NOT' => $model->buildConditionsInEvent($user, $stored['org_id']),
                        'AND' => ["$type.distribution" => 4, "$type.sharing_group_id" => null],
                    ]],
                ],
                'fields' => ["$type.$field"],
            ]);
        };
        $hidden = [];
        foreach ($uuids as $type => $typeUuids) {
            foreach (array_chunk($typeUuids, 1000) as $chunk) {
                if ($type === 'ObjectReference') {
                    $references = $this->Object->ObjectReference->find('list', [
                        'recursive' => -1,
                        'conditions' => [
                            'ObjectReference.uuid' => $chunk,
                            'ObjectReference.event_id' => $stored['id'],
                        ],
                        'fields' => ['ObjectReference.uuid', 'ObjectReference.object_id'],
                    ]);
                    $found = empty($references) ? [] : array_keys(array_intersect(
                        $references,
                        $hiddenRows('Object', 'id', ['Object.id' => array_values(array_unique($references))])
                    ));
                } else {
                    $found = $hiddenRows($type, 'uuid', ["$type.uuid" => $chunk]);
                }
                foreach ($found as $uuid) {
                    $hidden[$type][strtolower($uuid)] = true;
                }
            }
        }
        return $hidden;
    }

    public function _edit(array &$data, array $user, $id = null, $jobId = null, $passAlong = null, $force = false, $fast_update = false)
    {
        $data = $this->cleanupEventArrayFromXML($data);
        unset($this->Attribute->validate['event_id']);
        unset($this->Attribute->validate['value']['unique']); // otherwise gives bugs because event_id is not set
        // reposition to get the event.id with given uuid
        if (isset($data['Event']['uuid'])) {
            if (!is_string($data['Event']['uuid'])) {
                return array('error' => 'Event could not be saved: The event UUID must be a string.');
            }
            $conditions = ['Event.uuid' => $data['Event']['uuid']];
        } elseif ($id) {
            $conditions = ['Event.id' => $id];
        } else {
            throw new InvalidArgumentException("No event UUID or ID provided.");
        }
        if ($passAlong) {
            $this->Server = ClassRegistry::init('Server');
            $server = $this->Server->find('first', array(
                'conditions' => array(
                    'Server.id' => $passAlong
                ),
                'recursive' => -1,
                'fields' => array(
                    'Server.name',
                    'Server.id',
                    'Server.unpublish_event',
                    'Server.publish_without_email',
                    'Server.internal',
                    'Server.remove_missing_tags'
                )
            ));
        } else {
            $server['Server']['internal'] = false;
        }
        // Only internal sync compares local tags (see areLocalTagsDifferent below),
        // so only then do we load the existing event's tags. For every other
        // connection this stays a cheap recursive=-1 lookup rather than eagerly
        // hydrating the full Tag model for the event on each pulled event (#10881).
        $existingEventFindOptions = ['conditions' => $conditions, 'recursive' => -1];
        if (!empty($server['Server']['internal'])) {
            $existingEventFindOptions['contain'] = [
                'EventTag' => [
                    'fields' => ['EventTag.event_id', 'EventTag.tag_id', 'EventTag.local', 'EventTag.relationship_type'],
                    'Tag' => ['fields' => ['Tag.id', 'Tag.name']],
                ],
            ];
        }
        $existingEvent = $this->find('first', $existingEventFindOptions);
        // If the event exists...
        if (!empty($existingEvent)) {
            // The data's uuid picks the row; a caller that also names the event must name the same one.
            if ($id && isset($data['Event']['uuid']) && !$this->__isSameEvent($existingEvent['Event'], $id)) {
                return array('error' => 'Event could not be saved: The UUID in the data belongs to another event than the one being edited.');
            }
            $data['Event']['id'] = $existingEvent['Event']['id'];
            $id = $existingEvent['Event']['id'];
            // Conditions affecting all:
            // user.org == event.org
            // edit timestamp newer than existing event timestamp
            if (
                $force ||
                !isset($data['Event']['timestamp']) ||
                $data['Event']['timestamp'] > $existingEvent['Event']['timestamp'] ||
                (
                    $data['Event']['timestamp'] == $existingEvent['Event']['timestamp'] &&
                    !empty($server['Server']['internal']) &&
                    $this->areLocalTagsDifferent(
                        $existingEvent['EventTag'] ?? [],
                        $data['Event']['Tag'] ?? []
                    )
                )
            ) {
                if (!isset($data['Event']['timestamp'])) {
                    $data['Event']['timestamp'] = time();
                }
                if (isset($data['Event']['distribution']) && $data['Event']['distribution'] == 4) {
                    if (!isset($data['Event']['SharingGroup'])) {
                        if (!isset($data['Event']['sharing_group_id'])) {
                            return array('error' => 'Event could not be saved: Sharing group chosen as the distribution level, but no sharing group specified. Make sure that the event includes a valid sharing_group_id or change to a different distribution level.');
                        }
                        if (!$this->SharingGroup->checkIfAuthorised($user, $data['Event']['sharing_group_id'])) {
                            return array('error' => 'Event could not be saved: Invalid sharing group or you don\'t have access to that sharing group.');
                        }
                    } else {
                        $data['Event']['sharing_group_id'] = $this->SharingGroup->captureSG($data['Event']['SharingGroup'], $user, $server);
                        unset($data['Event']['SharingGroup']);
                        if ($data['Event']['sharing_group_id'] === false) {
                            return array('error' => 'Event could not be saved: User not authorised to create the associated sharing group.');
                        }
                    }
                } elseif (!isset($data['Event']['distribution']) && !empty($data['Event']['sharing_group_id'])) {
                    // A sharing group submitted with no distribution at all still reaches
                    // the save: the recoverFields loop below restores distribution from the
                    // stored event, so an event already at distribution 4 keeps that value
                    // and this id is persisted. Authorise it rather than leaving the gate
                    // keyed on a field the caller can simply omit.
                    // Deliberately narrow. A payload that *states* a non-4 distribution is
                    // left alone: beforeValidate() zeroes the id for it, so there is no hole
                    // to close, and rejecting it instead would turn a silent normalisation
                    // into a failed pull for any peer that sends a stale id alongside a
                    // non-sharing-group distribution.
                    if (!$this->SharingGroup->checkIfAuthorised($user, $data['Event']['sharing_group_id'])) {
                        return array('error' => 'Event could not be saved: Invalid sharing group or you don\'t have access to that sharing group.');
                    }
                }
                // If the above is true, we have two more options:
                // For users that are of the creating org of the event, always allow the edit
                // For users that are sync users, only allow the edit if the event is locked
                if ($existingEvent['Event']['orgc_id'] === $user['org_id']
                || ($user['Role']['perm_sync'] && $existingEvent['Event']['locked']) || $user['Role']['perm_site_admin']) {
                    if ($user['Role']['perm_sync']) {
                        if (isset($data['Event']['distribution']) && $data['Event']['distribution'] == 4 && !$this->SharingGroup->checkIfAuthorised($user, $data['Event']['sharing_group_id'])) {
                            return array('error' => 'Event could not be saved: The sync user has to have access to the sharing group in order to be able to edit it.');
                        }
                    }
                } else {
                    return array('error' => 'Event could not be saved: The user used to edit the event is not authorised to do so. This can be caused by the user not being of the same organisation as the original creator of the event whilst also not being a site administrator.');
                }
            } else {
                return array('error' => 'Event could not be saved: Event in the request not newer than the local copy.');
            }
            $changed = false;
            // If a field is not set in the request, just reuse the old value
            // Also, compare the event to the existing event and see whether this is a meaningful change
            $recoverFields = array('analysis', 'threat_level_id', 'info', 'distribution', 'date', 'org_id', 'protected');
            foreach ($recoverFields as $rF) {
                if (!isset($data['Event'][$rF])) {
                    $data['Event'][$rF] = $existingEvent['Event'][$rF];
                } else {
                    if ($data['Event'][$rF] != $existingEvent['Event'][$rF]) {
                        $changed = true;
                    }
                }
            }
        } else {
            return array('error' => 'Event could not be saved: Could not find the local event.');
        }
        if (
            (Configure::read('MISP.block_publishing_for_same_creator') && !$user['Role']['perm_sync'] && $user['id'] == $existingEvent['Event']['user_id']) ||
            (!empty($data['Event']['published']) && !$user['Role']['perm_publish'])
        ) {
            $data['Event']['published'] = 0;
        }
        if (!isset($data['Event']['published'])) {
            $data['Event']['published'] = 0;
        }
        $fieldList = array(
            'date',
            'threat_level_id',
            'analysis',
            'info',
            'published',
            'uuid',
            'distribution',
            'timestamp',
            'first_publication',
            'sharing_group_id',
            'disable_correlation',
            'extends_uuid',
            'protected'
        );
        $saveResult = $this->save(array('Event' => $data['Event']), array('fieldList' => $fieldList));
        if ($saveResult) {
            if ($jobId) {
                /** @var EventLock $eventLock */
                $eventLock = ClassRegistry::init('EventLock');
                $eventLock->insertLockBackgroundJob($data['Event']['id'], $jobId);
            }
            $validationErrors = array();
            $this->__dropHiddenParts($data['Event'], $user, $existingEvent['Event']);

            // capture new keys, update existing, remove those no longer in the pushed data
            if (!empty($data['Event']['CryptographicKey'])) {
                $this->CryptographicKey->captureCryptographicKeyUpdate(
                    $user,
                    $data['Event']['CryptographicKey'],
                    $existingEvent['Event']['id'],
                    'Event'
                );
            }
            if (isset($data['Event']['Attribute'])) {
                $data['Event']['Attribute'] = array_values($data['Event']['Attribute']);
                $attributes = [];
                foreach ($data['Event']['Attribute'] as $k => $attribute) {
                    $nothingToChange = false;
                    $result = $this->Attribute->editAttribute($attribute, $saveResult, $user, 0, false, $force, $nothingToChange, $server);
                    if (is_array($result)) {
                        $attributes[] = $result;
                    }
                    if (!$nothingToChange) {
                        $changed = true;
                    }
                }
                $this->Attribute->editAttributeBulk($attributes, $saveResult, $user, $server);
            }
            if (isset($data['Event']['Object'])) {
                $data['Event']['Object'] = array_values($data['Event']['Object']);
                foreach ($data['Event']['Object'] as $object) {
                    $nothingToChange = false;
                    $result = $this->Object->editObject($object, $saveResult, $user, false, $force, $nothingToChange, $server);
                    if ($result !== true) {
                        $validationErrors['Object'][] = $result;
                    }
                    if (!$nothingToChange) {
                        $changed = true;
                    }
                }
                foreach ($data['Event']['Object'] as $object) {
                    if (isset($object['ObjectReference'])) {
                        foreach ($object['ObjectReference'] as $objectRef) {
                            $nothingToChange = false;
                            $objectRef['source_uuid'] = $object['uuid'];
                            $result = $this->Object->ObjectReference->captureReference($objectRef, $this->id);
                            if ($result !== true) {
                                $title = "Could not save object reference when capturing event with ID {$this->id}";
                                $this->loadLog()->validationError($user, 'edit', 'ObjectReference', $title, $result, $objectRef);
                            }
                            if ($result && !$nothingToChange) {
                                $changed = true;
                            }
                        }
                    }
                }
            }
            if (isset($data['Event']['EventReport'])) {
                foreach ($data['Event']['EventReport'] as $report) {
                    $nothingToChange = false;
                    $result = $this->EventReport->editReport($user, ['EventReport' => $report], $this->id, true, $server, $nothingToChange);
                    if (!empty($result)) {
                        $validationErrors['EventReport'][] = $result;
                    }
                    if (!$nothingToChange) {
                        $changed = true;
                    }
                }
            }
            // Also remove existing tags not present in the incoming data if user is sync_user and has authoritative flag set
            if (isset($data['Event']['Tag']) && $user['Role']['perm_tagger']) {
                if (
                    (isset($server) && isset($server['Server']['remove_missing_tags']) && $server['Server']['remove_missing_tags']) ||
                    ($user['Role']['perm_sync'] && !empty($user['Role']['perm_sync_authoritative']))
                ) {
                    $existingGlobalTags = $this->EventTag->find('all', [
                        'recursive' => -1,
                        'conditions' => [
                            'event_id' => $this->id,
                            'local' => 0,
                        ],
                        'contain' => [
                            'Tag' => ['fields' => ['Tag.id', 'Tag.name']]
                        ]
                    ]);
                    $this->EventTag->pruneOutdatedEventTagsFromSync(isset($data['Event']['Tag']) ? $data['Event']['Tag'] : [], $existingGlobalTags);
                }
                foreach ($data['Event']['Tag'] as $tag) {
                    $tag_id = $this->EventTag->Tag->captureTag($tag, $user);
                    if ($tag_id) {
                        $nothingToChange = false;
                        $tag['id'] = $tag_id;
                        $result = $this->EventTag->handleEventTag($this->id, $tag, $nothingToChange);
                        if ($result && !$nothingToChange) {
                            $changed = true;
                        }
                    } else {
                        // If we couldn't attach the tag it is most likely because we couldn't create it - which could have many reasons
                        // However, if a tag couldn't be added, it could also be that the user is a tagger but not a tag editor
                        // In which case if no matching tag is found, no tag ID is returned. Logging these is pointless as it is the correct behaviour.
                        if ($user['Role']['perm_tag_editor']) {
                            $this->loadLog()->createLogEntry($user, 'edit', 'Event', $this->id, "Failed create or attach Tag {$tag['name']} to the event.");
                        }
                    }
                }
            }
            // zeroq: if sightings then attach to event
            if (isset($data['Sighting']) && !empty($data['Sighting'])) {
                $this->Sighting->captureSightings($data['Sighting'], null, $this->id, $user);
            }

            $this->captureAnalystData($user, $data['Event'], 'Event', $saveResult['Event']['uuid']);
            // if published -> do the actual publishing
            if ($changed && (!empty($data['Event']['published']) && 1 == $data['Event']['published'])) {
                // The edited event is from a remote server ?
                if ($passAlong) {
                    $st = $server['Server']['publish_without_email'] == 0 ? 'enabled' : 'disabled';
                    $logTitle = 'Event edited from Server (' . $server['Server']['id'] . ') - "' . $server['Server']['name'] . '" - Notification by mail ' . $st;
                } else {
                    $logTitle = 'Event edited (locally)';
                }
                $this->loadLog()->createLogEntry($user, 'add', 'Event', $saveResult['Event']['id'], $logTitle);
                // do the necessary actions to publish the event (email, upload,...)
                if ((true != Configure::read('MISP.disablerestalert')) && (empty($server) || empty($server['Server']['publish_without_email']))) {
                    $this->sendAlertEmailRouter($id, $user, $existingEvent['Event']['publish_timestamp']);
                }
                $this->publishRouter($existingEvent['Event']['id'], $passAlong, $user);
            }
            if ($jobId) {
                $eventLock->deleteBackgroundJobLock($data['Event']['id'], $jobId);
            }
            return true;
        }
        return $this->validationErrors;
    }

    public function areLocalTagsDifferent(array $localEventsTags, array $eventTags): bool
    {
        $normalizeFn = function (array $tags): array {
            $result = [];

            foreach ($tags as $tag) {
                $name = $tag['Tag']['name'] ?? ($tag['name'] ?? null);

                if ($name === null) {
                    continue;
                }

                $local = (bool) ($tag['local'] ?? false);
                $relationship = $tag['relationship_type'] ?? '';

                // build a comparable signature
                $result[] = $name . '|' . (int)$local . '|' . $relationship;
            }

            $result = array_values(array_unique($result));
            sort($result);

            return $result;
        };

        $localTagsFromExistingEvent = $normalizeFn($localEventsTags ?? []);
        $localTagsFromEvent = $normalizeFn($eventTags ?? []);

        return $localTagsFromExistingEvent !== $localTagsFromEvent;
    }

    public function getTagsFingerprint($tags=[]) {
        $normalizeFn = function (array $tags): array {
            $result = [];

            foreach ($tags as $tag) {
                $name = $tag['Tag']['name'] ?? ($tag['name'] ?? null);

                if ($name === null) {
                    continue;
                }

                $local = (bool) ($tag['local'] ?? false);
                $relationship = $tag['relationship_type'] ?? '';

                // build a comparable signature
                $result[] = $name . '|' . (int)$local . '|' . $relationship;
            }

            $result = array_values(array_unique($result));
            sort($result);

            return $result;
        };

        $normalized = $normalizeFn($tags);
        $tagsFingerprint = sha1(implode($normalized));
        return $tagsFingerprint;
    }

    // format has to be:
    // array('Event' => array(), 'Attribute' => array('ShadowAttribute' => array()), 'EventTag' => array(), 'ShadowAttribute' => array());
    public function savePreparedEvent($event)
    {
        unset($event['Event']['id']);
        $this->create();
        $this->save($event['Event']);
        $event['Event']['id'] = $this->id;
        $objects = array('Attribute', 'ShadowAttribute', 'EventTag', 'Object');
        foreach ($objects as $object_type) {
            if (!empty($event[$object_type])) {
                $saveMethod = '__savePrepared' . $object_type;
                foreach ($event[$object_type] as $object) {
                    $this->$saveMethod($object, $event);
                }
            }
        }
        if (!empty($event['Object'])) {
            $objectRefTypes = array('Attribute', 'Object');
            foreach ($event['Object'] as $k => $object) {
                foreach ($object['ObjectReference'] as $k2 => $objectRef) {
                    $savedObjectRef = $this->Object->ObjectReference->find('first', array(
                        'recursive' => -1,
                        'conditions' => array('ObjectReference.uuid' => $objectRef['uuid'])
                    ));
                    $objectRefType = intval($savedObjectRef['ObjectReference']['referenced_type']);
                    $element = $this->{$objectRefTypes[$objectRefType]}->find('first', array(
                        'conditions' => array($objectRefTypes[$objectRefType] . '.uuid' => $objectRef['referenced_uuid']),
                        'recursive' => -1,
                        'fields' => array($objectRefTypes[$objectRefType] . '.id')
                    ));
                    $savedObjectRef['ObjectReference']['referenced_id'] = $element[$objectRefTypes[$objectRefType]]['id'];
                    $result = $this->Object->ObjectReference->save($savedObjectRef);
                }
            }
        }
        return $event['Event']['id'];
    }

    private function __savePreparedAttribute(&$attribute, $event, $object_id = 0)
    {
        unset($attribute['id']);
        $attribute['event_id'] = $event['Event']['id'];
        $attribute['object_id'] = $object_id;
        $this->Attribute->create();
        $this->Attribute->save($attribute);
        foreach ($attribute['ShadowAttribute'] as $k => $sa) {
            $this->__savePreparedShadowAttribute($sa, $event, $this->Attribute->id);
        }
        foreach ($attribute['AttributeTag'] as $k => $at) {
            $this->__savePreparedAttributeTag($at, $event, $this->Attribute->id);
        }
        return true;
    }

    private function __savePreparedObject(&$object, $event)
    {
        unset($object['id']);
        $object['event_id'] = $event['Event']['id'];
        $this->Object->create();
        $this->Object->save($object);
        foreach ($object['Attribute'] as $k => $a) {
            $this->__savePreparedAttribute($a, $event, $this->Object->id);
        }
        foreach ($object['ObjectReference'] as $objectRef) {
            $this->__savePreparedObjectReference($objectRef, $event, $this->Object->id, $object['uuid']);
        }
        return true;
    }

    #referenced IDs have to be updated after everything else is done!
    private function __savePreparedObjectReference($objectRef, $event, $object_id, $object_uuid)
    {
        unset($objectRef['id']);
        $objectRef['event_id'] = $event['Event']['id'];
        $objectRef['object_id'] = $object_id;
        $objectRef['object_uuid'] = $object_uuid;
        $this->Object->ObjectReference->create();
        $this->Object->ObjectReference->save($objectRef);
        return true;
    }

    private function __savePreparedShadowAttribute($shadow_attribute, $event, $old_id = 0)
    {
        unset($shadow_attribute['id']);
        $shadow_attribute['event_id'] = $event['Event']['id'];
        $shadow_attribute['old_id'] = $old_id;
        $this->ShadowAttribute->create();
        $this->ShadowAttribute->save($shadow_attribute);
        return true;
    }

    private function __savePreparedEventTag($event_tag, $event)
    {
        unset($event_tag['id']);
        $event_tag['event_id'] = $event['Event']['id'];
        $this->EventTag->create();
        $this->EventTag->save($event_tag);
        return true;
    }

    private function __savePreparedAttributeTag($attribute_tag, $event, $attribute_id)
    {
        unset($attribute_tag['id']);
        $attribute_tag['event_id'] = $event['Event']['id'];
        $attribute_tag['attribute_id'] = $attribute_id;
        $this->Attribute->AttributeTag->create();
        $this->Attribute->AttributeTag->save($attribute_tag);
        return true;
    }

    /**
     * The local event that data pulled from $server is for, if that server may hold it: we would push
     * it there, it is shared with this community (which includes synchronising servers), or the
     * server's organisation created it (a pull downgrades distribution, so the push check misses those).
     *
     * @param string $eventUuid
     * @param array $server With RemoteOrg
     * @param array $user
     * @return array|false
     */
    public function syncedWithServer($eventUuid, array $server, array $user)
    {
        $event = $this->find('first', [
            'recursive' => -1,
            'conditions' => ['Event.uuid' => $eventUuid],
            'fields' => ['Event.id', 'Event.uuid', 'Event.org_id', 'Event.orgc_id', 'Event.distribution', 'Event.sharing_group_id'],
        ]);
        if (empty($event)) {
            return false;
        }
        if ($event['Event']['orgc_id'] == $server['Server']['remote_org_id'] || $event['Event']['distribution'] == 1) {
            return $event;
        }
        if ($event['Event']['distribution'] == 4) {
            $event['SharingGroup'] = $this->SharingGroup->fetchSG($event['Event']['sharing_group_id'], $user);
            if (empty($event['SharingGroup'])) {
                return false;
            }
        }
        return $this->checkDistributionForPush($event, $server) ? $event : false;
    }

    // pass an event or an attribute together with the server id.
    // If the distribution of the object outright allows for it to be shared, return true
    // If the distribution is org only / comm only, return false
    // If the distribution is sharing group only, check if the sync user is in the sharing group or not, return true if yes, false if no
    public function checkDistributionForPush($object, $server, $context = 'Event')
    {
        $model = $context;
        if ($context === 'Sighting') {
            $model = 'Event';
        }
        if (empty(Configure::read('MISP.host_org_id')) || !$server['Server']['internal'] || Configure::read('MISP.host_org_id') != $server['Server']['remote_org_id']) {
            if ($context != 'Sighting' && $object[$model]['distribution'] < 2) {
                return false;
            }
        }
        if ($object[$model]['distribution'] == 4) {
            if ($context === 'Event' || $context === 'Sighting') {
                return $this->SharingGroup->checkIfServerInSG($object['SharingGroup'], $server);
            } else {
                return $this->SharingGroup->checkIfServerInSG($object[$context]['SharingGroup'], $server);
            }
        }
        return true;
    }

    /**
     * New variant of uploadEventToServersRouter (since 2.4.137) for pushing sightings.
     * @param array $event with event tags and whole sharing group
     * @param null|int $passAlong Server ID that should be skipped from uploading.
     * @param array $sightingsUuidsToPush
     * @return array|bool
     * @throws Exception
     */
    private function uploadEventSightingsToServersRouter(array $event, $passAlong, array $sightingsUuidsToPush)
    {
        $this->Server = ClassRegistry::init('Server');
        $conditions = ['Server.push_sightings' => 1];
        if ($passAlong) {
            $conditions[] = array('Server.id !=' => $passAlong);
        }
        $servers = $this->Server->find('all', [
            'conditions' => $conditions,
            'contain' => ['RemoteOrg'], // remote org required for checkDistributionForPush
            'recursive' => -1,
            'order' => ['Server.priority ASC', 'Server.id ASC'],
        ]);
        // TODO: This are new conditions, that was not used in old code
        // Filter out servers that do not match server conditions for event push
        $servers = $this->Server->eventFilterPushableServers($event, $servers);
        // Filter out servers that do not match event sharing group distribution for event push
        $servers = array_filter($servers, function (array $server) use ($event) {
            return $this->checkDistributionForPush($event, $server, 'Sighting');
        });
        if (empty($servers)) {
            return true;
        }

        $failedServers = [];
        foreach ($servers as $server) {
            $serverSync = new ServerSyncTool($server, $this->setupSyncRequest($server));
            try {
                try {
                    if ($serverSync->eventExists($event) === false) {
                        continue; // skip if event not exists on remote server
                    }
                } catch (Exception $e) {}

                $this->pushSightingsToServer($serverSync, $event, $sightingsUuidsToPush);
            } catch (Exception $e) {
                $this->logException("Uploading sightings to server {$server['Server']['id']} failed.", $e);
                $failedServers[] = $server['Server']['url'];
            }
        }
        if (!empty($failedServers)) {
            return $failedServers;
        }
        return true;
    }

    /**
     * @param ServerSyncTool $serverSync
     * @param array $event
     * @param array $sightingsUuidsToPush
     * @throws HttpSocketJsonException
     * @throws Exception
     */
    private function pushSightingsToServer(ServerSyncTool $serverSync, array $event, array $sightingsUuidsToPush = [])
    {
        $fakeSyncUser = [
            'org_id' => $serverSync->server()['Server']['remote_org_id'],
            'Role' => [
                'perm_site_admin' => 0,
            ],
        ];

        // Process sightings in batch to keep memory requirements low
        foreach ($this->Sighting->fetchUuidsForEventToPush($event, $fakeSyncUser, $sightingsUuidsToPush) as $batch) {
            // Filter out sightings that already exists on remote server
            $existingSightings = $serverSync->filterSightingUuidsForPush($event, $batch);
            $newSightings = array_diff($batch, $existingSightings);
            if (empty($newSightings)) {
                continue;
            }

            $conditions = ['Sighting.uuid' => $newSightings];
            $sightings = $this->Sighting->attachToEvent($event, $fakeSyncUser, null, $conditions, true);
            $serverSync->uploadSightings($sightings, $event['Event']['uuid']);
        }
    }

    /**
     * @param int $id Event ID
     * @param int|null $passAlong ID of server that event will be not pushed
     * @return array|bool
     * @throws Exception
     */
    private function uploadEventToServersRouter($id, $passAlong = null)
    {
        $eventOrgcId = $this->find('first', array(
            'conditions' => array('Event.id' => $id),
            'recursive' => -1,
            'fields' => array('Event.orgc_id')
        ));
        // we create a fake site admin user object to fetch the event with everything included
        // This replaces the old method of manually just fetching everything, staying consistent
        // with the fetchEvent() output
        $elevatedUser = array(
            'Role' => array(
                'perm_site_admin' => 1,
                'perm_sync' => 1,
                'perm_audit' => 0,
            ),
            'org_id' => $eventOrgcId['Event']['orgc_id']
        );
        $event = $this->fetchEvent($elevatedUser, ['eventid' => $id, 'metadata' => 1]);
        if (empty($event)) {
            return true;
        }
        $event = $event[0];
        $event['Event']['locked'] = 1;
        // get a list of the servers
        $this->Server = ClassRegistry::init('Server');
        $conditions = ['push' => 1];
        if ($passAlong) {
            $conditions[] = ['Server.id !=' => $passAlong];
        }
        $servers = $this->Server->find('all', [
            'conditions' => $conditions,
            'recursive' => -1,
            'contain' => ['RemoteOrg', 'Organisation'],
            'order' => ['Server.priority ASC', 'Server.id ASC'],
        ]);
        // iterate over the servers and upload the event
        if (empty($servers)) {
            return true;
        }
        $uploaded = true;
        $failedServers = [];

        foreach ($servers as $server) {
            if (
                (!isset($server['Server']['internal']) || !$server['Server']['internal']) && $event['Event']['distribution'] < 2
            ) {
                continue;
            }
            // Skip servers where the event has come from.
            if ($passAlong != $server['Server']['id']) {
                $serverSync = new ServerSyncTool($server, $this->setupSyncRequest($server));
                $params = [
                    'eventid' => $id,
                    'includeAttachments' => true,
                    'includeAllTags' => true,
                    'deleted' => [0, 1],
                    'excludeGalaxy' => 1,
                    'noSightings' => true, // sightings are pushed separately
                ];
                if (!empty($server['Server']['push_rules'])) {
                    $pushRules = json_decode($server['Server']['push_rules'], true);
                    if (!empty($pushRules['tags']['NOT'])) {
                        $params['blockedAttributeTags'] = $pushRules['tags']['NOT'];
                        $params['blockedEventReportTags'] = $pushRules['tags']['NOT'];
                    }
                }
                if (!empty($server['Server']['internal'])) {
                    $params['excludeLocalTags'] = 0;
                }
                $event = $this->fetchEvent($elevatedUser, $params);
                $event = $event[0];
                $event['Event']['locked'] = 1;

                $fakeSyncUser = array(
                    'org_id' => $server['Server']['remote_org_id'],
                    'Role' => array(
                        'perm_site_admin' => 0
                    )
                );
                // TODO: We are pushing galaxy clusters to remove server even if event is not pushable to that server
                $this->Server->syncGalaxyClusters($serverSync, $server, $fakeSyncUser, $technique=$event['Event']['id'], $event=$event);
                $thisUploaded = $this->uploadEventToServer($event, $server, $serverSync);
                if ($thisUploaded === 'Success') {
                    try {
                        $this->pushSightingsToServer($serverSync, $event); // push sighting by method that check for duplicates
                    } catch (Exception $e) {
                        $this->logException("Uploading sightings to server {$server['Server']['id']} failed.", $e);
                    }
                }
                if (isset($this->data['ShadowAttribute'])) {
                    $this->Server->syncProposals(null, $server, $id, $this);
                }
                if (!$thisUploaded) {
                    $uploaded = !$uploaded ? $uploaded : $thisUploaded;
                    $failedServers[] = $server['Server']['url'];
                }
            }
        }
        if (!$uploaded) {
            if (empty($failedServers)) {
                return true;
            }
            return $failedServers;
        }
        return true;
    }

    /**
     * @param int $id Event ID
     * @param array $user
     * @param int|null $passAlong Server ID that should be skipped when pushing sightings.
     * @param array $sightingUuids Push just sightings with these UUIDs
     * @return array|bool
     * @throws Exception
     */
    public function publishSightingsRouter($id, array $user, $passAlong = null, array $sightingUuids = [])
    {
        if (Configure::read('MISP.background_jobs')) {
            /** @var Job $job */
            $job = ClassRegistry::init('Job');
            $message = empty($sightingUuids) ? __('Publishing sightings.') : __('Publishing %s sightings.', count($sightingUuids));
            $jobId = $job->createJob($user, Job::WORKER_DEFAULT, 'publish_event', "Event ID: $id", $message);

            $args = ['publish_sightings', $id, $passAlong, $jobId, $user['id']];
            if (!empty($sightingUuids)) {
                $args[] = $this->getBackgroundJobsTool()->enqueueDataFile($sightingUuids);
            }

            return $this->getBackgroundJobsTool()->enqueue(
                BackgroundJobsTool::DEFAULT_QUEUE,
                BackgroundJobsTool::CMD_EVENT,
                $args,
                true,
                $jobId
            );
        }

        return $this->publishSightings($id, $passAlong, $sightingUuids);
    }

    public function publishRouter($id, $passAlong = null, $user)
    {
        if (Configure::read('MISP.background_jobs')) {
            /** @var Job $job */
            $job = ClassRegistry::init('Job');
            $jobId = $job->createJob($user, Job::WORKER_PRIO, 'publish_event', "Event ID: $id", 'Publishing.');

            return $this->getBackgroundJobsTool()->enqueue(
                BackgroundJobsTool::PRIO_QUEUE,
                BackgroundJobsTool::CMD_EVENT,
                [
                    'publish',
                    $id,
                    $passAlong,
                    $jobId,
                    $user['id']
                ],
                true,
                $jobId
            );
        }
        return $this->publish($id, $passAlong);
    }

    /**
     * @param int|string $id Event ID or UUID
     * @param $passAlong
     * @param array $sightingsUuidsToPush
     * @return array|bool
     * @throws Exception
     */
    public function publishSightings($id, $passAlong = null, array $sightingsUuidsToPush = [])
    {
        if (is_numeric($id)) {
            $condition = array('Event.id' => $id);
        } else {
            $condition = array('Event.uuid' => $id);
        }
        $event = $this->find('first', array(
            'recursive' => -1,
            'conditions' => $condition,
            'contain' => ['EventTag', 'SharingGroup' => ['SharingGroupServer', 'SharingGroupOrg' => ['Organisation']]],
        ));
        if (empty($event)) {
            return false;
        }

        // update the DB to set the sightings timestamp
        // for background jobs, this should be done already
        $fieldList = array('id', 'info', 'sighting_timestamp');
        $event['Event']['sighting_timestamp'] = time();
        $event['Event']['skip_zmq'] = 1;
        $event['Event']['skip_kafka'] = 1;
        $this->save($event, array('fieldList' => $fieldList));

        return $this->uploadEventSightingsToServersRouter($event, $passAlong, $sightingsUuidsToPush);
    }

    // Performs all the actions required to publish an event
    public function publish($id, $passAlong = null, $jobId = null)
    {
        $event = $this->find('first', array(
            'recursive' => -1,
            'conditions' => array('Event.id' => $id)
        ));

        if (empty($event)) {
            return false;
        }
        $hostOrg = $this->Org->find('first', [
            'recursive' => -1,
            'conditions' => [
                'id' => Configure::read('MISP.host_org_id')
            ],
        ]);
        if (empty($hostOrg)) {
            $hostOrg = $this->Org->find('first', [
                'recursive' => -1,
                'order' => ['id ASC']
            ]);
        }
        $userForPubSub = [
            'id' => 0,
            'org_id' => $hostOrg['Org']['id'],
            'Role' => ['perm_sync' => 0, 'perm_audit' => 0, 'perm_site_admin' => 1],
            'Organisation' => $hostOrg['Org']
        ];
        $allowZMQ = Configure::read('Plugin.ZeroMQ_enable');
        $kafkaTopic = Configure::read('Plugin.Kafka_event_publish_notifications_topic');
        $allowKafka = Configure::read('Plugin.Kafka_enable') &&
            Configure::read('Plugin.Kafka_event_publish_notifications_enable') &&
            !empty($kafkaTopic);
        $triggerCallable = $this->isTriggerCallable('event-publish');

        if ($allowZMQ || $allowKafka || $triggerCallable) {
            $currentUserId = Configure::read('CurrentUserId');
            $userForWorkflow = $this->User->getAuthUser($currentUserId, true);
            $userForWorkflow['Role']['perm_site_admin'] = 1;
            $fullEvent = $this->fetchEvent($userForWorkflow, [
                'eventid' => $id,
                'includeAttachments' => 1
            ]);
        }
        if ($triggerCallable) {
            $workflowErrors = [];
            $logging = [
                'model' => 'Event',
                'action' => 'publish',
                'id' => $id,
                'message' => __('Publishing stopped by a blocking workflow.'),
            ];
            $success = $this->executeTrigger('event-publish', $fullEvent[0], $workflowErrors, $logging);
            if (empty($success)) {
                $errorMessage = implode(', ', $workflowErrors);

                return $errorMessage;
            }
        }
        //Tentatively set the publish flag to 1
        $event_to_publish = $this->find('first', array(
            'conditions' => array('Event.id' => $id),
            'recursive' => -1
        ));
        $event_to_publish['Event']['published'] = 1;
        $event_to_publish['Event']['publish_timestamp'] = time();
        $this->save($event_to_publish);
        if ($jobId) {
            $this->Behaviors->unload('SysLogLogable.SysLogLogable');
        } else {
            // update the DB to set the published flag
            // for background jobs, this should be done already
            $fieldList = array('published', 'id', 'info', 'publish_timestamp', 'first_publication');
            $event['Event']['published'] = 1;
            $event['Event']['publish_timestamp'] = time();
            if (empty($event['Event']['first_publication'])) {
                $event['Event']['first_publication'] = $event['Event']['publish_timestamp'];
            };
            $event['Event']['skip_zmq'] = 1;
            $event['Event']['skip_kafka'] = 1;
            $result = $this->save($event, array('fieldList' => $fieldList));
            if (!$result) {
                return json_encode($this->validationErrors);
            }
        }
        if ($allowZMQ) {
            $this->publishEventToZmq($id, $userForPubSub, $fullEvent);
        }
        if ($allowKafka) {
            $this->publishEventToKafka($id, $userForPubSub, $fullEvent, $kafkaTopic);
        }
        return $this->uploadEventToServersRouter($id, $passAlong);
    }

    // Sends out an email to all people within the same org with the request to be contacted about a specific event.
    public function sendContactEmailRouter($id, $message, $creator_only, $user)
    {
        if (Configure::read('MISP.background_jobs')) {
            /** @var Job $job */
            $job = ClassRegistry::init('Job');
            $jobId = $job->createJob(
                $user,
                Job::WORKER_EMAIL,
                'contact_alert',
                'Owner ' . ($creator_only ? 'user' : 'org') . ' of event #' . $id,
                'Contacting.'
            );

            return $this->getBackgroundJobsTool()->enqueue(
                BackgroundJobsTool::EMAIL_QUEUE,
                BackgroundJobsTool::CMD_EVENT,
                [
                    'contactemail',
                    $id,
                    $message,
                    $creator_only,
                    $user['id'],
                    $jobId
                ],
                true,
                $jobId
            );

            return true;
        } else {
            return $this->sendContactEmail($id, $message, $creator_only, $user);
        }
    }

    // check two version strings. If version 1 is older than 2, return -1, if they are the same return 0, if version 2 is older return 1
    public function compareVersions($version1, $version2)
    {
        $version1Array = explode('.', $version1);
        $version2Array = explode('.', $version2);

        if ($version1Array[0] != $version2Array[0]) {
            if ($version1Array[0] > $version2Array[0]) {
                return 1;
            } else {
                return -1;
            }
        }
        if ($version1Array[1] != $version2Array[1]) {
            if ($version1Array[1] > $version2Array[1]) {
                return 1;
            } else {
                return -1;
            }
        }
        if ($version1Array[2] != $version2Array[2]) {
            if ($version1Array[2] > $version2Array[2]) {
                return 1;
            } else {
                return -1;
            }
        }
    }

    // main dispatch method for updating an incoming xmlArray - pass xmlArray to all of the appropriate transformation methods to make all the changes necessary to save the imported event
    public function updateXMLArray($xmlArray, $response = true)
    {
        if (isset($xmlArray['xml_version']) && $response) {
            $xmlArray['response']['xml_version'] = $xmlArray['xml_version'];
            unset($xmlArray['xml_version']);
        }

        if (!$response) {
            $xmlArray = array('response' => $xmlArray);
        }
        // if a version is set, it must be at least 2.2.0 - check the version and save the result of the comparison
        if (isset($xmlArray['response']['xml_version'])) {
            $version = $this->compareVersions($xmlArray['response']['xml_version'], $this->mispVersion);
        }
        // if no version is set, set the version to older (-1) manually
        else {
            $version = -1;
        }
        // same version, proceed normally
        if ($version != 0) {
            // The xml is from an instance that is newer than the local instance, let the user know that the admin needs to upgrade before it could be imported
            if ($version == 1) {
                throw new Exception('This XML file is from a MISP instance that is newer than the current instance. Please contact your administrator about upgrading this instance.');
            }

            // if the xml contains an event or events from an older MISP instance, let's try to upgrade it!
            // Let's manually set the version to something below 2.2.0 if there is no version set in the xml
            if (!isset($xmlArray['response']['xml_version'])) {
                $xmlArray['response']['xml_version'] = '2.1.0';
            }

            // Upgrade from versions below 2.2.0 will need to replace the risk field with threat level id
            if ($this->compareVersions($xmlArray['response']['xml_version'], '2.2.0') < 0) {
                if ($response) {
                    $xmlArray['response'] = $this->__updateXMLArray220($xmlArray['response']);
                } else {
                    $xmlArray = $this->__updateXMLArray220($xmlArray);
                }
            }
        }
        unset($xmlArray['response']['xml_version']);
        if ($response) {
            return $xmlArray;
        } else {
            return $xmlArray['response'];
        }
    }

    // replaces the old risk value with the new threat level id
    private function __updateXMLArray220($xmlArray)
    {
        $risk = array('Undefined' => 4, 'Low' => 3, 'Medium' => 2, 'High' => 1);
        if (isset($xmlArray['Event'][0])) {
            foreach ($xmlArray['Event'] as &$event) {
                if (!isset($event['threat_level_id'])) {
                    $event['threat_level_id'] = $risk[$event['risk']];
                }
            }
        } else {
            if (!isset($xmlArray['Event']['threat_level_id']) && isset($xmlArray['Event']['risk'])) {
                $xmlArray['Event']['threat_level_id'] = $risk[$xmlArray['Event']['risk']];
            }
        }
        return $xmlArray;
    }

    public function sharingGroupRequired($field)
    {
        if ($this->data[$this->alias]['distribution'] == 4) {
            return (!empty($field));
        }
        return true;
    }

    // expects a date string in the YYYY-MM-DD format
    // returns the passed string or false if the format is invalid
    // based on the fix provided by stevengoossensB
    public function dateFieldCheck($date)
    {
        // regex check for from / to field by stevengoossensB
        return (preg_match('/^[0-9]{4}-(0[1-9]|1[012])-(0[1-9]|1[0-9]|2[0-9]|3[01])$/', $date)) ? $date : false;
    }

    /**
     * @param array $attribute
     * @param array $correlatedAttributes
     * @param array $filterType
     * @param array $sightingsData
     * @return array|null
     */
    private function __prepareAttributeForView(
        $attribute,
        $correlatedAttributes,
        $filterType = false,
        $sightingsData
    ) {
        $attribute['objectType'] = 'attribute';

        if ($filterType) {
            $include = true;
            /* proposal */
            if ($filterType['proposal'] == 0) { // `both`
                // pass, do not consider as `both` is selected
            } else if (!empty($attribute['ShadowAttribute'])) { // `include only`
                $include = $include && ($filterType['proposal'] == 1);
            } else { // `exclude`
                $include = $include && ($filterType['proposal'] == 2);
            }

            /* correlation */
            if ($filterType['correlation'] == 0) { // `both`
                // pass, do not consider as `both` is selected
            } else if (isset($correlatedAttributes[$attribute['id']])) { // `include only`
                $include = $include && ($filterType['correlation'] == 1);
            } else { // `exclude`
                $include = $include && ($filterType['correlation'] == 2);
                if (!empty($attribute['over_correlation'])) {
                    $include = false;
                }
            }

            if ($filterType['correlationId'] && $include) {
                $include = false;
                if (isset($correlatedAttributes[$attribute['id']])) {
                    foreach ($correlatedAttributes[$attribute['id']] as $correlation) {
                        if (in_array($correlation['id'], $filterType['correlationId'])) {
                            $include = true;
                            break;
                        }
                    }
                }
            }

            /* feed */
            if ($filterType['feed'] == 0) { // `both`
                // pass, do not consider as `both` is selected
            } else if (!empty($attribute['Feed'])) { // `include only`
                $include = $include && ($filterType['feed'] == 1);
            } else { // `exclude`
                $include = $include && ($filterType['feed'] == 2);
            }

            /* server */
            if ($filterType['server'] == 0) { // `both`
                // pass, do not consider as `both` is selected
            } else if (!empty($attribute['Server'])) { // `include only`
                $include = $include && ($filterType['server'] == 1);
            } else { // `exclude`
                $include = $include && ($filterType['server'] == 2);
            }

            /* sightings */
            if ($filterType['sighting'] == 0) { // `both`
                // pass, do not consider as `both` is selected
            } else if (isset($sightingsData['data'][$attribute['id']])) { // `include only`
                $include = $include && ($filterType['sighting'] == 1);
            } else { // `exclude`
                $include = $include && ($filterType['sighting'] == 2);
            }

            /* TypeGroupings */
            if (
                $filterType['attributeFilter'] !== 'all'
                && isset(MispAttribute::TYPE_GROUPINGS[$filterType['attributeFilter']])
                && !in_array($attribute['type'], MispAttribute::TYPE_GROUPINGS[$filterType['attributeFilter']], true)
            ) {
                return null;
            }

            if ($filterType['warning'] == 0) { // `all`
                // pass, do not consider as `all` is selected
            } else if (!empty($attribute['warnings']) || !empty($attribute['validationIssue'])) {
                $hasFalsePositive = false;
                $hasKnown = false;
                if (!empty($attribute['warnings'])) {
                    foreach ($attribute['warnings'] as $warning) {
                        if ($warning['warninglist_category'] === 'false_positive') {
                            $hasFalsePositive = true;
                        } elseif ($warning['warninglist_category'] === 'known') {
                            $hasKnown = true;
                        }
                    }
                }
                if ($filterType['warning'] == 3) { // False positive
                    $include = $include && $hasFalsePositive;
                } elseif ($filterType['warning'] == 4) { // Known identifier
                    $include = $include && $hasKnown;
                } else {
                    $include = $include && ($filterType['warning'] == 1); // include only
                }
            } else { // exclude
                $include = $include && ($filterType['warning'] == 2);
            }

            if ($filterType['warninglistId'] && $include) {
                $include = false;
                if (isset($attribute['warnings'])) {
                    foreach ($attribute['warnings'] as $warning) {
                        if (in_array($warning['warninglist_id'], $filterType['warninglistId'])) {
                            $include = true;
                            break;
                        }
                    }
                }
            }

            if (!$include) {
                return null;
            }
        }

        if (!empty($attribute['ShadowAttribute'])) {
            $temp = array();
            foreach ($attribute['ShadowAttribute'] as $proposal) {
                $result = $this->__prepareProposalForView($proposal, $filterType);
                if ($result) {
                    $temp[] = $result;
                }
            }
            $attribute['ShadowAttribute'] = $temp;
        }
        return $this->__prepareGenericForView($attribute);
    }

    /**
     * @param array $proposal
     * @param array $filterType
     * @return array|null
     */
    private function __prepareProposalForView($proposal, $filterType = false)
    {
        if ($proposal['proposal_to_delete']) {
            $proposal['objectType'] = 'proposal_delete';
        } else {
            $proposal['objectType'] = 'proposal';
        }

        $include = true;
        if ($filterType) {
            $include = $filterType['proposal'] != 2;

            /* correlation: proposals do not correlate */
            if ($filterType['correlation'] != 0) {
                $include = $include && ($filterType['correlation'] == 2);
            }
            if ($filterType['correlationId']) {
                $include = false;
            }

            /* feed */
            if ($filterType['feed'] == 0) { // `both`
                // pass, do not consider as `both` is selected
            } else if (!empty($proposal['Feed'])) { // `include only`
                $include = $include && ($filterType['feed'] == 1);
            } else { // `exclude`
                $include = $include && ($filterType['feed'] == 2);
            }

            /* server */
            if ($filterType['server'] == 0) { // `both`
                // pass, do not consider as `both` is selected
            } else if (!empty($attribute['Server'])) { // `include only`
                $include = $include && ($filterType['server'] == 1);
            } else { // `exclude`
                $include = $include && ($filterType['server'] == 2);
            }

            /* TypeGroupings */
            if (
                $filterType['attributeFilter'] !== 'all'
                && isset(MispAttribute::TYPE_GROUPINGS[$filterType['attributeFilter']])
                && !in_array($proposal['type'], MispAttribute::TYPE_GROUPINGS[$filterType['attributeFilter']], true)
            ) {
                return null;
            }

            /* warning */
            if ($filterType['warning'] == 0) { // `both`
                // pass, do not consider as `both` is selected
            } else if (!empty($proposal['warnings']) || !empty($proposal['validationIssue'])) { // `include only`
                $include = $include && ($filterType['warning'] == 1);
            } else { // `exclude`
                $include = $include && ($filterType['warning'] == 2);
            }
        }

        if (!$include) {
            return null;
        }

        return $this->__prepareGenericForView($proposal);
    }

    private function __prepareObjectForView(
        $object,
        $correlatedAttributes,
        $filterType,
        $sightingsData
    ) {
        $object['category'] = $object['meta-category'];

        $include = empty($filterType['attributeFilter']) ||
            in_array($filterType['attributeFilter'], array('all', 'object', 'correlation', 'proposal', 'warning')) ||
            $object['meta-category'] === $filterType['attributeFilter'];

        if (!$include) {
            return null;
        }

        if (!empty($object['Attribute'])) {
            $temp = array();
            foreach ($object['Attribute'] as $attribute) {
                $result = $this->__prepareAttributeForView(
                    $attribute,
                    $correlatedAttributes,
                    false,
                    $sightingsData
                );
                if ($result) {
                    $temp[] = $result;
                }
            }
            $object['Attribute'] = $temp;
        }

        // filters depend on child objects
        if (in_array($filterType['attributeFilter'], array('correlation', 'proposal', 'warning'), true)
            || $filterType['correlation'] != 0
            || $filterType['proposal'] != 0
            || $filterType['warning'] != 0
            || $filterType['sighting'] != 0
            || $filterType['feed'] != 0
            || $filterType['server'] != 0
            || $filterType['warninglistId'] !== null
            || $filterType['correlationId'] !== null
        ) {
            $include = $this->__checkObjectByFilter($object, $filterType, $correlatedAttributes, $sightingsData);
            if (!$include) {
                return null;
            }
        }

        return $object;
    }

    /**
     * @param array $object
     * @param array $filterType
     * @param array $correlatedAttributes
     * @param array $sightingsData
     * @return bool
     */
    private function __checkObjectByFilter($object, $filterType, $correlatedAttributes, $sightingsData)
    {
        if (empty($object['Attribute'])) { // reject empty object
            return false;
        }

        /* proposal */
        if ($filterType['proposal'] == 0) { // `both`
            // pass, do not consider as `both` is selected
        } else if ($filterType['proposal'] == 1 || $filterType['proposal'] == 2) {
            $flagKeep = false;
            foreach ($object['Attribute'] as $attribute) { // check if object contains at least 1 proposal
                if (!empty($attribute['ShadowAttribute'])) {
                    $flagKeep = ($filterType['proposal'] == 1); // keep if proposal are included
                    break;
                }
            }
            if (!$flagKeep) {
                return false;
            }
        }

        /* warning */
        if ($filterType['warning'] == 0) { // `both`
            // pass, do not consider as `both` is selected
        } else if ($filterType['warning'] == 1 || $filterType['warning'] == 2) {
            $flagKeep = false;
            foreach ($object['Attribute'] as $attribute) { // check if object contains at least 1 warning
                if (!empty($attribute['warnings'])) {
                    $flagKeep = ($filterType['warning'] == 1); // keep if warnings are included
                } else {
                    $flagKeep = ($filterType['warning'] == 2); // keep if warnings are excluded
                }
                if (!$flagKeep && !empty($attribute['ShadowAttribute'])) {
                    foreach ($attribute['ShadowAttribute'] as $shadowAttribute) {
                        if (!empty($shadowAttribute['warnings'])) {
                            $flagKeep = ($filterType['warning'] == 1); // do not keep if warning are excluded
                            break;
                        }
                    }
                }
                if ($flagKeep) {
                    break;
                }
            }
            if (!$flagKeep) {
                return false;
            }
        }

        if ($filterType['warninglistId']) {
            // check if object contains at least one attribute that is part of given warninglist
            $flagKeep = false;
            foreach ($object['Attribute'] as $attribute) {
                if (isset($attribute['warnings'])) {
                    foreach ($attribute['warnings'] as $warning) {
                        if (in_array($warning['warninglist_id'], $filterType['warninglistId'])) {
                            $flagKeep = true;
                            break 2;
                        }
                    }
                }
            }
            if (!$flagKeep) {
                return false;
            }
        }

        if ($filterType['correlationId']) {
            $flagKeep = false;
            // check if object contains at least one attribute that is correlating with given event ID
            foreach ($object['Attribute'] as $attribute) {
                if (isset($correlatedAttributes[$attribute['id']])) {
                    foreach ($correlatedAttributes[$attribute['id']] as $correlation) {
                        if (in_array($correlation['id'], $filterType['correlationId'])) {
                            $flagKeep = true;
                            break 2;
                        }
                    }
                }
            }
            if (!$flagKeep) {
                return false;
            }
        }

        /* correlation */
        if ($filterType['correlation'] == 0) { // `both`
            // pass, do not consider as `both` is selected
        } else if ($filterType['correlation'] == 1 || $filterType['correlation'] == 2) {
            $flagKeep = false;
            foreach ($object['Attribute'] as $attribute) { // check if object contains at least 1 warning
                if (isset($correlatedAttributes[$attribute['id']])) {
                    $flagKeep = ($filterType['correlation'] == 1); // keep if correlations are included
                } else {
                    $flagKeep = ($filterType['correlation'] == 2); // keep if correlations are excluded
                }
                if ($flagKeep) {
                    break;
                }
            }
            if (!$flagKeep) {
                return false;
            }
        }

        /* sighting */
        if ($filterType['sighting'] == 0) { // `both`
            // pass, do not consider as `both` is selected
        } else if ($filterType['sighting'] == 1 || $filterType['sighting'] == 2) {
            $flagKeep = false;
            foreach ($object['Attribute'] as $attribute) { // check if object contains at least 1 warning
                if (isset($sightingsData['data'][$attribute['id']])) {
                    $flagKeep = ($filterType['sighting'] == 1); // keep if server are included
                } else {
                    $flagKeep = ($filterType['sighting'] == 2); // keep if server are excluded
                }
                if (!$flagKeep && !empty($attribute['ShadowAttribute'])) {
                    foreach ($attribute['ShadowAttribute'] as $shadowAttribute) {
                        if (isset($sightingsData['data'][$attribute['id']])) {
                            $flagKeep = ($filterType['sighting'] == 1); // do not keep if server are excluded
                            break;
                        }
                    }
                }
                if ($flagKeep) {
                    break;
                }
            }
            if (!$flagKeep) {
                return false;
            }
        }

        /* feed */
        if ($filterType['feed'] == 0) { // `both`
            // pass, do not consider as `both` is selected
        } else if ($filterType['feed'] == 1 || $filterType['feed'] == 2) {
            $flagKeep = false;
            foreach ($object['Attribute'] as $attribute) { // check if object contains at least 1 warning
                if (!empty($attribute['Feed'])) {
                    $flagKeep = ($filterType['feed'] == 1); // keep if feed are included
                } else {
                    $flagKeep = ($filterType['feed'] == 2); // keep if feed are excluded
                }
                if (!$flagKeep && !empty($attribute['ShadowAttribute'])) {
                    foreach ($attribute['ShadowAttribute'] as $shadowAttribute) {
                        if (!empty($shadowAttribute['Feed'])) {
                            $flagKeep = ($filterType['feed'] == 1); // do not keep if feed are excluded
                            break;
                        }
                    }
                }
                if ($flagKeep) {
                    break;
                }
            }
            if (!$flagKeep) {
                return false;
            }
        }

        /* server */
        if ($filterType['server'] == 0) { // `both`
            // pass, do not consider as `both` is selected
        } else if ($filterType['server'] == 1 || $filterType['server'] == 2) {
            $flagKeep = false;
            foreach ($object['Attribute'] as $attribute) { // check if object contains at least 1 warning
                if (!empty($attribute['Server'])) {
                    $flagKeep = ($filterType['server'] == 1); // keep if server are included
                } else {
                    $flagKeep = ($filterType['server'] == 2); // keep if server are excluded
                }
                if (!$flagKeep && !empty($attribute['ShadowAttribute'])) {
                    foreach ($attribute['ShadowAttribute'] as $shadowAttribute) {
                        if (!empty($shadowAttribute['Server'])) {
                            $flagKeep = ($filterType['server'] == 1); // do not keep if server are excluded
                            break;
                        }
                    }
                }
                if ($flagKeep) {
                    break;
                }
            }
            if (!$flagKeep) {
                return false;
            }
        }
        return true;
    }

    /**
     * @param array $object
     * @return array
     */
    private function __prepareGenericForView($object)
    {
        if ($this->Attribute->isImage($object)) {
            if (!empty($object['data'])) {
                $object['image'] = $object['data'];
            } else {
                if (extension_loaded('gd')) {
                    // if extension is loaded, the data is not passed to the view because it is asynchronously fetched
                    $object['image'] = true; // tell the view that it is an image despite not having the actual data
                } else {
                    if ($object['objectType'] === 'proposal') {
                        $object['image'] = $this->ShadowAttribute->base64EncodeAttachment($object);
                    } else {
                        $object['image'] = $this->Attribute->base64EncodeAttachment($object);
                    }
                }
            }
        }
        if ($object['type'] === 'attachment' && $this->loadAttachmentScan()->isEnabled()) {
            $type = $object['objectType'] === 'attribute' ? AttachmentScan::TYPE_ATTRIBUTE : AttachmentScan::TYPE_SHADOW_ATTRIBUTE;
            $object['infected'] = $this->loadAttachmentScan()->isInfected($type, $object['id']);;
        }
        return $object;
    }

    /**
     * @param array $event
     * @param array $passedArgs
     * @param false $all
     * @param array $sightingsData
     * @return array
     */
    public function rearrangeEventForView(&$event, $passedArgs = array(), $all = false, $sightingsData=array())
    {
        foreach ($event['Event'] as $k => $v) {
            if (is_array($v)) {
                $event[$k] = $v;
                unset($event['Event'][$k]);
            }
        }
        $filterType = array(
            'attributeFilter' => isset($passedArgs['attributeFilter']) ? $passedArgs['attributeFilter'] : 'all',
            'proposal' => isset($passedArgs['proposal']) ? $passedArgs['proposal'] : 0,
            'correlation' => isset($passedArgs['correlation']) ? $passedArgs['correlation'] : 0,
            'warning' => isset($passedArgs['warning']) ? $passedArgs['warning'] : 0,
            'deleted' => isset($passedArgs['deleted']) ? $passedArgs['deleted'] : 0,
            'toIDS' => isset($passedArgs['toIDS']) ? $passedArgs['toIDS'] : 0,
            'sighting' => isset($passedArgs['sighting']) ? $passedArgs['sighting'] : 0,
            'feed' => isset($passedArgs['feed']) ? $passedArgs['feed'] : 0,
            'server' => isset($passedArgs['server']) ? $passedArgs['server'] : 0,
            'warninglistId' => isset($passedArgs['warninglistId']) ? (is_array($passedArgs['warninglistId']) ? $passedArgs['warninglistId'] : [$passedArgs['warninglistId']]) : null,
            'correlationId' => isset($passedArgs['correlationId']) ? (is_array($passedArgs['correlationId']) ? $passedArgs['correlationId'] : [$passedArgs['correlationId']]) : null,
        );
        // update proposal, correlation and warning accordingly
        if (in_array($filterType['attributeFilter'], array('proposal', 'correlation', 'warning'), true)) {
            $filterType[$filterType['attributeFilter']] = 1;
        }

        $correlatedAttributes = isset($event['RelatedAttribute']) ? $event['RelatedAttribute'] : [];
        $objects = array();

        if (isset($event['Attribute'])) {
            foreach ($event['Attribute'] as $attribute) {
                $result = $this->__prepareAttributeForView(
                    $attribute,
                    $correlatedAttributes,
                    $filterType,
                    $sightingsData
                );
                if ($result) {
                    $objects[] = $result;
                }
            }
            unset($event['Attribute']);
        }

        if (isset($event['ShadowAttribute'])) {
            foreach ($event['ShadowAttribute'] as $proposal) {
                $result = $this->__prepareProposalForView(
                    $proposal,
                    $filterType
                );
                if ($result) {
                    $objects[] = $result;
                }
            }
            unset($event['ShadowAttribute']);
        }
        if (isset($event['Object'])) {
            foreach ($event['Object'] as $object) {
                $object['objectType'] = 'object';
                $result = $this->__prepareObjectForView(
                    $object,
                    $correlatedAttributes,
                    $filterType,
                    $sightingsData
                );
                if ($result) {
                    $objects[] = $result;
                }
            }
            unset($event['Object']);
        }

        $referencedByArray = array();
        foreach ($objects as $object) {
            $objectType = $object['objectType'];
            if (($objectType === 'attribute' || $objectType === 'object') && !empty($object['ObjectReference'])) {
                foreach ($object['ObjectReference'] as $reference) {
                    if (isset($reference['referenced_uuid'])) {
                        $referencedByArray[$reference['referenced_uuid']][$objectType][] = array(
                            'meta-category' => $object['meta-category'],
                            'name' => $object['name'],
                            'uuid' => $object['uuid'],
                            'id' => isset($object['id']) ? $object['id'] : 0,
                            'object_type' => $objectType,
                            'relationship_type' => $reference['relationship_type']
                        );
                    }
                }
            }
        }
        // The pagination tool jumps to the page holding the focused element by matching
        // top-level uuids only. An attribute inside an object is not a top-level entry, so
        // translate the focus to its containing object's uuid to land on the right page.
        // The client-side scroll still targets the original attribute uuid.
        if (!empty($passedArgs['focus'])) {
            $focus = $passedArgs['focus'];
            foreach ($objects as $object) {
                if ($object['objectType'] !== 'object' || empty($object['Attribute'])) {
                    continue;
                }
                foreach ($object['Attribute'] as $objectAttribute) {
                    if (!empty($objectAttribute['uuid']) && $objectAttribute['uuid'] === $focus) {
                        $passedArgs['focus'] = $object['uuid'];
                        break 2;
                    }
                }
            }
        }
        App::uses('CustomPaginationTool', 'Tools');
        $customPagination = new CustomPaginationTool();
        if ($all) {
            $passedArgs['page'] = 0;
        }
        $params = $customPagination->applyRulesOnArray($objects, $passedArgs, 'events', 'category');
        $objects = $this->attachAnalystDataToViewObjects($objects);
        foreach ($objects as $k => $object) {
            if (isset($referencedByArray[$object['uuid']])) {
                foreach ($referencedByArray[$object['uuid']] as $objectType => $references) {
                    $objects[$k]['referenced_by'][$objectType] = $references;
                }
            }
        }
        $event['objects'] = $objects;
        $params['total_elements'] = count($objects);
        return $params;
    }

    // take a list of paginated, rearranged objects from the event view generation's viewUI() function
    // collect all attribute and object uuids from the object list
    // fetch the related analyst data and inject them back into the object list
    public function attachAnalystDataToViewObjects($objects)
    {
        $attribute_notes = [];
        $object_notes = [];
        foreach ($objects as $k => $object) {
            if ($object['objectType'] === 'object') {
                $object_notes[] = $object['uuid'];
                if (!empty($object['Attribute'])) {
                    foreach ($object['Attribute'] as $a) {
                        $attribute_notes[] = $a['uuid'];
                    }
                }
            } else if ($object['objectType'] === 'attribute') {
                $attribute_notes[] = $object['uuid'];
            }
        }
        $attribute_notes = $this->Attribute->fetchAnalystDataBulk($attribute_notes);
        $object_notes = $this->Object->fetchAnalystDataBulk($object_notes);
        foreach ($objects as $k => $object) {
            if ($object['objectType'] === 'object') {
                if (!empty($object_notes[$object['uuid']])) {
                    $objects[$k] = array_merge($object, $object_notes[$object['uuid']]);
                }
                if (!empty($object['Attribute'])) {
                    foreach ($object['Attribute'] as $k2 => $a) {
                        if (!empty($attribute_notes[$a['uuid']])) {
                            $objects[$k]['Attribute'][$k2] = array_merge($a, $attribute_notes[$a['uuid']]);
                        }
                    }
                }
            } else if ($object['objectType'] === 'attribute') {
                if (!empty($attribute_notes[$object['uuid']])) {
                    $objects[$k] = array_merge($object, $attribute_notes[$object['uuid']]);
                }
            }
        }
        return $objects;
    }

    // pass along a json from the server filter rules
    // returns a conditions set to be merged into pagination / event fetch / etc
    public function filterRulesToConditions($rules)
    {
        $rules = json_decode($rules, true);
        $operators = array('OR', 'NOT');
        foreach ($operators as $op) {
            // Organisations may be saved by UUID, as the per-event push check accepts.
            if (!empty($rules['orgs'][$op])) {
                $uuids = array_values(array_filter($rules['orgs'][$op], [Validation::class, 'uuid']));
                if (!empty($uuids)) {
                    $rules['orgs'][$op] = array_merge(
                        array_values(array_diff($rules['orgs'][$op], $uuids)),
                        $this->Orgc->find('column', ['fields' => ['id'], 'conditions' => ['uuid' => $uuids]])
                    );
                    if ($op === 'OR' && empty($rules['orgs'][$op])) {
                        $rules['orgs'][$op] = [-1];
                    }
                }
            }
            if (!empty($rules['tags'][$op])) {
                $event_ids = $this->EventTag->find('list', array(
                    'recursive' => -1,
                    'conditions' => array('EventTag.tag_id' => $rules['tags'][$op]),
                    'fields' => array('EventTag.event_id')
                ));
                $rules['events'][$op] = $event_ids;
            }
        }
        $conditions = array();
        $fields = array('events' => 'Event.id', 'orgs' => 'Event.orgc_id');
        foreach ($fields as $k => $field) {
            $temp = array();
            if (!empty($rules[$k]['OR'])) {
                $temp['OR'][$field] = $rules[$k]['OR'];
            }
            if (!empty($rules[$k]['NOT'])) {
                $temp['AND'][$field . ' !='] = $rules[$k]['NOT'];
            }
            $conditions['AND'][] = $temp;
        }
        return $conditions;
    }

    public function fetchInitialObject($event_id, $object_id)
    {
        $initial_object = $this->Object->find('first', array(
            'conditions' => array('Object.id' => $object_id,
                                  'Object.event_id' => $event_id,
                                  'Object.deleted' => 0),
            'recursive' => -1,
            'fields' => array('Object.id', 'Object.uuid', 'Object.name', 'Object.distribution', 'Object.sharing_group_id')
        ));
        if (!empty($initial_object)) {
            $initial_attributes = $this->Attribute->find('all', array(
                'conditions' => array('Attribute.object_id' => $object_id,
                                      'Attribute.deleted' => 0),
                'recursive' => -1,
                'fields' => array('Attribute.id', 'Attribute.uuid', 'Attribute.type',
                                  'Attribute.object_relation', 'Attribute.value')
            ));
            if (!empty($initial_attributes)) {
                $initial_object['Attribute'] = array();
                foreach ($initial_attributes as $initial_attribute) {
                    array_push($initial_object['Attribute'], $initial_attribute['Attribute']);
                }
            }
            $initial_references = $this->Object->ObjectReference->find('all', array(
                'conditions' => array('ObjectReference.object_id' => $object_id,
                                      'ObjectReference.event_id' => $event_id,
                                      'ObjectReference.deleted' => 0),
                'recursive' => -1,
                'fields' => array('ObjectReference.referenced_uuid', 'ObjectReference.relationship_type')
            ));
            if (!empty($initial_references)) {
                $initial_object['ObjectReference'] = array();
                foreach ($initial_references as $initial_reference) {
                    array_push($initial_object['ObjectReference'], $initial_reference['ObjectReference']);
                }
            }
        }
        return $initial_object;
    }

    public function handleModuleResult($result, $event_id)
    {
        $resultArray = array();
        $freetextResults = array();
        App::uses('ComplexTypeTool', 'Tools');
        $complexTypeTool = new ComplexTypeTool();
        if (isset($result['results']) && !empty($result['results'])) {
            foreach ($result['results'] as $k => &$r) {
                if (!is_array($r['values'])) {
                    $r['values'] = array($r['values']);
                }
                if (!isset($r['types']) && isset($r['type'])) {
                    $r['types'] = array($r['type']);
                }
                if (!is_array($r['types'])) {
                    $r['types'] = array($r['types']);
                }
                if (isset($r['categories']) && !is_array($r['categories'])) {
                    $r['categories'] = array($r['categories']);
                }
                if (isset($r['tags']) && !is_array($r['tags'])) {
                    $r['tags'] = array($r['tags']);
                }
                // Tags the module asks to strip from the attributes already in the
                // event that carry the same type/value as this result row.
                if (isset($r['remove_tags']) && !is_array($r['remove_tags'])) {
                    $r['remove_tags'] = array($r['remove_tags']);
                }
                foreach ($r['values'] as &$value) {
                    if (!is_array($r['values']) || !isset($r['values'][0])) {
                        $r['values'] = array($r['values']);
                    }
                }
                foreach ($r['values'] as $valueKey => &$value) {
                    if (empty($value)) {
                        unset($r['values'][$valueKey]);
                        continue;
                    }
                    if (in_array('freetext', $r['types'])) {
                        if (is_array($value)) {
                            $value = json_encode($value);
                        }
                        $this->Warninglist = ClassRegistry::init('Warninglist');
                        $complexTypeTool->setTLDs($this->Warninglist->fetchTLDLists());
                        $complexTypeTool->setSecurityVendorDomains($this->Warninglist->fetchSecurityVendorDomains());
                        $freetextResults = array_merge($freetextResults, $complexTypeTool->checkFreeText($value));
                        if (!empty($freetextResults)) {
                            foreach ($freetextResults as &$ft) {
                                $temp = array();
                                foreach ($ft['types'] as $type) {
                                    $temp[$type] = $type;
                                }
                                $ft['event_id'] = $event_id;
                                $ft['types'] = $temp;
                                $ft['comment'] = isset($r['comment']) ? $r['comment'] : false;
                            }
                        }
                        $r['types'] = array_diff($r['types'], array('freetext'));
                        // if we just removed the only type in the result then more on to the next result
                        if (empty($r['types'])) {
                            continue 2;
                        }
                        $r['types'] = array_values($r['types']);
                    }
                }
                foreach ($r['values'] as &$value) {
                    $temp = array(
                            'event_id' => $event_id,
                            'types' => $r['types'],
                            'default_type' => $r['types'][0],
                            'comment' => isset($r['comment']) ? $r['comment'] : false,
                            'to_ids' => isset($r['to_ids']) ? $r['to_ids'] : false,
                            'value' => $value,
                            'tags' => isset($r['tags']) ? $r['tags'] : false,
                            'remove_tags' => isset($r['remove_tags']) ? $r['remove_tags'] : false
                    );
                    if (isset($r['categories'])) {
                        $temp['categories'] = $r['categories'];
                        $temp['default_category'] = $r['categories'][0];
                    }
                    if (isset($r['data'])) {
                        $temp['data'] = $r['data'];
                    }
                    if (isset($r['distribution'])) {
                        $temp['distribution'] = $r['distribution'];
                    }
                    // if data_is_handled is set then MISP assumes that the sample is already zipped and encrypted
                    // in this case it will not try to do this by itself - however it also won't create additional hashes
                    if (isset($r['data_is_handled'])) {
                        $temp['data_is_handled'] = $r['data_is_handled'];
                    }
                    $resultArray[] = $temp;
                }
            }
            $resultArray = array_merge($resultArray, $freetextResults);
        }
        return $resultArray;
    }

    /**
     * @param array $result
     * @return array
     */
    public function handleMispFormatFromModuleResult(&$result)
    {
        $defaultDistribution = $this->Attribute->defaultDistribution();
        $event = array();
        if (!empty($result['results']['Attribute'])) {
            $attributes = array();
            foreach ($result['results']['Attribute'] as &$tmp_attribute) {
                $tmp_attribute = $this->__fillAttribute($tmp_attribute, $defaultDistribution);
                $attributes[] = $tmp_attribute;
            }
            $event['Attribute'] = $attributes;
        }
        if (!empty($result['results']['Object'])) {
            $objects = array();
            foreach ($result['results']['Object'] as $tmp_object) {
                $tmp_object['distribution'] = (isset($tmp_object['distribution']) ? (int)$tmp_object['distribution'] : $defaultDistribution);
                $tmp_object['sharing_group_id'] = (isset($tmp_object['sharing_group_id']) ? (int)$tmp_object['sharing_group_id'] : 0);
                if (!empty($tmp_object['Attribute'])) {
                    foreach ($tmp_object['Attribute'] as &$tmp_attribute) {
                        $tmp_attribute = $this->__fillAttribute($tmp_attribute, $defaultDistribution);
                    }
                }
                $objects[] = $tmp_object;
            }
            // Read in template order
            $this->Object->sortAttributesByTemplate($objects);
            $event['Object'] = $objects;
        }
        if (!empty($result['results']['EventReport'])) {
            $event['EventReport'] = $result['results']['EventReport'];
        }
        foreach (array('Tag', 'Galaxy') as $field) {
            if (!empty($result['results'][$field])) {
                $event[$field] = $result['results'][$field];
            }
        }
        return $event;
    }

    /**
     * @param array $attribute
     * @param int $defaultDistribution
     * @return array
     */
    private function __fillAttribute($attribute, $defaultDistribution)
    {
        if (is_array($attribute['type'])) {
            $attribute_type = $attribute['type'][0];
            if (empty($attribute['category'])) {
                $categories = array();
                foreach ($attribute['type'] as $type) {
                    $category = $this->Attribute->typeDefinitions[$type]['default_category'];
                    if (!in_array($category, $categories)) {
                        $categories[] = $category;
                    }
                }
                $attribute['category'] = count($categories) === 1 ? $categories[0] : $categories;
            }
        } else {
            $attribute_type = $attribute['type'];
            if (empty($attribute['category'])) {
                $attribute['category'] = $this->Attribute->typeDefinitions[$attribute_type]['default_category'];
            }
        }
        if (!isset($attribute['to_ids'])) {
            $attribute['to_ids'] = $this->Attribute->typeDefinitions[$attribute_type]['to_ids'];
        }
        $attribute['value'] = $this->Attribute->runRegexp($attribute['type'], $attribute['value']);
        $attribute['distribution'] = (isset($attribute['distribution']) ? (int)$attribute['distribution'] : $defaultDistribution);
        $attribute['sharing_group_id'] = (isset($attribute['sharing_group_id']) ? (int)$attribute['sharing_group_id'] : 0);

        // Fix: Intercept and map attribute_tag from CSV/Module ingestion streams
        if (!empty($attribute['attribute_tag'])) {
            $rawTags = array();
            if (is_string($attribute['attribute_tag'])) {
                $rawTags = explode(',', $attribute['attribute_tag']);
            } elseif (is_array($attribute['attribute_tag'])) {
                $rawTags = $attribute['attribute_tag'];
            }

            $seenTags = array(); //sanitize duplicate tags in the same attribute
            foreach ($rawTags as $tag) {
                if (is_string($tag)) {
                    $tag = trim($tag);
                    if (!empty($tag) && !isset($seenTags[$tag])) {
                        $seenTags[$tag] = true;
                        $attribute['Tag'][] = array('name' => $tag);
                    }
                }
            }
        }

        return $attribute;
    }

    /**
     * @param array $user
     * @param string $module
     * @param array $options
     * @return array
     * @throws Exception
     */
    public function export(array $user, $module, array $options = array())
    {
        if (empty($module)) {
            throw new InvalidArgumentException('Invalid module.');
        }
        $this->Module = ClassRegistry::init('Module');
        $module = $this->Module->getEnabledModule($module, 'Export', $user);
        if (!is_array($module)) {
            throw new NotFoundException('Invalid module.');
        }
        // Export module can specify additional options for event fetch
        if (isset($module['meta']['fetch_options'])) {
            $options = array_merge($options, $module['meta']['fetch_options']);
        }
        $events = $this->fetchEvent($user, $options);
        if (empty($events)) {
            throw new NotFoundException('Invalid event.');
        }
        $modulePayload = array('module' => $module['name']);
        $config = $this->Module->getModuleConfig($module, 'Export', $user);
        if (!empty($config)) {
            $modulePayload['config'] = $config;
        }
        $standard_format = !empty($module['meta']['require_standard_format']);
        if ($standard_format) {
            App::uses('JSONConverterTool', 'Tools');
            foreach ($events as $k => $event) {
                $events[$k] = JSONConverterTool::convert($event, false, true);
            }
        }
        $modulePayload['data'] = $events;
        $result = $this->Module->queryModuleServer($modulePayload, false, 'Export');
        return [
            'data' => $result['data'],
            'extension' => $module['mispattributes']['outputFileExtension'],
            'response' => $module['mispattributes']['responseType']
        ];
    }

    public function __cacheSharingGroupData($user, $useCache = false)
    {
        if ($useCache && isset($this->assetCache['sharingGroupData'])) {
            return $this->assetCache['sharingGroupData'];
        } else {
            $sharingGroupDataTemp = $this->SharingGroup->fetchAllAuthorised($user, 'simplified');
            $sharingGroupData = array();
            foreach ($sharingGroupDataTemp as $v) {
                if (isset($v['Organisation'])) {
                    $v['SharingGroup']['Organisation'] = $v['Organisation'];
                }
                if (isset($v['SharingGroupOrg'])) {
                    $v['SharingGroup']['SharingGroupOrg'] = $v['SharingGroupOrg'];
                }
                if (isset($v['SharingGroupServer'])) {
                    $v['SharingGroup']['SharingGroupServer'] = $v['SharingGroupServer'];
                    foreach ($v['SharingGroup']['SharingGroupServer'] as &$sgs) {
                        if ($sgs['server_id'] == 0) {
                            $sgs['Server'] = array(
                                'id' => '0',
                                'url' => $this->__getAnnounceBaseurl(),
                                'name' => $this->__getAnnounceBaseurl()
                            );
                        }
                    }
                }
                $sharingGroupData[$v['SharingGroup']['id']] = $v['SharingGroup'];
            }
            if ($useCache) {
                $this->assetCache['sharingGroupData'] = $sharingGroupData;
            }
            return $sharingGroupData;
        }
    }

    private function __cachedelegatedEventIDs($user, $useCache = false)
    {
        if ($useCache && isset($this->assetCache['delegatedEventIDs'])) {
            return $this->assetCache['delegatedEventIDs'];
        } else {
            $this->EventDelegation = ClassRegistry::init('EventDelegation');
            $delegatedEventIDs = $this->EventDelegation->find('list', array(
                'conditions' => array('EventDelegation.org_id' => $user['org_id']),
                'fields' => array('event_id')
            ));
            if ($useCache) {
                $this->assetCache['delegationEventIDs'] = $delegatedEventIDs;
            }
            return $delegatedEventIDs;
        }
    }

    private function __generateCachedTagFilters($tagRules, $useCache = false)
    {
        if ($useCache && isset($this->assetCache['tagFilters'])) {
            return $this->assetCache['tagFilters'];
        } else {
            $filters = array();
            $args = $this->Attribute->dissectArgs($tagRules);
            $tagArray = $this->EventTag->fetchEventTagIds($args[0], $args[1]);
            if (!empty($tagArray[0])) {
                $filters[] = ['OR' => ['Event.id' => $tagArray[0]]];
            } else {
                $filters[] = ['AND' => ['Event.id NOT IN' => $tagArray[1]]];
            }
            if ($useCache) {
                $this->assetCache['tagFilters'] = $filters;
            }
            return $filters;
        }
    }

    /**
     * @param int|array $eventOrEventId Event ID or event array
     * @param bool $proposalLock
     * @param int|null $timestamp If not provided, current time will be used
     * @return array|bool|mixed|null
     * @throws Exception
     */
    public function unpublishEvent($eventOrEventId, $proposalLock = false, $timestamp = null)
    {
        if (is_array($eventOrEventId)) {
            $event = $eventOrEventId;
            if (!isset($event['Event']['id'])) {
                throw new InvalidArgumentException('Invalid event array provided.');
            }
        } else {
            $event = $this->find('first', array(
                'recursive' => -1,
                'conditions' => array('Event.id' => $eventOrEventId)
                //'fields' => ['id', 'info'], // info is required because of SysLogLogableBehavior
            ));
            if (empty($event)) {
                return false;
            }
        }

        $fields = ['published', 'timestamp'];
        $event['Event']['published'] = 0;
        $event['Event']['timestamp'] = $timestamp ?: time();
        if ($proposalLock) {
            $event['Event']['proposal_email_lock'] = 0;
            $fields[] = 'proposal_email_lock';
        }
        $event['Event']['unpublishAction'] = true;
        return $this->save($event, true, $fields);
    }

    /**
     * @param array $user
     * @param string $file Path
     * @param string $stixVersion
     * @param string $originalFile
     * @param bool $publish
     * @param int $distribution
     * @param int|null $sharingGroupId
     * @param bool $galaxiesAsTags
     * @param int $clusterDistribution
     * @param int|null $clusterSharingGroupId
     * @param bool $debug
     * @return int|string|array
     * @throws JsonException
     * @throws InvalidArgumentException
     * @throws Exception
     */
    public function upload_stix(array $user, $file, $stixVersion, $originalFile, $publish, $distribution, $sharingGroupId, $forceContextualData, $galaxiesAsTags, $clusterDistribution, $clusterSharingGroupId, $debug = false)
    {
        $decoded = $this->convertStixToMisp($stixVersion, $file, $distribution, $sharingGroupId, $forceContextualData, $galaxiesAsTags, $clusterDistribution, $clusterSharingGroupId, $user['Organisation']['uuid'], $debug);

        if (!empty($decoded['success'])) {
            $data = JsonTool::decodeArray($decoded['converted']);
            if (empty($data['Event'])) {
                $data = array('Event' => $data);
            }
            if (!$galaxiesAsTags) {
                if (!isset($this->GalaxyCluster)) {
                    $this->GalaxyCluster = ClassRegistry::init('GalaxyCluster');
                }
                $this->__handleGalaxiesAndClusters($user, $data['Event']);
                if (!empty($data['Event']['Attribute'])) {
                    foreach ($data['Event']['Attribute'] as &$attribute) {
                        $this->__handleGalaxiesAndClusters($user, $attribute);
                    }
                }
                if (!empty($data['Event']['Object'])) {
                    foreach ($data['Event']['Object'] as &$misp_object) {
                        if (!empty($misp_object['Attribute'])) {
                            foreach ($misp_object['Attribute'] as &$attribute) {
                                $this->__handleGalaxiesAndClusters($user, $attribute);
                            }
                        }
                    }
                }
            }
            $existingEvent = $this->find('first', ['conditions' => ['Event.uuid' => $data['Event']['uuid']], 'recursive' => -1]);
            if (!empty($existingEvent)) {
                if (
                    $user['Role']['perm_modify_org'] &&
                    $existingEvent['Event']['orgc_id'] == $user['org_id'] &&
                    !$this->isProtectedFromSyncUser($user, $existingEvent)
                ) {
                    $eventid = $existingEvent['Event']['id'];
                    $result = $this->_edit($data, $user, $eventid, null, null, true);
                    if ($result === true) {
                        return $eventid;
                    }
                }
                return __('Event with the same UUID already exists, and you do not have the permission to modify it.');
            }
            $stixVersion = 'STIX ' . $decoded['stix_version'];
            $created_id = false;
            $validationIssues = false;
            $result = $this->_add($data, true, $user, '', null, false, null, $created_id, $validationIssues);
            if ($result === true) {
                if ($originalFile) {
                    $this->add_original_file($decoded['original'], $originalFile, $created_id, $stixVersion);
                }
                if ($publish && $user['Role']['perm_publish']) {
                    if (!Configure::read('MISP.block_publishing_for_same_creator') || $user['Role']['perm_sync']) {
                        $this->publish($created_id);
                    }
                }
                return $created_id;
            } else if (is_numeric($result)) {
                return __('Event with the same UUID already exists.');
            } else if (is_string($result)) {
                return $result;
            }
            return $validationIssues;
        }
        $response = __($decoded['error']);
        if (!$user['Role']['perm_site_admin']) {
            $response .= ' ' . __('Please ask your administrator to');
        } else {
            $response .= ' '  . __('Please');
        }
        $response .= ' ' . __('check whether the dependencies for STIX are met via the diagnostic tool.');
        return $response;
    }

    /**
     * @param string $stixVersion
     * @param string $file Path to STIX file
     * @param int $distribution
     * @param int|null $sharingGroupId
     * @param bool $forceContextualData
     * @param bool $galaxiesAsTags
     * @param int $clusterDistribution
     * @param int|null $clusterSharingGroupId
     * @param string $orgUuid
     * @param bool $debug
     * @return array
     * @throws Exception
     */
    private function convertStixToMisp($stixVersion, $file, $distribution, $sharingGroupId, $forceContextualData, $galaxiesAsTags, $clusterDistribution, $clusterSharingGroupId, $orgUuid, $debug)
    {
        $scriptDir = APP . 'files' . DS . 'scripts';
        if ($stixVersion === '2' || $stixVersion === '2.0' || $stixVersion === '2.1') {
            $scriptFile = $scriptDir . DS . 'stix2' . DS . 'stix2misp.py';
            $stixVersion = "STIX 2.1";
        } else if ($stixVersion === '1' || $stixVersion === '1.1' || $stixVersion === '1.2') {
            $scriptFile = $scriptDir . DS . 'stix2misp.py';
            $stixVersion = "STIX 1.1";
        } else {
            throw new InvalidArgumentException('Invalid STIX version');
        }
        // Both importers are misp-stix wrappers taking the same arguments and
        // writing the converted event next to their input
        $outputPath = $file . '.out';
        $shellCommand = [
            ProcessTool::pythonBin(),
            $scriptFile,
            '-i', $file,
            '--distribution', $distribution,
            '--org-uuid', $orgUuid
        ];
        if ($distribution == 4) {
            array_push($shellCommand, '--sharing-group-id', $sharingGroupId);
        }
        if ($forceContextualData) {
            $shellCommand[] = '--force-contextual-data';
        }
        if ($galaxiesAsTags) {
            $shellCommand[] = '--galaxies-as-tags';
        } else {
            array_push($shellCommand, '--cluster-distribution', $clusterDistribution);
            if ($clusterDistribution == 4) {
                array_push($shellCommand, '--cluster-sharing-group-id', $clusterSharingGroupId);
            }
        }
        if ($debug) {
            $shellCommand[] = '--debug';
        }

        try {
            $stdout = ProcessTool::execute($shellCommand, null, true);
        } catch (ProcessException $e) {
            $this->logException("Could not import $stixVersion file $file", $e);
            $stdout = $e->stdout();
        }

        $stdout = preg_split("/\r\n|\n|\r/", trim($stdout));
        $stdout = trim(end($stdout));
        $decoded = JsonTool::decode($stdout);

        if (empty($decoded['stix_version'])) {
            $decoded['stix_version'] = $stixVersion;
        }

        $decoded['original'] = FileAccessTool::readAndDelete($file);
        if (!empty($decoded['success'])) {
            $decoded['converted'] = FileAccessTool::readAndDelete($outputPath);
        }

        return $decoded;
    }

    private function __handleGalaxiesAndClusters($user, &$data)
    {
        if (!empty($data['Galaxy'])) {
            $tag_names = $this->GalaxyCluster->convertGalaxyClustersToTags($user, $data['Galaxy']);
            if (empty($data['Tag'])) {
                $data['Tag'] = [];
            }
            foreach ($tag_names as $tag_name) {
                $data['Tag'][] = array('name' => $tag_name);
            }
        }
    }

    public function enrichmentRouter($options)
    {
        if (Configure::read('MISP.background_jobs')) {

            /** @var Job $job */
            $job = ClassRegistry::init('Job');
            $jobId = $job->createJob(
                $options['user'],
                Job::WORKER_PRIO,
                'enrichment',
                'Event ID: ' . $options['event_id'] . ' modules: ' . json_encode($options['modules']),
                'Enriching event.'
            );

            $this->getBackgroundJobsTool()->enqueue(
                BackgroundJobsTool::PRIO_QUEUE,
                BackgroundJobsTool::CMD_EVENT,
                [
                    'enrichment',
                    $options['user']['id'],
                    $options['event_id'],
                    json_encode($options['modules']),
                    $jobId
                ],
                true,
                $jobId
            );

            return true;
        } else {
            $tagsRemoved = 0;
            $result = $this->enrichment($options, $tagsRemoved);
            $message = __('#' . $result . ' attributes have been created during the enrichment process.');
            if ($tagsRemoved) {
                $message .= ' ' . __n('%s tag removed.', '%s tags removed.', $tagsRemoved, $tagsRemoved);
            }
            return $message;
        }
    }

    public function enrichment(array $params, &$tagsRemoved = 0)
    {
        $option_fields = array('user', 'event_id', 'modules');
        foreach ($option_fields as $option_field) {
            if (empty($params[$option_field])) {
                throw new MethodNotAllowedException(__('%s not set', $option_field));
            }
        }
        if (!empty($params['attribute_uuids'])) {
            $attributes = $this->Attribute->fetchAttributes($params['user'], [
                'conditions' => [
                    'Attribute.uuid' => $params['attribute_uuids'],
                ],
                'withAttachments' => 1,
            ]);
            $event = [
                [
                    'Event' => ['id' => $params['event_id']],
                    'Attribute' => Hash::extract($attributes, '{n}.Attribute')
                ]
            ];
        } else {
            $event = $this->fetchEvent($params['user'], [
                'eventid' => $params['event_id'],
                'includeAttachments' => 1,
                'flatten' => 1,
            ]);
            if (empty($event)) {
                throw new MethodNotAllowedException('Invalid event.');
            }
        }

        $this->Module = ClassRegistry::init('Module');
        $enabledModules = $this->Module->getEnabledModules($params['user']);
        if (empty($enabledModules) || is_string($enabledModules)) {
            return true;
        }
        foreach ($enabledModules['modules'] as $k => $temp) {
            $enabledModules['modules'][$k]['config'] = $this->Module->getModuleConfig($temp, 'Enrichment', $params['user']);
        }

        $attributes_added = 0;
        $tagsRemoved = 0;
        $initial_objects = array();
        $event_id = $event[0]['Event']['id'];
        foreach ($event[0]['Attribute'] as $attribute) {
            $object_id = $attribute['object_id'];
            if ($object_id != '0' && empty($initial_objects[$object_id])) {
                $initial_objects[$object_id] = $this->fetchInitialObject($event_id, $object_id);
            }
            foreach ($enabledModules['modules'] as $module) {
                if (in_array($module['name'], $params['modules'])) {
                    if (in_array($attribute['type'], $module['mispattributes']['input'])) {
                        $data = array('module' => $module['name'], 'event_id' => $event_id, 'attribute_uuid' => $attribute['uuid']);
                        if (!empty($module['config'])) {
                            $data['config'] = $module['config'];
                        }
                        if (!empty($module['mispattributes']['format']) && $module['mispattributes']['format'] === 'misp_standard') {
                            $data['attribute'] = $attribute;
                        } else {
                            $data[$attribute['type']] = $attribute['value'];
                        }
                        if ($object_id != '0' && !empty($initial_objects[$object_id])) {
                            $attribute['Object'] = $initial_objects[$object_id]['Object'];
                        }
                        $triggerData = $event[0];
                        $triggerData['Attribute'] = [$attribute];
                        $result = $this->Module->queryModuleServer($data, false, 'Enrichment', false, $triggerData);
                        if ($result === false) {
                            throw new MethodNotAllowedException(h($module['name']) . ' service not reachable.');
                        } else if (!is_array($result) || !isset($result['results'])) {
                            // A module error (e.g. NXDOMAIN) only applies to
                            // this lookup, not the remaining enrichment batch.
                            continue;
                        }
                        //if (isset($result['error'])) $this->Session->setFlash($result['error']);
                        if (!empty($module['mispattributes']['format']) && $module['mispattributes']['format'] === 'misp_standard') {
                            if ($object_id != '0' && !empty($initial_objects[$object_id])) {
                                $result['initialObject'] = $initial_objects[$object_id];
                            }
                            $default_comment = $attribute['value'] . ': enriched via the ' . $module['name'] . ' module.';
                            $attributes_added += $this->processModuleResultsData($params['user'], $result['results'], $event_id, $default_comment, false, false, true);
                        } else {
                            $attributes = $this->handleModuleResult($result, $event_id);
                            foreach ($attributes as $a) {
                                $a['type'] = empty($a['default_type']) ? $a['types'][0] : $a['default_type'];
                                // The row may ask for tags to come off the attribute the
                                // event already holds for this value. When it does hold
                                // one, the row changes that attribute's tags instead of
                                // creating anything.
                                if (!empty($a['remove_tags'])) {
                                    $removal = $this->applyModuleTagChanges($params['user'], $event_id, $a['type'], $a['value'], $a['remove_tags'], empty($a['tags']) ? array() : $a['tags']);
                                    $tagsRemoved += $removal['removed'];
                                    if ($removal['matched']) {
                                        continue;
                                    }
                                }
                                $this->Attribute->create();
                                $a['distribution'] = $attribute['distribution'];
                                $a['sharing_group_id'] = $attribute['sharing_group_id'];
                                $comment = 'Attribute #' . $attribute['id'] . ' enriched by ' . $module['name'] . '.';
                                if (!empty($a['comment'])) {
                                    $a['comment'] .= PHP_EOL . $comment;
                                } else {
                                    $a['comment'] = $comment;
                                }
                                $result = $this->Attribute->save($a);
                                if ($result) {
                                    $attributes_added++;
                                }
                            }
                        }
                    }
                }
            }
        }
        return $attributes_added;
    }

    /**
     * @param array $user
     * @param array $data
     * @param string $dataType
     * @param bool $excludeGalaxy
     * @param bool $cullGalaxyTags
     * @return array
     */
    public function massageTags(array $user, array $data, $dataType = 'Event', $excludeGalaxy = false, $cullGalaxyTags = false)
    {
        $data['Galaxy'] = array();

        // unset empty event tags that got added because the tag wasn't exportable
        if (!empty($data[$dataType . 'Tag'])) {
            if (!isset($this->GalaxyCluster)) {
                $this->GalaxyCluster = ClassRegistry::init('GalaxyCluster');
            }
            foreach ($data[$dataType . 'Tag'] as $k => &$dataTag) {
                if (empty($dataTag['Tag'])) {
                    unset($data[$dataType . 'Tag'][$k]);
                    continue;
                }
                $dataTag['Tag']['local'] = empty($dataTag['local']) ? false : true;
                if (!isset($excludeGalaxy) || !$excludeGalaxy) {
                    if (str_starts_with($dataTag['Tag']['name'], 'misp-galaxy:')) {
                        $cluster = $this->GalaxyCluster->getCluster($dataTag['Tag']['name'], $user);
                        if ($cluster) {
                            $found = false;
                            $cluster['GalaxyCluster']['local'] = $dataTag['local'] ?? false;
                            $cluster['GalaxyCluster'][strtolower($dataType) . '_tag_id'] = $dataTag['id'];
                            foreach ($data['Galaxy'] as $j => $galaxy) {
                                if ($galaxy['id'] == $cluster['GalaxyCluster']['Galaxy']['id']) {
                                    $found = true;
                                    $temp = $cluster;
                                    unset($temp['GalaxyCluster']['Galaxy']);
                                    $data['Galaxy'][$j]['GalaxyCluster'][] = $temp['GalaxyCluster'];
                                    break;
                                }
                            }
                            if (!$found) {
                                $data['Galaxy'][] = $cluster['GalaxyCluster']['Galaxy'];
                                $temp = $cluster;
                                unset($temp['GalaxyCluster']['Galaxy']);
                                $data['Galaxy'][count($data['Galaxy']) - 1]['GalaxyCluster'][] = $temp['GalaxyCluster'];
                            }
                            if ($cullGalaxyTags) {
                                unset($data[$dataType . 'Tag'][$k]);
                            }
                        }
                    }
                }
            }
            $data[$dataType . 'Tag'] = array_values($data[$dataType . 'Tag']);
        }
        return $data;
    }

    public function insertLock($user, $id)
    {
        $eventLock = ClassRegistry::init('EventLock');
        $eventLock->insertLock($user, $id);
    }

    /**
     * @param array $server
     * @param array $event
     * @param mixed $newTextBody
     * @throws Exception
     */
    private function __logUploadResult(array $server, array $event, $newTextBody)
    {
        if (!is_string($newTextBody)) {
            $newTextBody = JsonTool::encode($newTextBody);
        }

        $title = 'Uploading Event (' . $event['Event']['id'] . ') to Server (' . $server['Server']['id'] . ')';
        $change = 'Returned message: ' . $newTextBody;

        $this->loadLog()->createLogEntry('SYSTEM', 'warning', 'Server', $server['Server']['id'], $title, $change);
    }

    /**
     * @param array $user
     * @param array $attributes
     * @param int $id Event ID
     * @param string $default_comment
     * @param bool $proposals
     * @param bool $adhereToWarninglists
     * @param int|false $jobId
     * @param bool $returnRawResults
     * @return array|false|string
     * @throws Exception
     */
    public function processFreeTextData(array $user, $attributes, $id, $default_comment = '', $proposals = false, $adhereToWarninglists = false, $jobId = false, $returnRawResults = false)
    {
        // Callers authorise the event first and pass its id; a uuid here would be cast by MySQL.
        if (!is_int($id) && !ctype_digit((string)$id)) {
            throw new InvalidArgumentException('Invalid event id.');
        }
        $event = $this->find('first', array(
            'conditions' => array('id' => $id),
            'recursive' => -1,
            'fields' => ['Event.id', 'Event.uuid', 'Event.distribution', 'Event.org_id', 'Event.orgc_id', 'Event.sharing_group_id', 'Event.disable_correlation'],
        ));
        if (empty($event)) {
            return false;
        }
        $results = array();
        $objectType = $proposals ? 'ShadowAttribute' : 'Attribute';
        /** @var Model $model */
        $model = $this->$objectType;

        if ($adhereToWarninglists) {
            $this->Warninglist = ClassRegistry::init('Warninglist');
        }
        $saved = 0;
        $failed = 0;
        $removedTags = 0;
        $removedGlobalTag = false;
        $attributeSources = array('attributes', 'ontheflyattributes');
        $ontheflyattributes = array();
        $i = 0;
        if ($jobId) {
            /** @var EventLock $eventLock */
            $eventLock = ClassRegistry::init('EventLock');
            $eventLock->insertLockBackgroundJob($event['Event']['id'], $jobId);

            $this->Job = ClassRegistry::init('Job');
            $total = count($attributeSources);
        }
        foreach ($attributeSources as $source) {
            foreach (${$source} as $attribute) {
                if ($attribute['type'] === 'ip-src/ip-dst') {
                    $types = array('ip-src', 'ip-dst');
                } elseif ($attribute['type'] === 'ip-src|port/ip-dst|port') {
                    $types = array('ip-src|port', 'ip-dst|port');
                } elseif ($attribute['type'] === 'malware-sample') {
                    if (!isset($attribute['data_is_handled']) || !$attribute['data_is_handled']) {
                        $result = $this->Attribute->handleMaliciousBase64($id, $attribute['value'], $attribute['data'], array('md5', 'sha1', 'sha256'), $objectType === 'ShadowAttribute' ? true : false);
                        if (!$result['success']) {
                            $failed++;
                            continue;
                        }
                        $attribute['data'] = $result['data'];
                        $shortValue = $attribute['value'];
                        $attribute['value'] = $shortValue . '|' . $result['md5'];
                        $additionalHashes = array('sha1', 'sha256');
                        foreach ($additionalHashes as $hash) {
                            $temp = $attribute;
                            $temp['type'] = 'filename|' . $hash;
                            $temp['value'] = $shortValue . '|' . $result[$hash];
                            unset($temp['data']);
                            $ontheflyattributes[] = $temp;
                        }
                    }
                    $types = array($attribute['type']);
                } else {
                    $types = array($attribute['type']);
                }
                foreach ($types as $type) {
                    // A result row can carry tags to strip from the attribute it points
                    // at (`remove_tags` in a module result). When that attribute is
                    // already in the event the row only changes its tags - creating it
                    // again would just fail as a duplicate.
                    if ($objectType === 'Attribute' && !empty($attribute['remove_tags'])) {
                        $removal = $this->applyModuleTagChanges($user, $event['Event']['id'], $type, $attribute['value'], $attribute['remove_tags'], isset($attribute['tags']) ? $attribute['tags'] : array());
                        $removedTags += $removal['removed'];
                        $removedGlobalTag = $removedGlobalTag || $removal['global'];
                        if ($removal['matched']) {
                            continue;
                        }
                    }
                    $model->create();
                    // Freetext import only ever creates new attributes. A client-supplied id
                    // (this data can be raw JSON via saveFreeText) would redirect save() onto
                    // an arbitrary existing attribute - create() does not strip it and there is
                    // no fieldList here, so the injected id targets the UPDATE WHERE clause.
                    unset($attribute['id']);
                    $attribute['type'] = $type;
                    if (empty($attribute['comment'])) {
                        $attribute['comment'] = $default_comment;
                    }
                    $attribute['event_id'] = $id;
                    // Client data: proposals are always for new attributes,
                    // attributes stay out of objects and foreign groups.
                    if ($objectType === 'ShadowAttribute') {
                        $attribute['org_id'] = $user['org_id'];
                        $attribute['event_org_id'] = $event['Event']['orgc_id'];
                        $attribute['email'] = $user['email'];
                        $attribute['event_uuid'] = $event['Event']['uuid'];
                        $attribute['old_id'] = 0;
                        $attribute['proposal_to_delete'] = 0;
                    } else {
                        $attribute['object_id'] = 0;
                        $attribute['object_relation'] = null;
                        $attribute = $this->SharingGroup
                            ->restrictElementToUsableGroup($user, $attribute);
                    }
                    // adhere to the warninglist
                    if ($adhereToWarninglists) {
                        if (!$this->Warninglist->filterWarninglistAttribute($attribute)) {
                            if ($adhereToWarninglists === 'soft') {
                                $attribute['to_ids'] = 0;
                            } else {
                                // just ignore the attribute
                                continue;
                            }
                        }
                    }
                    unset($attribute[$model->alias]);
                    $saved_attribute = $model->save($attribute, ['parentEvent' => $event]);
                    if ($saved_attribute) {
                        $results[] = $saved_attribute;
                        // If Tags, attach each tags to attribute
                        if (!empty($attribute['tags']) && Tag::userCanAttachTags($user)) {
                            foreach (explode(",", $attribute['tags']) as $tagName) {
                                $tagId = $this->Attribute->AttributeTag->Tag->captureTag(array('name' => trim($tagName)), $user);
                                if ($tagId === false) {
                                    continue;  // user don't have permission to use that tag
                                }
                                if (!$this->Attribute->AttributeTag->attachTagToAttribute($saved_attribute['Attribute']['id'], $id, $tagId)) {
                                    throw new MethodNotAllowedException(__('Could not add tags.'));
                                }
                            }
                        }
                        $saved++;
                    } else {
                        $lastError = $model->validationErrors;
                        $failed++;
                    }
                }
                if ($jobId) {
                    if ($i % 20 === 0) {
                        $this->Job->saveProgress($jobId, 'Attribute ' . $i . '/' . $total, $i * 80 / $total);
                    }
                }
            }
        }
        $emailResult = '';
        $messageScope = $objectType === 'ShadowAttribute' ? 'proposals' : 'attributes';
        if ($saved > 0 || $removedGlobalTag) {
            if ($objectType !== 'ShadowAttribute') {
                $this->unpublishEvent($id);
            } else {
                if (!$this->ShadowAttribute->sendProposalAlertEmail($id)) {
                    $emailResult = " but sending out the alert e-mails has failed for at least one recipient";
                }
            }
        }
        $messageScopeSaved = $this->__apply_inflector($saved, $messageScope);
        if ($failed > 0) {
            if ($failed == 1) {
                $messageScopeFailed = Inflector::singularize($messageScope);
                $message = $saved . ' ' . $messageScopeSaved . ' created' . $emailResult . '. ' . $failed . ' ' . $messageScopeFailed . ' could not be saved. Reason for the failure: ' . json_encode($lastError);
            } else {
                $message = $saved . ' ' . $messageScopeSaved . ' created' . $emailResult . '. ' . $failed . ' ' . $messageScope . ' could not be saved. This may be due to attributes with similar values already existing.';
            }
        } else {
            $message = $saved . ' ' . $messageScopeSaved . ' created' . $emailResult . '.';
        }
        if ($removedTags > 0) {
            $message .= ' ' . __n('%s tag removed.', '%s tags removed.', $removedTags, $removedTags);
        }
        if ($jobId) {
            $eventLock->deleteBackgroundJobLock($event['Event']['id'], $jobId);
            $this->Job->saveStatus($jobId, true, __('Processing complete. %s', $message));
        }
        if (!empty($returnRawResults)) {
            return $results;
        }
        return $message;
    }

    /**
     * Apply the tag changes a module result asks for to the attributes of an event
     * that carry a type/value.
     *
     * This is how an enrichment module retracts a verdict: a result row carrying
     * `remove_tags` names tags that should no longer sit on the attribute the row
     * points at. Only tags that are actually attached are taken off, and the tag has
     * to exist already - a removal never creates one. The row's own `tags` are
     * attached to the same attribute, so that one row can swap one verdict for
     * another on an attribute the event already holds.
     *
     * @param array $user
     * @param int $eventId
     * @param string $type Attribute type of the row
     * @param string $value Attribute value of the row
     * @param array|string $removeTags Tag names to detach, as a list or a comma separated string
     * @param array|string $addTags Tag names to attach, in the same two spellings
     * @return array ['matched' => bool, 'removed' => int, 'global' => bool] - whether the
     *      event holds a matching attribute, how many tags came off, and whether any
     *      global (that is, synchronised) tag was touched.
     */
    public function applyModuleTagChanges(array $user, $eventId, $type, $value, $removeTags, $addTags = array())
    {
        $result = array('matched' => false, 'removed' => 0, 'global' => false);
        if (empty($user['Role']['perm_site_admin']) && empty($user['Role']['perm_tagger'])) {
            return $result;
        }
        $removeTagNames = $this->__moduleResultTagNames($removeTags);
        $addTagNames = $this->__moduleResultTagNames($addTags);
        $removeTagIds = array();
        foreach ($removeTagNames as $tagName) {
            $tagId = $this->Attribute->AttributeTag->Tag->lookupTagIdFromName($tagName);
            if ($tagId != -1) {
                $removeTagIds[$tagName] = $tagId;
            }
        }
        $attributes = $this->Attribute->find('all', array(
            'recursive' => -1,
            'fields' => array('Attribute.id'),
            'conditions' => array(
                'Attribute.event_id' => $eventId,
                'Attribute.deleted' => 0,
                'Attribute.type' => $type,
                'Attribute.value' => $value,
            ),
        ));
        if (empty($attributes)) {
            return $result;
        }
        // The row describes an attribute the event already holds, whether or not any
        // of the named tags turn out to be attached to it.
        $result['matched'] = true;
        $log = $this->loadLog();
        foreach ($attributes as $attribute) {
            $attributeId = $attribute['Attribute']['id'];
            foreach ($removeTagIds as $tagName => $tagId) {
                $attributeTag = $this->Attribute->AttributeTag->find('first', array(
                    'recursive' => -1,
                    'fields' => array('AttributeTag.id', 'AttributeTag.local'),
                    'conditions' => array(
                        'AttributeTag.attribute_id' => $attributeId,
                        'AttributeTag.tag_id' => $tagId,
                    ),
                ));
                if (empty($attributeTag)) {
                    continue;
                }
                if (!$this->Attribute->AttributeTag->detachTagFromAttribute($attributeId, $eventId, $tagId, null)) {
                    continue;
                }
                $result['removed']++;
                if (empty($attributeTag['AttributeTag']['local'])) {
                    $result['global'] = true;
                    $this->Attribute->touch($attributeId);
                }
                $log->createLogEntry(
                    $user,
                    'tag',
                    'Attribute',
                    $attributeId,
                    'Removed tag (' . $tagId . ') "' . $tagName . '" from attribute (' . $attributeId . ')',
                    'Attribute (' . $attributeId . ') untagged of Tag (' . $tagId . ')'
                );
            }
            foreach ($addTagNames as $tagName) {
                $tagId = $this->Attribute->AttributeTag->Tag->captureTag(array('name' => $tagName), $user);
                if ($tagId === false) {
                    continue; // the user is not allowed to use that tag
                }
                $nothingToChange = false;
                $this->Attribute->AttributeTag->attachTagToAttribute($attributeId, $eventId, $tagId, false, false, $nothingToChange);
                if (!$nothingToChange) {
                    $result['global'] = true;
                    $this->Attribute->touch($attributeId);
                }
            }
        }
        return $result;
    }

    /**
     * The tag names of a module result key, which a module may spell as a list and the
     * resolution screen posts back as one comma separated string.
     *
     * @param array|string|false $tagNames
     * @return array
     */
    private function __moduleResultTagNames($tagNames)
    {
        if (empty($tagNames)) {
            return array();
        }
        if (!is_array($tagNames)) {
            $tagNames = explode(',', (string)$tagNames);
        }
        $names = array();
        foreach ($tagNames as $tagName) {
            $tagName = trim($tagName);
            if ($tagName !== '') {
                $names[] = $tagName;
            }
        }
        return $names;
    }

    /**
     * @param array $user
     * @param array $resolved_data
     * @param int $id
     * @param string $default_comment
     * @param int|false $jobId
     * @param bool $adhereToWarninglists
     * @param bool $event_level
     * @return int|string
     * @throws JsonException
     */
    /**
     * @param array|null $outcome Filled with `recovered` (sent uuid => the uuid
     *   the event already holds) and `failed` (sent uuids not written)
     */
    public function processModuleResultsData(array $user, $resolved_data, $id, $default_comment = '', $jobId = false, $adhereToWarninglists = false, $event_level = false, &$outcome = null)
    {
        $event = $this->find('first', [
            'recursive' => -1,
            'conditions' => ['id' => $id],
        ]);
        if (empty($event)) {
            throw new Exception("Event with ID `$id` not found.");
        }
        if ($jobId) {
            $this->Job = ClassRegistry::init('Job');
            $this->Job->id = $jobId;

            /** @var EventLock $eventLock */
            $eventLock = ClassRegistry::init('EventLock');
            $eventLock->insertLockBackgroundJob($event['Event']['id'], $jobId);
        }
        $failed_attributes = $failed_objects = $failed_object_attributes = $failed_reports = 0;
        $saved_attributes = $saved_objects = $saved_object_attributes = $saved_reports = 0;
        $items_count = 0;
        $failed = array();
        $recovered_uuids = array();
        $objects_in_event = array();
        foreach (array('Attribute', 'Object', 'EventReport') as $feature) {
            if (isset($resolved_data[$feature])) {
                $items_count += count($resolved_data[$feature]);
            }
        }
        if (!empty($resolved_data['Tag']) && Tag::userCanAttachTags($user)) {
            foreach ($resolved_data['Tag'] as $tag) {
                $tag_id = $this->EventTag->Tag->captureTag($tag, $user);
                if ($tag_id) {
                    $tag['id'] = $tag_id;
                    $this->EventTag->attachTagToEvent($id, $tag);
                }
            }
        }

        if (!empty($resolved_data['Attribute'])) {
            $total_attributes = count($resolved_data['Attribute']);
            $processedAttributes = 0;
            foreach ($resolved_data['Attribute'] as $attribute) {
                $this->Attribute->create();
                // Module-result import (raw JSON from handleModuleResults/importModule) only
                // creates attributes; strip any client id so it cannot redirect save() onto an
                // arbitrary attribute row (no fieldList here, create() does not strip it).
                unset($attribute['id']);
                if (!empty($attribute['object_id'])) {
                    $attribute['object_id'] = $this->__moduleResultObjectId($id, $attribute['object_id'], $objects_in_event);
                    if (!$attribute['object_id']) {
                        $attribute['object_relation'] = null;
                    }
                }
                if (empty($attribute['comment'])) {
                    $attribute['comment'] = $default_comment;
                }
                if (!isset($attribute['distribution'])) {
                    $attribute['distribution'] = $this->Attribute->defaultDistribution();
                }
                if ($attribute['distribution'] != 4) {
                    $attribute['sharing_group_id'] = 0;
                }
                $attribute = $this->SharingGroup->restrictElementToUsableGroup($user, $attribute);
                if (!empty($attribute['data']) && !empty($attribute['encrypt'])) {
                    $attribute = $this->Attribute->onDemandEncrypt($attribute);
                }
                $attribute['event_id'] = $id;
                unset($attribute[$this->Attribute->alias]);
                if ($this->Attribute->save($attribute)) {
                    $saved_attributes++;
                    if (!empty($attribute['Tag']) && Tag::userCanAttachTags($user)) {
                        foreach ($attribute['Tag'] as $tag) {
                            $tag_id = $this->Attribute->AttributeTag->Tag->captureTag($tag, $user);
                            if ($tag_id) {
                                $relationship_type = empty($tag['relationship_type']) ? false : $tag['relationship_type'];
                                $this->Attribute->AttributeTag->attachTagToAttribute($this->Attribute->id, $id, $tag_id, !empty($tag['local']), $relationship_type);
                            }
                        }
                    }
                } else {
                    $this->Attribute->logDropped($user, $attribute);
                    $failed_attributes++;
                    $lastAttributeError = $this->Attribute->validationErrors;
                    $original_uuid = $this->__findOriginalUUID(
                        $attribute['type'],
                        $attribute['value'],
                        $id
                    );
                    if (!empty($original_uuid)) {
                        $recovered_uuids[$attribute['uuid']] = $original_uuid['uuid'];
                        if (!empty($attribute['Tag']) && Tag::userCanAttachTags($user)) {
                            foreach ($attribute['Tag'] as $tag) {
                                $tag_id = $this->Attribute->AttributeTag->Tag->captureTag($tag, $user);
                                if ($tag_id) {
                                    $relationship_type = empty($tag['relationship_type']) ? false : $tag['relationship_type'];
                                    $this->Attribute->AttributeTag->attachTagToAttribute($original_uuid['id'], $id, $tag_id, !empty($tag['local']), $relationship_type);
                                }
                            }
                        }
                    } else {
                        $failed[] = $attribute['uuid'];
                    }
                }
                if ($jobId) {
                    $processedAttributes++;
                    $this->Job->saveProgress($jobId, "Attribute $processedAttributes/$total_attributes", $processedAttributes * 100 / $items_count);
                }
            }
        } else {
            $total_attributes = 0;
        }

        if (!empty($resolved_data['Object'])) {
            $initial_object = array();
            if (isset($resolved_data['initialObject']['Object']['id'])) {
                $initial_object_id = $this->__moduleResultObjectId($id, $resolved_data['initialObject']['Object']['id'], $objects_in_event);
                if ($initial_object_id) {
                    $initial_object = $this->fetchInitialObject($id, $initial_object_id);
                }
            }
            $initial_object_id = empty($initial_object) ? 0 : (int)$initial_object['Object']['id'];
            $total_objects = count($resolved_data['Object']);
            $processedObjects = 0;
            $references = array();
            foreach ($resolved_data['Object'] as $object) {
                if (isset($object['meta_category']) && !isset($object['meta-category'])) {
                    $object['meta-category'] = $object['meta_category'];
                    unset($object['meta_category']);
                }
                if (empty($object['comment'])) {
                    $object['comment'] = $default_comment;
                }
                $object['event_id'] = $id;
                $object = $this->SharingGroup->restrictElementToUsableGroup($user, $object);
                if ($initial_object_id && isset($object['id']) && $object['id'] == $initial_object_id) {
                    $recovered_uuids[$object['uuid']] = $initial_object['Object']['uuid'];
                    if ($object['name'] != $initial_object['Object']['name']) {
                        throw new NotFoundException(__('Invalid object.'));
                    }
                    $initial_attributes = array();
                    if (!empty($initial_object['Attribute'])) {
                        foreach ($initial_object['Attribute'] as $initial_attribute) {
                            $initial_attributes[$initial_attribute['object_relation']][] = $initial_attribute['value'];
                        }
                    }
                    $initial_references = array();
                    if (!empty($initial_object['ObjectReference'])) {
                        foreach ($initial_object['ObjectReference'] as $initial_reference) {
                            $initial_references[$initial_reference['relationship_type']][] = $initial_reference['referenced_uuid'];
                        }
                    }
                    if (!empty($object['Attribute'])) {
                        foreach ($object['Attribute'] as $object_attribute) {
                            $object_relation = $object_attribute['object_relation'];
                            if (isset($initial_attributes[$object_relation]) && in_array($object_attribute['value'], $initial_attributes[$object_relation])) {
                                continue;
                            }
                            if ($this->__saveObjectAttribute($object_attribute, null, $event, $initial_object_id, $user)) {
                                $saved_object_attributes++;
                            } else {
                                $failed_object_attributes++;
                                $lastObjectAttributeError = $this->Attribute->validationErrors;
                            }
                        }
                    }
                    if (!empty($object['ObjectReference'])) {
                        foreach ($object['ObjectReference'] as $object_reference) {
                            $references[] = array('objectId' => $initial_object_id, 'reference' => $object_reference);
                        }
                    }
                    $saved_objects++;
                } else {
                    if (!empty($object['Attribute'])) {
                        $current_object_id = $this->__moduleResultObjectId($id, $this->__findCurrentObjectId($id, $object['Attribute']), $objects_in_event);
                        if ($current_object_id) {
                            $original_uuid = $this->Object->find('first', array(
                                'conditions' => array('Object.id' => $current_object_id, 'Object.event_id' => $id,
                                                      'Object.name' => $object['name'], 'Object.deleted' => 0),
                                'recursive' => -1,
                                'fields' => array('Object.uuid')
                            ));
                            if (!empty($original_uuid)) {
                                $recovered_uuids[$object['uuid']] = $original_uuid['Object']['uuid'];
                            }
                            $object_id = $current_object_id;
                        } else {
                            $this->Object->create();
                            // New object only; strip any client id (the id is read above for
                            // initialObject matching, never to target this save) so it cannot
                            // redirect save() onto an arbitrary object row in another event.
                            unset($object['id']);
                            unset($object[$this->Object->alias]);
                            if ($this->Object->save($object)) {
                                $object_id = $this->Object->id;
                                foreach ($object['Attribute'] as $object_attribute) {
                                    if ($this->__saveObjectAttribute($object_attribute, null, $event, $object_id, $user)) {
                                        $saved_object_attributes++;
                                    } else {
                                        $failed_object_attributes++;
                                        $lastObjectAttributeError = $this->Attribute->validationErrors;
                                    }
                                }
                                $saved_objects++;
                            } else {
                                $failed_objects++;
                                $lastObjectError = $this->Object->validationErrors;
                                $failed[] = $object['uuid'];
                                continue;
                            }
                        }
                    } else {
                        $this->Object->create();
                        // New object only; strip any client id so it cannot redirect save()
                        // onto an arbitrary object row (no fieldList here).
                        unset($object['id']);
                        unset($object[$this->Object->alias]);
                        if ($this->Object->save($object)) {
                            $object_id = $this->Object->id;
                            $saved_objects++;
                        } else {
                            $failed_objects++;
                            $lastObjectError = $this->Object->validationErrors;
                            $failed[] = $object['uuid'];
                            continue;
                        }
                    }
                    if (!empty($object['ObjectReference'])) {
                        foreach ($object['ObjectReference'] as $object_reference) {
                            $references[] = array('objectId' => $object_id, 'reference' => $object_reference);
                        }
                    }
                }
                if ($jobId) {
                    $processedObjects++;
                    $this->Job->saveProgress($jobId, "Object $processedObjects/$total_objects", ($processedObjects + $total_attributes) * 100 / $items_count);
                }
            }

            if (!empty($references)) {
                $reference_errors = array();
                foreach ($references as $reference) {
                    $object_id = $reference['objectId'];
                    $reference = $reference['reference'];
                    if (in_array($reference['object_uuid'], $failed)) {
                        continue; // if object that contains reference couldn't be added, skip
                    }
                    if (isset($recovered_uuids[$reference['object_uuid']])) {
                        $reference['object_uuid'] = $recovered_uuids[$reference['object_uuid']];
                    }
                    if (isset($recovered_uuids[$reference['referenced_uuid']])) {
                        $reference['referenced_uuid'] = $recovered_uuids[$reference['referenced_uuid']];
                    }
                    $current_reference = $this->Object->ObjectReference->hasAny([
                        'ObjectReference.object_id' => $object_id,
                        'ObjectReference.referenced_uuid' => $reference['referenced_uuid'],
                        'ObjectReference.relationship_type' => $reference['relationship_type'],
                        'ObjectReference.event_id' => $id,
                        'ObjectReference.deleted' => 0,
                    ]);
                    if ($current_reference) {
                        continue; // Reference already exists, skip.
                    }
                    [$referenced_id, $referenced_uuid, $referenced_type] = $this->Object->ObjectReference->getReferencedInfo(
                        $reference['referenced_uuid'],
                        $event,
                        false,
                        $user
                    );
                    if (!$referenced_id && !$referenced_uuid && !$referenced_type) {
                        continue;
                    }
                    $reference = array(
                        'event_id' => $id,
                        'referenced_id' => $referenced_id,
                        'referenced_uuid' => $referenced_uuid,
                        'referenced_type' => $referenced_type,
                        'object_id' => $object_id,
                        'object_uuid' => $reference['object_uuid'],
                        'relationship_type' => $reference['relationship_type']
                    );
                    $this->Object->ObjectReference->create();
                    if (!$this->Object->ObjectReference->save($reference)) {
                        $reference_errors[] = $this->Object->ObjectReference->validationErrors;
                    }
                }
            }
        }

        if (!empty($resolved_data['EventReport'])) {
            $total_reports = count($resolved_data['EventReport']);
            foreach ($resolved_data['EventReport'] as $i => $report) {
                $this->EventReport->create();
                // Module-result import only creates reports; strip any client id so a
                // supplied existing report id cannot redirect save() onto another event's
                // report row and reparent/overwrite it (no fieldList here, create() does
                // not strip it) - matching the attribute and object loops above.
                unset($report['id']);
                $report['event_id'] = $id;
                $report = $this->SharingGroup->restrictElementToUsableGroup($user, $report);
                unset($report[$this->EventReport->alias]);
                if ($this->EventReport->save($report)) {
                    $saved_reports++;
                } else {
                    $failed_reports++;
                    $lastReportError = $this->EventReport->validationErrors;
                }
                if ($jobId) {
                    $current = ($i + 1);
                    $this->Job->saveProgress($jobId, "EventReport $current/$total_reports", $current * 100 / $items_count);
                }
            }
        }

        $outcome = ['recovered' => $recovered_uuids, 'failed' => $failed];
        if ($saved_attributes > 0 || $saved_objects > 0 || $saved_reports > 0) {
            $this->unpublishEvent($event);
        }
        if ($event_level) {
            return $saved_attributes + $saved_object_attributes + $saved_reports;
        }
        $message = '';
        if ($saved_attributes > 0) {
            $message .= $saved_attributes . ' ' . $this->__apply_inflector($saved_attributes, 'attribute') . ' created. ';
        }
        if ($failed_attributes > 0) {
            if ($failed_attributes == 1) {
                $reason = ' attribute could not be saved. Reason for the failure: ' . json_encode($lastAttributeError) . ' ';
            } else {
                $reason = ' attributes could not be saved. This may be due to attributes with similar values already existing. ';
            }
            $message .= $failed_attributes . $reason;
        }
        if ($saved_objects > 0) {
            $message .= $saved_objects . ' ' . $this->__apply_inflector($saved_objects, 'object') . ' created';
            if ($saved_object_attributes > 0) {
                $message .= ' (including a total of ' . $saved_object_attributes . ' object ' . $this->__apply_inflector($saved_object_attributes, 'attribute') . '). ';
            } else {
                $message .= '. ';
            }
        }
        if ($failed_objects > 0) {
            if ($failed_objects == 1) {
                $reason = ' object could not be saved. Reason for the failure: ';
            } else {
                $reason = ' objects could not be saved. An example of reason for the failure: ';
            }
            $message .= $failed_objects . $reason . json_encode($lastObjectError) . ' ';
        }
        if ($failed_object_attributes > 0) {
            if ($failed_object_attributes == 1) {
                $reason = 'object attribute could not be saved. Reason for the failure: ';
            } else {
                $reason = 'object attributes could not be saved. An example of reason for the failure: ';
            }
            $message .= 'By the way, ' . $failed_object_attributes . $reason . json_encode($lastObjectAttributeError) . '.';
        }
        if (!empty($reference_errors)) {
            $reference_error = sizeof($reference_errors) == 1 ? 'a reference is' : 'some references are';
            $message .= ' Also, be aware that ' . $reference_error . ' missing: ';
            foreach ($reference_errors as $error) {
                $message .= $error;
            }
            $message .= 'you can have a look at the module results view you just left, to compare.';
        }
        if ($saved_reports > 0) {
            $message .= $saved_reports . ' ' . $this->__apply_inflector($saved_reports, 'eventReport') . ' created. ';
        }
        if ($failed_reports > 0) {
            if ($failed_reports == 1) {
                $reason = ' eventReport could not be saved. Reason for the failure: ' . json_encode($lastReportError) . ' ';
            } else {
                $reason = ' eventReport could not be saved. ';
            }
            $message .= $failed_reports . $reason;
        }
        if ($jobId) {
            $this->Job->saveStatus($jobId, true, 'Processing complete. ' . $message);
            $eventLock->deleteBackgroundJobLock($event['Event']['id'], $jobId);
        }
        return $message;
    }

    /**
     * Object ids in module results come from the client, a module or this
     * event's attribute rows: only an undeleted object of the event is used.
     *
     * @return int The object id, or 0
     */
    private function __moduleResultObjectId($event_id, $object_id, array &$checked)
    {
        $object_id = filter_var($object_id, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
        if ($object_id === false) {
            return 0;
        }
        if (!isset($checked[$object_id])) {
            $checked[$object_id] = $this->Object->hasAny([
                'Object.id' => $object_id,
                'Object.event_id' => $event_id,
                'Object.deleted' => 0,
            ]);
        }
        return $checked[$object_id] ? $object_id : 0;
    }

    private function __apply_inflector($count, $scope)
    {
        return ($count == 1 ? Inflector::singularize($scope) : Inflector::pluralize($scope));
    }

    private function __findCurrentObjectId($event_id, $attributes)
    {
        $conditions = array();
        foreach($attributes as $attribute) {
            $conditions[] = array('AND' => array(
                'Attribute.object_relation' => $attribute['object_relation'],
                'Attribute.value' => $this->__storedValue($attribute['type'], $attribute['value']),
                'Attribute.type' => $attribute['type']
            ));
        }
        $ids = array();
        foreach ($this->Object->Attribute->find('all', array(
            'conditions' => array(
                'Attribute.event_id' => $event_id,
                'Attribute.object_id !=' => 0,
                'Attribute.deleted' => 0,
                'OR' => $conditions
            ),
            'recursive' => -1,
            'fields' => array('Attribute.object_id'))) as $found_id) {
            $ids[] = $found_id['Attribute']['object_id'];
        }
        $attributes_count = sizeof($attributes);
        foreach (array_count_values($ids) as $id => $count) {
            if ($count >= $attributes_count) {
                return $id;
            }
        }
        return 0;
    }

    /**
     * @param mixed $type
     * @param mixed $value
     * @return mixed The value as MISP would store it, so a lookup finds it
     */
    private function __storedValue($type, $value)
    {
        return is_string($type) && is_scalar($value) ? $this->Attribute->massageValue($type, (string)$value) : $value;
    }

    private function __findOriginalUUID($attribute_type, $attribute_value, $event_id)
    {
        $attribute_value = $this->__storedValue($attribute_type, $attribute_value);
        $original_uuid = $this->__caseTwin($event_id, $attribute_type, $attribute_value);
        if (!empty($original_uuid)) {
            return $original_uuid;
        }
        $value = (string)$attribute_value;
        $ids = ClassRegistry::init('Value')->caseIdsFor([$value])[$value] ?? [];
        if (empty($ids)) {
            return [];
        }
        $original_uuid = $this->Object->find(
            'first',
            array(
                'conditions' => array(
                    'Attribute.event_id' => $event_id,
                    'Attribute.deleted' => 0,
                    'Attribute.type' => $attribute_type,
                    'Attribute.value1_id' => $ids,
                    'Object.event_id' => $event_id
                ),
                'recursive' => -1,
                'fields' => array('Object.uuid'),
                'joins' => array(
                    array(
                        'table' => 'attributes',
                        'alias' => 'Attribute',
                        'type' => 'inner',
                        'conditions' => array(
                            'Attribute.object_id = Object.id'
                        )
                    )
                )
            )
        );
        return (!empty($original_uuid)) ? ['uuid' => $original_uuid['Object']['uuid']] : $original_uuid;
    }

    /**
     * The attribute the event holds outside objects with this type and
     * value up to case, its own spelling first. Accents are not folded: an
     * accent can make a different domain.
     *
     * @param int $eventId
     * @param string $type
     * @param string $value
     * @param string|null $category
     * @param array|null $caseIds As Value::caseIdsFor() returns them
     * @return array `uuid` and `id`, or none
     */
    private function __caseTwin($eventId, $type, $value, $category = null, $caseIds = null)
    {
        $value = (string)$value;
        $parts = $this->Attribute->valueParts($type, $value);
        if (empty($parts)) {
            return [];
        }
        if ($caseIds === null) {
            $caseIds = ClassRegistry::init('Value')->caseIdsFor($parts);
        }
        $first = $caseIds[$parts[0]] ?? [];
        $second = isset($parts[1]) ? ($caseIds[$parts[1]] ?? []) : null;
        if (empty($first) || $second === []) {
            return [];
        }
        $conditions = [
            'Attribute.event_id' => $eventId,
            'Attribute.deleted' => 0,
            'Attribute.object_id' => 0,
            'Attribute.type' => $type,
            'Attribute.value1_id' => $first,
            'Attribute.value2_id' => $second,
        ];
        if ($category !== null) {
            $conditions['Attribute.category'] = $category;
        }
        $twin = [];
        $rows = $this->Attribute->find('all', [
            'conditions' => $conditions,
            'recursive' => -1,
            'fields' => ['Attribute.id', 'Attribute.uuid', 'Attribute.value'],
        ]);
        foreach ($rows as $row) {
            if (empty($twin) || $row['Attribute']['value'] === $value) {
                $twin = ['uuid' => $row['Attribute']['uuid'], 'id' => $row['Attribute']['id']];
            }
        }
        return $twin;
    }

    /**
     * @param array $attribute
     * @param string|null $default_comment
     * @param array $event
     * @param int $object_id
     * @param array $user
     * @return array|bool|mixed
     * @throws Exception
     */
    private function __saveObjectAttribute(array $attribute, $default_comment, array $event, $object_id, array $user)
    {
        $attribute['object_id'] = $object_id;
        $attribute['event_id'] = $event['Event']['id'];
        if (empty($attribute['comment']) && $default_comment) {
            $attribute['comment'] = $default_comment;
        }
        if (!isset($attribute['distribution'])) {
            $attribute['distribution'] = $this->Attribute->defaultDistribution();
        }
        if ($attribute['distribution'] != 4) {
            $attribute['sharing_group_id'] = 0;
        }
        $attribute = $this->SharingGroup->restrictElementToUsableGroup($user, $attribute);
        if (!empty($attribute['data']) && !empty($attribute['encrypt'])) {
            $attribute = $this->Attribute->onDemandEncrypt($attribute);
        }
        $this->Attribute->create();
        // Object-attribute capture only creates new attributes; strip any client id so it
        // cannot redirect save() onto an arbitrary attribute (object_id/event_id are forced
        // above, but the primary key is not, and there is no fieldList here).
        unset($attribute['id']);
        unset($attribute[$this->Attribute->alias]);
        $attribute_save = $this->Attribute->save($attribute, ['parentEvent' => $event]);
        if ($attribute_save) {
            if (!empty($attribute['Tag']) && Tag::userCanAttachTags($user)) {
                foreach ($attribute['Tag'] as $tag) {
                    $tag_id = $this->Attribute->AttributeTag->Tag->captureTag($tag, $user);
                    $relationship_type = empty($tag['relationship_type']) ? false : $tag['relationship_type'];
                    if ($tag_id) {
                        $this->Attribute->AttributeTag->attachTagToAttribute($this->Attribute->id, $event['Event']['id'], $tag_id, !empty($tag['local']), $relationship_type);
                    }
                }
            }
        } else {
            $this->Attribute->logDropped($user, $attribute);
        }
        return $attribute_save;
    }

    public function processFreeTextDataRouter(array $user, array $attributes, $id, $default_comment = '', $proposals = false, $adhereToWarninglists = false, $returnRawResults = false)
    {
        if (Configure::read('MISP.background_jobs') && count($attributes) > 5) { // on background process just big attributes batch
            /** @var Job $job */
            $job = ClassRegistry::init('Job');
            $jobId = $job->createJob(
                $user,
                Job::WORKER_PRIO,
                "process_freetext_data",
                'Event: ' . $id,
                'Processing...'
            );

            $tempData = array(
                'user' => $user,
                'attributes' => $attributes,
                'id' => $id,
                'default_comment' => $default_comment,
                'proposals' => $proposals,
                'adhereToWarninglists' => $adhereToWarninglists,
                'jobId' => $jobId,
            );

            try {
                $filePath = $this->getBackgroundJobsTool()->enqueueDataFile($tempData);
                $this->getBackgroundJobsTool()->enqueue(
                    BackgroundJobsTool::PRIO_QUEUE,
                    BackgroundJobsTool::CMD_EVENT,
                    [
                        'processfreetext',
                        $filePath
                    ],
                    true,
                    $jobId
                );

                return 'Freetext ingestion queued for background processing. Attributes will be added to the event as they are being processed.';
            } catch (Exception $e) {
                $this->logException("Could not process freetext in background.", $e, LOG_NOTICE);
            }
        }
        return $this->processFreeTextData($user, $attributes, $id, $default_comment, $proposals, $adhereToWarninglists, false, $returnRawResults);
    }

    public function processModuleResultsDataRouter($user, $resolved_data, $id, $default_comment = '')
    {
        if (Configure::read('MISP.background_jobs')) {
            /** @var Job $job */
            $job = ClassRegistry::init('Job');
            $jobId = $job->createJob($user, Job::WORKER_PRIO, "process_module_results_data", 'Event: ' . $id, 'Processing...');

            $tempData = array(
                'user' => $user,
                'misp_format' => $resolved_data,
                'id' => $id,
                'default_comment' => $default_comment,
                'jobId' => $jobId
            );

            try {
                $filePath = $this->getBackgroundJobsTool()->enqueueDataFile($tempData);

                $this->getBackgroundJobsTool()->enqueue(
                    BackgroundJobsTool::PRIO_QUEUE,
                    BackgroundJobsTool::CMD_EVENT,
                    [
                        'processmoduleresult',
                        $filePath
                    ],
                    true,
                    $jobId
                );

                return 'Module results ingestion queued for background processing. Related data will be added to the event as it is being processed.';
            } catch (Exception $e) {
                $this->logException("Could not process module results in background.", $e, LOG_NOTICE);
            }
        }
        return $this->processModuleResultsData($user, $resolved_data, $id, $default_comment);
    }

    /**
     * Write enrichment results into an event, synchronously, and say what
     * became of each one.
     *
     * An enrichment answer as the Value Intelligence stores it keeps no object
     * template, so each object's is resolved here by name.
     *
     * @param array $user
     * @param array $event As fetchSimpleEvent returns it
     * @param array $data `Attribute[]`, `Object[]` (each with its own
     *   `ObjectReference[]`), and `ObjectReference[]` from an object the
     *   event already holds; every element carries a client uuid, and a result
     *   may carry `origins`, the uuids of the attributes it was asked about,
     *   whose distribution caps its own, and `cap` {distribution,
     *   sharing_group_id}, which caps it too. An object may name its
     *   `template_uuid` and `template_version`.
     * @return array `results`: sent uuid => `state` saved|existing|failed,
     *   the `uuid` the event holds it under, a `message` when failed; and
     *   the overall `message`
     */
    public function saveEnrichmentResults(array $user, array $event, array $data)
    {
        $eventId = $event['Event']['id'];
        $distribution = $this->Attribute->defaultDistribution();
        $origins = $this->__enrichmentSharing($eventId, $distribution, $data);
        $capped = $this->__enrichmentCap($eventId);
        $sharingFor = function ($result) use ($origins, $capped) {
            return $capped($origins($result), $result['cap'] ?? null);
        };
        $attributeFields = array_flip(['uuid', 'type', 'category', 'value', 'to_ids', 'comment', 'object_relation']);
        $types = $this->Attribute->typeDefinitions;
        // The category MISP would give it on save, so the duplicate check
        // compares like with like.
        $shape = function (array $attribute, array $sharing) use ($attributeFields, $types) {
            $attribute = array_intersect_key($attribute, $attributeFields) + $sharing;
            if (empty($attribute['category']) && isset($types[$attribute['type'] ?? '']['default_category'])) {
                $attribute['category'] = $types[$attribute['type']]['default_category'];
            }
            return $attribute;
        };
        $resolved = ['Attribute' => [], 'Object' => []];
        $results = [];
        $sentAttributes = $sentObjects = [];
        $originReferences = is_array($data['ObjectReference'] ?? null) ? $data['ObjectReference'] : [];

        foreach ($data['Attribute'] ?? [] as $attribute) {
            if (is_array($attribute) && Validation::uuid($attribute['uuid'] ?? '')) {
                unset($attribute['object_relation']);
                $resolved['Attribute'][] = $shape($attribute, $sharingFor($attribute));
                $sentAttributes[] = $attribute['uuid'];
            }
        }
        // MISP would save a case variant as a new attribute
        $twins = $this->__enrichmentCaseTwins($eventId, $resolved['Attribute']);
        $resolved['Attribute'] = array_values(array_filter($resolved['Attribute'], function (array $attribute) use ($twins) {
            return !isset($twins[$attribute['uuid']]);
        }));

        $templates = [];
        $objectTemplate = ClassRegistry::init('ObjectTemplate');
        foreach ($data['Object'] ?? [] as $object) {
            if (!is_array($object) || !Validation::uuid($object['uuid'] ?? '')) {
                continue;
            }
            $name = (string)($object['name'] ?? '');
            $templateUuid = is_string($object['template_uuid'] ?? null) && Validation::uuid($object['template_uuid']) ? $object['template_uuid'] : null;
            $templateVersion = isset($object['template_version']) && ctype_digit((string)$object['template_version']) ? (int)$object['template_version'] : null;
            $templateKey = $name . '|' . $templateUuid . '|' . $templateVersion;
            if (!array_key_exists($templateKey, $templates)) {
                $disabled = false;
                $found = $objectTemplate->findForObject($name, $templateUuid, $templateVersion, $disabled);
                $templates[$templateKey] = $disabled ? false : $found;
            }
            if (empty($templates[$templateKey])) {
                $results[$object['uuid']] = [
                    'state' => 'failed',
                    'message' => $templates[$templateKey] === false
                        ? __('The object template “%s” is not enabled on this instance.', $name)
                        : __('No object template is named "%s".', $name),
                ];
                continue;
            }
            $template = $templates[$templateKey]['ObjectTemplate'];
            $name = $template['name'];
            $sharing = $sharingFor($object);
            $attributes = [];
            foreach ($object['Attribute'] ?? [] as $attribute) {
                if (is_array($attribute) && Validation::uuid($attribute['uuid'] ?? '')) {
                    $attributes[] = $shape($attribute, $capped($sharing, $attribute['cap'] ?? null));
                }
            }
            $references = [];
            foreach ($object['ObjectReference'] ?? [] as $reference) {
                if ($this->__enrichmentReference($reference)) {
                    $references[] = [
                        'object_uuid' => $object['uuid'],
                        'referenced_uuid' => $twins[$reference['referenced_uuid']] ?? $reference['referenced_uuid'],
                        'relationship_type' => $reference['relationship_type'],
                    ];
                }
            }
            $resolvedObject = [
                'uuid' => $object['uuid'],
                'name' => $name,
                'meta-category' => $template['meta-category'],
                'template_uuid' => $template['uuid'],
                'template_version' => $template['version'],
                'comment' => (string)($object['comment'] ?? ''),
                'Attribute' => $attributes,
                'ObjectReference' => $references,
            ] + $sharing;
            // Saved before, from this origin or another: the event keeps its
            // copy, and gains this origin's reference.
            $duplicate = $this->Object->duplicateObjectUuid($resolvedObject, $eventId);
            if ($duplicate) {
                $results[$object['uuid']] = ['state' => 'existing', 'uuid' => $duplicate];
                foreach ($references as $reference) {
                    $originReferences[] = array_merge($reference, ['object_uuid' => $duplicate]);
                }
                continue;
            }
            $resolved['Object'][] = $resolvedObject;
            $sentObjects[] = $object['uuid'];
            foreach ($attributes as $attribute) {
                $sentAttributes[] = $attribute['uuid'];
            }
        }

        $message = '';
        $outcome = ['recovered' => [], 'failed' => []];
        if (!empty($resolved['Attribute']) || !empty($resolved['Object'])) {
            $message = $this->processModuleResultsData($user, $resolved, $eventId, '', false, false, false, $outcome);
        }
        $recovered = $twins + $outcome['recovered'];

        $referenceErrors = 0;
        foreach ($originReferences as $reference) {
            if (!$this->__enrichmentReference($reference) || !Validation::uuid($reference['object_uuid'] ?? '')) {
                continue;
            }
            $reference = [
                'object_uuid' => $reference['object_uuid'],
                'referenced_uuid' => $recovered[$reference['referenced_uuid']] ?? $reference['referenced_uuid'],
                'relationship_type' => $reference['relationship_type'],
            ];
            $objectId = $this->Object->find('first', [
                'recursive' => -1,
                'conditions' => ['Object.uuid' => $reference['object_uuid'], 'Object.event_id' => $eventId, 'Object.deleted' => 0],
                'fields' => ['Object.id'],
            ]);
            if (empty($objectId)) {
                $referenceErrors++;
                continue;
            }
            $exists = $this->Object->ObjectReference->hasAny([
                'ObjectReference.object_id' => $objectId['Object']['id'],
                'ObjectReference.referenced_uuid' => $reference['referenced_uuid'],
                'ObjectReference.relationship_type' => $reference['relationship_type'],
                'ObjectReference.event_id' => $eventId,
                'ObjectReference.deleted' => 0,
            ]);
            if (!$exists && $this->Object->ObjectReference->smartSave($reference, $eventId) !== true) {
                $referenceErrors++;
            }
        }
        if ($referenceErrors) {
            $message .= ' ' . __n('A reference could not be saved.', '%s references could not be saved.', $referenceErrors, $referenceErrors);
        }

        $held = [
            'attribute' => $this->__uuidsInEvent($this->Attribute, $sentAttributes, $eventId),
            'object' => $this->__uuidsInEvent($this->Object, $sentObjects, $eventId),
        ];
        foreach (['attribute' => $sentAttributes, 'object' => $sentObjects] as $kind => $uuids) {
            foreach ($uuids as $uuid) {
                if (isset($held[$kind][$uuid])) {
                    $results[$uuid] = ['state' => 'saved', 'uuid' => $uuid];
                } elseif (isset($recovered[$uuid])) {
                    $results[$uuid] = ['state' => 'existing', 'uuid' => $recovered[$uuid]];
                } else {
                    $results[$uuid] = ['state' => 'failed'];
                }
            }
        }
        return ['results' => $results, 'message' => trim($message)];
    }

    /**
     * The results the event already holds as attributes outside objects,
     * with the value as MISP would store it, up to case.
     *
     * @param int $eventId
     * @param array $attributes As saveEnrichmentResults() shapes them
     * @return array sent uuid => held uuid
     */
    private function __enrichmentCaseTwins($eventId, array $attributes)
    {
        $values = $parts = [];
        foreach ($attributes as $i => $attribute) {
            if (!is_string($attribute['type'] ?? null) || !is_scalar($attribute['value'] ?? null)) {
                continue;
            }
            $values[$i] = $this->Attribute->massageValue($attribute['type'], (string)$attribute['value']);
            foreach ($this->Attribute->valueParts($attribute['type'], $values[$i]) as $part) {
                $parts[$part] = true;
            }
        }
        if (empty($parts)) {
            return [];
        }
        $caseIds = ClassRegistry::init('Value')->caseIdsFor(array_map('strval', array_keys($parts)));
        $twins = [];
        foreach ($values as $i => $value) {
            $attribute = $attributes[$i];
            $twin = $this->__caseTwin($eventId, $attribute['type'], $value, $attribute['category'] ?? null, $caseIds);
            if (!empty($twin)) {
                $twins[$attribute['uuid']] = $twin['uuid'];
            }
        }
        return $twins;
    }

    /**
     * How each enrichment result is shared: the default distribution, unless
     * the narrowest of its `origins` (attribute uuids) in this event is
     * narrower, in which case the result takes that origin's distribution and
     * sharing group. An origin is as narrow as the narrowest of itself, its
     * object and the event. Origins elsewhere, or values, leave the default.
     *
     * @param int $eventId
     * @param int|string $default
     * @param array $data As saveEnrichmentResults() takes it
     * @return callable Given a result, returns its distribution fields
     */
    private function __enrichmentSharing($eventId, $default, array $data)
    {
        $originsOf = function ($result) {
            $origins = is_array($result) && is_array($result['origins'] ?? null) ? $result['origins'] : [];
            return array_values(array_filter($origins, function ($uuid) {
                return is_string($uuid) && Validation::uuid($uuid);
            }));
        };
        $uuids = [];
        foreach (array_merge($data['Attribute'] ?? [], $data['Object'] ?? []) as $result) {
            $uuids = array_merge($uuids, $originsOf($result));
        }
        $defaultSharing = ['distribution' => $default];
        if (empty($uuids)) {
            return function () use ($defaultSharing) {
                return $defaultSharing;
            };
        }

        $event = $this->find('first', [
            'conditions' => ['Event.id' => $eventId],
            'fields' => ['Event.distribution', 'Event.sharing_group_id'],
            'recursive' => -1,
        ]);
        $eventLevel = [(int)$event['Event']['distribution'], $event['Event']['sharing_group_id']];
        $attributes = $this->Attribute->find('all', [
            'conditions' => [
                'Attribute.uuid' => array_values(array_unique($uuids)),
                'Attribute.event_id' => $eventId,
                'Attribute.deleted' => 0,
            ],
            'fields' => ['Attribute.uuid', 'Attribute.distribution', 'Attribute.sharing_group_id', 'Attribute.object_id'],
            'recursive' => -1,
        ]);
        $objectIds = array_values(array_filter(array_unique(Hash::extract($attributes, '{n}.Attribute.object_id'))));
        $objects = empty($objectIds) ? [] : Hash::combine($this->Object->find('all', [
            'conditions' => ['Object.id' => $objectIds],
            'fields' => ['Object.id', 'Object.distribution', 'Object.sharing_group_id'],
            'recursive' => -1,
        ]), '{n}.Object.id', '{n}.Object');

        $rank = function (array $level) {
            return DistributionLevel::reachRank($level);
        };
        $narrowest = function (array $levels) use ($rank) {
            $out = null;
            foreach ($levels as $level) {
                if ($out === null || $rank($level) < $rank($out)) {
                    $out = $level;
                }
            }
            return $out;
        };
        $levelOf = [];
        foreach ($attributes as $row) {
            $attribute = $row['Attribute'];
            $chain = [$eventLevel];
            $object = $objects[$attribute['object_id']] ?? null;
            if ($object !== null && (int)$object['distribution'] !== 5) {
                $chain[] = [(int)$object['distribution'], $object['sharing_group_id']];
            }
            if ((int)$attribute['distribution'] !== 5) {
                $chain[] = [(int)$attribute['distribution'], $attribute['sharing_group_id']];
            }
            $levelOf[strtolower($attribute['uuid'])] = $narrowest($chain);
        }
        $defaultLevel = (int)$default === 5 ? $eventLevel : [(int)$default, null];

        return function ($result) use ($originsOf, $levelOf, $narrowest, $rank, $defaultLevel, $defaultSharing) {
            $levels = [];
            foreach ($originsOf($result) as $uuid) {
                if (isset($levelOf[strtolower($uuid)])) {
                    $levels[] = $levelOf[strtolower($uuid)];
                }
            }
            $origin = empty($levels) ? null : $narrowest($levels);
            if ($origin === null) {
                return $defaultSharing;
            }
            if (!DistributionLevel::reachesFewer($origin, $defaultLevel)) {
                return $defaultSharing;
            }
            return $origin[0] === 4
                ? ['distribution' => 4, 'sharing_group_id' => $origin[1]]
                : ['distribution' => $origin[0]];
        };
    }

    /**
     * A result's `cap`, {distribution, sharing_group_id}, narrows the sharing
     * it would get otherwise, as a narrower origin does.
     *
     * @param int $eventId
     * @return callable Given a result's sharing and its cap, returns its sharing
     */
    private function __enrichmentCap($eventId)
    {
        $eventLevel = null;
        return function (array $sharing, $cap) use ($eventId, &$eventLevel) {
            if (!is_array($cap) || !isset($cap['distribution']) || !in_array((int)$cap['distribution'], [0, 1, 2, 3, 4], true)) {
                return $sharing;
            }
            $limit = [(int)$cap['distribution'], null];
            if ($limit[0] === 4) {
                $group = $cap['sharing_group_id'] ?? null;
                $limit = is_scalar($group) && ctype_digit((string)$group) && (int)$group > 0 ? [4, (string)(int)$group] : [0, null];
            }
            $level = [(int)$sharing['distribution'], $sharing['sharing_group_id'] ?? null];
            if ($level[0] === 5) {
                if ($eventLevel === null) {
                    $event = $this->find('first', [
                        'conditions' => ['Event.id' => $eventId],
                        'fields' => ['Event.distribution', 'Event.sharing_group_id'],
                        'recursive' => -1,
                    ]);
                    $eventLevel = [(int)$event['Event']['distribution'], $event['Event']['sharing_group_id']];
                }
                $level = $eventLevel;
            }
            if (!DistributionLevel::reachesFewer($limit, $level)) {
                return $sharing;
            }
            return $limit[0] === 4
                ? ['distribution' => 4, 'sharing_group_id' => $limit[1]]
                : ['distribution' => $limit[0]];
        };
    }

    /**
     * @param mixed $reference
     * @return bool
     */
    private function __enrichmentReference($reference)
    {
        return is_array($reference)
            && Validation::uuid($reference['referenced_uuid'] ?? '')
            && is_string($reference['relationship_type'] ?? null)
            && trim($reference['relationship_type']) !== '';
    }

    /**
     * @param AppModel $model Attribute or Object
     * @param array $uuids
     * @param int $eventId
     * @return array uuid => true, for those the event holds
     */
    private function __uuidsInEvent($model, array $uuids, $eventId)
    {
        if (empty($uuids)) {
            return [];
        }
        $found = $model->find('column', [
            'conditions' => [
                $model->alias . '.uuid' => $uuids,
                $model->alias . '.event_id' => $eventId,
                $model->alias . '.deleted' => 0,
            ],
            'fields' => [$model->alias . '.uuid'],
        ]);
        return array_fill_keys($found, true);
    }

    /**
     * What a user enriched, read as they see it, and how far what a module
     * found from it may be shared.
     *
     * The cap is the narrowest of the event, the object and the attribute
     * (an inheriting level adds nothing). Two different sharing groups in
     * that chain, or one the user cannot use, cap to the user's organisation.
     *
     * @param array $user
     * @param array $origin `model` (Attribute or Object) and `id`
     * @return array `event` (id, uuid, orgc_id, info, distribution,
     *   sharing_group_id, threat_level_id); `attribute`, the enriched
     *   attribute or null;
     *   `object`, the enriched object or the one the attribute sits in, with
     *   the attributes the user sees, or null; `cap` {distribution,
     *   sharing_group_id, set_by: event|object|attribute, reason: null,
     *   sharing_groups or sharing_group_unusable}
     * @throws NotFoundException
     */
    public function extensionEnrichmentOrigin(array $user, array $origin)
    {
        $model = $origin['model'] ?? null;
        $id = $origin['id'] ?? null;
        if (!in_array($model, ['Attribute', 'Object'], true) || !is_scalar($id) || !ctype_digit((string)$id)) {
            throw new NotFoundException(__('Invalid origin.'));
        }
        $attribute = $object = $objectLevel = null;
        if ($model === 'Attribute') {
            $rows = $this->Attribute->fetchAttributes($user, [
                'conditions' => ['Attribute.id' => (int)$id],
                'flatten' => 1,
            ]);
            if (empty($rows)) {
                throw new NotFoundException(__('Invalid attribute.'));
            }
            $attribute = $rows[0]['Attribute'];
            $eventId = $attribute['event_id'];
            if (!empty($attribute['object_id'])) {
                $objectLevel = [(int)$rows[0]['Object']['distribution'], $rows[0]['Object']['sharing_group_id']];
                $object = $this->__visibleObject($user, $attribute['object_id']);
            }
        } else {
            $object = $this->__visibleObject($user, $id);
            if ($object === null) {
                throw new NotFoundException(__('Invalid object.'));
            }
            $eventId = $object['event_id'];
            $objectLevel = [(int)$object['distribution'], $object['sharing_group_id']];
        }
        $event = $this->find('first', [
            'recursive' => -1,
            'conditions' => ['Event.id' => $eventId],
            'fields' => ['Event.id', 'Event.uuid', 'Event.orgc_id', 'Event.info', 'Event.distribution', 'Event.sharing_group_id', 'Event.threat_level_id'],
        ]);
        if (empty($event)) {
            throw new NotFoundException(__('Invalid event.'));
        }
        $chain = ['event' => [(int)$event['Event']['distribution'], $event['Event']['sharing_group_id']]];
        if ($objectLevel !== null && $objectLevel[0] !== 5) {
            $chain['object'] = $objectLevel;
        }
        if ($attribute !== null && (int)$attribute['distribution'] !== 5) {
            $chain['attribute'] = [(int)$attribute['distribution'], $attribute['sharing_group_id']];
        }
        return [
            'event' => $event['Event'],
            'attribute' => $attribute,
            'object' => $object,
            'cap' => $this->__narrowestReach($user, $chain),
        ];
    }

    /**
     * Write one module's answer on another event's attribute or object into
     * an extension of that event, at once, and say what became of each result.
     *
     * Nothing is written to the extended event. What it already holds is
     * skipped; additions to its object become a new object of the same
     * template that `extends` it; everything is capped at the origin's reach.
     *
     * @param array $user
     * @param array $origin As extensionEnrichmentOrigin() takes it
     * @param int $targetId The user's organisation's extension of the
     *   origin's event; whether the user may modify it is the caller's check
     * @param array $resolved `Attribute`, `Object`, `EventReport` and `Tag`,
     *   as the results screen posts them
     * @param string $defaultComment
     * @return array See __extensionOutcome()
     * @throws NotFoundException|ForbiddenException
     */
    public function saveModuleResultsIntoExtension(array $user, array $origin, $targetId, array $resolved, $defaultComment = '')
    {
        $source = $this->extensionEnrichmentOrigin($user, $origin);
        $target = $this->__extensionTarget($user, $targetId, $source['event']);
        $targetId = (int)$target['Event']['id'];
        $capTo = $this->__extensionCapper($user, $source['cap'], $target);
        // The object's id stays until it is matched against the enriched one
        $listOf = function ($key, $keepId = false) use ($resolved) {
            $list = [];
            foreach (is_array($resolved[$key] ?? null) ? $resolved[$key] : [] as $item) {
                if (is_array($item)) {
                    if (!$keepId) {
                        unset($item['id']);
                    }
                    $item['uuid'] = $this->__resultUuid($item);
                    $list[] = $item;
                }
            }
            return $list;
        };
        $attributes = $listOf('Attribute');
        $objects = $listOf('Object', true);
        $reports = $listOf('EventReport');

        $sentUuids = ['Attribute' => array_column($attributes, 'uuid'), 'Object' => [], 'EventReport' => array_column($reports, 'uuid')];
        foreach ($objects as $object) {
            $sentUuids['Object'][] = $object['uuid'];
            foreach (is_array($object['Attribute'] ?? null) ? $object['Attribute'] : [] as $objectAttribute) {
                if (is_array($objectAttribute) && is_string($objectAttribute['uuid'] ?? null)) {
                    $sentUuids['Attribute'][] = $objectAttribute['uuid'];
                }
            }
        }
        $baseHeld = $this->__uuidsHeldBy((int)$source['event']['id'], $sentUuids);

        $results = $capped = $kinds = $tagsDropped = [];
        $shaped = [];
        foreach ($attributes as $attribute) {
            $uuid = $attribute['uuid'];
            if (isset($baseHeld['Attribute'][strtolower($uuid)]) || $this->__isEnrichedAttribute($attribute, $source['attribute'])) {
                $results[$uuid] = $this->__skippedAsBase('attribute', $this->__resultTagNames($attribute['Tag'] ?? []));
                continue;
            }
            [$attribute, $capped[$uuid]] = $capTo($attribute);
            $shaped['Attribute'][] = $attribute;
            $kinds[$uuid] = 'attribute';
        }

        $initial = $source['object'];
        $partials = $remap = $parts = [];
        foreach ($objects as $object) {
            $uuid = $object['uuid'];
            $sentId = $object['id'] ?? null;
            unset($object['id']);
            $isInitial = $initial !== null && (
                strtolower($uuid) === strtolower($initial['uuid'])
                || (is_scalar($sentId) && (string)$sentId === (string)$initial['id'])
            );
            if ($isInitial) {
                $remap[strtolower($uuid)] = $initial['uuid'];
                $partial = $this->__extensionPartialObject($object, $initial, $baseHeld, $capTo);
                if (isset($partial['skip'])) {
                    $results[$uuid] = $partial['skip'];
                    continue;
                }
                $partials[$partial['object']['uuid']] = $uuid;
                $capped[$uuid] = $partial['capped'];
                $tagsDropped[$uuid] = $partial['tags_dropped'];
                $kinds[$uuid] = 'object';
                $parts[$uuid] = array_column($partial['object']['Attribute'], 'uuid');
                $shaped['Object'][] = $partial['object'];
                continue;
            }
            if (isset($baseHeld['Object'][strtolower($uuid)])) {
                $results[$uuid] = $this->__skippedAsBase('object', []);
                continue;
            }
            [$object, $capped[$uuid]] = $capTo($object);
            $objectAttributes = [];
            foreach (is_array($object['Attribute'] ?? null) ? $object['Attribute'] : [] as $objectAttribute) {
                if (!is_array($objectAttribute)) {
                    continue;
                }
                unset($objectAttribute['id']);
                $objectAttribute['uuid'] = $this->__resultUuid($objectAttribute);
                if (isset($baseHeld['Attribute'][strtolower($objectAttribute['uuid'])])) {
                    $objectAttribute['uuid'] = CakeText::uuid();
                }
                [$objectAttribute, $attributeCapped] = $capTo($objectAttribute);
                $capped[$uuid] = $capped[$uuid] ?: $attributeCapped;
                $objectAttributes[] = $objectAttribute;
            }
            $object['Attribute'] = $objectAttributes;
            $object['ObjectReference'] = $this->__referencesFrom($object, $uuid);
            $shaped['Object'][] = $object;
            $kinds[$uuid] = 'object';
            $parts[$uuid] = array_column($objectAttributes, 'uuid');
        }
        if (!empty($shaped['Object'])) {
            foreach ($shaped['Object'] as &$object) {
                foreach ($object['ObjectReference'] as &$reference) {
                    $reference['referenced_uuid'] = $remap[strtolower($reference['referenced_uuid'])] ?? $reference['referenced_uuid'];
                }
            }
            unset($object, $reference);
        }

        foreach ($reports as $report) {
            $uuid = $report['uuid'];
            if (isset($baseHeld['EventReport'][strtolower($uuid)])) {
                $results[$uuid] = $this->__skippedAsBase('report', []);
                continue;
            }
            [$report, $capped[$uuid]] = $capTo($report);
            $shaped['EventReport'][] = $report;
            $kinds[$uuid] = 'report';
        }
        $eventTags = array_values(array_filter(is_array($resolved['Tag'] ?? null) ? $resolved['Tag'] : [], 'is_array'));
        if (!empty($eventTags)) {
            $shaped['Tag'] = $eventTags;
        }

        $sent = ['Attribute' => [], 'Object' => [], 'EventReport' => []];
        $models = ['attribute' => 'Attribute', 'object' => 'Object', 'report' => 'EventReport'];
        $savedAs = array_flip($partials);
        foreach ($kinds as $uuid => $kind) {
            $sent[$models[$kind]][] = $savedAs[$uuid] ?? $uuid;
        }
        // The same answer imported twice carries the same uuids
        $heldBefore = [
            'Attribute' => $this->__uuidsInEvent($this->Attribute, $sent['Attribute'], $targetId),
            'Object' => $this->__uuidsInEvent($this->Object, $sent['Object'], $targetId),
            'EventReport' => $this->__uuidsInEvent($this->EventReport, $sent['EventReport'], $targetId),
        ];

        $message = '';
        $outcome = ['recovered' => [], 'failed' => []];
        if (!empty($shaped)) {
            $message = $this->processModuleResultsData($user, $shaped, $targetId, $defaultComment, false, false, false, $outcome);
        }

        $held = [
            'Attribute' => $this->__uuidsInEvent($this->Attribute, array_merge($sent['Attribute'], ...array_values($parts)), $targetId),
            'Object' => $this->__uuidsInEvent($this->Object, $sent['Object'], $targetId),
            'EventReport' => $this->__uuidsInEvent($this->EventReport, $sent['EventReport'], $targetId),
        ];
        foreach ($kinds as $uuid => $kind) {
            $as = $savedAs[$uuid] ?? $uuid;
            if (isset($heldBefore[$models[$kind]][$as])) {
                $results[$uuid] = ['kind' => $kind, 'state' => 'existing', 'uuid' => $as];
            } elseif (isset($held[$models[$kind]][$as])) {
                $results[$uuid] = ['kind' => $kind, 'state' => 'saved', 'uuid' => $as];
                $lost = count(array_diff_key(array_flip($parts[$uuid] ?? []), $held['Attribute']));
                if ($lost > 0) {
                    $results[$uuid]['attributes_failed'] = $lost;
                }
            } elseif (isset($outcome['recovered'][$as])) {
                $results[$uuid] = ['kind' => $kind, 'state' => 'existing', 'uuid' => $outcome['recovered'][$as]];
            } else {
                $results[$uuid] = ['kind' => $kind, 'state' => 'failed'];
            }
            if (!empty($capped[$uuid]) && $results[$uuid]['state'] === 'saved') {
                $results[$uuid]['capped'] = $capped[$uuid];
            }
            if (!empty($tagsDropped[$uuid])) {
                $results[$uuid]['tags_dropped'] = $tagsDropped[$uuid];
            }
        }
        return $this->__extensionOutcome($targetId, $results, trim((string)$message));
    }

    /**
     * Write the rows of a legacy-format module's answer on another event's
     * attribute into an extension of that event, at once. Never proposals.
     *
     * @param array $user
     * @param array $origin As extensionEnrichmentOrigin() takes it
     * @param int $targetId As saveModuleResultsIntoExtension() takes it
     * @param array $items The rows the freetext results screen posts
     * @param string $defaultComment
     * @return array See __extensionOutcome(); results keyed by row index
     * @throws NotFoundException|ForbiddenException
     */
    public function saveFreeTextIntoExtension(array $user, array $origin, $targetId, array $items, $defaultComment = '')
    {
        $source = $this->extensionEnrichmentOrigin($user, $origin);
        $target = $this->__extensionTarget($user, $targetId, $source['event']);
        $targetId = (int)$target['Event']['id'];
        $capTo = $this->__extensionCapper($user, $source['cap'], $target);
        $types = $this->Attribute->typeDefinitions;

        $results = $entries = $concrete = $expanding = [];
        foreach ($items as $i => $item) {
            if (!is_array($item) || !is_string($item['type'] ?? null) || !is_scalar($item['value'] ?? null)) {
                $results[$i] = ['kind' => 'attribute', 'state' => 'failed', 'message' => __('Not an attribute.')];
                continue;
            }
            unset($item['id'], $item['uuid']);
            if ($this->__isEnrichedAttribute($item, $source['attribute'])) {
                $results[$i] = $this->__skippedAsBase('attribute', $this->__moduleResultTagNames($item['tags'] ?? []));
                continue;
            }
            $entry = ['kind' => 'attribute'];
            $kept = $this->__moduleResultTagNames($item['remove_tags'] ?? []);
            unset($item['remove_tags']);
            if (!empty($kept)) {
                $entry['tags_kept'] = $kept;
            }
            [$item, $cap] = $capTo($item);
            if (!empty($cap)) {
                $entry['capped'] = $cap;
            }
            $entries[$i] = $entry;
            if (isset($types[$item['type']]) && $item['type'] !== 'malware-sample') {
                if (empty($item['category']) && isset($types[$item['type']]['default_category'])) {
                    $item['category'] = $types[$item['type']]['default_category'];
                }
                $item['uuid'] = CakeText::uuid();
                $concrete[$i] = $item;
            } else {
                $expanding[$i] = $item;
            }
        }

        $rowOf = array_flip(array_map(function ($item) {
            return $item['uuid'];
        }, $concrete));
        foreach ($this->__enrichmentCaseTwins($targetId, array_values($concrete)) as $uuid => $twin) {
            $i = $rowOf[$uuid];
            unset($entries[$i]['capped']);
            $results[$i] = $entries[$i] + ['state' => 'existing', 'uuid' => $twin];
            unset($concrete[$i]);
        }
        $send = array_merge(array_values($concrete), array_values($expanding));
        $saved = empty($send) ? [] : $this->processFreeTextData($user, $send, $targetId, $defaultComment, false, false, false, true);
        $savedValues = [];
        foreach (is_array($saved) ? $saved : [] as $row) {
            if (isset($row['Attribute']['value'])) {
                $savedValues[] = (string)$row['Attribute']['value'];
            }
        }
        $held = $this->__uuidsInEvent($this->Attribute, array_column($concrete, 'uuid'), $targetId);
        foreach ($concrete as $i => $item) {
            $results[$i] = isset($held[$item['uuid']])
                ? $entries[$i] + ['state' => 'saved', 'uuid' => $item['uuid']]
                : array_diff_key($entries[$i], ['capped' => true]) + ['state' => 'failed'];
        }
        foreach ($expanding as $i => $item) {
            $value = (string)$item['value'];
            $found = false;
            foreach ($savedValues as $savedValue) {
                if ($savedValue === $value || strpos($savedValue, $value . '|') === 0) {
                    $found = true;
                    break;
                }
            }
            $results[$i] = $found
                ? $entries[$i] + ['state' => 'saved']
                : array_diff_key($entries[$i], ['capped' => true]) + ['state' => 'failed'];
        }
        ksort($results);
        $counts = array_count_values(array_column($results, 'state'));
        $message = __n('%s attribute created.', '%s attributes created.', $counts['saved'] ?? 0, $counts['saved'] ?? 0);
        return $this->__extensionOutcome($targetId, $results, $message);
    }

    /**
     * What the results screen offers when an enrichment's results go to the
     * user's organisation's extension of the event rather than the event.
     *
     * @param array $user
     * @param array $origin As extensionEnrichmentOrigin() takes it
     * @param callable $mayModify Given an event row, whether the user may
     *   modify it
     * @param bool $mayTag Whether the user may tag an extension they made
     * @param array $mergedIds Extensions merged into the view the enrichment
     *   was started from
     * @return array `origin`, `base`, `cap` (with `label` and `message`),
     *   `allowed`, `candidates`, `more_candidates`, `selected` (an id or
     *   "new"), `new`, `tags` (null when no tag can be offered)
     * @throws NotFoundException
     */
    public function extensionImportChoice(array $user, array $origin, callable $mayModify, $mayTag, array $mergedIds = [])
    {
        $source = $this->extensionEnrichmentOrigin($user, $origin);
        $base = $source['event'];
        $orgc = $this->Orgc->find('first', [
            'recursive' => -1,
            'conditions' => ['Orgc.id' => $base['orgc_id']],
            'fields' => ['Orgc.id', 'Orgc.name'],
        ]);
        $orgName = $orgc['Orgc']['name'] ?? '';
        $tags = $mayTag ? $this->extendedEventTags($user) : null;
        $candidates = $this->__extensionCandidates($user, $base, $mayModify, $mergedIds, $tags ?? []);
        $cap = $source['cap'];
        $cap['label'] = $this->__levelLabel($cap['distribution'], $cap['sharing_group_id']);
        $cap['message'] = $this->__capMessage($source, $orgName, $cap['label']);

        $object = $source['object'];
        if ($source['attribute'] !== null) {
            $originView = [
                'model' => 'Attribute',
                'id' => (int)$source['attribute']['id'],
                'type' => $source['attribute']['type'],
                'value' => $source['attribute']['value'],
                'object' => $object === null ? null : ['id' => (int)$object['id'], 'name' => $object['name']],
            ];
        } else {
            $originView = ['model' => 'Object', 'id' => (int)$object['id'], 'name' => $object['name']];
        }
        if ($tags !== null) {
            $tags = ['namespace' => self::EXTENDED_EVENT_TAXONOMY, 'entries' => array_map(function (array $entry) {
                unset($entry['tag_id']);
                return $entry;
            }, $tags)];
        }
        return [
            'origin' => $originView,
            'base' => [
                'id' => (int)$base['id'],
                'uuid' => $base['uuid'],
                'info' => $base['info'],
                'orgc' => ['id' => (int)$base['orgc_id'], 'name' => $orgName],
                'distribution' => (int)$base['distribution'],
                'sharing_group_id' => (int)$base['distribution'] === 4 ? (int)$base['sharing_group_id'] : null,
                'threat_level_id' => (int)$base['threat_level_id'],
            ],
            'cap' => $cap,
            'allowed' => $this->__extensionAllowedLevels($cap),
            'candidates' => $candidates['list'],
            'more_candidates' => $candidates['more'],
            'selected' => $candidates['selected'],
            'new' => $this->__newExtensionDefaults($user, $base),
            'tags' => $tags,
        ];
    }

    /**
     * The tags of the `extended-event` taxonomy the user could set on an
     * event, when the instance has the taxonomy enabled.
     *
     * @param array $user
     * @return array|null In the taxonomy's order: `name`, `expanded`,
     *   `description`, `colour`, `default`, `tag_id` (null until the tag
     *   exists); null when the taxonomy is not enabled
     */
    public function extendedEventTags(array $user)
    {
        $Taxonomy = ClassRegistry::init('Taxonomy');
        $enabled = $Taxonomy->find('first', [
            'recursive' => -1,
            'conditions' => ['Taxonomy.namespace' => self::EXTENDED_EVENT_TAXONOMY, 'Taxonomy.enabled' => 1],
            'fields' => ['Taxonomy.id'],
        ]);
        if (empty($enabled)) {
            return null;
        }
        $taxonomy = $Taxonomy->getTaxonomy($enabled['Taxonomy']['id']);
        if (empty($taxonomy['entries'])) {
            return null;
        }
        App::uses('ColourPaletteTool', 'Tools');
        $palette = (new ColourPaletteTool())->generatePaletteFromString(self::EXTENDED_EVENT_TAXONOMY, count($taxonomy['entries']));
        $restrictedFromUser = function (array $tag) use ($user) {
            if (!empty($user['Role']['perm_site_admin'])) {
                return false;
            }
            return ((int)$tag['org_id'] !== 0 && (int)$tag['org_id'] !== (int)$user['org_id'])
                || ((int)$tag['user_id'] !== 0 && (int)$tag['user_id'] !== (int)$user['id']);
        };
        $entries = [];
        foreach ($taxonomy['entries'] as $k => $entry) {
            $tag = $entry['existing_tag']['Tag'] ?? null;
            if ($tag !== null && (!empty($tag['hide_tag']) || !empty($tag['local_only']) || $restrictedFromUser($tag))) {
                continue;
            }
            $entries[] = [
                'name' => $entry['tag'],
                'expanded' => $entry['expanded'],
                'description' => $entry['description'] ?? null,
                'colour' => $tag['colour'] ?? ($entry['colour'] ?? $palette[$k]),
                'default' => $entry['tag'] === self::EXTENDED_EVENT_DEFAULT_TAG,
                'tag_id' => $tag === null ? null : (int)$tag['id'],
            ];
        }
        return $entries;
    }

    /**
     * Create the user's organisation's extension of $base that an
     * enrichment's results are about to be saved into. Unpublished.
     *
     * @param array $user
     * @param array $base The extended event, as extensionEnrichmentOrigin()
     *   returns `event`
     * @param array $fields `info`, `date`, `threat_level_id`, `analysis`,
     *   `distribution`, `sharing_group_id`; a missing one takes its default
     * @return array `id` of the new event, or `errors` by field
     */
    public function createEnrichmentExtension(array $user, array $base, array $fields)
    {
        $defaults = $this->__newExtensionDefaults($user, $base);
        $value = function ($field) use ($fields, $defaults) {
            return array_key_exists($field, $fields) ? $fields[$field] : $defaults[$field];
        };
        $inRange = function ($raw, $min, $max) {
            if (!is_int($raw) && !(is_string($raw) && ctype_digit($raw))) {
                return null;
            }
            return (int)$raw >= $min && (int)$raw <= $max ? (int)$raw : null;
        };
        $errors = [];
        $info = $value('info');
        $info = is_string($info) ? trim($info) : '';
        if ($info === '') {
            $errors['info'] = __('Give the extension a title.');
        }
        $date = $value('date');
        $parsed = is_string($date) ? DateTime::createFromFormat('!Y-m-d', $date) : false;
        if (!$parsed || $parsed->format('Y-m-d') !== $date) {
            $errors['date'] = __('The date must read YYYY-MM-DD.');
        }
        $threatLevel = $inRange($value('threat_level_id'), 1, 4);
        if ($threatLevel === null) {
            $errors['threat_level_id'] = __('Invalid threat level.');
        }
        $analysis = $inRange($value('analysis'), 0, 2);
        if ($analysis === null) {
            $errors['analysis'] = __('Invalid analysis level.');
        }
        $distribution = $inRange($value('distribution'), 0, 4);
        $sharingGroupId = 0;
        if ($distribution === null) {
            $errors['distribution'] = __('Invalid distribution.');
        } elseif ($distribution === 4) {
            $sharingGroupId = $inRange($value('sharing_group_id'), 1, PHP_INT_MAX);
            if ($sharingGroupId === null || !$this->SharingGroup->canUse($user, $sharingGroupId)) {
                $errors['sharing_group_id'] = __('Invalid sharing group or not authorised.');
            }
        }
        if (!empty($errors)) {
            return ['errors' => $errors];
        }
        $data = ['Event' => [
            'info' => $info,
            'date' => $date,
            'threat_level_id' => $threatLevel,
            'analysis' => $analysis,
            'distribution' => $distribution,
            'sharing_group_id' => $sharingGroupId,
            'extends_uuid' => $base['uuid'],
            'orgc_id' => $user['org_id'],
            'published' => 0,
        ]];
        $created = 0;
        $validationErrors = [];
        $result = $this->_add($data, false, $user, $user['org_id'], null, false, null, $created, $validationErrors);
        if ($result !== true || empty($this->id)) {
            return ['errors' => ['extension_event' => is_string($result) ? $result : __('The extension could not be created.')]];
        }
        return ['id' => (int)$this->id];
    }

    /**
     * Attach `extended-event` tags to an extension, creating the ones the
     * instance does not have yet. Whether the user may tag it is the
     * caller's check.
     *
     * @param array $user
     * @param array $target The extension
     * @param array $names
     * @return array `added`, `present`, `refused`: tag names
     */
    public function attachExtensionTags(array $user, array $target, array $names)
    {
        $out = ['added' => [], 'present' => [], 'refused' => []];
        $entries = [];
        foreach ($this->extendedEventTags($user) ?? [] as $entry) {
            $entries[mb_strtolower($entry['name'])] = $entry;
        }
        $wanted = [];
        foreach ($names as $name) {
            $entry = is_string($name) ? ($entries[mb_strtolower($name)] ?? null) : null;
            if ($entry === null) {
                $out['refused'][] = is_scalar($name) ? (string)$name : '';
                continue;
            }
            $wanted[$entry['name']] = $entry;
        }
        $missing = array_keys(array_filter($wanted, function (array $entry) {
            return $entry['tag_id'] === null;
        }));
        if (!empty($missing)) {
            ClassRegistry::init('Taxonomy')->addTags(self::EXTENDED_EVENT_TAXONOMY, $missing);
        }
        $eventId = (int)$target['Event']['id'];
        foreach ($wanted as $name => $entry) {
            $tagId = $entry['tag_id'] ?? $this->EventTag->Tag->captureTag(['name' => $name], $user, true);
            $nothingToChange = false;
            if (empty($tagId) || !$this->EventTag->attachTagToEvent($eventId, ['id' => $tagId], $nothingToChange)) {
                $out['refused'][] = $name;
                continue;
            }
            if ($nothingToChange) {
                $out['present'][] = $name;
                continue;
            }
            $out['added'][] = $name;
            $this->loadLog()->createLogEntry(
                $user,
                'tag',
                'Event',
                $eventId,
                sprintf('Attached tag (%s) "%s" to event (%s)', $tagId, $name, $eventId),
                sprintf('Event (%s) tagged as Tag (%s)', $eventId, $tagId)
            );
        }
        if (!empty($out['added'])) {
            $this->unpublishEvent($target);
        }
        return $out;
    }

    /**
     * @param array $user
     * @param array $base As extensionEnrichmentOrigin() returns `event`
     * @param callable $mayModify
     * @param array $mergedIds
     * @param array $tags As extendedEventTags() returns them
     * @return array `list`, `more` (not listed), `selected` (an id or "new")
     */
    private function __extensionCandidates(array $user, array $base, callable $mayModify, array $mergedIds, array $tags)
    {
        $conditions = $this->createEventConditions($user);
        $conditions['AND'][] = ['Event.extends_uuid' => $base['uuid'], 'Event.orgc_id' => $user['org_id']];
        $rows = $this->find('all', [
            'recursive' => -1,
            'conditions' => $conditions,
            'fields' => [
                'Event.id', 'Event.uuid', 'Event.info', 'Event.timestamp', 'Event.published',
                'Event.attribute_count', 'Event.distribution', 'Event.sharing_group_id',
                'Event.org_id', 'Event.orgc_id', 'Event.user_id', 'Event.protected',
            ],
            'order' => ['Event.timestamp DESC', 'Event.id DESC'],
        ]);
        $rows = array_values(array_filter($rows, $mayModify));
        if (empty($rows)) {
            return ['list' => [], 'more' => 0, 'selected' => 'new'];
        }
        $merged = array_flip(array_map('intval', $mergedIds));
        $selectedAt = 0;
        foreach ($rows as $i => $row) {
            if (isset($merged[(int)$row['Event']['id']])) {
                $selectedAt = $i;
                break;
            }
        }
        $listed = array_slice($rows, 0, self::EXTENSION_CANDIDATES_LISTED, true);
        $listed[$selectedAt] = $rows[$selectedAt];

        $tagNames = [];
        foreach ($tags as $entry) {
            if ($entry['tag_id'] !== null) {
                $tagNames[$entry['tag_id']] = $entry['name'];
            }
        }
        $carried = [];
        if (!empty($tagNames)) {
            $links = $this->EventTag->find('all', [
                'recursive' => -1,
                'conditions' => [
                    'EventTag.event_id' => array_map(function (array $row) {
                        return (int)$row['Event']['id'];
                    }, array_values($listed)),
                    'EventTag.tag_id' => array_keys($tagNames),
                ],
                'fields' => ['EventTag.event_id', 'EventTag.tag_id'],
            ]);
            foreach ($links as $link) {
                $carried[(int)$link['EventTag']['event_id']][(int)$link['EventTag']['tag_id']] = true;
            }
        }
        $groupIds = [];
        foreach ($listed as $row) {
            if ((int)$row['Event']['distribution'] === 4) {
                $groupIds[] = (int)$row['Event']['sharing_group_id'];
            }
        }
        $groupNames = empty($groupIds) ? [] : $this->SharingGroup->find('list', [
            'recursive' => -1,
            'conditions' => ['SharingGroup.id' => array_values(array_unique($groupIds))],
            'fields' => ['SharingGroup.id', 'SharingGroup.name'],
        ]);
        $list = [];
        foreach ($listed as $row) {
            $event = $row['Event'];
            $id = (int)$event['id'];
            $groupId = (int)$event['distribution'] === 4 ? (int)$event['sharing_group_id'] : null;
            $list[] = [
                'id' => $id,
                'uuid' => $event['uuid'],
                'info' => $event['info'],
                'timestamp' => (int)$event['timestamp'],
                'published' => (bool)$event['published'],
                'attribute_count' => (int)$event['attribute_count'],
                'distribution' => (int)$event['distribution'],
                'sharing_group_id' => $groupId,
                'sharing_group_name' => $groupId === null ? null : ($groupNames[$groupId] ?? null),
                'merged' => isset($merged[$id]),
                'tags' => array_values(array_intersect_key($tagNames, $carried[$id] ?? [])),
            ];
        }
        return [
            'list' => $list,
            'more' => count($rows) - count($listed),
            'selected' => (int)$rows[$selectedAt]['Event']['id'],
        ];
    }

    /**
     * @param array $user
     * @param array $base As extensionEnrichmentOrigin() returns `event`
     * @return array A new extension's fields as first offered, and
     *   `distribution_fallback` when the base's sharing group was replaced
     */
    private function __newExtensionDefaults(array $user, array $base)
    {
        $distribution = (int)$base['distribution'];
        $sharingGroupId = $distribution === 4 ? (int)$base['sharing_group_id'] : null;
        $fallback = null;
        if ($distribution === 4 && !$this->SharingGroup->canUse($user, $sharingGroupId)) {
            $distribution = 0;
            $sharingGroupId = null;
            $fallback = 'sharing_group_unusable';
        }
        return [
            'info' => __('%s — enrichment', $base['info']),
            'date' => date('Y-m-d'),
            'threat_level_id' => (int)($base['threat_level_id'] ?? 0) ?: 4,
            'analysis' => 0,
            'distribution' => $distribution,
            'sharing_group_id' => $sharingGroupId,
            'distribution_fallback' => $fallback,
        ];
    }

    /**
     * @param array $cap As extensionEnrichmentOrigin() returns it
     * @return array `distributions` a result may take without being capped,
     *   and `sharing_group_id`, the only group allowed, or null for any
     */
    private function __extensionAllowedLevels(array $cap)
    {
        $limit = [(int)$cap['distribution'], $cap['sharing_group_id']];
        $distributions = [];
        foreach ([0, 1, 2, 3] as $level) {
            if (!DistributionLevel::reachesFewer($limit, [$level, null])) {
                $distributions[] = $level;
            }
        }
        if ($limit[0] !== 0) {
            $distributions[] = 4;
        }
        return [
            'distributions' => $distributions,
            'sharing_group_id' => $limit[0] === 4 ? (int)$limit[1] : null,
        ];
    }

    /**
     * @param int $distribution
     * @param int|null $sharingGroupId
     * @return string The level's name, or the sharing group's
     */
    private function __levelLabel($distribution, $sharingGroupId)
    {
        if ((int)$distribution === 4 && $sharingGroupId !== null) {
            $group = $this->SharingGroup->find('first', [
                'recursive' => -1,
                'conditions' => ['SharingGroup.id' => $sharingGroupId],
                'fields' => ['SharingGroup.name'],
            ]);
            if (!empty($group['SharingGroup']['name'])) {
                return $group['SharingGroup']['name'];
            }
        }
        return DistributionLevel::get($distribution)['label'];
    }

    /**
     * Why what a module found from the origin may be shared no wider than
     * the cap, in one sentence.
     *
     * @param array $source As extensionEnrichmentOrigin() returns it
     * @param string $orgName The extended event's creator
     * @param string $label The cap's level, named
     * @return string
     */
    private function __capMessage(array $source, $orgName, $label)
    {
        $cap = $source['cap'];
        $attribute = $source['attribute'];
        $object = $source['object'];
        if ($attribute !== null) {
            $value = (string)$attribute['value'];
            $subject = mb_strlen($value) > 64 ? mb_substr($value, 0, 63) . '…' : $value;
        } else {
            $subject = __('this %s object', $object['name']);
        }
        if ($cap['reason'] === 'sharing_groups') {
            return __('%s shared %s within two different sharing groups. No level reaches only the organisations in both, so what was found from it stays in your organisation.', $orgName, $subject);
        }
        if ($cap['reason'] === 'sharing_group_unusable') {
            $by = ['event' => $source['event'], 'object' => $object, 'attribute' => $attribute][$cap['set_by']] ?? null;
            $group = $by === null ? null : $this->__levelLabel(4, $by['sharing_group_id']);
            if ($group === null || $group === DistributionLevel::get(4)['label']) {
                return __('%s shared %s within a sharing group your organisation cannot share with, so what was found from it stays in your organisation.', $orgName, $subject);
            }
            return __('%s shared %s within the sharing group "%s", which your organisation cannot share with, so what was found from it stays in your organisation.', $orgName, $subject, $group);
        }
        if ($cap['set_by'] === 'event') {
            $subject = __('this event');
        } elseif ($cap['set_by'] === 'object' && $attribute !== null) {
            $subject = $object === null
                ? __('the object holding %s', $subject)
                : __('the %s object holding %s', $object['name'], $subject);
        }
        return __('%s shared %s with "%s", so what was found from it goes no wider.', $orgName, $subject, $label);
    }

    /**
     * @param array $user
     * @param int|string $id
     * @return array|null The object, with the attributes the user sees, or null
     */
    private function __visibleObject(array $user, $id)
    {
        $rows = $this->Object->fetchObjects($user, [
            'conditions' => ['Object.id' => (int)$id, 'Object.deleted' => 0],
        ]);
        if (empty($rows)) {
            return null;
        }
        $object = $rows[0]['Object'];
        $object['Attribute'] = array_values(array_filter($rows[0]['Attribute'] ?? [], function ($attribute) {
            return empty($attribute['deleted']);
        }));
        return $object;
    }

    /**
     * @param array $user
     * @param array $chain by => [distribution, sharing_group_id]
     * @return array As extensionEnrichmentOrigin() returns `cap`
     */
    private function __narrowestReach(array $user, array $chain)
    {
        $narrowest = $setBy = null;
        $groups = [];
        foreach ($chain as $by => $level) {
            if ($level[0] === 4) {
                $groups[(string)$level[1]] = true;
            }
            if ($narrowest === null || DistributionLevel::reachRank($level) < DistributionLevel::reachRank($narrowest)) {
                $narrowest = $level;
                $setBy = $by;
            }
        }
        $reason = null;
        if (count($groups) > 1) {
            $reason = 'sharing_groups';
        } elseif ($narrowest[0] === 4 && !$this->SharingGroup->canUse($user, $narrowest[1])) {
            $reason = 'sharing_group_unusable';
        }
        if ($reason !== null) {
            $narrowest = [0, null];
        }
        return [
            'distribution' => $narrowest[0],
            'sharing_group_id' => $narrowest[0] === 4 ? (int)$narrowest[1] : null,
            'set_by' => $setBy,
            'reason' => $reason,
        ];
    }

    /**
     * @param array $user
     * @param int|string $targetId
     * @param array $base The extended event
     * @return array The target event
     * @throws ForbiddenException When it is not the user's organisation's
     *   extension of $base
     */
    private function __extensionTarget(array $user, $targetId, array $base)
    {
        $target = is_scalar($targetId) && ctype_digit((string)$targetId) ? $this->find('first', [
            'recursive' => -1,
            'conditions' => ['Event.id' => (int)$targetId],
        ]) : [];
        if (empty($target)
            || strtolower((string)$target['Event']['extends_uuid']) !== strtolower($base['uuid'])
            || (int)$target['Event']['orgc_id'] !== (int)$user['org_id']
        ) {
            throw new ForbiddenException(__('The target is not your organisation\'s extension of this event.'));
        }
        return $target;
    }

    /**
     * @param array $user
     * @param array $cap As extensionEnrichmentOrigin() returns it
     * @param array $target The extension
     * @return callable Given a result, returns it with its distribution
     *   fields set, and what it was capped to, or null
     */
    private function __extensionCapper(array $user, array $cap, array $target)
    {
        $limit = [(int)$cap['distribution'], $cap['sharing_group_id'] === null ? null : (string)$cap['sharing_group_id']];
        $targetLevel = [
            (int)$target['Event']['distribution'],
            (int)$target['Event']['distribution'] === 4 ? (string)$target['Event']['sharing_group_id'] : null,
        ];
        $default = (int)$this->Attribute->defaultDistribution();
        $usable = [];
        $canUse = function ($group) use ($user, &$usable) {
            $group = (string)$group;
            if (!isset($usable[$group])) {
                $usable[$group] = ctype_digit($group) && $this->SharingGroup->canUse($user, (int)$group);
            }
            return $usable[$group];
        };
        return function (array $result) use ($limit, $targetLevel, $default, $canUse) {
            $distribution = $result['distribution'] ?? null;
            $distribution = is_scalar($distribution) && in_array((string)$distribution, ['0', '1', '2', '3', '4', '5'], true)
                ? (int)$distribution
                : $default;
            $group = $result['sharing_group_id'] ?? null;
            $narrowed = false;
            if ($distribution === 4 && !(is_scalar($group) && $canUse($group))) {
                $distribution = 0;
                $narrowed = true;
            }
            $level = $distribution === 5 ? $targetLevel : [$distribution, $distribution === 4 ? (string)$group : null];
            if (DistributionLevel::reachesFewer($limit, $level)) {
                [$distribution, $group] = $limit;
                $narrowed = true;
            }
            $result['distribution'] = $distribution;
            $result['sharing_group_id'] = $distribution === 4 ? (int)$group : 0;
            $capped = $narrowed
                ? ['distribution' => $distribution, 'sharing_group_id' => $distribution === 4 ? (int)$group : null]
                : null;
            return [$result, $capped];
        };
    }

    /**
     * Additions a module made to the extended event's object, as a new object
     * of the same template in the extension that `extends` the original.
     *
     * @param array $object The module's version of $initial
     * @param array $initial As __visibleObject() returns it
     * @param array $baseHeld As __uuidsHeldBy() returns it
     * @param callable $capTo
     * @return array `object` and `capped`, or `skip` (an outcome entry)
     */
    private function __extensionPartialObject(array $object, array $initial, array $baseHeld, callable $capTo)
    {
        $held = [];
        foreach ($initial['Attribute'] as $attribute) {
            $held[$attribute['object_relation'] . '|' . $attribute['value']] = true;
        }
        $additions = $dropped = [];
        $capped = null;
        foreach (is_array($object['Attribute'] ?? null) ? $object['Attribute'] : [] as $attribute) {
            if (!is_array($attribute) || !is_scalar($attribute['value'] ?? null)) {
                continue;
            }
            if (isset($held[($attribute['object_relation'] ?? '') . '|' . $attribute['value']])) {
                $dropped = array_merge($dropped, $this->__resultTagNames($attribute['Tag'] ?? []));
                continue;
            }
            unset($attribute['id']);
            $attribute['uuid'] = $this->__resultUuid($attribute);
            if (isset($baseHeld['Attribute'][strtolower($attribute['uuid'])])) {
                $attribute['uuid'] = CakeText::uuid();
            }
            [$attribute, $attributeCapped] = $capTo($attribute);
            $capped = $capped ?: $attributeCapped;
            $additions[] = $attribute;
        }
        if (empty($additions)) {
            return ['skip' => $this->__skippedAsBase('object', $dropped)];
        }
        $template = $this->__objectTemplateWithElements($initial);
        if (!empty($template)) {
            $conformity = $this->Object->ObjectTemplate->checkTemplateConformity($template, ['Attribute' => $additions]);
            if ($conformity !== true) {
                $skip = ['kind' => 'object', 'state' => 'skipped', 'reason' => 'template', 'message' => $conformity];
                if (!empty($dropped)) {
                    $skip['tags_dropped'] = array_values(array_unique($dropped));
                }
                return ['skip' => $skip];
            }
        }
        $uuid = CakeText::uuid();
        $partial = [
            'uuid' => $uuid,
            'name' => $initial['name'],
            'meta-category' => $initial['meta-category'],
            'description' => $initial['description'] ?? '',
            'template_uuid' => $initial['template_uuid'],
            'template_version' => $initial['template_version'],
            'distribution' => $object['distribution'] ?? null,
            'sharing_group_id' => $object['sharing_group_id'] ?? null,
            'Attribute' => $additions,
        ];
        // Only what the module brought: the original's own text stays there
        foreach (['comment', 'first_seen', 'last_seen'] as $field) {
            if (isset($object[$field]) && $object[$field] !== '' && $object[$field] !== ($initial[$field] ?? null)) {
                $partial[$field] = $object[$field];
            }
        }
        [$partial, $objectCapped] = $capTo($partial);
        $references = array_values(array_filter($this->__referencesFrom($object, $uuid), function ($reference) use ($initial) {
            return strtolower($reference['referenced_uuid']) !== strtolower($initial['uuid']);
        }));
        $references[] = ['object_uuid' => $uuid, 'referenced_uuid' => $initial['uuid'], 'relationship_type' => 'extends'];
        $partial['ObjectReference'] = $references;
        return ['object' => $partial, 'capped' => $objectCapped ?: $capped, 'tags_dropped' => array_values(array_unique($dropped))];
    }

    /**
     * @param array $object As __visibleObject() returns it
     * @return array|null Its template with its elements, when this instance has it
     */
    private function __objectTemplateWithElements(array $object)
    {
        if (empty($object['template_uuid'])) {
            return null;
        }
        $find = function (array $conditions) {
            return $this->Object->ObjectTemplate->find('first', [
                'recursive' => -1,
                'conditions' => $conditions,
                'contain' => ['ObjectTemplateElement'],
                'order' => ['ObjectTemplate.version DESC'],
            ]);
        };
        $template = $find(['ObjectTemplate.uuid' => $object['template_uuid'], 'ObjectTemplate.version' => $object['template_version']]);
        return empty($template) ? ($find(['ObjectTemplate.uuid' => $object['template_uuid']]) ?: null) : $template;
    }

    /**
     * @param array $object A module result object
     * @param string $uuid The uuid it is saved under
     * @return array Its well-formed references, from $uuid
     */
    private function __referencesFrom(array $object, $uuid)
    {
        $references = [];
        foreach (is_array($object['ObjectReference'] ?? null) ? $object['ObjectReference'] : [] as $reference) {
            if ($this->__enrichmentReference($reference)) {
                $references[] = [
                    'object_uuid' => $uuid,
                    'referenced_uuid' => $reference['referenced_uuid'],
                    'relationship_type' => $reference['relationship_type'],
                ];
            }
        }
        return $references;
    }

    /**
     * @param int $eventId
     * @param array $uuids Model => uuids
     * @return array Model => lowercased uuid => true, for those the event
     *   holds, deleted or not
     */
    private function __uuidsHeldBy($eventId, array $uuids)
    {
        $held = [];
        foreach (['Attribute' => $this->Attribute, 'Object' => $this->Object, 'EventReport' => $this->EventReport] as $name => $model) {
            $list = array_values(array_unique(array_filter($uuids[$name] ?? [], function ($uuid) {
                return is_string($uuid) && Validation::uuid($uuid);
            })));
            $found = empty($list) ? [] : $model->find('column', [
                'conditions' => [$model->alias . '.uuid' => $list, $model->alias . '.event_id' => $eventId],
                'fields' => [$model->alias . '.uuid'],
            ]);
            $held[$name] = array_fill_keys(array_map('strtolower', $found), true);
        }
        return $held;
    }

    /**
     * @param array $result
     * @param array|null $attribute The enriched attribute
     * @return bool Whether $result is that attribute again, whatever its uuid
     */
    private function __isEnrichedAttribute(array $result, $attribute)
    {
        return $attribute !== null
            && ($result['type'] ?? null) === $attribute['type']
            && is_scalar($result['value'] ?? null)
            && (string)$result['value'] === (string)$attribute['value'];
    }

    /**
     * @param array $result
     * @return string Its uuid, or a new one
     */
    private function __resultUuid(array $result)
    {
        return is_string($result['uuid'] ?? null) && Validation::uuid($result['uuid']) ? $result['uuid'] : CakeText::uuid();
    }

    /**
     * @param mixed $tags A result's `Tag`
     * @return array Their names
     */
    private function __resultTagNames($tags)
    {
        $names = [];
        foreach (is_array($tags) ? $tags : [] as $tag) {
            if (is_array($tag) && is_string($tag['name'] ?? null) && trim($tag['name']) !== '') {
                $names[] = trim($tag['name']);
            }
        }
        return $names;
    }

    /**
     * @param string $kind
     * @param array $tags Tag names that went with it
     * @return array An outcome entry
     */
    private function __skippedAsBase($kind, array $tags)
    {
        $entry = ['kind' => $kind, 'state' => 'skipped', 'reason' => 'base'];
        if (!empty($tags)) {
            $entry['tags_dropped'] = array_values(array_unique($tags));
        }
        return $entry;
    }

    /**
     * @param int $eventId
     * @param array $results key => {kind, state: saved|existing|skipped|failed,
     *   uuid, reason: base|template, message, capped {distribution,
     *   sharing_group_id}, tags_dropped, tags_kept, attributes_failed (of a
     *   saved object)}
     * @param string $message
     * @return array `event_id`, `results`, `counts` per state, `capped` and
     *   `attributes_failed`, `message`
     */
    private function __extensionOutcome($eventId, array $results, $message)
    {
        $counts = ['saved' => 0, 'existing' => 0, 'skipped' => 0, 'failed' => 0, 'capped' => 0, 'attributes_failed' => 0];
        foreach ($results as $result) {
            $counts[$result['state']]++;
            if (!empty($result['capped'])) {
                $counts['capped']++;
            }
            $counts['attributes_failed'] += $result['attributes_failed'] ?? 0;
        }
        return ['event_id' => $eventId, 'results' => $results, 'counts' => $counts, 'message' => $message];
    }

    /**
     * Attach references to objects faster than CakePHP.
     * @param array $events
     */
    private function __attachReferences(array &$events, $loadedOnly = false)
    {
        $eventIds = [];
        $objectIds = [];
        foreach ($events as $event) {
            if (!empty($event['Object'])) {
                $eventIds[] = $event['Event']['id']; // event contains objects
                foreach ($event['Object'] as $object) {
                    $objectIds[] = $object['id'];
                }
            }
        }
        if (!empty($eventIds)) {
            // Do not fetch fields that we already know to reduce memory usage
            $schema = $this->Object->ObjectReference->schema();
            unset($schema['event_id']);
            unset($schema['source_uuid']);

            $conditions = ['ObjectReference.event_id' => $eventIds];
            if ($loadedOnly) {
                $conditions['ObjectReference.object_id'] = $objectIds;
            }
            $references = $this->Object->ObjectReference->find('all', [
                'conditions' => $conditions,
                'fields' => array_keys($schema),
                'recursive' => -1,
            ]);
        }
        if (empty($references)) {
            // Assign empty object reference object
            foreach ($events as &$event) {
                foreach ($event['Object'] as &$object) {
                    $object['ObjectReference'] = [];
                }
            }
            return;
        }
        $referencesForObject = [];
        foreach ($references as $reference) {
            $referencesForObject[$reference['ObjectReference']['object_id']][] = $reference['ObjectReference'];
        }
        $fieldsToCopy = array(
            'common' => array('distribution', 'sharing_group_id', 'uuid'),
            'Attribute' => array('value', 'type', 'category', 'to_ids'),
            'Object' => array('name', 'meta-category')
        );
        foreach ($events as &$event) {
            $eventIdCache = [];
            foreach ($event['Object'] as &$object) {
                $objectReferences = $referencesForObject[$object['id']] ?? [];
                foreach ($objectReferences as &$reference) {
                    $reference['event_id'] = $event['Event']['id'];
                    $reference['source_uuid'] = $object['uuid'];
                    // find referenced object in current event
                    $type = $reference['referenced_type'] == 0 ? 'Attribute' : 'Object';
                    // construct array with ID in key, so we can search attributes and objects by ID faster
                    if (!isset($eventIdCache[$type])) {
                        $eventIdCache[$type] = array_column($event[$type], null, 'id');
                    }
                    $found = $eventIdCache[$type][$reference['referenced_id']] ?? null;

                    if ($found) {
                        // copy requested fields
                        $copied = [];
                        foreach (array_merge($fieldsToCopy['common'], $fieldsToCopy[$type]) as $field) {
                            $copied[$field] = $found[$field];
                        }
                        $reference[$type] = $copied;
                    } else { // object / attribute might be from an extended event
                        $otherEventText = __('%s from another event', $type);
                        $reference[$type] = [
                            'name' => '',
                            'meta-category' => $otherEventText,
                            'category' => $otherEventText,
                            'type' => '',
                            'value' => '',
                            'uuid' => $reference['referenced_uuid']
                        ];
                    }
                }
                $object['ObjectReference'] = $objectReferences;
            }
        }
    }

    /**
     * Faster way how to attach tags to events that integrated in CakePHP.
     * @param array $events
     * @param bool $excludeLocalTags
     */
    private function __attachAttributeTags(array &$events, $excludeLocalTags = false, $loadedOnly = false)
    {
        $eventIds = array_column(array_column($events, 'Event'), 'id');
        $conditions = ['AttributeTag.event_id' => $eventIds];
        if ($loadedOnly) {
            $attributeIds = [];
            foreach ($events as $event) {
                foreach ($event['Attribute'] as $attribute) {
                    $attributeIds[] = $attribute['id'];
                }
            }
            $conditions['AttributeTag.attribute_id'] = $attributeIds ?: [-1];
        }
        if ($excludeLocalTags) {
            $conditions['AttributeTag.local'] = false;
        }
        $ats = $this->Attribute->AttributeTag->find('all', [
            'conditions' => $conditions,
            'fields' => ['AttributeTag.id', 'AttributeTag.attribute_id', 'AttributeTag.tag_id', 'AttributeTag.local', 'AttributeTag.relationship_type'], // we don't need id or event_id
            'recursive' => -1,
        ]);
        if (empty($ats)) {
            foreach ($events as &$event) {
                foreach ($event['Attribute'] as &$attribute) {
                    $attribute['AttributeTag'] = [];
                }
            }
            return;
        }
        $atForAttributes = [];
        foreach ($ats as $at) {
            $atForAttributes[$at['AttributeTag']['attribute_id']][] = $at['AttributeTag'];
        }
        foreach ($events as &$event) {
            foreach ($event['Attribute'] as &$attribute) {
                $attribute['AttributeTag'] = $atForAttributes[$attribute['id']] ?? [];
            }
        }
    }

    /**
     * Get tag from cache by given ID.
     *
     * @param int $tagId
     * @param bool $justExportable If true, return just exportable tags.
     * @return array|null
     */
    private function __getCachedTag($tagId, $justExportable)
    {
        if (!isset($this->assetCache['tags'][$tagId])) {
            return null;
        }
        $tag = $this->assetCache['tags'][$tagId];
        if ($justExportable && !$tag['exportable']) {
            return null;
        }
        return $tag;
    }

    /**
     * Fetches all tags for event and event attributes in one query and save to cache.
     *
     * @param array $event
     * @param bool $justExportable If true, cache just exportable tags.
     */
    private function __precacheTagsForEvent(array $event, $justExportable)
    {
        $tagIds = [];
        if (!empty($event['EventTag'])) {
            foreach ($event['EventTag'] as $eventTag) {
                $tagIds[$eventTag['tag_id']] = true;
            }
        }

        if (!empty($event['Attribute'])) {
            foreach ($event['Attribute'] as $attribute) {
                foreach ($attribute['AttributeTag'] as $attributeTag) {
                    $tagIds[$attributeTag['tag_id']] = true;
                }
            }
        }

        if (!empty($event['EventReport'])) {
            foreach ($event['EventReport'] as $eventReport) {
                foreach ($eventReport['EventReportTag'] as $eventReportTag) {
                    $tagIds[$eventReportTag['tag_id']] = true;
                }
            }
        }

        $notCachedTags = array_diff_key($tagIds, $this->assetCache['tags'] ?? []);
        if (empty($notCachedTags)) {
            return;
        }
        $conditions = ['Tag.id' => array_keys($notCachedTags)];
        if ($justExportable) {
            $conditions['Tag.exportable'] = 1;
        }
        $tags = $this->EventTag->Tag->find('all', [
            'recursive' => -1,
            'conditions' => $conditions,
        ]);
        foreach ($tags as $tag) {
            $this->assetCache['tags'][$tag['Tag']['id']] = $tag['Tag'];
        }
    }

    /**
     * Attach tags to attributes, event-reports and event.
     *
     * @param array $event
     * @param bool $justExportable If true, attach just exportable tags.
     */
    private function __attachTags(array &$event, $justExportable)
    {
        $this->__precacheTagsForEvent($event, $justExportable);

        if (!empty($event['EventTag'])) {
            foreach ($event['EventTag'] as $etk => $eventTag) {
                $tag = $this->__getCachedTag($eventTag['tag_id'], $justExportable);
                if ($tag !== null) {
                    $tag['local'] = empty($eventTag['local']) ? false : true;
                    $tag['relationship_type'] = empty($eventTag['relationship_type']) ? null : $eventTag['relationship_type'];
                    $event['EventTag'][$etk]['Tag'] = $tag;
                } else {
                    unset($event['EventTag'][$etk]);
                }
            }
            $event['EventTag'] = array_values($event['EventTag']);
        }
        if (!empty($event['Attribute'])) {
            foreach ($event['Attribute'] as $ak => $attribute) {
                if (!empty($attribute['AttributeTag'])) {
                    foreach ($attribute['AttributeTag'] as $atk => $attributeTag) {
                        $tag = $this->__getCachedTag($attributeTag['tag_id'], $justExportable);
                        if ($tag !== null) {
                            $tag['local'] = empty($attributeTag['local']) ? false : true;
                            $tag['relationship_type'] = empty($attributeTag['relationship_type']) ? null : $attributeTag['relationship_type'];
                            $event['Attribute'][$ak]['AttributeTag'][$atk]['Tag'] = $tag;
                        } else {
                            unset($event['Attribute'][$ak]['AttributeTag'][$atk]);
                        }
                    }
                    $event['Attribute'][$ak]['AttributeTag'] = array_values($event['Attribute'][$ak]['AttributeTag']);
                }
            }
        }
        if (!empty($event['EventReport'])) {
            foreach ($event['EventReport'] as $ek => $eventReport) {
                if (!empty($eventReport['EventReportTag'])) {
                    foreach ($eventReport['EventReportTag'] as $etk => $eventReportTag) {
                        $tag = $this->__getCachedTag($eventReportTag['tag_id'], $justExportable);
                        if ($tag !== null) {
                            $tag['local'] = empty($eventReportTag['local']) ? false : true;
                            $tag['relationship_type'] = empty($eventReportTag['relationship_type']) ? null : $eventReportTag['relationship_type'];
                            $event['EventReport'][$ek]['EventReportTag'][$etk]['Tag'] = $tag;
                        } else {
                            unset($event['EventReport'][$ek]['EventReportTag'][$etk]);
                        }
                    }
                    $event['EventReport'][$ek]['EventReportTag'] = array_values($event['EventReport'][$ek]['EventReportTag']);
                }
            }
        }
    }


    public function restSearchFilterMassage($filters, $non_restrictive_export, $user)
    {
        if (!empty($filters['ignore'])) {
            $filters['to_ids'] = array(0, 1);
            $filters['published'] = array(0, 1);
        }
        if (!empty($filters['quickFilter'])) {
            $filters['searchall'] = $filters['quickFilter'];
            if (!empty($filters['value'])) {
                unset($filters['value']);
            }
        }
        if (isset($filters['searchall'])) {
            if (!empty($filters['value'])) {
                $filters['wildcard'] = $filters['value'];
            } else {
                $filters['wildcard'] = $filters['searchall'];
            }
        }

        if (isset($filters['tag']) and !isset($filters['tags'])) {
            $filters['tags'] = $filters['tag'];
        }
        if (!empty($filters['withAttachments'])) {
            $filters['includeAttachments'] = 1;
        }
        if (empty($non_restrictive_export)) {
            if (!isset($filters['to_ids'])) {
                $filters['to_ids'] = 1;
            }
            if (!isset($filters['published'])) {
                $filters['published'] = 1;
            }
            $filters['allow_proposal_blocking'] = 1;
        }
        $subqueryElements = $this->harvestSubqueryElements($filters);
        $filters = $this->addFiltersFromSubqueryElements($filters, $subqueryElements, $user);
        return $filters;
    }

    /**
     * @param array $user
     * @param string $returnFormat
     * @param array $filters
     * @param bool $paramsOnly
     * @param int|false $jobId
     * @param int $elementCounter
     * @param bool $renderView
     * @param int $skippedElementsCounter Not used
     * @param array|null $complexQuery the `query` tree, checked and passed only by AppController::restSearch()
     * @return TmpFileTool
     * @throws Exception
     */
    public function restSearch(array $user, $returnFormat, $filters, $paramsOnly = false, $jobId = false, &$elementCounter = 0, &$renderView = false, &$skippedElementsCounter = 0, $complexQuery = null)
    {
        // other callers pass filters straight from the request
        if (isset($filters['query'])) {
            throw new BadRequestException(__('The query parameter is only accepted by the restSearch endpoints.'));
        }
        if (!isset($this->validFormats[$returnFormat][1])) {
            throw new NotFoundException('Invalid output format.');
        }
        App::uses($this->validFormats[$returnFormat][1], 'Export');
        $exportTool = new $this->validFormats[$returnFormat][1]();

        if ($jobId) {
            $this->Job = ClassRegistry::init('Job');
            $this->Job->id = $jobId;
        }

        if (method_exists($exportTool, 'setDefaultFilters')) {
            $exportTool->setDefaultFilters($filters);
        }

        if (!empty($exportTool->renderView)) {
            $renderView = $exportTool->renderView;
        }
        $non_restrictive_export = !empty($exportTool->non_restrictive_export);
        $filters = $this->restSearchFilterMassage($filters, $non_restrictive_export, $user);

        $filters = $this->addFiltersFromUserSettings($user, $filters);
        $compiledQuery = $complexQuery === null ? null : $this->compileComplexQuery($user, $complexQuery, $filters);
        if (empty($exportTool->mock_query_only)) {
            $filters['include_attribute_count'] = 1;
            $eventid = $this->filterEventIds($user, $filters, $elementCounter, $compiledQuery['conditions'] ?? null);
            $eventCount = count($eventid);
            $eventids_chunked = $this->clusterEventIds($exportTool, $eventid);
            unset($eventid);
        } else {
            $eventids_chunked = array();
        }
        if (!empty($exportTool->additional_params)) {
            $filters = array_merge($filters, $exportTool->additional_params);
        }
        $exportToolParams = array(
            'user' => $user,
            'params' => array(),
            'returnFormat' => $returnFormat,
            'scope' => 'Event',
            'filters' => $filters
        );
        if (empty($exportTool->non_restrictive_export)) {
            if (!isset($filters['to_ids'])) {
                $filters['to_ids'] = 1;
            }
            if (!isset($filters['published'])) {
                $filters['published'] = 1;
            }
        }
        $tmpfile = new TmpFileTool();
        $tmpfile->write($exportTool->header($exportToolParams));
        $i = 0;
        $separator = $exportTool->separator($exportToolParams);
        unset($filters['page']);
        unset($filters['limit']);
        unset($filters['offset']);
        foreach ($eventids_chunked as $chunk) {
            $filters['eventid'] = $chunk;
            if (!empty($filters['tags']['NOT'])) {
                $filters['blockedAttributeTags'] = $filters['tags']['NOT'];
                $filters['blockedEventReportTags'] = $filters['tags']['NOT'];
                unset($filters['tags']['NOT']);
            }
            $filters = $this->addBlockedTags($filters, $compiledQuery['blockedTagIds'] ?? []);
            $result = $this->fetchEvent($user, $filters, true);
            foreach ($result as $event) {
                if ($jobId && $i % 10 == 0) {
                    $this->Job->saveField('progress', intval((100 * $i) / $eventCount));
                    $this->Job->saveField('message', 'Converting Event ' . $i . '/' . $eventCount . '.');
                }
                if (
                    !empty($filters['sign']) &&
                    !empty($event['Event']['protected'])
                ) {
                    // Signed along: a receiver that knows it then refuses
                    // this event without the exact-byte signature
                    $event['Event']['signature_version'] = 2;
                }
                if ($returnFormat === 'json' && !empty($filters['includeAnalystData'])) {
                    $this->attachAnalystDataClosure($user, $event);
                }
                $temp = $exportTool->handler($event, $exportToolParams);
                if ($temp !== '') {
                    $tmpfile->writeWithSeparator($temp, $separator);
                    $i++;
                }
            }
        }
        $footer = $exportTool->footer($exportToolParams);
        if ($footer instanceof TmpFileTool) {
            return $footer; // Some exports returns TmpFileTool with all data when ends, so we can just pass the file as output
        }

        $tmpfile->write($footer);
        return $tmpfile;
    }

    /**
     * @param array $user
     * @param mixed $complexQuery
     * @param array $filters
     * @return array conditions for filterEventIds() and the ids of the tags to strip
     * @throws ComplexQueryException
     */
    private function compileComplexQuery(array $user, $complexQuery, array $filters)
    {
        App::uses('ComplexEventQueryTool', 'Tools');
        $tool = new ComplexEventQueryTool($this->Attribute, $user, ComplexQueryTool::limitsFromConfig());
        if (!empty($filters['order'])) {
            $tool->validateOrder($filters['order'], self::REST_SEARCH_ORDER_FIELDS, 'Event');
        }
        return [
            'conditions' => $tool->conditions($complexQuery),
            'blockedTagIds' => $tool->blockedTagIds(),
        ];
    }

    /**
     * @param array $filters
     * @param array $tagIds
     * @return array
     */
    private function addBlockedTags(array $filters, array $tagIds)
    {
        if (empty($tagIds)) {
            return $filters;
        }
        foreach (['blockedAttributeTags', 'blockedEventReportTags'] as $key) {
            // the legacy filter of the same name may be a single string
            $blocked = (array)($filters[$key] ?? []);
            foreach ($tagIds as $tagId) {
                if (!in_array($tagId, $blocked)) {
                    $blocked[] = $tagId;
                }
            }
            $filters[$key] = $blocked;
        }
        return $filters;
    }

    /*
     *  Receive a list of eventids in the id=>count format
     *  Chunk them by the attribute count to fit the memory limits
     *
     */
    public function clusterEventIds($exportTool, $eventIds)
    {
        $memory_in_mb = $this->convert_to_memory_limit_to_mb(ini_get('memory_limit'));
        $default_attribute_memory_coefficient = Configure::check('MISP.default_attribute_memory_coefficient') ? Configure::read('MISP.default_attribute_memory_coefficient') : 80;
        $default_event_memory_divisor = Configure::read('MISP.default_event_memory_divisor') ?: 3;
        $memory_scaling_factor = isset($exportTool->memory_scaling_factor) ? $exportTool->memory_scaling_factor : $default_attribute_memory_coefficient;
        // increase the cost per attribute to account for the overhead of object metadata
        $memory_scaling_factor = $memory_scaling_factor / $default_event_memory_divisor;
        $limit = $memory_in_mb * $memory_scaling_factor;
        $eventIdList = array();
        $continue = true;
        $i = 0;
        $current_chunk_size = 0;
        $largest_event = 0;
        $largest_event_id = 0;
        foreach ($eventIds as $id => $count) {
            if ($count > $largest_event) {
                $largest_event = $count;
                $largest_event_id = $id;
            }
            if ($current_chunk_size == 0 && $count > $limit) {
                $eventIdList[$i][] = $id;
                $current_chunk_size = $count;
                $i++;
            } else {
                if (($current_chunk_size + $count) > $limit) {
                    $i++;
                    $eventIdList[$i][] = $id;
                    $current_chunk_size = $count;
                } else {
                    $current_chunk_size += $count;
                    $eventIdList[$i][] = $id;
                }
            }
        }
        if ($largest_event/$memory_scaling_factor > $memory_in_mb) {
            $this->Log = ClassRegistry::init('Log');
            $this->Log->create();
            $this->Log->saveOrFailSilently(array(
                    'org' => 'SYSTEM',
                    'model' => 'Event',
                    'model_id' => 0,
                    'email' => 'SYSTEM',
                    'action' => 'error',
                    'title' => sprintf('Event fetch potential memory exhaustion.' . PHP_EOL . 'During the fetching of events, a large event (#%s) was detected that exceeds the available PHP memory.' . PHP_EOL . 'Consider raising the PHP max_memory setting to at least %sM', $largest_event_id, ceil($largest_event/$memory_scaling_factor)),
                    'change' => null,
            ));
        }
        return $eventIdList;
    }

    /**
     * @param string $file File content
     * @param string $original_filename
     * @param int $event_id
     * @param string $format
     * @return bool
     * @throws Exception
     */
    public function add_original_file($file, $original_filename, $event_id, $format)
    {
        $distribution = $this->Attribute->defaultDistribution();
        $this->Object->create();
        $object = array(
            'name' => 'original-imported-file',
            'meta-category' => 'file',
            'description' => 'Object describing the original file used to import data in MISP.',
            'template_uuid' => '4cd560e9-2cfe-40a1-9964-7b2e797ecac5',
            'template_version' => '2',
            'event_id' => $event_id,
            'distribution' => $distribution
        );
        if (!$this->Object->save($object)) {
            throw new Exception("Could not save object for original file because of validation errors:" . json_encode($this->Object->validationErrors));
        }
        $object_id = $this->Object->id;
        $attributes = array(
            array(
                'type' => 'attachment',
                'category' => 'External analysis',
                'to_ids' => false,
                'event_id' => $event_id,
                'distribution' => $distribution,
                'object_relation' => 'imported-sample',
                'value' => $original_filename,
                'data_raw' => $file,
                'object_id' => $object_id,
                'disable_correlation' => true
            ),
            array(
                'type' => 'text',
                'category' => 'Other',
                'to_ids' => false,
                'event_id' => $event_id,
                'distribution' => $distribution,
                'object_id' => $object_id,
                'object_relation' => 'format',
                'value' => $format,
                'disable_correlation' => true
            )
        );
        $primed = $this->Attribute->primeValues($attributes);
        try {
            $saved = $this->Attribute->saveMany($attributes);
        } finally {
            $this->Attribute->releaseValues($primed);
        }
        if (!$saved) {
            throw new Exception("Could not save attributes for original file because of validation errors:" . json_encode($this->Attribute->validationErrors));
        }
        return true;
    }

    private function getRequiredTaxonomies()
    {
        $this->Taxonomy = ClassRegistry::init('Taxonomy');
        return $this->Taxonomy->find('column', array(
            'conditions' => array('Taxonomy.required' => 1, 'Taxonomy.enabled' => 1),
            'fields' => array('Taxonomy.namespace')
        ));
    }

    public function missingTaxonomies(array $event)
    {
        $requiredTaxonomies = $this->getRequiredTaxonomies();
        return $this->checkMissingTaxonomies($requiredTaxonomies, $event['EventTag']);
    }

    public function checkIfPublishable($id)
    {
        $requiredTaxonomies = $this->getRequiredTaxonomies();
        if (!empty($requiredTaxonomies)) {
            $eventTags = $this->EventTag->find('all', array(
                'conditions' => array('EventTag.event_id' => $id),
                'recursive' => -1,
                'contain' => array('Tag' => ['fields' => ['name']])
            ));
            $missing = $this->checkMissingTaxonomies($requiredTaxonomies, $eventTags);
            if (!empty($missing)) {
                return $missing;
            }
        }
        return true;
    }

    /**
     * @param array $requiredTaxonomies
     * @param array $eventTags
     * @return array
     */
    private function checkMissingTaxonomies(array $requiredTaxonomies, array $eventTags)
    {
        $missing = [];
        foreach ($requiredTaxonomies as $requiredTaxonomy) {
            $found = false;
            foreach ($eventTags as $tag) {
                $splits = $this->Taxonomy->splitTagToComponents($tag['Tag']['name']);
                if ($splits !== null && $splits['namespace'] === $requiredTaxonomy) {
                    $found = true;
                    break;
                }
            }
            if (!$found) {
                $missing[] = $requiredTaxonomy;
            }
        }
        return $missing;
    }

    public function harvestSubqueryElements($options)
    {
        $acceptedRules = array(
            'galaxy' => 1,
            'org' => array('sector', 'local', 'nationality')
        );
        $subqueryElement = array(
            'galaxy' => array(),
            'org' => array(),
        );
        foreach($options as $rule => $value) {
            $split = explode(".", $rule, 2);
            if (count($split) > 1) {
                $scope = $split[0];
                $element = $split[1];
                if (isset($acceptedRules[$scope])) {
                    if (is_array($acceptedRules[$scope]) && !in_array($element, $acceptedRules[$scope])) {
                        continue;
                    } else {
                        $subqueryElement[$scope][$element] = $value;
                    }
                }
            }
        }
        return $subqueryElement;
    }

    public function addFiltersFromSubqueryElements($filters, $subqueryElements, $user)
    {
        if (!empty($subqueryElements['galaxy'])) {
            $this->GalaxyCluster = ClassRegistry::init('GalaxyCluster');
            $tagsFromGalaxyMeta = $this->GalaxyCluster->getClusterTagsFromMeta($subqueryElements['galaxy'], $user);
            if (empty($tagsFromGalaxyMeta)) {
                $filters['eventid'] = -1;
            }
            if (!empty($filters['tags'])) {
                $filters['tags'][] = $tagsFromGalaxyMeta;
            } else {
                $filters['tags'] = $tagsFromGalaxyMeta;
            }
        }
        if (!empty($subqueryElements['org'])) {
            $Organisation = ClassRegistry::init('Organisation');
            $orgcIdsFromMeta = $Organisation->getOrgIdsFromMeta($subqueryElements['org']);
            if (!empty($filters['org'])) {
                $filters['org'][] = $orgcIdsFromMeta;
            } else {
                $filters['org'] = $orgcIdsFromMeta;
            }
        }
        return $filters;
    }

    public function addFiltersFromUserSettings($user, $filters)
    {
        $this->UserSetting = ClassRegistry::init('UserSetting');
        $defaultParameters = $this->UserSetting->getDefaultRestSearchParameters($user);
        $filters = array_replace_recursive($defaultParameters, $filters);
        return $filters;
    }

    /**
     * @param array $event
     */
    public function removeGalaxyClusterTags(array &$event)
    {
        $galaxyTagIds = array();
        foreach ($event['Galaxy'] as $galaxy) {
            foreach ($galaxy['GalaxyCluster'] as $galaxyCluster) {
                $galaxyTagIds[$galaxyCluster['tag_id']] = true;
            }
        }

        if (empty($galaxyTagIds)) {
            return;
        }

        foreach ($event['EventTag'] as $k => $eventTag) {
            if (isset($galaxyTagIds[$eventTag['tag_id']])) {
                unset($event['EventTag'][$k]);
            }
        }
    }

    /**
     * Returns all tag names attached to any elements in an event
     *
     * @param  array $event
     * @return array All tag names in the event with tag name in key and also in value
     */
    public function extractAllTagNames(array $event)
    {
        $tags = array();
        if (!empty($event['EventTag'])) {
            foreach ($event['EventTag'] as $eventTag) {
                $tagName = $eventTag['Tag']['name'];
                $tags[$tagName] = $tagName;
            }
        }
        if (!empty($event['Attribute'])) {
            foreach ($event['Attribute'] as $attribute) {
                foreach ($attribute['AttributeTag'] as $attributeTag) {
                    $tagName = $attributeTag['Tag']['name'];
                    $tags[$tagName] = $tagName;
                }
            }
        }
        if (!empty($event['Object'])) {
            foreach ($event['Object'] as $object) {
                if (!empty($object['Attribute'])) {
                    foreach ($object['Attribute'] as $attribute) {
                        foreach ($attribute['AttributeTag'] as $attributeTag) {
                            $tagName = $attributeTag['Tag']['name'];
                            $tags[$tagName] = $tagName;
                        }
                    }
                }
            }
        }
        return $tags;
    }

    /**
     * @param array $event Event with assigned `EventTag`
     * @return string
     */
    private function getEmailSubjectMarkForEvent(array $event)
    {
        $subjTag = Configure::read('MISP.email_subject_tag') ?: "tlp";
        $tagLen = strlen($subjTag);
        foreach ($event['EventTag'] as $tag) {
            $tagName = $tag['Tag']['name'];
            if (strncasecmp($subjTag, $tagName, $tagLen) === 0 && strlen($tagName) > $tagLen && ($tagName[$tagLen] === ':' || $tagName[$tagLen] === '=')) {
                if (Configure::read('MISP.email_subject_include_tag_name') === false) {
                    return trim(substr($tagName, $tagLen + 1), '"');
                } else {
                    return $tagName;
                }
            }
        }

        // default value if no match found
        return Configure::read('MISP.email_subject_TLP_string') ?: "tlp:amber";
    }

    public function getExtendingEventIdsFromEvent($user, $eventID)
    {
        $event = $this->fetchSimpleEvent($user, $eventID);
        if (!empty($event)) {
            $extendingEventIds = $this->fetchSimpleEventIds($user, ['conditions' => [
                'extends_uuid' => $event['Event']['uuid']
            ]]);
            return $extendingEventIds;
        }
        return [];
    }

    public function getExtendedEventIdsFromEvent($user, $eventID)
    {
        $childEvent = $this->fetchSimpleEvent($user, $eventID);
        if (!empty($childEvent)) {
            $extendedEventIds = $this->fetchSimpleEventIds($user, ['conditions' => [
                'uuid' => $childEvent['Event']['extends_uuid']
            ]]);
            return $extendedEventIds;
        }
        return [];
    }

    public function getEventRepublishBanStatus($eventID)
    {
        $banStatus = [
            'error' => false,
            'active' => false,
            'message' => __('Event publish is not banned')
        ];
        if (Configure::read('MISP.event_alert_republish_ban')) {
            $event = $this->find('first', array(
                    'conditions' => array('Event.id' => $eventID),
                    'recursive' => -1,
                    'fields' => array('Event.uuid')
            ));
            if (empty($event)) {
                $banStatus['error'] = true;
                $banStatus['active'] = true;
                $banStatus['message'] = __('Event not found');
                return $banStatus;
            }
            $banThresholdMinutes = intval(Configure::read('MISP.event_alert_republish_ban_threshold'));
            $banThresholdSeconds = 60 * $banThresholdMinutes;
            $redis = $this->setupRedis();
            if ($redis === false) {
                $banStatus['error'] = true;
                $banStatus['active'] = true;
                $banStatus['message'] =  __('Reason: Could not reach redis to check republish emailing ban status.');
                return $banStatus;
            }
            $redisKey = "misp:event_alert_republish_ban:{$event['Event']['uuid']}";
            $banLiftTimestamp = $redis->get($redisKey);
            if (!empty($banLiftTimestamp)) {
                $remainingMinutes = (intval($banLiftTimestamp) - time()) / 60;
                $banStatus['active'] = true;
                if (Configure::read('MISP.event_alert_republish_ban_refresh_on_retry')) {
                    $redis->multi(Redis::PIPELINE)
                        ->set($redisKey, time() + $banThresholdSeconds)
                        ->expire($redisKey, $banThresholdSeconds)
                        ->exec();
                    $banStatus['message'] = __('Reason: Event is banned from sending out emails. Ban has been refreshed and will be lifted in %smin', $banThresholdMinutes);
                } else {
                    $banStatus['message'] = __('Reason: Event is banned from sending out emails. Ban will be lifted in %smin %ssec.', floor($remainingMinutes), $remainingMinutes % 60);
                }
                return $banStatus;
            } else {
                $redis->multi(Redis::PIPELINE)
                    ->set($redisKey, time() + $banThresholdSeconds)
                    ->expire($redisKey, $banThresholdSeconds)
                    ->exec();
                return $banStatus;
            }
        }
        $banStatus['message'] = __('Emailing republishing ban setting is not enabled');
        return $banStatus;
    }

    private function __prepareEventForPubSub($id, $user, &$fullEvent)
    {
        if ($fullEvent) {
            if (empty(Configure::read('Plugin.ZeroMQ_include_attachments'))) {
                if (!empty($fullEvent[0]['Attribute'])) {
                    foreach ($fullEvent[0]['Attribute'] as $k => $attribute) {
                        if (isset($attribute['data'])) {
                            unset($fullEvent[0]['Attribute'][$k]['data']);
                        }
                    }
                }
                if (!empty($fullEvent[0]['Object'])) {
                    foreach ($fullEvent[0]['Object'] as $k => $object) {
                        if (!empty($object['Attribute'])) {
                            foreach ($object['Attribute'] as $k2 => $attribute) {
                                if (isset($attribute['data'])) {
                                    unset($fullEvent[0]['Object'][$k]['Attribute'][$k2]['data']);
                                }
                            }
                        }
                    }
                }
            }
        } else {
            $params = [
                'eventid' => $id
            ];
            if (Configure::read('Plugin.ZeroMQ_include_attachments')) {
                $params['includeAttachments'] = 1;
            }
            $fullEvent = $this->fetchEvent($user, $params);
        }
        return $fullEvent;
    }

    public function publishEventToZmq($id, $user, &$fullEvent)
    {
        $fullEvent = $this->__prepareEventForPubSub($id, $user, $fullEvent);
        if (!empty($fullEvent)) {
            $pubSubTool = $this->getPubSubTool();
            $pubSubTool->publishEvent($fullEvent[0], 'publish');
        }
    }

    public function publishEventToKafka($id, $user, &$fullEvent, $kafkaTopic)
    {
        $fullEvent = $this->__prepareEventForPubSub($id, $user, $fullEvent);
        if (!empty($fullEvent)) {
            $kafkaPubTool = $this->getKafkaPubTool();
            $kafkaPubTool->publishJson($kafkaTopic, $fullEvent[0], 'publish');
        }
    }

    /**
     * Event JSON is also the import and pull format: it carries every Note,
     * Opinion and Relationship hanging off the analyst data it holds.
     */
    public function attachAnalystDataClosure(array $user, array &$event): void
    {
        App::uses('AnalystDataClosureTool', 'Tools');
        AnalystDataClosureTool::complete(
            $event,
            ['Attribute' => [], 'Object' => ['Attribute' => []], 'EventReport' => []],
            function ($type, array $uuids) use ($user) {
                return ClassRegistry::init($type)->fetchForExport($user, $uuids);
            }
        );
    }

    public function captureAnalystData($user, $data, $parentObjectType, $parentObjectUUID)
    {
        $this->Note = ClassRegistry::init('Note');
        $this->Opinion = ClassRegistry::init('Opinion');
        $this->Relationship = ClassRegistry::init('Relationship');
        foreach ($this->Note::ANALYST_DATA_TYPES as $type) {
            if (!empty($data[$type])) {
                foreach ($data[$type] as $analystData) {
                    $analystData['note_type_name'] = $type;
                    if (empty($analystData['object_type'])) {
                        $analystData['object_type'] = $parentObjectType;
                    }
                    if (empty($analystData['object_uuid']) && $analystData['object_type'] === $parentObjectType) {
                        $analystData['object_uuid'] = $parentObjectUUID;
                    }
                    $this->{$type}->captureAnalystData($user, $analystData);
                }
            }
        }
    }

    public function runWorkflow($event_id, $workflow_ids, $env_vars)
    {
        $this->Workflow = ClassRegistry::init('Workflow');
        $payload = [
            'eventid' => [$event_id],
        ];
        $all_results = [
            'success_count' => 0,
            'error_count' => 0,
            'error_messages' => [],
        ];
        foreach ($workflow_ids as $workflow_id) {
            if (!$this->Workflow->isAdHocWorkflow($workflow_id)) {
                throw new MethodNotAllowedException("Can only run a Ad-Hoc Workflow");
            }
            $errors = [];
            $result = $this->Workflow->executeWorkflow($workflow_id, $payload, $errors, $env_vars);
            if (!empty($result['success'])) {
                $all_results['success_count'] += 1;
            } else {
                $all_results['error_count'] += 1;
                $all_results['error_messages'][] = $result['message'];
            }
        }
        return $all_results;
    }

    public function getTrendsForTags(array $user, array $eventFilters=[], int $baseDayRange, int $rollingWindows=3, $tagFilterPrefixes=null): array
    {
        $fullDayNumber = $baseDayRange + $baseDayRange * $rollingWindows;
        $fullRange = $this->resolveTimeDelta($fullDayNumber . 'd');
        $eventFilters['last'] = $fullRange . 'd';
        $eventFilters['order'] = 'timestamp DESC';
        $events = $this->fetchEvent($user, $eventFilters);
        App::uses('TrendingTool', 'Tools');
        $trendingTool = new TrendingTool($this);
        $trendAnalysis = $trendingTool->getTrendsForTags($events, $baseDayRange, $rollingWindows, $tagFilterPrefixes);
        $clusteredTags = $trendAnalysis['clustered_tags'];
        $trendAnalysis = $trendAnalysis['trend_analysis'];
        return [
            'clustered_tags' => $trendAnalysis,
            'clustered_events' => $clusteredTags['eventNumberPerRollingWindow'],
            'all_tags' => $clusteredTags['allTagsPerPrefix'],
            'all_timestamps' => array_keys($clusteredTags['eventNumberPerRollingWindow']),
        ];
    }

    public function getTrendsForTagsFromEvents(array $events, int $baseDayRange, int $rollingWindows=3, $tagFilterPrefixes=null): array
    {
        $oldestTimestamp = $this->resolveTimeDelta($baseDayRange + $baseDayRange * $rollingWindows . 'd');
        $events = array_filter($events, function($event) use ($oldestTimestamp) { // Filter out events having old modification compared to their publish_timestamp
            return $event['Event']['timestamp'] >= $oldestTimestamp;
        });
        App::uses('TrendingTool', 'Tools');
        $trendingTool = new TrendingTool($this);
        $trendAnalysis = $trendingTool->getTrendsForTags($events, $baseDayRange, $rollingWindows, $tagFilterPrefixes);
        $clusteredTags = $trendAnalysis['clustered_tags'];
        $trendAnalysis = $trendAnalysis['trend_analysis'];
        return [
            'clustered_tags' => $trendAnalysis,
            'clustered_events' => $clusteredTags['eventNumberPerRollingWindow'],
            'tag_counts' => $clusteredTags['tagsPerRollingWindow'],
            'all_tags' => $clusteredTags['allTagsPerPrefix'],
            'all_timestamps' => array_keys($clusteredTags['eventNumberPerRollingWindow']),
        ];
    }

    public function extractRelatedCourseOfActions(array $events): array
    {
        $mitre_attack_galaxy_type = 'mitre-attack-pattern';
        $mitre_coa_galaxy_type = 'mitre-course-of-action';
        $allowedRelationTypes = ['mitigates'];
        $coa = [];
        foreach ($events as $event) {
            foreach ($event['Galaxy'] as $galaxy) {
                foreach ($galaxy['GalaxyCluster'] as $cluster) {
                    foreach ($cluster['GalaxyClusterRelation'] as $relation) {
                        if (in_array($relation['referenced_galaxy_cluster_type'], $allowedRelationTypes) && ($relation['TargetCluster']['type'] ?? null) == $mitre_coa_galaxy_type) {
                            if (!isset($coa[$relation['TargetCluster']['tag_name']])) {
                                $coa[$relation['TargetCluster']['tag_name']] = $relation['TargetCluster'];
                                $coa[$relation['TargetCluster']['tag_name']]['occurrence'] = 0;
                                $coa[$relation['TargetCluster']['tag_name']]['techniques'] = [];
                            }
                            $coa[$relation['TargetCluster']['tag_name']]['occurrence'] += 1;
                            if ($cluster['type'] == $mitre_attack_galaxy_type) {
                                $coa[$relation['TargetCluster']['tag_name']]['techniques'][$cluster['tag_name']] = $cluster;
                            }
                        }
                    }
                    if (!empty($cluster['TargetingClusterRelation'])) {
                        foreach ($cluster['TargetingClusterRelation'] as $relation) {
                            if (in_array($relation['referenced_galaxy_cluster_type'], $allowedRelationTypes) && $relation['GalaxyCluster']['type'] == $mitre_coa_galaxy_type) {
                                if (!isset($coa[$relation['GalaxyCluster']['tag_name']])) {
                                    $coa[$relation['GalaxyCluster']['tag_name']] = $relation['GalaxyCluster'];
                                    $coa[$relation['GalaxyCluster']['tag_name']]['techniques'] = [];
                                    $coa[$relation['GalaxyCluster']['tag_name']]['occurrence'] = 0;
                                }
                                $coa[$relation['GalaxyCluster']['tag_name']]['occurrence'] += 1;
                                if ($cluster['type'] == $mitre_attack_galaxy_type
                                ) {
                                    $coa[$relation['GalaxyCluster']['tag_name']]['techniques'][$cluster['tag_name']] = $cluster;
                                }
                            }
                        }
                    }
                }
            }
        }
        uasort($coa, function ($a, $b) {
            return $a['occurrence'] > $b['occurrence'] ? -1 : 1;
        });

        return $coa;
    }
}
