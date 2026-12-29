<?php
App::uses('AppModel', 'Model');
App::uses('CorrelationHostTool', 'Tools');

/**
 * @property MispAttribute $Attribute
 * @property Event $Event
 * @property CorrelationValue $CorrelationValue
 * @method saveCorrelations(array $correlations)
 * @method createCorrelationEntry(string $value, array $a, array $b)
 * @method runBeforeSaveCorrelation(array $attribute)
 * @method fetchRelatedEventIds(array $user, int $eventId, array $sgids, bool $excludeNonCorrelating = false)
 * @method getFieldRules
 * @method getContainRules($filter = null)
 * @method updateContainedCorrelations(array $data, string $type, array $options = [])
 * @method purgeCorrelations(int $evenId = null)
 * @method getTableName()
 */
class Correlation extends AppModel
{
    const CACHE_NAME = 'misp:top_correlations',
        CACHE_AGE = 'misp:top_correlations_age';

    public $belongsTo = array(
        'Attribute' => [
            'className' => 'MispAttribute',
            'foreignKey' => 'attribute_id'
        ],
        'Event' => array(
            'className' => 'Event',
            'foreignKey' => 'event_id'
        ),
        'CorrelationValue' => [
            'className' => 'CorrelationValue',
            'foreignKey' => 'value_id'
        ]
    );

    public $validEngines = [
        'Default' => 'default_correlations',
        'NoAcl' => 'no_acl_correlations',
        'OnDemand' => false,
        'Legacy' => 'correlations'
    ];

    public $actsAs = array(
        'Containable'
    );

    /** @var array */
    private $exclusions;

    /** @var bool */
    private $advancedCorrelationEnabled;

    /** @var array */
    private $cidrListCache;

    private $containCache = [];

    /** @var OverCorrelatingValue */
    public $OverCorrelatingValue;

    /** @var CorrelationRule */
    public $CorrelationRule;

    private $engine = null;

    public $virtualTable = false;

    public function __construct($id = false, $table = null, $ds = null)
    {
        parent::__construct($id, $table, $ds);
        $correlationEngine = $this->getCorrelationModelName();
        if ($correlationEngine !== 'NoAcl' && $correlationEngine !== 'OnDemand') {
            $this->bindModel(
                [
                    'belongsTo' => [
                        'Object' => [
                            'className' => 'Object',
                            'foreignKey' => 'object_id'
                        ]
                    ]
                ]
            );
        }
        $deadlockAvoidance = Configure::read('MISP.deadlock_avoidance') ?: false;
        // load the currently used correlation engine
        $this->Behaviors->load($correlationEngine . 'Correlation', ['deadlockAvoidance' => $deadlockAvoidance]);
        // getTableName() needs to be implemented by the engine - this points us to the table to be used
        $this->useTable = $this->getTableName();
        $this->advancedCorrelationEnabled = (bool)Configure::read('MISP.enable_advanced_correlations');
        // load the overcorrelatingvalue model for chaining
        $this->OverCorrelatingValue = ClassRegistry::init('OverCorrelatingValue');
        // load the correlationRule model
        $this->CorrelationRule = ClassRegistry::init('CorrelationRule');
    }

    public function correlateValueRouter($value)
    {
        if (Configure::read('MISP.background_jobs')) {

            /** @var Job $job */
            $job = ClassRegistry::init('Job');
            $jobId = $job->createJob(
                'SYSTEM',
                Job::WORKER_DEFAULT,
                'correlateValue',
                $value,
                'Recorrelating'
            );

            $this->getBackgroundJobsTool()->enqueue(
                BackgroundJobsTool::DEFAULT_QUEUE,
                BackgroundJobsTool::CMD_EVENT,
                [
                    'correlateValue',
                    $value,
                    $jobId
                ],
                true,
                $jobId
            );

            return true;
        } else {
            return $this->correlateValue($value);
        }
    }

        /**
     * @return int|bool
     * @throws Exception
     */
    public function generateCorrelationRouter($eventId = null)
    {
        if (Configure::read('MISP.background_jobs')) {
            /** @var Job $job */
            $job = ClassRegistry::init('Job');
            $jobId = $job->createJob(
                'SYSTEM',
                Job::WORKER_DEFAULT,
                'generateCorrelation',
                '',
                $eventId ? __('Starting the recorrelation of event #%d.', $eventId) : 'Starting full recorrelation.'
            );

            $this->getBackgroundJobsTool()->enqueue(
                BackgroundJobsTool::DEFAULT_QUEUE,
                BackgroundJobsTool::CMD_ADMIN,
                [
                    'jobGenerateCorrelation',
                    $jobId,
                    $eventId
                ],
                true,
                $jobId
            );

            return $jobId;
        } else {
            $this->generateCorrelation(false, $eventId);
            return true;
        }
    }

    /**
     * Generate correlation for given attributes or events.
     *
     * @param int|false $jobId
     * @param int|false $eventId
     * @param int|false $attributeId
     * @return int Number of processed attributes
     * @throws Exception
     */
    public function generateCorrelation($jobId = false, $eventId = false, $attributeId = false)
    {
        if ($this->onDemandEngine()) {
            return true;
        }
        $this->purgeCorrelations($eventId);

        $this->FuzzyCorrelateSsdeep = ClassRegistry::init('FuzzyCorrelateSsdeep');
        $this->FuzzyCorrelateSsdeep->purge($eventId, $attributeId);

        if (empty($eventId) && empty($attributeId)) {
            $this->OverCorrelatingValue->truncateTable();
        }

        if (!$eventId) {
            $eventIds = $this->Event->find('column', [
                'fields' => ['Event.id'],
                'conditions' => ['Event.disable_correlation' => 0],
            ]);
            $full = true;
            $this->virtualTable = $this->CorrelationRule->generateVirtualTable();
        } else {
            $eventIds = [$eventId];
            $full = false;
        }
        $attributeCount = 0;
        if (Configure::read('MISP.background_jobs') && $jobId) {
            $this->Job = ClassRegistry::init('Job');
            $this->Job->id = $jobId;
            if (!$this->Job->exists()) {
                $jobId = false;
            }
        } else {
            $jobId = false;
        }

        if (!empty($eventIds)) {
            $eventCount = count($eventIds);
            foreach ($eventIds as $j => $currentEventId) {
                $attributeCount += $this->iteratedCorrelation(
                    $jobId,
                    $full,
                    $attributeId,
                    $eventCount,
                    $currentEventId,
                    $j
                );
            }
        }
        if ($jobId) {
            $this->Job->saveStatus($jobId, true);
        }
        return $attributeCount;
    }

    /**
     * @param int|false $jobId
     * @param bool $full
     * @param int $attributeId
     * @param int $eventCount
     * @param int $eventId
     * @param int $j
     * @return int
     * @throws Exception
     */
    private function iteratedCorrelation(
        $jobId = false,
        $full = false,
        $attributeId = null,
        $eventCount = null,
        $eventId = null,
        $j = 0
    )
    {
        if ($jobId) {
            $message = $attributeId ? __('Correlating Attribute %s', $attributeId) : __('Correlating Event %s (%s MB used)', $eventId, intval(memory_get_usage() / 1024 / 1024));
            $this->Job->saveProgress($jobId, $message, !empty($eventCount) ? ($j / $eventCount) * 100 : 0);
        }
        $attributeConditions = [
            'Attribute.deleted' => 0,
            'Attribute.disable_correlation' => 0,
            'Attribute.type NOT IN' => MispAttribute::NON_CORRELATING_TYPES,
        ];
        if ($eventId) {
            $attributeConditions['Attribute.event_id'] = $eventId;
            $event = $this->Event->find('first', [
                'conditions' => ['Event.id' => $eventId],
                'recursive' => -1,
                'fields' => $this->getContainRules('Event')['fields'],
            ]);
            if (empty($event)) {
                return 0; // event not found, skip
            }
        } else {
            $event = false;
        }
        if ($attributeId) {
            $attributeConditions['Attribute.id'] = $attributeId;
        }

        $chunk_size = Configure::check('MISP.correlation_chunk_size') ? Configure::read('MISP.correlation_chunk_size') : 5000;
        $continue = true;
        $last_id = 0;
        $attributeCount = 0;
        while ($continue) {
            $attributes = $this->Attribute->fetchAttributesInChunksSingle($attributeConditions, $this->getFieldRules(), false, $chunk_size, $last_id, $continue);
            $attributeCount += count($attributes);
            foreach ($attributes as $attribute) {
                $this->afterSaveCorrelation($attribute['Attribute'], $full, $event);
            }
        }
        // Generating correlations can take long time, so clear caches after each event to refresh them
        $this->cidrListCache = null;
        $this->OverCorrelatingValue->cleanCache();
        $this->containCache = [];

        return $attributeCount;
    }

    /**
     * @param array $attribute Simple attribute array
     * @return array|null
     */
    private function __buildAdvancedCorrelationConditions($attribute)
    {
        if (!$this->advancedCorrelationEnabled) {
            return null;
        }

        if (in_array($attribute['Attribute']['type'], ['ip-src', 'ip-dst', 'ip-src|port', 'ip-dst|port'], true)) {
            return $this->cidrCorrelation($attribute);
        } else if ($attribute['Attribute']['type'] === 'ssdeep' && function_exists('ssdeep_fuzzy_compare')) {
            return $this->ssdeepCorrelation($attribute);
        }
        return null;
    }

    private function __addAdvancedCorrelations($correlatingAttribute)
    {
        if (!$this->advancedCorrelationEnabled) {
            return [];
        }
        $extraConditions = $this->__buildAdvancedCorrelationConditions(
            $correlatingAttribute
        );
        $correlations = [];
        if (!empty($extraConditions)) {
            $correlations = $this->Attribute->find('all', [
                'conditions' => [
                    'AND' => $extraConditions,
                    'NOT' => [
                        'Attribute.type' =>
                            MispAttribute::NON_CORRELATING_TYPES,
                    ],
                    'Attribute.disable_correlation' => 0,
                    'Event.disable_correlation' => 0,
                    'Attribute.deleted' => 0
                ],
                'recursive' => -1,
                'fields' => $this->getFieldRules(),
                'contain' => $this->getContainRules(),
                'order' => [],
            ]);
        }
        return array_merge(
            $correlations,
            $this->__findHostCorrelations($correlatingAttribute)
        );
    }

    /**
     * Find candidate attributes that share a DNS or IP host relationship.
     * SQL narrows the candidate set; CorrelationHostTool performs the exact
     * structural check so values in URL paths, queries, or user-info do not
     * correlate.
     *
     * @param array $attribute Attribute and optional Event/Object data
     * @param array $conditions Additional target Attribute conditions
     * @return array
     */
    private function __findHostCorrelations(
        array $attribute,
        array $conditions = []
    ) {
        if (!CorrelationHostTool::supportsType(
            $attribute['Attribute']['type']
        )) {
            return [];
        }

        $searchValues = CorrelationHostTool::candidateSearchValues(
            $attribute['Attribute']
        );
        if (empty($searchValues)) {
            return [];
        }

        $valueConditions = [];
        foreach ($searchValues as $searchValue) {
            $escapedSearchValue = addcslashes($searchValue, '\\%_');
            $valueConditions[] = [
                'Attribute.value1 LIKE' =>
                    '%' . $escapedSearchValue . '%',
            ];
            $valueConditions[] = ['Attribute.value2' => $searchValue];
        }
        $baseConditions = [
            'Attribute.type' => CorrelationHostTool::supportedTypes(),
            'Attribute.disable_correlation' => 0,
            'Event.disable_correlation' => 0,
            'Attribute.deleted' => 0,
            'OR' => $valueConditions,
        ];
        if (!empty($conditions)) {
            $baseConditions = ['AND' => [$baseConditions, $conditions]];
        }

        $candidates = $this->Attribute->find('all', [
            'conditions' => $baseConditions,
            'recursive' => -1,
            'fields' => $this->getFieldRules(),
            'contain' => $this->getContainRules(),
            'order' => [],
        ]);

        $matches = [];
        foreach ($candidates as $candidate) {
            $value = CorrelationHostTool::correlationValue(
                $attribute['Attribute'],
                $candidate['Attribute']
            );
            if ($value === null ||
                $this->__preventExcludedCorrelations($value)) {
                continue;
            }
            $candidate['AdvancedCorrelation']['value'] = $value;
            $matches[] = $candidate;
        }
        return $matches;
    }

    /**
     * @param array $attribute Attribute and optional Event/Object data
     * @param bool $full Whether a full re-correlation is running
     * @return array
     */
    private function __buildHostCorrelationEntries(array $attribute, $full)
    {
        if (!$this->advancedCorrelationEnabled ||
            !CorrelationHostTool::supportsType(
                $attribute['Attribute']['type']
            )) {
            return [];
        }

        $conditions = [
            'Attribute.event_id !=' => $attribute['Attribute']['event_id'],
        ];
        if ($full) {
            $conditions['Attribute.id >'] = $attribute['Attribute']['id'];
        }
        $conditions = $this->CorrelationRule->attachCustomCorrelationRules(
            $attribute,
            $conditions
        );
        $matches = $this->__findHostCorrelations($attribute, $conditions);
        $matchesByValue = [];
        foreach ($matches as $match) {
            $value = $match['AdvancedCorrelation']['value'];
            $matchesByValue[$value][] = $match;
        }

        $correlations = [];
        $correlationLimit = $this->OverCorrelatingValue->getLimit();
        foreach ($matchesByValue as $value => $valueMatches) {
            if ($full && $this->OverCorrelatingValue->isBlocked($value)) {
                continue;
            }
            if (count($valueMatches) > $correlationLimit) {
                $this->OverCorrelatingValue->block($value);
                continue;
            }
            if (!$full &&
                !isset(
                    $attribute['Attribute']['skip_overcorrelation_unblock']
                )) {
                $this->OverCorrelatingValue->unblock($value);
            }

            foreach ($valueMatches as $match) {
                unset($match['AdvancedCorrelation']);
                if ($attribute['Attribute']['id'] >
                    $match['Attribute']['id']) {
                    $correlations[] = $this->createCorrelationEntry(
                        $value,
                        $attribute,
                        $match
                    );
                } else {
                    $correlations[] = $this->createCorrelationEntry(
                        $value,
                        $match,
                        $attribute
                    );
                }
            }
        }
        return $correlations;
    }

    private function __getMatchingAttributes($value)
    {
        // stupid hack to allow statically retrieving the constants
        ClassRegistry::init('MispAttribute');
        $conditions = [
            'OR' => [
                'Attribute.value1' => $value,
                'AND' => [
                    'Attribute.value2' => $value,
                    'NOT' => ['Attribute.type' => MispAttribute::PRIMARY_ONLY_CORRELATING_TYPES]
                ]
            ],
            'NOT' => [
                'Attribute.type' => MispAttribute::NON_CORRELATING_TYPES,
            ],
            'Attribute.disable_correlation' => 0,
            'Event.disable_correlation' => 0,
            'Attribute.deleted' => 0
        ];
        $correlatingAttributes = $this->Attribute->find('all', [
            'conditions' => $conditions,
            'recursive' => -1,
            'fields' => $this->getFieldRules(),
            'contain' => $this->getContainRules(),
            'order' => [],
        ]);
        return $correlatingAttributes;
    }

    public function correlateValue($value, $jobId = false)
    {
        if ($this->onDemandEngine()) {
            return true;
        }
        $correlatingAttributes = $this->__getMatchingAttributes($value);
        $count = count($correlatingAttributes);
        $correlations = [];
        if ($jobId) {
            if (empty($this->Job)) {
                $this->Job = ClassRegistry::init('Job');
            }
            $job = $this->Job->find('first', [
                'recursive' => -1,
                'conditions' => ['id' => $jobId]
            ]);
            if (empty($job)) {
                $jobId = false;
            }
        }
        foreach ($correlatingAttributes as $k => $correlatingAttribute) {
            foreach ($correlatingAttributes as $correlatingAttribute2) {
                if ($correlatingAttribute['Attribute']['event_id'] === $correlatingAttribute2['Attribute']['event_id']) {
                    continue;
                }
                $correlations[] = $this->createCorrelationEntry($value, $correlatingAttribute, $correlatingAttribute2);
            }
            $extraCorrelations = $this->__addAdvancedCorrelations($correlatingAttribute);
            if (!empty($extraCorrelations)) {
                foreach ($extraCorrelations as $extraCorrelation) {
                    if ($correlatingAttribute['Attribute']['event_id'] === $extraCorrelation['Attribute']['event_id']) {
                        continue;
                    }
                    $correlationValue =
                        $extraCorrelation['AdvancedCorrelation']['value'] ??
                        $value;
                    unset($extraCorrelation['AdvancedCorrelation']);
                    $correlations[] = $this->createCorrelationEntry(
                        $correlationValue,
                        $correlatingAttribute,
                        $extraCorrelation
                    );
                    //$correlations = $this->createCorrelationEntry($value, $extraCorrelation, $correlatingAttribute, $correlations);
                }
            }
            if ($jobId && $k % 100 === 0) {
                $this->Job->saveProgress($jobId, __('Correlating Attributes based on value. %s attributes correlated out of %s.', $k, $count), floor(100 * $k / $count));
            }
        }
        if (empty($correlations)) {
            return true;
        }
        return $this->__saveCorrelations($correlations);
    }

    /**
     * @param array $correlations
     * @return array|bool|bool[]|mixed
     */
    private function __saveCorrelations(array $correlations)
    {
        // An attribute reaching another through both of its values yields the same row twice,
        // and one duplicate fails the whole multi-row insert.
        $unique = [];
        foreach ($correlations as $correlation) {
            $unique[serialize($correlation)] = $correlation;
        }
        $correlations = array_values($unique);
        try {
            return $this->saveCorrelations($correlations);
        } catch (Exception $e) {
            // Correlations may fail for different reasons, such as the correlation already existing. We don't care and don't want to break the process
            return true;
        }
    }

    public function beforeSaveCorrelation(array $attribute)
    {
        $this->runBeforeSaveCorrelation($attribute);
    }

    /**
     * @param string $scope
     * @param int $id
     * @return bool|array Returns array if object is found, false if object doesn't exists or true if object is not required
     */
    private function __cachedGetContainData($scope, $id)
    {
        $rules = $this->getContainRules($scope);
        if (!empty($rules)) {
            if (!isset($this->containCache[$scope][$id])) {
                $temp = $this->Attribute->$scope->find('first', array(
                    'recursive' => -1,
                    'fields' => $rules['fields'],
                    'conditions' => ['id' => $id],
                    'order' => array(),
                ));
                if (empty($temp)) {
                    return false;
                }
                return $this->containCache[$scope][$id] = $temp[$scope];
            }
            return $this->containCache[$scope][$id];
        }

        return true;
    }

    /**
     * @param array $a
     * @param bool $full
     * @param array|false $event
     * @return array|bool|bool[]|mixed
     * @throws Exception
     */
    public function afterSaveCorrelation($a, $full = false, $event = false)
    {
        if ($this->onDemandEngine()) {
            return true;
        }
        $a = ['Attribute' => $a];
        if (!empty($a['Attribute']['disable_correlation']) || Configure::read('MISP.completely_disable_correlation')) {
            return true;
        }
        // Don't do any correlation if the type is a non correlating type
        if (in_array($a['Attribute']['type'], MispAttribute::NON_CORRELATING_TYPES, true)) {
            return true;
        }
        if (!$event) {
            $a['Event'] = $this->__cachedGetContainData('Event', $a['Attribute']['event_id']);
            if (!$a['Event']) {
                // orphaned attribute, do not correlate
                return true;
            }
        } else {
            $a['Event'] = $event['Event'];
        }
        if (!empty($a['Event']['disable_correlation'])) {
            return true;
        }
        /* 
         *Removed this check for now, it assumed that correlation rules COMPLETELY blocked correlation, which is not the case.
        if (!$this->CorrelationRule->canCorrelate($a)) {
            return true;
        }
        */
        // generate additional correlating attribute list based on the advanced correlations
        if (!$this->__preventExcludedCorrelations($a['Attribute']['value1'])) {
            $extraConditions = $this->__buildAdvancedCorrelationConditions($a);
            $correlatingValues = [$a['Attribute']['value1']];
        } else {
            $extraConditions = null;
            $correlatingValues = [];
        }
        if (!empty($a['Attribute']['value2']) && !in_array($a['Attribute']['type'], MispAttribute::PRIMARY_ONLY_CORRELATING_TYPES, true) && !$this->__preventExcludedCorrelations($a['Attribute']['value2'])) {
            $correlatingValues[] = $a['Attribute']['value2'];
        }
        if (empty($correlatingValues)) {
            return true;
        }
        if (!empty($a['Attribute']['object_id'])) {
            $a['Object'] = $this->__cachedGetContainData('Object', $a['Attribute']['object_id']);
            if (!$a['Object']) {
                // orphaned attribute, do not correlate
                return true;
            }
        }
        $correlations = [];
        foreach ($correlatingValues as $cV) {
            if ($cV === null) {
                continue;
            }
            if ($full && $this->OverCorrelatingValue->isBlocked($cV)) {
                continue; // skip already blocked values when doing full correlation
            }
            $conditions = [
                'Attribute.type NOT IN' => MispAttribute::NON_CORRELATING_TYPES,
                'Attribute.event_id !=' => $a['Attribute']['event_id'],
                'Attribute.disable_correlation' => 0,
                'Event.disable_correlation' => 0,
                'Attribute.deleted' => 0,
            ];
            if ($full) {
                // On a full correlation, only correlate with attributes that have a higher ID to avoid duplicate correlations
                $conditions['Attribute.id >'] = $a['Attribute']['id'];
            }
            $correlationLimit = $this->OverCorrelatingValue->getLimit();

            $conditions = $this->CorrelationRule->attachCustomCorrelationRules($a, $conditions);
            $conditions1 = $conditions2 = $conditions;

            $conditions1['Attribute.value1'] = $cV;
            $conditions2[] = [
                'AND' => [
                    'Attribute.value2' => $cV,
                    'NOT' => ['Attribute.type' => MispAttribute::PRIMARY_ONLY_CORRELATING_TYPES]
                ]
            ];
            $correlatingAttributes1 = $this->Attribute->find('all', [
                'conditions' => $conditions1,
                'recursive' => -1,
                'fields' => $this->getFieldRules(),
                'contain' => $this->getContainRules(),
                'order' => [],
                'callbacks' => 'before', // memory leak fix
                // let's fetch the limit +1 - still allows us to detect overcorrelations, but we'll also never need more
                'limit' => empty($correlationLimit) ? null : ($correlationLimit+1)
            ]);

            $correlatingAttributes2 = $this->Attribute->find('all', [
                'conditions' => $conditions2,
                'recursive' => -1,
                'fields' => $this->getFieldRules(),
                'contain' => $this->getContainRules(),
                'order' => [],
                'callbacks' => 'before', // memory leak fix
                // let's fetch the limit +1 - still allows us to detect overcorrelations, but we'll also never need more
                'limit' => empty($correlationLimit) ? null : ($correlationLimit+1)
            ]);
            if (!empty($extraConditions)) {
                $correlatingAttributes3 = $this->Attribute->find('all', [
                    'conditions' => $extraConditions,
                    'recursive' => -1,
                    'fields' => $this->getFieldRules(),
                    'contain' => $this->getContainRules(),
                    'order' => [],
                    'callbacks' => 'before', // memory leak fix
                    // let's fetch the limit +1 - still allows us to detect overcorrelations, but we'll also never need more
                    'limit' => empty($correlationLimit) ? null : ($correlationLimit+1)
                ]);
                $correlatingAttributes = array_merge($correlatingAttributes1, $correlatingAttributes2, $correlatingAttributes3);
                unset($correlatingAttributes1, $correlatingAttributes2, $correlatingAttributes3);
            } else {
                $correlatingAttributes = array_merge($correlatingAttributes1, $correlatingAttributes2);
                unset($correlatingAttributes1, $correlatingAttributes2);
            }

            // Let's check if we don't have a case of an over-correlating attribute
            $count = count($correlatingAttributes);
            if ($count > $correlationLimit) {
                // If we have more correlations for the value than the limit, set the block entry and stop the correlation process
                $this->OverCorrelatingValue->block($cV);
                return true;
            } else if ($count !== 0 && !$full && !isset($a['Attribute']['skip_overcorrelation_unblock'])) {
                // If we have fewer hits than the limit, proceed with the correlation, but first make sure we remove any existing blockers
                // Added the skip_correlation flag as a reason to skip over this, we're receiving an event that in itself contains more than the limit in correlations. Let's not unblock any values in this case.
                $this->OverCorrelatingValue->unblock($cV);
            }
            foreach ($correlatingAttributes as $b) {
                if (isset($b['Attribute']['value1'])) {
                    // TODO: Currently it is hard to check if value1 or value2 correlated, so we check value2 and if not, it is value1
                    $value = $cV === $b['Attribute']['value2'] ? $b['Attribute']['value2'] : $b['Attribute']['value1'];
                } else {
                    $value = $cV;
                }
                if ($a['Attribute']['id'] > $b['Attribute']['id']) {
                    $correlations[] = $this->createCorrelationEntry($value, $a, $b);
                } else {
                    $correlations[] = $this->createCorrelationEntry($value, $b, $a);
                }
            }
        }
        $correlations = array_merge(
            $correlations,
            $this->__buildHostCorrelationEntries($a, $full)
        );
        if (empty($correlations)) {
            return true;
        }
        return $this->__saveCorrelations($correlations);
    }

    /**
     * @param string $value
     * @return bool True if attribute value is excluded
     */
    private function __preventExcludedCorrelations($value)
    {
        if ($this->exclusions === null) {
            try {
                $this->exclusions = RedisTool::init()->sMembers('misp:correlation_exclusions');
            } catch (Exception $e) {
                return false;
            }
        } else if (empty($this->exclusions)) {
            return false;
        }

        foreach ($this->exclusions as $exclusion) {
            if (!empty($exclusion)) {
                $firstChar = $exclusion[0];
                $lastChar = substr($exclusion, -1);
                if ($firstChar === '%' && $lastChar === '%') {
                    $exclusion = substr($exclusion, 1, -1);
                    if (str_contains($value, $exclusion)) {
                        return true;
                    }
                } else if ($firstChar === '%') {
                    $exclusion = substr($exclusion, 1);
                    if (str_ends_with($value, $exclusion)) {
                        return true;
                    }
                } else if ($lastChar === '%') {
                    $exclusion = substr($exclusion, 0, -1);
                    if (str_starts_with($value, $exclusion)) {
                        return true;
                    }
                } else {
                    if ($value === $exclusion) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    /**
     * @param array $attribute Simple attribute array
     * @return array[]|false
     */
    private function ssdeepCorrelation($attribute)
    {
        if (!isset($this->FuzzyCorrelateSsdeep)) {
            $this->FuzzyCorrelateSsdeep = ClassRegistry::init('FuzzyCorrelateSsdeep');
        }
        $value = $attribute['Attribute']['value1'];
        $fuzzyIds = $this->FuzzyCorrelateSsdeep->query_ssdeep_chunks($value, $attribute['Attribute']['id']);
        if (!empty($fuzzyIds)) {
            $ssdeepIds = $this->Attribute->find('list', array(
                'recursive' => -1,
                'conditions' => array(
                    'Attribute.type' => 'ssdeep',
                    'Attribute.id' => $fuzzyIds
                ),
                'fields' => array('Attribute.id', 'Attribute.value1')
            ));
            $threshold = Configure::read('MISP.ssdeep_correlation_threshold') ?: 40;
            $attributeIds = [];
            foreach ($ssdeepIds as $attributeId => $v) {
                $ssdeepValue = ssdeep_fuzzy_compare($value, $v);
                if ($ssdeepValue >= $threshold) {
                    $attributeIds[] = $attributeId;
                }
            }
            return ['Attribute.id' => $attributeIds];
        }
        return false;
    }

    /**
     * @param array $attribute Simple attribute array
     * @return array|array[][]
     */
    private function cidrCorrelation($attribute)
    {
        $ipValues = array();
        $ip = $attribute['Attribute']['value1'];
        if (str_contains($ip, '/')) { // IP is CIDR
            list($networkIp, $mask) = explode('/', $ip);
            $ip_version = filter_var($networkIp, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) ? 4 : 6;
            if ($this->isCidrTooBroad($ip_version, $mask)) {
                return [];
            }

            $conditions = array(
                'type' => array('ip-src', 'ip-dst', 'ip-src|port', 'ip-dst|port'),
                'value1 NOT LIKE' => '%/%', // do not return CIDR, just plain IPs
                'disable_correlation' => 0,
                'deleted' => 0,
            );

            if ($this->isMysql()) {
                // Massive speed up for CIDR correlation. Instead of testing all in PHP, database can do that work much
                // faster. But these methods are just supported by MySQL.
                if ($ip_version === 4) {
                    $startIp = ip2long($networkIp) & ((-1 << (32 - $mask)));
                    $endIp = $startIp + pow(2, (32 - $mask)) - 1;
                    // Just fetch IP address that fit in CIDR range.
                    $conditions['INET_ATON(value1) BETWEEN ? AND ?'] = array($startIp, $endIp);

                    // Just fetch IPv4 address that starts with given prefix. This is fast, because value1 is indexed.
                    // This optimisation is possible just to mask bigger than 8 bites.
                    if ($mask >= 8) {
                        $ipv4Parts = explode('.', $networkIp);
                        $ipv4Parts = array_slice($ipv4Parts, 0, intval($mask / 8));
                        $prefix = implode('.', $ipv4Parts);
                        $conditions['value1 LIKE'] = $prefix . '%';
                    }
                } else {
                    $conditions[] = 'IS_IPV6(value1)';
                    // Just fetch IPv6 address that starts with given prefix. This is fast, because value1 is indexed.
                    if ($mask >= 16) {
                        $ipv6Parts = explode(':', rtrim($networkIp, ':'));
                        $ipv6Parts = array_slice($ipv6Parts, 0, intval($mask / 16));
                        $prefix = implode(':', $ipv6Parts);
                        $conditions['value1 LIKE'] = $prefix . '%';
                    }
                }
            }

            $ipList = $this->Attribute->find('column', [
                'conditions' => $conditions,
                'fields' => ['Attribute.value1'],
                'unique' => true,
                'order' => false,
                'callbacks' => false,
            ]);
            foreach ($ipList as $ipToCheck) {
                $ipToCheckVersion = filter_var($ipToCheck, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) ? 4 : 6;
                if ($ipToCheckVersion === $ip_version) {
                    if ($ip_version === 4) {
                        if ($this->__ipv4InCidr($ipToCheck, $ip)) {
                            $ipValues[] = $ipToCheck;
                        }
                    } else {
                        if ($this->__ipv6InCidr($ipToCheck, $ip)) {
                            $ipValues[] = $ipToCheck;
                        }
                    }
                }
            }
        } else {
            $ip_version = filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) ? 4 : 6;
            $cidrList = $this->getCidrList();
            foreach ($cidrList as $cidr) {
                $cidrParts = explode('/', $cidr);
                $cidrVersion = filter_var($cidrParts[0], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) ? 4 : 6;
                if (isset($cidrParts[1]) && $this->isCidrTooBroad($cidrVersion, $cidrParts[1])) {
                    continue;
                }
                if ($cidrVersion === 4) {
                    if ($ip_version === 4 && $this->__ipv4InCidr($ip, $cidr)) {
                        $ipValues[] = $cidr;
                    }
                } else {
                    if ($ip_version === 6 && $this->__ipv6InCidr($ip, $cidr)) {
                        $ipValues[] = $cidr;
                    }
                }
            }
        }
        $extraConditions = array();
        if (!empty($ipValues)) {
            $extraConditions = array('OR' => array(
                'Attribute.value1' => $ipValues,
                'Attribute.value2' => $ipValues
            ));
        }
        return $extraConditions;
    }

    /**
     * Prefixes shorter than /8 (IPv4) or /16 (IPv6) match too much of the instance to correlate on.
     * @param int $ipVersion 4 or 6
     * @param string|int $mask
     * @return bool
     */
    private function isCidrTooBroad($ipVersion, $mask)
    {
        return (int)$mask < ($ipVersion === 4 ? 8 : 16);
    }

    // using Alnitak's solution from http://stackoverflow.com/questions/594112/matching-an-ip-to-a-cidr-mask-in-php5
    private function __ipv4InCidr($ip, $cidr)
    {
        list($subnet, $bits) = explode('/', $cidr);
        $ip = ip2long($ip);
        $subnet = ip2long($subnet);
        $mask = -1 << (32 - $bits);
        $subnet &= $mask; # nb: in case the supplied subnet wasn't correctly aligned
        return ($ip & $mask) == $subnet;
    }

    // Using solution from https://github.com/symfony/symfony/blob/master/src/Symfony/Component/HttpFoundation/IpUtils.php
    private function __ipv6InCidr($ip, $cidr)
    {
        list($address, $netmask) = explode('/', $cidr);

        $bytesAddr = unpack('n*', inet_pton($address));
        $bytesTest = unpack('n*', inet_pton($ip));

        for ($i = 1, $ceil = ceil($netmask / 16); $i <= $ceil; ++$i) {
            $left = $netmask - 16 * ($i - 1);
            $left = ($left <= 16) ? $left : 16;
            $mask = ~(0xffff >> $left) & 0xffff;
            if (($bytesAddr[$i] & $mask) != ($bytesTest[$i] & $mask)) {
                return false;
            }
        }

        return true;
    }

    /**
     * @return int|bool
     * @throws Exception
     */
    public function generateTopCorrelationsRouter()
    {
        if (Configure::read('MISP.background_jobs')) {
            /** @var Job $job */
            $job = ClassRegistry::init('Job');
            $jobId = $job->createJob(
                'SYSTEM',
                Job::WORKER_DEFAULT,
                'generateTopCorrelations',
                '',
                'Starting generation of top correlations.'
            );

            $this->getBackgroundJobsTool()->enqueue(
                BackgroundJobsTool::DEFAULT_QUEUE,
                BackgroundJobsTool::CMD_EVENT,
                [
                    'generateTopCorrelations',
                    $jobId
                ],
                true,
                $jobId
            );

            return $jobId;
        } else {
            return $this->generateTopCorrelations();
        }
    }

    public function generateTopCorrelations($jobId = false)
    {
        if ($this->onDemandEngine()) {
            $this->generateTopOnDemand();
            return true;
        }
        try {
            $redis = RedisTool::init();
        } catch (Exception $e) {
            throw new NotFoundException(__('No redis connection found.'));
        }
        $maxId = $this->find('first', [
            'fields' => ['MAX(id) AS max_id'],
            'recursive' => -1,
        ]);
        if (empty($maxId)) {
            return false;
        }
        if ($jobId) {
            if (empty($this->Job)) {
                $this->Job = ClassRegistry::init('Job');
            }
            $job = $this->Job->find('first', [
                'recursive' => -1,
                'conditions' => ['id' => $jobId]
            ]);
            if (empty($job)) {
                $jobId = false;
            }
        }
        $maxId = $maxId[0]['max_id'];

        RedisTool::unlink($redis, self::CACHE_NAME);
        $redis->set(self::CACHE_AGE, time());
        $chunkSize = 1000000;
        $maxPage = ceil($maxId / $chunkSize);
        for ($page = 0; $page < $maxPage; $page++) {
            $correlations = $this->find('column', [
                'fields' => ['value_id'],
                'conditions' => [
                    'id >' => $page * $chunkSize,
                    'id <=' => ($page + 1) * $chunkSize
                ],
                'callbacks' => false, // when callbacks are enabled, memory is leaked
            ]);
            $newElements = count($correlations);
            $correlations = array_count_values($correlations);
            $commands = function () use ($correlations) {
                foreach ($correlations as $correlation => $count) {
                    yield ['zIncrBy', self::CACHE_NAME, $count, $correlation];
                }
            };
            RedisTool::pipelineInBatches($redis, $commands());
            if ($jobId) {
                $this->Job->saveProgress($jobId, __('Generating top correlations. Processed %s IDs.', ($page * $chunkSize) + $newElements), floor(100 * $page / $maxPage));
            }
        }
        return true;
    }

    /**
     * Count how often each value occurs, per value column, into
     * attr_value_counts.
     *
     * The two statements differ only in which value column they count, and
     * the upsert clause is the one part of them the engines spell
     * differently, so it is rendered by the dialect: the table's primary key
     * is `value`, which is the conflict column on both.
     */
    public function generateTopOnDemand()
    {
        $this->query('TRUNCATE TABLE attr_value_counts');

        $dialect = $this->getSqlDialect();
        foreach (['value1' => 'cnt_v1', 'value2' => 'cnt_v2'] as $column => $counter) {
            $this->query($dialect->upsert(
                "INSERT INTO attr_value_counts (value, $counter)
                SELECT LEFT(a.$column, 64) AS value, COUNT(*) AS c
                FROM attributes a
                WHERE a.deleted = 0
                AND a.disable_correlation = 0
                AND a.$column <> ''
                GROUP BY LEFT(a.$column, 64)",
                ['value'],
                [$counter]
            ));
        }
    }

    private function findTopOnDemand(array $query)
    {
        $limit  = (int)($query['limit'] ?? 100);
        $page   = max(1, (int)($query['page'] ?? 1));
        $offset = $limit * ($page - 1);

        $sql = "
            SELECT value, (cnt_v1 + cnt_v2) AS cnt
            FROM attr_value_counts
            WHERE (cnt_v1 + cnt_v2) > 0
            ORDER BY cnt DESC
            LIMIT " . intval($limit) . " OFFSET " . intval($offset);

        $rows = $this->query($sql);

        $results = [];
        foreach ($rows as $row) {
            $v   = $row[0]['value'] ?? $row['attr_value_counts']['value'];
            $cnt = (int)($row[0]['cnt']   ?? $row['attr_value_counts']['cnt']);

            $results[] = [
                'Correlation' => [
                    'value'    => (string)$v,
                    'count'    => $cnt,
                    'excluded' => $this->__preventExcludedCorrelations((string)$v),
                ]
            ];
        }
        return $results;
    }
    
    /**
     * @param array $query
     * @return array|false
     * @throws RedisException
     */
    public function findTop(array $query)
    {
        if ($this->onDemandEngine()) {
            return $this->findTopOnDemand($query);
        }
        try {
            $redis = RedisTool::init();
        } catch (Exception $e) {
            return false;
        }

        $start = $query['limit'] * ($query['page'] -1);
        $end = $query['limit'] * $query['page'] - 1;
        $list = $redis->zRevRange(self::CACHE_NAME, $start, $end, true);
        $results = [];

        $realValues = $this->CorrelationValue->find('list', [
            'recursive' => -1,
            'conditions' => ['CorrelationValue.id' => array_keys($list)],
            'fields' => ['CorrelationValue.id', 'CorrelationValue.value'],
        ]);

        foreach ($list as $valueId => $count) {
            $value = $realValues[$valueId] ?? null;
            $results[] = [
                'Correlation' => [
                    'value' => $value,
                    'count' => $count,
                    'excluded' => $this->__preventExcludedCorrelations($value),
                ]
            ];
        }
        return $results;
    }

    public function getTopTime()
    {
        if ($this->onDemandEngine()) {
            return true;
        }
        try {
            $redis = RedisTool::init();
        } catch (Exception $e) {
            return false;
        }
        return $redis->get(self::CACHE_AGE);
    }

    /**
     * @param array $attribute
     * @return void
     */
    public function advancedCorrelationsUpdate(array $attribute)
    {
        if ($this->advancedCorrelationEnabled && in_array($attribute['type'], ['ip-src', 'ip-dst'], true) && strpos($attribute['value'], '/')) {
            $this->updateCidrList();
        }
    }

    /**
     * Get list of all CIDR for correlation from database
     * @return array
     */
    private function getCidrListFromDatabase()
    {
        return $this->Attribute->find('column', [
            'conditions' => [
                'type' => ['ip-src', 'ip-dst'],
                'disable_correlation' => 0,
                'deleted' => 0,
                'value1 LIKE' => '%/%',
            ],
            'fields' => ['Attribute.value1'],
            'unique' => true,
            'order' => false,
        ]);
    }

    /**
     * @return array
     */
    public function updateCidrList()
    {
        $redis = RedisTool::init();
        $cidrList = [];
        $this->cidrListCache = null;
        if ($redis) {
            $cidrList = $this->getCidrListFromDatabase();

            RedisTool::unlink($redis, 'misp:cidr_cache_list');
            if (method_exists($redis, 'saddArray')) {
                $redis->sAddArray('misp:cidr_cache_list', $cidrList);
            } else {
                $redis->pipeline();
                foreach ($cidrList as $cidr) {
                    $redis->sadd('misp:cidr_cache_list', $cidr);
                }
                $redis->exec();
            }
        }
        return $cidrList;
    }

    /**
     * @return array
     */
    public function getCidrList()
    {
        if ($this->cidrListCache !== null) {
            return $this->cidrListCache;
        }

        try {
            $redis = RedisTool::init();
            if (!$redis->exists('misp:cidr_cache_list')) {
                $cidrList = $this->updateCidrList();
            } else {
                $cidrList = $redis->smembers('misp:cidr_cache_list');
            }
        } catch (Exception $e) {
            $cidrList = $this->getCidrListFromDatabase();
        }

        $this->cidrListCache = $cidrList;
        return $cidrList;
    }

    /**
     * @param array $user User array
     * @param int $eventIds List of event IDs
     * @param array $sgids List of sharing group IDs
     * @return array
     */
    public function getAttributesRelatedToEvent(array $user, $eventIds, array $sgids)
    {
        return $this->runGetAttributesRelatedToEvent($user, $eventIds, $sgids);
    }


    /**
     * @param array $user User array
     * @param array $attribute Attribute Array
     * @param array $fields List of fields to include
     * @param bool $includeEventData Flag to include the event data in the response
     * @return array
     */
    public function getRelatedAttributes($user, $sgids, $attribute, $fields=[], $includeEventData = false)
    {
        if (in_array($attribute['type'], MispAttribute::NON_CORRELATING_TYPES, true)) {
            return [];
        }
        return $this->runGetRelatedAttributes($user, $sgids, $attribute, $fields, $includeEventData);
    }

    /**
     * @param array $user User array
     * @param int $eventId Event ID
     * @param array $sgids List of sharing group IDs
     * @param bool $excludeNonCorrelating Drop the correlations that are never
     *      rendered anywhere - those whose value sits in correlation_exclusions
     *      or in over_correlating_values. getAttributesRelatedToEvent() always
     *      drops them, so a caller that shows both a list of related events and
     *      their correlations has to ask for the same set here, or it announces
     *      a relation it then has nothing to show for.
     * @return array
     */
    public function getRelatedEventIds(array $user, int $eventId, array $sgids, bool $excludeNonCorrelating = false)
    {
        $relatedEventIds = $this->fetchRelatedEventIds($user, $eventId, $sgids, $excludeNonCorrelating);
        if (empty($relatedEventIds)) {
            return [];
        }
        return $relatedEventIds;
    }

    /**
     * Fetch correlations scoped to a specific set of
     * attribute IDs. Returns correlated attributes from
     * other events, grouped by the source attribute ID.
     *
     * @param array $user
     * @param int $eventId
     * @param array $sgids Authorised sharing group IDs
     * @param array $attributeIds Attribute IDs to scope
     * @return array Keyed by source attribute ID
     */
    public function getAttributeCorrelations(
        array $user,
        $eventId,
        array $sgids,
        array $attributeIds
    ) {
        return $this->runGetAttributeCorrelations(
            $user, $eventId, $sgids, $attributeIds
        );
    }

    public function attachExclusionsToOverCorrelations($data)
    {
        foreach ($data as $k => $v) {
            $data[$k]['OverCorrelatingValue']['excluded'] = $this->__preventExcludedCorrelations($data[$k]['OverCorrelatingValue']['value']);
        }
        return $data;
    }

    /**
     * @param array $attributes
     * @return array
     */
    public function attachCorrelationExclusion(array $attributes)
    {
        $compositeTypes = $this->Attribute->getCompositeTypes();
        $valuesToCheck = [];
        foreach ($attributes as &$attribute) {
            if ($attribute['disable_correlation'] || in_array($attribute['type'],MispAttribute::NON_CORRELATING_TYPES, true)) {
                continue;
            }
            $primaryOnly = in_array($attribute['type'], MispAttribute::PRIMARY_ONLY_CORRELATING_TYPES, true);
            if (in_array($attribute['type'], $compositeTypes, true)) {
                $values = explode('|', $attribute['value']);
                $valuesToCheck[$values[0]] = true;
                if (!$primaryOnly) {
                    $valuesToCheck[$values[1]] = true;
                }
            } else {
                $values = [$attribute['value']];
                $valuesToCheck[$values[0]] = true;
            }

            if ($this->__preventExcludedCorrelations($values[0])) {
                $attribute['correlation_exclusion'] = true;
            } elseif (!empty($values[1]) && !$primaryOnly && $this->__preventExcludedCorrelations($values[1])) {
                $attribute['correlation_exclusion'] = true;
            }
        }

        $overCorrelatingValues = array_flip($this->OverCorrelatingValue->findOverCorrelatingValues(array_keys($valuesToCheck)));
        unset($valuesToCheck);

        foreach ($attributes as &$attribute) {
            if ($attribute['disable_correlation'] || in_array($attribute['type'],MispAttribute::NON_CORRELATING_TYPES, true)) {
                continue;
            }
            $primaryOnly = in_array($attribute['type'], MispAttribute::PRIMARY_ONLY_CORRELATING_TYPES, true);
            if (in_array($attribute['type'], $compositeTypes, true)) {
                $values = explode('|', $attribute['value']);
                $values = OverCorrelatingValue::truncateValues($values);
            } else {
                $values = [OverCorrelatingValue::truncate($attribute['value'])];
            }

            if (isset($overCorrelatingValues[$values[0]])) {
                $attribute['over_correlation'] = true;
            } elseif (!empty($values[1])  && !$primaryOnly && isset($overCorrelatingValues[$values[1]])) {
                $attribute['over_correlation'] = true;
            }
        }

        return $attributes;
    }

    public function collectMetrics()
    {
        $results = [
            'engine' => $this->getCorrelationModelName(),
            'db' => [
                'Default' => [
                    'name' => __('Default correlation engine'),
                    'tables' => [
                        'default_correlations' => [
                            'id_limit' => 4294967295
                        ],
                        'correlation_values' => [
                            'id_limit' => 4294967295
                        ]
                    ]
                ],
                'NoAcl' => [
                    'name' => __('No ACL correlation engine'),
                    'tables' => [
                        'no_acl_correlations' => [
                            'id_limit' => 4294967295
                        ],
                        'correlation_values' => [
                            'id_limit' => 4294967295
                        ]
                    ]
                ],
                'OnDemand' => [
                    'name' => __('On Demand correlation engine'),
                    'tables' => [
                    ]
                ],
                'Legacy' => [
                    'name' => __('Legacy correlation engine (< 2.4.160)'),
                    'tables' => [
                        'correlations' => [
                            'id_limit' => 2147483647
                        ]
                    ]
                ]
            ],
            'over_correlations' => $this->OverCorrelatingValue->find('count'),
        ];
        $this->CorrelationExclusion = ClassRegistry::init('CorrelationExclusion');
        $results['excluded_correlations'] = $this->CorrelationExclusion->find('count');
        // One catalog read for every table; a table that is not there (the
        // legacy one, on most instances) simply has no entry and gets no
        // metrics, which is what the SHOW TABLE STATUS guard used to do.
        $sizes = $this->getSchemaInspector()->tableSizes();
        foreach ($results['db'] as &$result) {
            foreach ($result['tables'] as $table_name => &$table_data) {
                if (!isset($sizes[$table_name])) {
                    continue;
                }
                $last_id = $this->query(sprintf('select max(id) as max_id from %s;', $table_name));
                $table_data['size_on_disk'] = $sizes[$table_name]['total_in_bytes'];
                $table_data['row_count'] = $sizes[$table_name]['row_estimate'];
                $table_data['last_id'] = $last_id[0][0]['max_id'];
                $table_data['id_saturation'] = round(100 * $table_data['last_id'] / $table_data['id_limit'], 2);
            }
        }
        return $results;
    }

    public function truncate(array $user, string $engine)
    {
        if ($this->onDemandEngine()) {
            return true;
        }
        $table = $this->validEngines[$engine];
        $result = $this->query('truncate table ' . $table);
        if ($result !== true) {
            $this->loadLog()->createLogEntry(
                $user,
                'truncate',
                'Correlation',
                0,
                'Could not truncate table ' . $table,
                'Errors: ' . json_encode($result)
            );
        }
        return $result === true;
    }

    /**
     * @return string
     */
    public function getCorrelationModelName()
    {
        if (!isset($this->engine)) {
            $this->engine = Configure::read('MISP.correlation_engine') ?: 'Default';
        }
        return $this->engine;
    }

    public function getRuleImpact($id)
    {
        $rule = $this->CorrelationRule->find('first', [
            'recursive' => -1,
            'conditions' => ['CorrelationRule.id' => $id]
        ]);
        if (empty($rule)) {
            throw new NotFoundException(__('Invalid Correlation Rule'));
        }
        $eventIds = $this->CorrelationRule->getEventIdsForRule($rule);
        return count($eventIds);
    }

    public function executeRule($id)
    {
        if ($this->onDemandEngine()) {
            throw new MethodNotAllowedException(__('You\'re using an on demand correlation engine, no need to execute rules on existing data, it will be adhered to live when fetching data.'));
        }
        $rule = $this->CorrelationRule->find('first', [
            'conditions' => ['CorrelationRule.id' => $id],
            'recursive' => -1
        ]);
        if (empty($rule)) {
            throw new NotFoundException(__('Invalid Correlation Rule'));
        }
        $eventIds = $this->CorrelationRule->getEventIdsForRule($rule);
        if (!empty($eventIds) && is_array($eventIds)) {
            // A correlation rule only suppresses correlations where BOTH ends are in
            // the rule's event set (see CorrelationRule::checkEventIds), so delete only
            // those. (Was previously an OR of two identical, order-swapped AND clauses.)
            if (!$this->deleteAll([
                'AND' => [
                    'Correlation.event_id IN' => $eventIds,
                    'Correlation.1_event_id IN' => $eventIds,
                ]
                ], false, false)) {
                throw new InternalErrorException(__('Could not delete correlations for rule %s', $id));
            }
        }
        return true;
    }
}
