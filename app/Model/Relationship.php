<?php
App::uses('AppModel', 'Model');
App::uses('AnalystData', 'Model');
class Relationship extends AnalystData
{

    public $recursive = -1;

    public $actsAs = array(
        'AuditLog',
        'Containable',
        'AnalystData',
    );

    public $current_type = 'Relationship';
    public $current_type_id = 2;

    // Targets resolve one level deep: a related relationship comes back without its own
    // target, so relationships pointing at each other cannot recurse
    private static $resolvingTarget = false;

    public const EDITABLE_FIELDS = [
        'relationship_type',
    ];

    public const SEARCHABLE_FIELDS = [
        'relationship_type',
    ];

    const QUERY_FIELDS = [
        'relationship_type' => [
            'kind' => 'string', 'column' => 'Relationship.relationship_type', 'nullable' => 'Relationship.relationship_type',
        ],
        'related_object_type' => [
            'kind' => 'string', 'column' => 'Relationship.related_object_type', 'ops' => ComplexQueryTool::EXACT_STRING_OPS,
        ],
        'related_object_uuid' => [
            'kind' => 'string', 'column' => 'Relationship.related_object_uuid', 'nullable' => 'Relationship.related_object_uuid',
            'ops' => ComplexQueryTool::EXACT_STRING_OPS,
        ],
        'related_object_sha256' => [
            'kind' => 'string', 'column' => 'Relationship.related_object_sha256', 'nullable' => 'Relationship.related_object_sha256',
            'lower' => 'value', 'ops' => ComplexQueryTool::EXACT_STRING_OPS,
        ],
    ];

    const REST_SEARCH_ORDER_FIELDS = [
        'Relationship' => ['id', 'created', 'modified', 'distribution', 'relationship_type'],
    ];

    const ADDRESS_ENDS = [
        'object',
        'related_object',
    ];

    public $childValidate = [
        'related_object_uuid' => [
            'address' => [
                'rule' => 'validAddress',
            ],
            'notSelf' => [
                'rule' => 'notSelfReference',
                'message' => 'A relationship cannot point at itself.',
            ],
        ],
        'related_object_sha256' => [
            'address' => [
                'rule' => 'validAddress',
            ],
        ],
        'related_object_type' => [
            'validTarget' => [
                'rule' => ['inList', AnalystData::valid_targets],
                'message' => 'Invalid target type.',
                'allowEmpty' => false,
                'required' => true,
            ]
        ],
    ];

    /** @var object|null */
    protected $Event;
    /** @var object|null */
    protected $Attribute;
    /** @var object|null */
    protected $Object;
    /** @var object|null */
    protected $Note;
    /** @var object|null */
    protected $Opinion;
    /** @var object|null */
    protected $Relationship;
    /** @var object|null */
    protected $User;
    /** @var array|null */
    private $__currentUser;

    public function beforeValidate($options = array())
    {
        parent::beforeValidate($options);
        if (!empty($this->data[$this->current_type]['related_object_uuid'])) {
            $this->data[$this->current_type]['related_object_uuid'] = trim($this->data[$this->current_type]['related_object_uuid']);
        }
        return true;
    }

    public function afterSave($created, $options = array())
    {
        parent::afterSave($created, $options);
        if (!empty($this->data[$this->alias]['locked'])) {
            return;
        }
        $saved = $this->find('first', [
            'conditions' => [$this->alias . '.id' => $this->id],
            'fields' => [
                'object_type', 'object_uuid', 'object_sha256', 'related_object_type',
                'related_object_uuid', 'related_object_sha256', 'orgc_uuid', 'locked', 'distribution',
            ],
            'recursive' => -1,
            'callbacks' => false,
        ]);
        if (!empty($saved)) {
            ClassRegistry::init('Collection')->relationshipSaved($saved[$this->alias]);
        }
    }

    /**
     * @param array $check
     * @return bool
     */
    public function notSelfReference($check)
    {
        return !self::isSelfReference($this->data[$this->current_type]);
    }

    /**
     * @param array $relationship
     * @return bool True when both ends name the same uuid or the same SHA-256.
     */
    public static function isSelfReference(array $relationship)
    {
        foreach (['_uuid', '_sha256'] as $suffix) {
            $from = trim((string)($relationship['object' . $suffix] ?? ''));
            $to = trim((string)($relationship['related_object' . $suffix] ?? ''));
            if ($from !== '' && strcasecmp($from, $to) === 0) {
                return true;
            }
        }
        return false;
    }

    /**
     * Reuse the normal reader ACL and peer filtering. The caller checks
     * endpoint membership, so do not load target previews or replies.
     */
    public function fetchForEventExport(array $user, array $uuids): array
    {
        $resolving = self::$resolvingTarget;
        $recursive = $this->fetchRecursive ?? null;
        self::$resolvingTarget = true;
        $this->fetchRecursive = false;
        try {
            return $this->fetchForUuids($uuids, $user);
        } finally {
            $this->fetchRecursive = $recursive;
            self::$resolvingTarget = $resolving;
        }
    }

    public function afterFind($results, $primary = false)
    {
        $results = parent::afterFind($results, $primary);
        if (empty($this->__currentUser)) {
            $user_id = Configure::read('CurrentUserId');
            $this->User = ClassRegistry::init('User');
            if ($user_id) {
                $this->__currentUser = $this->User->getAuthUser($user_id);
            }
        }
        foreach ($results as $i => $v) {
            $type = $v[$this->alias]['related_object_type'] ?? null;
            $address = $v[$this->alias][self::addressColumn($type, 'related_object')] ?? null;
            if (!self::$resolvingTarget && !empty($this->__currentUser) && !empty($type) && !empty($address) && empty($results[$i][$this->alias]['related_object'])) {
                $results[$i][$this->alias]['related_object'] = $this->getRelatedElement($this->__currentUser, $type, $address);
            }
        }
        return $results;
    }

    /**
     * The REST index rows also carry the target as the user sees it (afterFind).
     */
    protected function restSearchRows(array $user, array $rows)
    {
        $targets = [];
        $rows = parent::restSearchRows($user, $rows);
        foreach ($rows as &$row) {
            $type = $row[$this->alias]['related_object_type'] ?? null;
            $address = $row[$this->alias][self::addressColumn($type, 'related_object')] ?? null;
            if (!empty($type) && !empty($address)) {
                $key = $type . ':' . $address;
                if (!isset($targets[$key])) {
                    $targets[$key] = $this->getRelatedElement($user, $type, $address);
                }
                $row[$this->alias]['related_object'] = $targets[$key];
            }
        }
        unset($row);
        return $rows;
    }

    /**
     * @param array $user
     * @param string $type
     * @param string $address A uuid, or a SHA-256 for the SHA256_TARGETS.
     * @return array Empty when the target is missing or not visible to $user.
     */
    public function getRelatedElement(array $user, $type, $address): array
    {
        $data = [];
        if ($type == 'AttributeValue') {
            $ids = $this->visibleValuesBySha256($user, [$address]);
            $values = empty($ids) ? [] : ClassRegistry::init('MispAttribute')->loadAttributeValue()->fetchValues($ids);
            // No id: value ids never leave the instance, and this rides in REST payloads
            if (!empty($values)) {
                $data = ['AttributeValue' => ['value' => current($values), 'sha256' => key($ids)]];
            }
        } else if ($type == 'Event') {
            $this->Event = ClassRegistry::init('Event');
            $params = [
            ];
            $backup = $this->Event->includeAnalystData;
            $this->Event->includeAnalystData = false;
            $data = $this->Event->fetchSimpleEvent($user, $address, $params);
            $data = $data ?? [];
            $this->Event->includeAnalystData = $backup;
        } else if ($type == 'Attribute') {
            $this->Attribute = ClassRegistry::init('MispAttribute');
            $params = [
                'conditions' => [
                    ['Attribute.uuid' => $address],
                ],
                'contain' => ['Event' => 'Orgc', 'Object',]
            ];
            $backup = $this->Attribute->includeAnalystData;
            $this->Attribute->includeAnalystData = false;
            $data = $this->Attribute->fetchAttributeSimple($user, $params);
            $this->Attribute->includeAnalystData = $backup;
            $data = $this->rearrangeData($data, 'Attribute');
        } else if ($type == 'Object') {
            $this->Object = ClassRegistry::init('MispObject');
            $params = [
                'conditions' => [
                    ['Object.uuid' => $address],
                ],
                'contain' => ['Event' => 'Orgc',]
            ];
            $backup = $this->Object->includeAnalystData;
            $this->Object->includeAnalystData = false;
            $data = $this->Object->fetchObjectSimple($user, $params);
            $this->Object->includeAnalystData = $backup;
            if (!empty($data)) {
                $data = $data[0];
            }
            $data = $this->rearrangeData($data, 'Object');
        } else if ($type == 'GalaxyCluster') {
            $this->GalaxyCluster = ClassRegistry::init('GalaxyCluster');
            $backup = $this->GalaxyCluster->includeAnalystData;
            $this->GalaxyCluster->includeAnalystData = false;
            $cluster = $this->GalaxyCluster->fetchGalaxyClusters($user, [
                'conditions' => ['GalaxyCluster.uuid' => $address],
                'fields' => [
                    'GalaxyCluster.id', 'GalaxyCluster.uuid',
                    'GalaxyCluster.value', 'GalaxyCluster.tag_name',
                    'GalaxyCluster.type', 'GalaxyCluster.galaxy_id',
                    'GalaxyCluster.deleted',
                ],
                'contain' => ['Galaxy' => ['fields' => ['id', 'name', 'type']]],
                'first' => true,
            ]);
            $this->GalaxyCluster->includeAnalystData = $backup;
            if (!empty($cluster['GalaxyCluster'])) {
                $data = ['GalaxyCluster' => $cluster['GalaxyCluster'] + [
                    'Galaxy' => $cluster['Galaxy'] ?? [],
                ]];
            }
        } else if (in_array($type, ['Note', 'Opinion', 'Relationship'], true)) {
            $model = ClassRegistry::init($type);
            $fetchRecursive = $model->fetchRecursive ?? null;
            $model->fetchRecursive = false;
            self::$resolvingTarget = true;
            try {
                $data = $model->fetchSimple($user, $address);
            } finally {
                self::$resolvingTarget = false;
                $model->fetchRecursive = $fetchRecursive;
            }
        }
        return $data;
    }

    private function rearrangeData(array $data, $objectType): array
    {
        $models = ['Event', 'Attribute', 'Object', 'Organisation', ];
        if (!empty($data) && !empty($data[$objectType])) {
            foreach ($models as $model) {
                if ($model == $objectType) {
                    continue;
                }
                if (isset($data[$model])) {
                    $data[$objectType][$model] = $data[$model];
                    unset($data[$model]);
                }
            }
            $data[$objectType]['Organisation'] = $data[$objectType]['Event']['Orgc'];
            $data[$objectType]['orgc_uuid'] = $data[$objectType]['Event']['Orgc']['uuid'];
            unset($data[$objectType]['Event']['Orgc']);
        }
        return $data;
    }

    /**
     * @param array $user
     * @param string $object_type
     * @param string $address A uuid, or a SHA-256 for the SHA256_TARGETS.
     * @return array
     */
    public function getInboundRelationships(array $user, $object_type, $address): array
    {
        if (in_array($object_type, self::SHA256_TARGETS, true)) {
            $address = strtolower((string)$address);
        }
        $conditions = [
            'related_object_type' => $object_type,
            self::addressColumn($object_type, 'related_object') => $address,
        ];
        $acl = $this->analystDataConditions($user);
        if (!empty($acl)) {
            $conditions['AND'][] = $acl;
        }
        $inboundRelations = $this->find('all', [
            'recursive' => -1,
            'conditions' => $conditions,
            'contain' => ['Org', 'Orgc', 'SharingGroup'],
        ]);
        if (SyncTool::requesterIsMisp()) {
            $inboundRelations = ClassRegistry::init('Collection')->servedRelationships($inboundRelations);
        }

        foreach ($inboundRelations as $i => $relationship) {
            $relationship = $relationship['Relationship'];
            $from = $relationship[self::addressColumn($relationship['object_type'], 'object')] ?? null;
            $inboundRelations[$i]['Relationship']['related_object'] = $this->getRelatedElement($user, $relationship['object_type'], $from);
        }

        return $inboundRelations;
    }

    /**
     * @param array $user
     * @param string $object_type
     * @param array $object_uuids
     * @return array Inbound relationships keyed by the uuid they point at
     */
    public function getInboundRelationshipsForUuids(array $user, $object_type, array $object_uuids): array
    {
        $byUuid = [];
        foreach ($this->getInboundRelationships($user, $object_type, $object_uuids) as $relationship) {
            $byUuid[$relationship['Relationship']['related_object_uuid']][] = $relationship['Relationship'];
        }
        return $byUuid;
    }

    public function countRelationships(): array
    {
        $this->virtualFields['type_count'] = 'COUNT(Relationship.id)';
        $counts = $this->find('list', [
            'recursive' => -1,
            'fields' => ['Relationship.relationship_type', 'type_count'],
            'group' => ['Relationship.relationship_type'],
        ]);
        unset($this->virtualFields['reference_count']);
        return $counts;
    }
}
