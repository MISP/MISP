<?php
App::uses('AppModel', 'Model');
App::uses('TmpFileTool', 'Tools');
App::uses('AttributeValidationTool', 'Tools');
App::uses('FileAccessTool', 'Tools');

/**
 * @property Event $Event
 * @property SharingGroup $SharingGroup
 * @property MispAttribute $Attribute
 * @property ObjectReference $ObjectReference
 * @property ObjectTemplate $ObjectTemplate
 */
class MispObject extends AppModel
{
    const INDEX_LIMIT = 60;

    // Attribute rows read to resolve the objects index's exact value.
    const INDEX_VALUE_ROWS = 10000;

    const INDEX_SORTS = ['timestamp', 'id', 'name', 'first_seen', 'last_seen'];

    public $name = 'Object';
    public $alias = 'Object';

    public $useTable = 'objects';

    public $actsAs = array(
        'AuditLog',
        'Containable',
        'SysLogLogable.SysLogLogable' => array( // TODO Audit, logable
            'userModel' => 'User',
            'userKey' => 'user_id',
            'change' => 'full'),
        'AnalystDataParent'
    );

    public $belongsTo = array(
        'Event' => array(
            'className' => 'Event',
            'foreignKey' => 'event_id'
        ),
        'SharingGroup' => array(
            'className' => 'SharingGroup',
            'foreignKey' => 'sharing_group_id'
        ),
        'ObjectTemplate' => array(
            'className' => 'ObjectTemplate',
            'foreignKey' => false,
            'dependent' => false,
            'conditions' => array('MispObject.template_uuid' => 'ObjectTemplate.uuid')
        )
    );

    public $hasMany = array(
        'Attribute' => array(
            'className' => 'MispAttribute',
            'dependent' => true,
        ),
        'ObjectReference' => array(
            'className' => 'ObjectReference',
            'dependent' => true,
            'foreignKey' => 'object_id'
        ),
    );

    public $validFormats = array(
        'json' => ['json', 'JsonExport', 'json'],
        'stix2' => ['json', 'Stix2Export', 'json'],
        'count' => ['txt', 'CountExport', 'txt']
    );

    public $shortDist = array(0 => 'Organisation', 1 => 'Community', 2 => 'Connected', 3 => 'All', 4 => ' Sharing Group', 5 => 'Inherit');

    public $validate = array(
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
        'event_id' => ['numeric'],
        'first_seen' => array(
            'rule' => array('datetimeOrNull'),
            'required' => false,
            'message' => array('Invalid ISO 8601 format')
        ),
        'last_seen' => array(
            'datetimeOrNull' => array(
                'rule' => array('datetimeOrNull'),
                'required' => false,
                'message' => array('Invalid ISO 8601 format')
            ),
            'validateLastSeenValue' => array(
                'rule' => array('validateLastSeenValue'),
                'required' => false,
                'message' => array('Last seen value should be greater than first seen value')
            ),
        ),
        'name' => array(
            'stringNotEmpty' => array(
                'rule' => array('stringNotEmpty'),
                'required' => true,
                'on' => 'create'
            ),
        ),
        'meta-category' => array(
            'stringNotEmpty' => array(
                'rule' => array('stringNotEmpty'),
                'required' => true,
                'on' => 'create'
            ),
        ),
        'description' => array(
            'stringNotEmpty' => array(
                'rule' => array('stringNotEmpty'),
                'allowEmpty' => true,
                'on' => 'create'
            ),
        ),
        'template_uuid' => array(
            'uuid' => array(
                'rule' => 'uuid',
                'message' => 'Please provide a valid RFC 4122 UUID',
                'required' => true,
                'on' => 'create'
            ),
        ),
        'template_version' => array(
            'numeric' => array(
                'rule' => 'naturalNumber',
                'required' => true,
                'on' => 'create'
            )
        ),
    );

    private $__objectDuplicationCheckCache = [];

    /** @var bool|null Cached result of checking if 'idx_event_deleted_name' exists on objects table */
    private static $hasLiveObjectIndex = null;

    public function __construct($id = false, $table = null, $ds = null) {
        parent::__construct();
        $this->schema();
        $this->_schema['distribution']['default'] = Configure::read('MISP.default_object_distribution') ?? 5;
    }

    /**
     * The index to pin a read of some events' live objects to: (event_id,
     * deleted, name) once its migration has run; null before, so no hint
     * names an index the table may not have (the 3.0 schema has none called
     * event_id), and null on a driver without index hints.
     *
     * @return string|null
     */
    public function liveObjectIndex()
    {
        if (!$this->checkDbSupport('indexHints')) {
            return null;
        }
        if (self::$hasLiveObjectIndex === null) {
            self::$hasLiveObjectIndex = $this->getSchemaInspector()->hasNamedIndex('objects', 'idx_event_deleted_name');
        }
        return self::$hasLiveObjectIndex ? 'idx_event_deleted_name' : null;
    }

    public function buildFilterConditions(array $user, &$params)
    {
        $conditions = [];
        if (isset($params['wildcard'])) {
            // The attribute conditions need an attribute query of their own
            $subQueryOptions = array(
                'fields' => ['Attribute.object_id'],
                'recursive' => -1,
                'conditions' => $this->Event->visibleElementConditions($user, 'Attribute', array(
                    'Attribute.object_id NOT' => 0,
                    'OR' => $this->Event->wildcardAttributeConditions($params['wildcard'])
                ))
            );
            $conditions['AND'][] = array('OR' => array(
                array('Event.info LIKE' => $params['wildcard']),
                $this->subQueryGenerator($this->Attribute, $subQueryOptions, 'Object.id')
            ));
        } else {
            if (isset($params['ignore'])) {
                $params['to_ids'] = array(0, 1);
                $params['published'] = array(0, 1);
            }
            $simple_params = array(
                'Object' => array(
                    'object_name' => array('function' => 'set_filter_object_name'),
                    'object_template_uuid' => array('function' => 'set_filter_object_template_uuid'),
                    'object_template_version' => array('function' => 'set_filter_object_template_version'),
                    'first_seen' => array('function' => 'set_filter_seen'),
                    'last_seen' => array('function' => 'set_filter_seen'),
                    'deleted' => array('function' => 'set_filter_deleted')
                ),
                'Event' => array(
                    'eventid' => array('function' => 'set_filter_eventid'),
                    'eventinfo' => array('function' => 'set_filter_eventinfo'),
                    'ignore' => array('function' => 'set_filter_ignore'),
                    'from' => array('function' => 'set_filter_timestamp'),
                    'to' => array('function' => 'set_filter_timestamp'),
                    'date' => array('function' => 'set_filter_date'),
                    'tags' => array('function' => 'set_filter_tags'),
                    'last' => array('function' => 'set_filter_timestamp', 'pop' => true),
                    'timestamp' => array('function' => 'set_filter_timestamp', 'pop' => true),
                    'event_timestamp' => array('function' => 'set_filter_timestamp', 'pop' => true),
                    'publish_timestamp' => array('function' => 'set_filter_timestamp'),
                    'first_publication' => array('function' => 'set_filter_timestamp'),
                    'org' => array('function' => 'set_filter_org'),
                    'uuid' => array('function' => 'set_filter_uuid'),
                    'published' => array('function' => 'set_filter_published')
                ),
                'Attribute' => array(
                    'category' => array('function' => 'set_filter_simple_attribute'),
                    'type' => array('function' => 'set_filter_simple_attribute'),
                    'object_relation' => array('function' => 'set_filter_simple_attribute'),
                    'tags' => array('function' => 'set_filter_tags', 'pop' => true),
                    'uuid' => array('function' => 'set_filter_uuid'),
                    'deleted' => array('function' => 'set_filter_deleted'),
                    'timestamp' => array('function' => 'set_filter_timestamp'),
                    'attribute_timestamp' => array('function' => 'set_filter_timestamp'),
                    //'first_seen' => array('function' => 'set_filter_seen'),
                    //'last_seen' => array('function' => 'set_filter_seen'),
                    'to_ids' => array('function' => 'set_filter_to_ids'),
                    'comment' => array('function' => 'set_filter_comment')
                )
            );
            foreach ($params as $param => $paramData) {
                foreach ($simple_params as $scope => $simple_param_scoped) {
                    if (isset($simple_param_scoped[$param]) && isset($params[$param]) && $params[$param] !== false) {
                        $options = array(
                            'filter' => $param,
                            'scope' => $scope,
                            'pop' => !empty($simple_param_scoped[$param]['pop']),
                            'context' => 'Object',
                            'user' => $user
                        );
                        if ($scope === 'Attribute') {
                            $subQueryOptions = array(
                                'fields' => ['Attribute.object_id'],
                                'group' => 'Attribute.object_id',
                                'recursive' => -1,
                                'conditions' => $this->Event->visibleElementConditions($user, 'Attribute', array(
                                    'Attribute.object_id NOT' => 0,
                                    $this->Event->{$simple_param_scoped[$param]['function']}($params, $conditions, $options)
                                ))
                            );
                            $conditions['AND'][] = $this->subQueryGenerator($this->Attribute, $subQueryOptions, 'Object.id');
                        } else {
                            $conditions = $this->Event->{$simple_param_scoped[$param]['function']}($params, $conditions, $options);
                        }
                    }
                }
            }
            if (isset($params['value']) && $params['value'] !== false) {
                // It reads the attributes in a subquery of its own. Added last,
                // so that the attribute subqueries above do not repeat it.
                $options = array(
                    'filter' => 'value',
                    'scope' => 'Attribute',
                    'pop' => false,
                    'context' => 'Object',
                    'user' => $user
                );
                $conditions = $this->Event->set_filter_value($params, $conditions, $options);
            }
            if (!empty($params['value_cidr'])) {
                $options = array(
                    'filter' => 'value_cidr',
                    'scope' => 'Attribute',
                    'pop' => false,
                    'context' => 'Object',
                    'user' => $user
                );
                $conditions = $this->Event->set_filter_value_cidr($params, $conditions, $options);
            }
            if (!empty($params['value_search'])) {
                $options = array(
                    'filter' => 'value_search',
                    'scope' => 'Attribute',
                    'pop' => false,
                    'context' => 'Object',
                    'user' => $user
                );
                $conditions = $this->Event->set_filter_value_search($params, $conditions, $options);
            }
        }
        return $conditions;
    }

     // check whether the variable is null or datetime
    public function datetimeOrNull($fields)
    {
        $seen = array_values($fields)[0];
        if ($seen === null) {
            return true;
        }
        return strtotime($seen) !== false;
    }

     public function validateLastSeenValue($fields)
     {
         $ls = $fields['last_seen'];
         if (!isset($this->data['Object']['first_seen']) || $ls === null) {
             return true;
         }
         $converted = $this->Attribute->ISODatetimeToUTC(['Object' => [
             'first_seen' => $this->data['Object']['first_seen'],
             'last_seen' => $ls
         ]], 'Object');
         if ($converted['Object']['first_seen'] > $converted['Object']['last_seen']) {
             return false;
         }
         return true;
     }

    public function afterFind($results, $primary = false)
    {
        foreach ($results as &$v) {
            $object = &$v['Object'];
            if (!empty($object['first_seen'])) {
                $object['first_seen'] = $this->microTimestampToIso($object['first_seen']);
            }
            if (!empty($object['last_seen'])) {
                $object['last_seen'] = $this->microTimestampToIso($object['last_seen']);
            }
        }
        return $results;
    }

    public function beforeSave($options = array())
    {
        // generate UUID if it doesn't exist
        if (empty($this->data['Object']['uuid'])) {
            $this->data['Object']['uuid'] = CakeText::uuid();
        }
        $this->data = $this->Attribute->ISODatetimeToUTC($this->data, $this->alias);
    }

    public function beforeValidate($options = array())
    {
        $object = &$this->data['Object'];
        if (empty($object['comment'])) {
            $object['comment'] = "";
        }
        // generate timestamp if it doesn't exist
        if (empty($object['timestamp'])) {
            $object['timestamp'] = time();
        }
        // parse first_seen different formats
        if (isset($object['first_seen'])) {
            $object['first_seen'] = $object['first_seen'] === '' ? null : $object['first_seen'];
        }
        // parse last_seen different formats
        if (isset($object['last_seen'])) {
            $object['last_seen'] = $object['last_seen'] === '' ? null : $object['last_seen'];
        }
        if (empty($object['template_version'])) {
            $object['template_version'] = 1;
        }
        if (isset($object['deleted']) && empty($object['deleted'])) {
            $object['deleted'] = 0;
        }
        if (!isset($object['distribution']) || $object['distribution'] != 4) {
            $object['sharing_group_id'] = 0;
        }
        return true;
    }

    public function afterSave($created, $options = array())
    {
        if (!Configure::read('MISP.completely_disable_correlation') && !$created) {
            $object = $this->data['Object'];
            $this->Attribute->Correlation->updateContainedCorrelations($object, 'object', $options);
        }
        if (!empty($this->data['Object']['deleted']) && !$created) {
            $attributes_to_delete = $this->Attribute->find('all', [
                'recursive' => -1,
                'conditions' => [
                    'Attribute.object_id' => $this->id,
                    'Attribute.deleted' => 0
                ]
            ]);
            foreach ($attributes_to_delete as &$attribute_to_delete) {
                $attribute_to_delete['Attribute']['deleted'] = 1;
                unset($attribute_to_delete['Attribute']['timestamp']);
            }
            // saveMany() on an empty list falls back to the model's leftover $data
            if (!empty($attributes_to_delete) && !$this->Attribute->saveMany($attributes_to_delete)) {
                $this->log(
                    sprintf(
                        'Could not cascade delete to all Attributes of Object %s: some attributes may remain visible (not deleted).',
                        $this->id
                    ),
                    LOG_WARNING
                );
            }
        }
        $workflowErrors = [];
        $logging = [
            'model' => 'Object',
            'action' => $created ? 'add' : 'edit',
            'id' => $this->data['Object']['id'],
        ];
        $this->executeTrigger('object-after-save', $this->data, $workflowErrors, $logging);
        $pubToZmq = $this->pubToZmq('object') && empty($this->data['Object']['skip_zmq']);
        $kafkaTopic = $this->kafkaTopic('object');
        $pubToKafka = $kafkaTopic && empty($this->data['Object']['skip_kafka']);
        if ($pubToZmq || $pubToKafka) {
            $object = $this->find('first', array(
                'conditions' => array('Object.id' => $this->id),
                'recursive' => -1
            ));
            $action = $created ? 'add' : 'edit';
            if (!empty($this->data['Object']['deleted'])) {
                $action = 'soft-delete';
            }
            if ($pubToZmq) {
                $pubSubTool = $this->getPubSubTool();
                $pubSubTool->object_save($object, $action);
            }
            if ($pubToKafka) {
                $kafkaPubTool = $this->getKafkaPubTool();
                $kafkaPubTool->publishJson($kafkaTopic, $object, $action);
            }
        }
        return true;
    }

    public function beforeDelete($cascade = true)
    {
        if (!empty($this->data['Object']['id'])) {
            $pubToZmq = $this->pubToZmq('object');
            $kafkaTopic = $this->kafkaTopic('object');
            if ($pubToZmq || $kafkaTopic) {
                $object = $this->find('first', array(
                    'recursive' => -1,
                    'conditions' => array('Object.id' => $this->data['Object']['id'])
                ));
                if ($pubToZmq) {
                    $pubSubTool = $this->getPubSubTool();
                    $pubSubTool->object_save($object, 'delete');
                }
                if ($kafkaTopic) {
                    $kafkaPubTool = $this->getKafkaPubTool();
                    $kafkaPubTool->publishJson($kafkaTopic, $object, 'delete');
                }
            }
        }
    }

    public function afterDelete()
    {
        if (!empty($this->data[$this->alias]['id'])) {
            $this->ObjectReference->deleteAll(
                array(
                    'ObjectReference.referenced_type' => 1,
                    'ObjectReference.referenced_id' => $this->data[$this->alias]['id'],
                ),
                false
            );
        }
    }

    /**
     * @param array $object
     * @param int $eventId
     * @param int $duplicatedObjectId
     * @param string $duplicateObjectUuid
     * @param int|null $newCacheKey Key of the intra-batch cache entry created for this object, so
     *                              that the caller can backfill the id/uuid assigned on save. Stays
     *                              null when the object was itself found to be a duplicate.
     * @return bool
     */
    private function checkForDuplicateObjects($object, $eventId, &$duplicatedObjectId, &$duplicateObjectUuid, &$newCacheKey = null)
    {
        $newCacheKey = null;
        $newObjectAttributes = array();
        if (isset($object['Object']['Attribute'])) {
            $attributeArray = $object['Object']['Attribute'];
        } else {
            $attributeArray = $object['Attribute'];
        }
        foreach ($attributeArray as $attribute) {
            $newObjectAttributes[] = $this->getObjectAttributeHash($attribute);
        }
        // Check for duplicate objects in the current data-set of new objects
        $newObjectAttributeCount = count($newObjectAttributes);
        if (!empty($this->__objectDuplicationCheckCache['new'][$object['Object']['template_uuid']])) {
            foreach ($this->__objectDuplicationCheckCache['new'][$object['Object']['template_uuid']] as $previousNewObject) {
                if ($newObjectAttributeCount === count($previousNewObject['attributes'])) {
                    if (empty(array_diff($previousNewObject['attributes'], $newObjectAttributes))) {
                        $duplicatedObjectId = $previousNewObject['id'];
                        $duplicateObjectUuid = $previousNewObject['uuid'];
                        return true;
                    }
                }
            }
        }
        // In-batch objects have no database id yet, and may not carry a uuid either - both are
        // backfilled by captureObject() once the object has actually been stored.
        $this->__objectDuplicationCheckCache['new'][$object['Object']['template_uuid']][] = array(
            'attributes' => $newObjectAttributes,
            'id' => isset($object['Object']['id']) ? $object['Object']['id'] : null,
            'uuid' => isset($object['Object']['uuid']) ? $object['Object']['uuid'] : null,
        );
        $newCacheKey = array_key_last($this->__objectDuplicationCheckCache['new'][$object['Object']['template_uuid']]);
        if (!isset($this->__objectDuplicationCheckCache[$object['Object']['template_uuid']])) {
            $this->__objectDuplicationCheckCache[$object['Object']['template_uuid']] = $this->find('all', array(
                'recursive' => -1,
                'valueKeys' => ['value'],
                'contain' => array(
                    'Attribute' => array(
                        'fields' => array('value1_id', 'value2_id', 'type', 'category', 'object_relation'),
                        'conditions' => array('Attribute.deleted' => 0)
                    )
                ),
                'fields' => array('template_uuid', 'uuid'),
                'conditions' => array('template_uuid' => $object['Object']['template_uuid'], 'Object.deleted' => 0, 'event_id' => $eventId)
            ));
        }
        foreach ($this->__objectDuplicationCheckCache[$object['Object']['template_uuid']] as $existingObject) {
            $temp = array();
            if (!empty($existingObject['Attribute']) && $newObjectAttributeCount === count($existingObject['Attribute'])) {
                foreach ($existingObject['Attribute'] as $existingAttribute) {
                    $temp[] = $this->getObjectAttributeHash($existingAttribute);
                }

                if (empty(array_diff($temp, $newObjectAttributes))) {
                    $duplicatedObjectId = $existingObject['Object']['id'];
                    $duplicateObjectUuid = $existingObject['Object']['uuid'];
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * @param array $object
     * @param array $template
     * @return array
     */
    public function fillObjectDataFromTemplate(array $object, array $template)
    {
        $templateFields = array(
            'name' => 'name',
            'meta-category' => 'meta-category',
            'description' => 'description',
            'template_version' => 'version',
            'template_uuid' => 'uuid'
        );
        foreach ($templateFields as $objectField => $templateField) {
            $object['Object'][$objectField] = $template['ObjectTemplate'][$templateField];
        }
        return $object;
    }

    /** Save the selected groups and remove their rows from the standalone import. */
    public function importFreetextObjects(array $event, array $user, array &$attributes, array $groups, $defaultComment): int
    {
        $templateIds = [];
        foreach ($groups as $group) {
            if (!is_array($group) || !is_int($group['id'] ?? null) || !is_array($group['mapping'] ?? null) || count($group['mapping']) < 2) {
                throw new BadRequestException(__('Invalid freetext object group.'));
            }
            $templateIds[] = $group['id'];
        }
        if (!$templateIds) {
            throw new BadRequestException(__('Select an object group to import.'));
        }
        $templates = $this->ObjectTemplate->find('all', [
            'recursive' => -1,
            'conditions' => ['ObjectTemplate.id' => $templateIds, 'ObjectTemplate.active' => true],
            'contain' => ['ObjectTemplateElement'],
        ]);
        $templatesById = [];
        foreach ($templates as $template) {
            $templatesById[$template['ObjectTemplate']['id']] = $template;
        }

        $objects = $groupedRows = [];
        foreach ($groups as $group) {
            $template = $templatesById[$group['id']] ?? null;
            if (!$template) {
                throw new BadRequestException(__('The selected object template is no longer active.'));
            }
            $relationTypes = array_column($template['ObjectTemplateElement'], 'type', 'object_relation');
            $members = [];
            foreach ($group['mapping'] as $row => $relation) {
                $attribute = $attributes[$row] ?? null;
                if (isset($groupedRows[$row]) || !is_array($attribute) || !is_string($relation)
                    || !isset($relationTypes[$relation]) || $relationTypes[$relation] !== ($attribute['type'] ?? null)
                    || !is_string($attribute['value'] ?? null) || !is_string($attribute['category'] ?? null)
                    || !empty($attribute['remove_tags'])
                ) {
                    throw new BadRequestException(__('The selected attributes no longer match the object template.'));
                }
                $distribution = filter_var($attribute['distribution'] ?? 5, FILTER_VALIDATE_INT);
                $sharingGroupId = filter_var($attribute['sharing_group_id'] ?? 0, FILTER_VALIDATE_INT);
                if ($distribution === false || !isset($this->Attribute->distributionLevels[$distribution])
                    || ($distribution === 4 && (!$sharingGroupId || !$this->SharingGroup->canUse($user, $sharingGroupId)))
                ) {
                    throw new BadRequestException(__('Invalid distribution or sharing group for an object attribute.'));
                }
                $member = [
                    'type' => $attribute['type'],
                    'category' => $attribute['category'],
                    'value' => $attribute['value'],
                    'object_relation' => $relation,
                    'to_ids' => !empty($attribute['to_ids']),
                    'disable_correlation' => !empty($attribute['disable_correlation']),
                    'comment' => is_string($attribute['comment'] ?? null) && $attribute['comment'] !== '' ? $attribute['comment'] : $defaultComment,
                    'distribution' => $distribution,
                    'sharing_group_id' => $distribution === 4 ? $sharingGroupId : 0,
                ];
                foreach (explode(',', is_string($attribute['tags'] ?? null) ? $attribute['tags'] : '') as $tag) {
                    if (trim($tag) !== '') {
                        $member['Tag'][] = ['name' => trim($tag)];
                    }
                }
                $members[] = $member;
                $groupedRows[$row] = true;
            }
            if ($this->ObjectTemplate->checkTemplateConformity($template, ['Attribute' => $members]) !== true) {
                throw new BadRequestException(__('The selected attributes no longer meet the object template requirements.'));
            }
            $objects[] = $this->fillObjectDataFromTemplate([
                'Object' => ['distribution' => 5, 'Attribute' => $members],
            ], $template);
        }

        $db = $this->getDataSource();
        $eventId = (int)$event['Event']['id'];
        $originalDuplicateCache = $this->__objectDuplicationCheckCache;
        try {
            $created = AfterCommitTool::transaction($db, function () use ($objects, $eventId, $user, $event) {
                $created = 0;
                foreach ($objects as $object) {
                    if ($this->captureObject($object, $eventId, $user, false, true, $event) !== true) {
                        throw new BadRequestException(__('Could not create an object from the selected attributes.'));
                    }
                    if (!$this->id) { // An identical object is already in the event.
                        continue;
                    }
                    $saved = $this->Attribute->find('count', [
                        'recursive' => -1,
                        'conditions' => ['Attribute.object_id' => $this->id],
                    ]);
                    if ($saved !== count($object['Object']['Attribute'])) {
                        throw new BadRequestException(__('An object attribute could not be saved. Check the values and categories in the selected groups.'));
                    }
                    $created++;
                }
                if ($created && !$this->Event->unpublishEvent($eventId)) {
                    throw new InternalErrorException(__('Could not update the event.'));
                }
                return $created;
            });
        } catch (Throwable $e) {
            $this->__objectDuplicationCheckCache = $originalDuplicateCache;
            throw $e;
        }
        $attributes = array_values(array_diff_key($attributes, $groupedRows));
        return $created;
    }

    /**
     * @param array $object
     * @param int $eventId
     * @param array $template
     * @param array $user
     * @param string $errorBehaviour
     * @param bool $breakOnDuplicate
     * @return array|array[]|bool|int|mixed|string
     * @throws Exception
     */
    public function saveObject(array $object, $eventId, $template = false, array $user, $errorBehaviour = 'drop', $breakOnDuplicate = false)
    {
        $templateFields = array(
            'name' => 'name',
            'meta-category' => 'meta-category',
            'description' => 'description',
            'template_version' => 'version',
            'template_uuid' => 'uuid'
        );
        if ($template) {
            foreach ($templateFields as $k => $v) {
                $object['Object'][$k] = $template['ObjectTemplate'][$v];
            }
        } else {
            foreach ($templateFields as $k => $v) {
                if (!isset($object['Object'][$k])) {
                    return array('template' => array(__('No valid template found and object lacking template information. (%s)', $k)));
                }
            }
        }
        $object['Object']['event_id'] = $eventId;
        // A sync account's group check accepts a SharingGroup uuid next to any id
        $object['Object'] = $this->SharingGroup->restrictElementToUsableGroup(
            $user,
            $object['Object']
        );
        if ($breakOnDuplicate) {
            $duplicatedObjectId = null;
            $duplicateObjectUuid = null;
            $duplicate = $this->checkForDuplicateObjects($object, $eventId, $duplicatedObjectId, $duplicateObjectUuid);
            if ($duplicate) {
                return array('value' => array(__('Duplicate object found (id: %s, uuid: %s). Since breakOnDuplicate is set the object will not be added.', $duplicatedObjectId, $duplicateObjectUuid)));
            }
        }
        $this->create();
        $saveResult = $this->save($object);
        if ($saveResult) {
            $result = $this->id;
            foreach ($object['Attribute'] as $k => $attribute) {
                $object['Attribute'][$k]['object_id'] = $this->id;
                if (
                    (!array_key_exists('first_seen', $object['Attribute'][$k]) || is_null($object['Attribute'][$k]['first_seen'])) &&
                    (array_key_exists('first_seen', $object['Object']) && !is_null($object['Object']['first_seen']))
                ) {
                    $object['Attribute'][$k]['first_seen'] = $object['Object']['first_seen'];
                }
                if (
                    (!array_key_exists('last_seen', $object['Attribute'][$k]) || is_null($object['Attribute'][$k]['last_seen'])) &&
                    (array_key_exists('last_seen', $object['Object']) &&  !is_null($object['Object']['last_seen']))
                ) {
                    $object['Attribute'][$k]['last_seen'] = $object['Object']['last_seen'];
                }
            }
            $this->Attribute->saveAttributes($object['Attribute'], $user);
            $this->Event->captureAnalystData($user, $object['Object'], 'Object', $saveResult['Object']['uuid']);
        } else {
            $result = $this->validationErrors;
        }
        return $result;
    }

    public function buildConditions(array $user)
    {
        if ($user['Role']['perm_site_admin']) {
            return [];
        }

        $sgids = $this->SharingGroup->authorizedIds($user);
        return [
            'AND' => [
                'OR' => [
                    'Event.org_id' => $user['org_id'], // if event is owned by current user org, allow access to all objects
                    'AND' => [
                        $this->Event->createEventConditions($user),
                        'OR' => [
                            'Object.distribution' => array(1, 2, 3, 5),
                            'AND' => [
                                'Object.distribution' => 4,
                                'Object.sharing_group_id' => $sgids,
                            ]
                        ]
                    ]
                ]
            ]
        ];
    }

    /**
     * buildConditions() for the objects of one event the user can already see:
     * the event's owner org and site admins see all of them.
     */
    public function buildConditionsInEvent(array $user, $eventOrgId)
    {
        if ($user['Role']['perm_site_admin'] || $eventOrgId == $user['org_id']) {
            return [];
        }
        return [
            'OR' => [
                'Object.distribution' => [1, 2, 3, 5],
                'AND' => [
                    'Object.distribution' => 4,
                    'Object.sharing_group_id' => $this->SharingGroup->authorizedIds($user),
                ],
            ],
        ];
    }

    public function fetchObjectSimple(array $user, $options = array())
    {
        $params = array(
            'conditions' => $this->buildConditions($user),
            'fields' => array(),
        );
        if (isset($options['conditions'])) {
            $params['conditions']['AND'][] = $options['conditions'];
        }
        if (isset($options['fields'])) {
            $params['fields'] = $options['fields'];
        }
        $contain = [];
        if (isset($options['contain'])) {
            $contain = $options['contain'];
        }
        if (empty($contain['Event'])) {
            $contain = ['Event' => ['distribution', 'id', 'user_id', 'orgc_id', 'org_id']];
        }
        $results = $this->find('all', array(
            'conditions' => $params['conditions'],
            'recursive' => -1,
            'fields' => $params['fields'],
            'contain' => $contain,
            'sort' => false
        ));
        return $results;
    }

    /**
     * The conditions of the cross-event objects index.
     *
     * @param array $user
     * @param array $filters as ObjectsController::__indexFilters() builds them
     * @return array [conditions or null when nothing can match, value cap hit]
     */
    public function indexConditions(array $user, array $filters)
    {
        $conditions = $this->buildConditions($user);
        $and = ['Object.deleted' => 0];
        $truncated = false;

        $names = $filters['template'] ?? ['in' => [], 'out' => []];
        if (!empty($names['in'])) {
            $and['Object.name'] = $names['in'];
        }
        if (!empty($names['out'])) {
            $and['Object.name NOT IN'] = $names['out'];
        }
        if (!empty($filters['template_uuid'])) {
            $and['Object.template_uuid'] = $filters['template_uuid'];
        }

        if (isset($filters['value']) && $filters['value'] !== '') {
            $value = $filters['value'];
            $held = ClassRegistry::init('Value')->objectIdsHolding($user, $value, [
                'relation' => $filters['relation'] ?? null,
                'limit' => self::INDEX_VALUE_ROWS,
            ]);
            $ids = $held['ids'];
            $truncated = $held['truncated'];
            if (Validation::uuid($value)) {
                $byUuid = $this->find('column', [
                    'conditions' => ['Object.uuid' => strtolower($value)],
                    'fields' => ['Object.id'],
                ]);
                $ids = array_merge($ids, array_map('intval', $byUuid));
            }
            if (empty($ids)) {
                return [null, false];
            }
            $and['Object.id'] = array_values(array_unique($ids));
        }

        $orgs = $filters['org'] ?? ['in' => [], 'out' => []];
        if (!empty($orgs['in'])) {
            $and['Event.orgc_id'] = $orgs['in'];
        }
        if (!empty($orgs['out'])) {
            $and['Event.orgc_id NOT IN'] = $orgs['out'];
        }
        if (!empty($filters['my_org'])) {
            $and[] = ['Event.orgc_id' => (int)$user['org_id']];
        }

        if (!empty($filters['event'])) {
            $event = $filters['event'];
            if (Validation::uuid($event)) {
                $event = $this->Event->find('first', [
                    'conditions' => ['Event.uuid' => strtolower($event)],
                    'fields' => ['Event.id'],
                    'recursive' => -1,
                ]);
                if (empty($event)) {
                    return [null, false];
                }
                $event = $event['Event']['id'];
            }
            $and['Object.event_id'] = (int)$event;
        }

        foreach (['timestamp' => 1, 'first_seen' => 1000000, 'last_seen' => 1000000] as $field => $scale) {
            if (empty($filters[$field])) {
                continue;
            }
            list($from, $to) = $filters[$field];
            if ($from !== null) {
                $and[] = ['Object.' . $field . ' >=' => $from * $scale];
            }
            if ($to !== null) {
                $and[] = ['Object.' . $field . ' <=' => $to * $scale];
            }
        }

        $levels = $filters['distribution'] ?? ['in' => [], 'out' => []];
        if (!empty($levels['in'])) {
            $and['Object.distribution'] = $levels['in'];
        }
        if (!empty($levels['out'])) {
            $and['Object.distribution NOT IN'] = $levels['out'];
        }
        $groups = $filters['sharinggroup'] ?? ['in' => [], 'out' => []];
        if (!empty($groups['in'])) {
            $and[] = [
                'Object.distribution' => 4,
                'Object.sharing_group_id' => $groups['in'],
            ];
        }
        if (!empty($groups['out'])) {
            $and[] = ['NOT' => [
                'Object.distribution' => 4,
                'Object.sharing_group_id' => $groups['out'],
            ]];
        }

        $conditions['AND'][] = $and;
        return [$conditions, $truncated];
    }

    /**
     * One page of the cross-event objects index, with what each row shows
     * fetched in one query per kind for the whole page.
     *
     * Paging is open-ended: one row past the page says whether there is a
     * next one, and nothing is counted.
     *
     * @param array $user
     * @param array $filters as indexConditions()
     * @param int $page
     * @param string $sort one of INDEX_SORTS
     * @param string $direction asc|desc
     * @return array ['rows' => [...], 'nextPage' => bool, 'valueTruncated' => bool]
     */
    public function fetchIndexPage(array $user, array $filters, $page = 1,
        $sort = 'timestamp', $direction = 'desc'
    ) {
        $empty = ['rows' => [], 'nextPage' => false, 'valueTruncated' => false];
        list($conditions, $truncated) = $this->indexConditions($user, $filters);
        if ($conditions === null) {
            return $empty;
        }
        $page = max(1, (int)$page);
        $sort = in_array($sort, self::INDEX_SORTS, true) ? $sort : 'timestamp';
        $direction = strtolower((string)$direction) === 'asc' ? 'ASC' : 'DESC';

        $rows = $this->find('all', [
            'conditions' => $conditions,
            'fields' => [
                'Object.id', 'Object.uuid', 'Object.name', 'Object.meta-category',
                'Object.template_uuid', 'Object.template_version',
                'Object.event_id', 'Object.timestamp', 'Object.distribution',
                'Object.sharing_group_id', 'Object.comment',
                'Object.first_seen', 'Object.last_seen',
                'Event.id', 'Event.uuid', 'Event.info', 'Event.orgc_id',
                'Event.user_id',
            ],
            'joins' => [[
                'table' => 'events',
                'alias' => 'Event',
                'type' => 'INNER',
                'conditions' => ['Event.id = Object.event_id'],
            ]],
            'recursive' => -1,
            'order' => ['Object.' . $sort => $direction, 'Object.id' => $direction],
            'limit' => self::INDEX_LIMIT + 1,
            'offset' => ($page - 1) * self::INDEX_LIMIT,
        ]);
        $nextPage = count($rows) > self::INDEX_LIMIT;
        $rows = array_slice($rows, 0, self::INDEX_LIMIT);
        if (empty($rows)) {
            return ['valueTruncated' => $truncated] + $empty;
        }

        $ids = array_map('intval', Hash::extract($rows, '{n}.Object.id'));
        $headlines = $this->indexHeadlines($user, $rows, $ids);
        list($out, $in) = $this->indexReferenceCounts($user, $ids);

        $orgIds = array_unique(Hash::extract($rows, '{n}.Event.orgc_id'));
        $orgs = $this->Event->Orgc->find('all', [
            'conditions' => ['Orgc.id' => $orgIds],
            'fields' => ['Orgc.id', 'Orgc.name', 'Orgc.uuid'],
            'recursive' => -1,
        ]);
        $orgs = Hash::combine($orgs, '{n}.Orgc.id', '{n}.Orgc');

        $sgIds = [];
        foreach ($rows as $row) {
            if ((int)$row['Object']['distribution'] === 4) {
                $sgIds[] = (int)$row['Object']['sharing_group_id'];
            }
        }
        $sgNames = empty($sgIds) ? [] : $this->SharingGroup->find('list', [
            'conditions' => ['SharingGroup.id' => array_unique($sgIds)],
            'fields' => ['SharingGroup.id', 'SharingGroup.name'],
        ]);

        $objects = $this->attachAnalystDataBulk(array_column($rows, 'Object'));
        foreach ($rows as $k => &$row) {
            $id = (int)$row['Object']['id'];
            $row['Object'] = $objects[$k];
            $row['Object']['attribute_count'] = $headlines[$id]['count'] ?? 0;
            $row['Object']['headline'] = $headlines[$id]['headline'] ?? null;
            $row['Object']['references_out'] = $out[$id] ?? 0;
            $row['Object']['references_in'] = $in[$id] ?? 0;
            $sgId = (int)$row['Object']['sharing_group_id'];
            if ((int)$row['Object']['distribution'] === 4 && isset($sgNames[$sgId])) {
                $row['SharingGroup'] = ['id' => $sgId, 'name' => $sgNames[$sgId]];
            }
            $row['Orgc'] = $orgs[$row['Event']['orgc_id']] ?? null;
        }
        unset($row);

        return ['rows' => $rows, 'nextPage' => $nextPage, 'valueTruncated' => $truncated];
    }

    /**
     * Each object's visible attribute count and the attribute it leads
     * with: the highest ui-priority, as the event's Objects tab orders them.
     *
     * @param array $user
     * @param array $rows
     * @param int[] $ids
     * @return array object id => ['count' => int, 'headline' => array|null]
     */
    public function indexHeadlines(array $user, array $rows, array $ids)
    {
        $attributes = $this->Attribute->fetchAttributesSimple($user, [
            'conditions' => [
                'Attribute.object_id' => $ids,
                'Attribute.deleted' => 0,
            ],
            'fields' => [
                'Attribute.id', 'Attribute.object_id', 'Attribute.object_relation',
                'Attribute.type', 'Attribute.value',
            ],
            'order' => ['Attribute.object_relation' => 'ASC', 'Attribute.id' => 'ASC'],
        ]);
        $templateOf = Hash::combine($rows, '{n}.Object.id', '{n}.Object.template_uuid');
        $rank = $this->fieldOrderByTemplate(array_values($templateOf));

        $out = [];
        foreach ($attributes as $attribute) {
            $a = $attribute['Attribute'];
            $id = (int)$a['object_id'];
            $order = $rank[$templateOf[$id] ?? ''] ?? [];
            $score = $order[$a['object_relation']] ?? PHP_INT_MAX;
            if (!isset($out[$id])) {
                $out[$id] = ['count' => 0, 'headline' => null, 'score' => PHP_INT_MAX];
            }
            $out[$id]['count']++;
            if ($out[$id]['headline'] === null || $score < $out[$id]['score']) {
                $out[$id]['score'] = $score;
                $out[$id]['headline'] = [
                    'id' => (int)$a['id'],
                    'relation' => (string)$a['object_relation'],
                    'type' => $a['type'],
                    'value' => $a['value'],
                ];
            }
        }
        return $out;
    }

    /**
     * How many live references leave each object, and how many reach it
     * from objects this user may see.
     *
     * @param array $user
     * @param int[] $ids
     * @return array [object id => outgoing, object id => incoming]
     */
    public function indexReferenceCounts(array $user, array $ids)
    {
        $outgoing = $this->ObjectReference->find('all', [
            'conditions' => [
                'ObjectReference.object_id' => $ids,
                'ObjectReference.deleted' => 0,
            ],
            'fields' => ['ObjectReference.object_id', 'COUNT(*) AS n'],
            'group' => ['ObjectReference.object_id'],
            'recursive' => -1,
        ]);
        $conditions = $this->buildConditions($user);
        $conditions['AND'][] = [
            'ObjectReference.referenced_id' => $ids,
            'ObjectReference.referenced_type' => 1,
            'ObjectReference.deleted' => 0,
            'Object.deleted' => 0,
        ];
        $incoming = $this->ObjectReference->find('all', [
            'conditions' => $conditions,
            'fields' => ['ObjectReference.referenced_id', 'COUNT(*) AS n'],
            'joins' => [
                [
                    'table' => 'objects',
                    'alias' => 'Object',
                    'type' => 'INNER',
                    'conditions' => ['Object.id = ObjectReference.object_id'],
                ],
                [
                    'table' => 'events',
                    'alias' => 'Event',
                    'type' => 'INNER',
                    'conditions' => ['Event.id = Object.event_id'],
                ],
            ],
            'group' => ['ObjectReference.referenced_id'],
            'recursive' => -1,
        ]);
        $out = [];
        foreach ($outgoing as $row) {
            $out[(int)$row['ObjectReference']['object_id']] = (int)$row[0]['n'];
        }
        $in = [];
        foreach ($incoming as $row) {
            $in[(int)$row['ObjectReference']['referenced_id']] = (int)$row[0]['n'];
        }
        return [$out, $in];
    }

    /**
     * The template picker of the objects index: every installed template,
     * newest revision, with its meta-category.
     *
     * @return array [['value' => name, 'label' => name, 'note' => meta-category]]
     */
    public function indexTemplateOptions()
    {
        $templates = $this->ObjectTemplate->find('all', [
            'conditions' => ['ObjectTemplate.active' => 1],
            'fields' => ['ObjectTemplate.name', 'ObjectTemplate.meta-category'],
            'order' => ['ObjectTemplate.name' => 'ASC'],
            'recursive' => -1,
        ]);
        $options = [];
        foreach ($templates as $template) {
            $name = $template['ObjectTemplate']['name'];
            $options[$name] = [
                'value' => $name,
                'label' => $name,
                'note' => $template['ObjectTemplate']['meta-category'],
            ];
        }
        return array_values($options);
    }

    /**
     * The relations one installed template defines, in its ui-priority
     * order, for the objects index's relation picker.
     *
     * @param string|null $name template name
     * @param string|null $uuid template uuid, preferred when given
     * @return string[]
     */
    public function indexRelationOptions($name, $uuid = null)
    {
        $template = $this->ObjectTemplate->find('first', [
            'conditions' => $uuid !== null
                ? ['ObjectTemplate.uuid' => $uuid]
                : ['ObjectTemplate.name' => $name],
            'fields' => ['ObjectTemplate.uuid'],
            'order' => ['ObjectTemplate.version' => 'DESC'],
            'recursive' => -1,
        ]);
        if (empty($template)) {
            return [];
        }
        $uuid = $template['ObjectTemplate']['uuid'];
        return array_keys($this->fieldOrderByTemplate([$uuid])[$uuid] ?? []);
    }

    // Method that fetches all objects
    // very flexible, it's basically a replacement for find, with the addition that it restricts access based on user
    // options:
    //     fields
    //     contain
    //     conditions
    //     order
    //     group
    public function fetchObjects(array $user, array $options = array())
    {
        $attributeConditions = array();
        if (!$user['Role']['perm_site_admin']) {
            $sgids = $this->SharingGroup->authorizedIds($user);
            $attributeConditions = array(
                'OR' => array(
                    $this->correlatedLookup('events', 'org_id', 'Attribute', 'event_id') . ' = ' . (int)$user['org_id'],
                    array(
                        'OR' => array(
                            'Attribute.distribution' => array(1, 2, 3, 5),
                            array(
                                'Attribute.distribution' => 4,
                                'Attribute.sharing_group_id' => $sgids,
                            )
                        )
                    )
                )
            );
        }
        if ($this->checkDbSupport('reverseJoin')) {
            $fields = ['Object.*'];
            if (isset($options['contain']['Event']['fields'])) {
                foreach ($options['contain']['Event']['fields'] as $key => $field) {
                    if (is_numeric($key)) {
                        $fields[] = 'Event.' . $field;
                    }
                }
            } else {
                $fields = array_merge($fields, array('Event.distribution', 'Event.id', 'Event.user_id', 'Event.orgc_id', 'Event.org_id'));
            }
            if (!empty($options['includeEventUuid']) && !in_array('Event.uuid', $fields)) {
                $fields[] = 'Event.uuid';
            }
            $params = array(
                'fields' => $fields,
                'conditions' => $this->buildConditions($user),
                'recursive' => -1,
                'joins' => array(
                    array(
                        'table' => 'events',
                        'alias' => 'Event',
                        'type' => 'STRAIGHT_REVERSE',
                        'conditions' => array(
                            'Event.id = Object.event_id'
                        )
                    )
                ),
                'contain' => array(
                    'Attribute' => array(
                        'conditions' => $attributeConditions,
                        // Insertion order: no index hands it back unasked
                        'order' => 'Attribute.id ASC',
                        //'ShadowAttribute',
                        'AttributeTag' => array(
                            'Tag'
                        )
                    )
                ),
            );
        } else {
            $eventFields = isset($options['contain']['Event']['fields'])
                ? $options['contain']['Event']['fields']
                : array('id', 'info', 'org_id', 'orgc_id');
            if (!empty($options['includeEventUuid']) && !in_array('uuid', $eventFields)) {
                $eventFields[] = 'uuid';
            }
            $params = array(
                'conditions' => $this->buildConditions($user),
                'recursive' => -1,
                'contain' => array(
                    'Event' => array(
                        'fields' => $eventFields,
                    ),
                    'Attribute' => array(
                        'conditions' => $attributeConditions,
                        'order' => 'Attribute.id ASC',
                        //'ShadowAttribute',
                        'AttributeTag' => array(
                            'Tag'
                        )
                    )
                ),
            );
        }
        
        if (!empty($options['metadata'])) {
            unset($params['contain']['Attribute']);
        }
        if (empty($options['metadata']) && empty($options['includeAllTags'])) {
            $params['contain']['Attribute']['AttributeTag']['Tag']['conditions']['exportable'] = 1;
        }
        if (isset($options['contain'])) {
            $tempOptions = $options;
            if (isset($options['contain']['Event'])) {
                // we include this manually insted to allow for the reverse join
                unset($tempOptions['contain']['Event']);
            }
            $params['contain'] = array_merge_recursive($params['contain'], $tempOptions['contain']);
        }
        if (isset($options['conditions'])) {
            $params['conditions']['AND'][] = $options['conditions'];
        }
        if (!empty($options['count'])) {
            unset($params['contain']['Attribute'], $params['fields']);
            return $this->find('count', $params);
        }
        if (isset($options['order'])) {
            $params['order'] = $options['order'];
        }
        if (!isset($options['withAttachments'])) {
            $options['withAttachments'] = false;
        } else ($params['order'] = array());
        if (!isset($options['enforceWarninglist'])) {
            $options['enforceWarninglist'] = false;
        }
        if (empty($options['metadata']) && (!$user['Role']['perm_sync'] || !isset($options['deleted']) || !$options['deleted'])) {
            $params['contain']['Attribute']['conditions']['AND']['Attribute.deleted'] = 0;
        }
        if (isset($options['group'])) {
            $params['group'] = array_merge(array('Object.id'), $options['group']);
        }
        if (isset($options['limit'])) {
            $params['limit'] = $options['limit'];
            if (isset($options['page'])) {
                $params['page'] = $options['page'];
            }
            if (isset($options['offset'])) {
                $params['offset'] = $options['offset'];
            }
        }
        $results = $this->find('all', $params);
        if ($options['enforceWarninglist'] && !isset($this->Warninglist)) {
            $this->Warninglist = ClassRegistry::init('Warninglist');
        }
        if (!empty($options['includeEventUuid'])) {
            foreach ($results as $key => $object) {
                $results[$key]['Object']['event_uuid'] = $object['Event']['uuid'];
            }
        }
        if (empty($options['metadata'])) {
            $blockedTags = array_flip(array_filter($options['blockedAttributeTags'] ?? [], function ($tagId) {
                return is_int($tagId) || is_string($tagId);
            }));
            foreach ($results as $key => $object) {
                foreach ($object['Attribute'] as $key2 => $attribute) {
                    if ($blockedTags && array_intersect_key(array_flip(array_column($attribute['AttributeTag'] ?? [], 'tag_id')), $blockedTags)) {
                        unset($results[$key]['Attribute'][$key2]);
                        continue;
                    }
                    if ($options['enforceWarninglist'] && !$this->Warninglist->filterWarninglistAttribute($attribute)) {
                        unset($results[$key]['Attribute'][$key2]);
                        continue;
                    }
                    if ($options['withAttachments']) {
                        if ($this->Attribute->typeIsAttachment($attribute['type'])) {
                            $encodedFile = $this->Attribute->base64EncodeAttachment($attribute);
                            $results[$key]['Attribute'][$key2]['data'] = $encodedFile;
                        }
                    }
                }
                $results[$key]['Attribute'] = array_values($results[$key]['Attribute']);
            }
        }
        return $results;
    }

    /**
     * Live objects the user may read, as an event payload shapes them: each
     * with its readable attributes, their tags and warninglist hits.
     * Local tags are only the owning organisation's to see.
     *
     * @param array $user
     * @param array $conditions
     * @return array keyed by object uuid
     */
    public function fetchGraphObjects(array $user, array $conditions)
    {
        $conditions['Object.deleted'] = 0;
        $rows = $this->fetchObjects($user, ['conditions' => $conditions]);
        $objects = [];
        foreach ($rows as $row) {
            $object = $row['Object'];
            $object['Attribute'] = $this->graphAttributes($user, $row['Attribute'] ?? [], $row['Event']['org_id'] ?? null);
            $objects[$object['uuid']] = $object;
        }
        return $objects;
    }

    /**
     * Attributes of one event, each with its AttributeTag, as
     * fetchGraphObjects() shapes them.
     *
     * @param array $user
     * @param array $attributes
     * @param int|string|null $eventOrgId the owner of the event they are in
     * @return array
     */
    public function graphAttributes(array $user, array $attributes, $eventOrgId)
    {
        $seesLocal = !empty($user['Role']['perm_site_admin']) || (string)$eventOrgId === (string)$user['org_id'];
        $out = [];
        foreach ($attributes as $attribute) {
            $tags = [];
            foreach ($attribute['AttributeTag'] ?? [] as $attributeTag) {
                if (empty($attributeTag['Tag']) || (!empty($attributeTag['local']) && !$seesLocal)) {
                    continue;
                }
                $tags[] = $attributeTag['Tag'] + [
                    'local' => !empty($attributeTag['local']),
                    'relationship_type' => $attributeTag['relationship_type'] ?? null,
                ];
            }
            unset($attribute['AttributeTag']);
            $attribute['Tag'] = $tags;
            $out[] = $attribute;
        }
        ClassRegistry::init('Warninglist')->attachWarninglistToAttributes($out);
        return $out;
    }

    /**
     * The display order an object's fields are meant to be read in, per
     * template.
     *
     * A template gives every field a `ui-priority`, and the highest is what
     * the object leads with — a file object opens on its hashes and its
     * filename, not on `access-time` because "a" sorts first. Ties keep the
     * order the definition file lists them in (the order they were imported
     * in), which is more faithful than falling back to the alphabet.
     *
     * The object's own `template_version` is deliberately not matched
     * against: objects routinely predate the installed revision (a v7 `file`
     * object against the v25 template), and insisting on the exact revision
     * would mean no order at all rather than a slightly dated one. Where an
     * instance holds several revisions of one uuid, the newest wins.
     *
     * @param array $templateUuids Object.template_uuid values
     * @return array template_uuid => [object_relation => rank], lowest first
     */
    public function fieldOrderByTemplate(array $templateUuids)
    {
        $templateUuids = array_values(array_unique(array_filter($templateUuids)));
        if (empty($templateUuids)) {
            return array();
        }

        $templates = $this->ObjectTemplate->find('all', array(
            'conditions' => array('ObjectTemplate.uuid' => $templateUuids),
            'fields' => array(
                'ObjectTemplate.id',
                'ObjectTemplate.uuid',
                'ObjectTemplate.version',
            ),
            'recursive' => -1,
            // Ascending, so the last row written into the map is the newest.
            'order' => array('ObjectTemplate.version' => 'ASC'),
        ));
        if (empty($templates)) {
            return array();
        }

        $templateIdByUuid = array();
        foreach ($templates as $template) {
            $templateIdByUuid[$template['ObjectTemplate']['uuid']] =
                $template['ObjectTemplate']['id'];
        }
        $uuidByTemplateId = array_flip($templateIdByUuid);

        $elements = $this->ObjectTemplate->ObjectTemplateElement->find('all', array(
            'conditions' => array(
                'ObjectTemplateElement.object_template_id' =>
                    array_values($templateIdByUuid),
            ),
            'fields' => array(
                'ObjectTemplateElement.object_template_id',
                'ObjectTemplateElement.object_relation',
                'ObjectTemplateElement.ui-priority',
            ),
            'recursive' => -1,
            'order' => array(
                'ObjectTemplateElement.ui-priority' => 'DESC',
                'ObjectTemplateElement.id' => 'ASC',
            ),
        ));

        $order = array();
        foreach ($elements as $element) {
            $row = $element['ObjectTemplateElement'];
            $uuid = isset($uuidByTemplateId[$row['object_template_id']])
                ? $uuidByTemplateId[$row['object_template_id']] : null;
            if ($uuid === null || $row['object_relation'] === null) {
                continue;
            }
            if (!isset($order[$uuid])) {
                $order[$uuid] = array();
            }
            // A relation is listed once per template; the guard is for the
            // rare template that repeats one, where the first (highest
            // priority) mention is the one that decides.
            if (!isset($order[$uuid][$row['object_relation']])) {
                $order[$uuid][$row['object_relation']] = count($order[$uuid]);
            }
        }

        return $order;
    }

    /**
     * Reorder each object's attributes the way its template means them to be
     * read, in place.
     *
     * Module, import and merge results arrive in whatever order the producer
     * built them in, which is usually alphabetical: an
     * `original-imported-file` then leads with `imported-sample` although the
     * template puts `format` first. The object card in the event view already
     * reads fieldOrderByTemplate(); this gives the same order to the screens
     * that review an object before it exists.
     *
     * An object the producer did not tag with a template_uuid is matched on
     * its name, and one matching no installed template keeps the order it
     * arrived in.
     *
     * @param array $objects Objects in the misp_standard shape, by reference
     * @return void
     */
    public function sortAttributesByTemplate(array &$objects)
    {
        if (empty($objects)) {
            return;
        }

        $namesToResolve = array();
        foreach ($objects as $object) {
            if (empty($object['template_uuid']) && !empty($object['name'])) {
                $namesToResolve[$object['name']] = true;
            }
        }
        $uuidByName = array();
        if (!empty($namesToResolve)) {
            $rows = $this->ObjectTemplate->find('all', array(
                'conditions' => array(
                    'ObjectTemplate.name' => array_keys($namesToResolve),
                ),
                'fields' => array(
                    'ObjectTemplate.name',
                    'ObjectTemplate.uuid',
                    'ObjectTemplate.version',
                ),
                'recursive' => -1,
                // Ascending, so the last row written into the map is the newest.
                'order' => array('ObjectTemplate.version' => 'ASC'),
            ));
            foreach ($rows as $row) {
                $uuidByName[$row['ObjectTemplate']['name']] =
                    $row['ObjectTemplate']['uuid'];
            }
        }

        $templateUuid = function ($object) use ($uuidByName) {
            if (!empty($object['template_uuid'])) {
                return $object['template_uuid'];
            }
            if (!empty($object['name']) && isset($uuidByName[$object['name']])) {
                return $uuidByName[$object['name']];
            }
            return null;
        };

        $uuids = array();
        foreach ($objects as $object) {
            $uuid = $templateUuid($object);
            if ($uuid !== null) {
                $uuids[] = $uuid;
            }
        }
        $order = $this->fieldOrderByTemplate($uuids);
        if (empty($order)) {
            return;
        }

        foreach ($objects as &$object) {
            if (empty($object['Attribute']) || count($object['Attribute']) < 2) {
                continue;
            }
            $uuid = $templateUuid($object);
            if ($uuid === null || empty($order[$uuid])) {
                continue;
            }
            $rank = $order[$uuid];
            // usort is stable as of PHP 8, so a repeated relation and anything
            // the template does not list keep the order they arrived in.
            usort($object['Attribute'], function ($a, $b) use ($rank) {
                $left = isset($a['object_relation'], $rank[$a['object_relation']])
                    ? $rank[$a['object_relation']] : PHP_INT_MAX;
                $right = isset($b['object_relation'], $rank[$b['object_relation']])
                    ? $rank[$b['object_relation']] : PHP_INT_MAX;
                return $left <=> $right;
            });
        }
        unset($object);
    }

    /**
     * Prepare the template form view's data, setting defaults, sorting elements
     * @param array $template
     * @param array $request
     * @return array
     */
    public function prepareTemplate(array $template, array $request = array())
    {
        usort($template['ObjectTemplateElement'], function ($a, $b) {
            return $a['ui-priority'] < $b['ui-priority'];
        });
        $request_rearranged = array();
        $template_object_elements = $template['ObjectTemplateElement'];
        unset($template['ObjectTemplateElement']);
        if (!empty($request['Attribute'])) {
            foreach ($request['Attribute'] as $attribute) {
                $request_rearranged[$attribute['object_relation']][] = $attribute;
            }
        }
        $typeDefinitions = $this->Event->Attribute->typeDefinitions;
        $categoryDefinitions = $this->Event->Attribute->categoryDefinitions;
        foreach ($template_object_elements as $v) {
            if (empty($request_rearranged[$v['object_relation']])) {
                if (isset($typeDefinitions[$v['type']])) {
                    $v['default_category'] = $typeDefinitions[$v['type']]['default_category'];
                    $v['to_ids'] = $typeDefinitions[$v['type']]['to_ids'];
                    if (empty($v['categories'])) {
                        $v['categories'] = array();
                        foreach ($categoryDefinitions as $catk => $catv) {
                            if (in_array($v['type'], $catv['types'], true)) {
                                $v['categories'][] = $catk;
                            }
                        }
                    }
                    $template['ObjectTemplateElement'][] = $v;
                } else {
                    $template['warnings'][] = 'Missing attribute type "' . $v['type'] . '" found. Omitted template element ("' . $v['object_relation'] . '") that would not pass validation due to this.';
                }
            } else {
                foreach ($request_rearranged[$v['object_relation']] as $request_item) {
                    if (isset($typeDefinitions[$v['type']])) {
                        $v['default_category'] = $request_item['category'];
                        $v['value'] = $request_item['value'];
                        $v['to_ids'] = $request_item['to_ids'];
                        $v['comment'] = $request_item['comment'];
                        if (!empty($request_item['uuid'])) {
                            $v['uuid'] = $request_item['uuid'];
                        }
                        if (isset($request_item['data'])) {
                            $v['data'] = $request_item['data'];
                        }
                        if (empty($v['categories'])) {
                            $v['categories'] = array();
                            foreach ($categoryDefinitions as $catk => $catv) {
                                if (in_array($v['type'], $catv['types'], true)) {
                                    $v['categories'][] = $catk;
                                }
                            }
                        }
                        $v['disable_correlation'] = $request_item['disable_correlation'];
                        if (isset($request_item['distribution'])) {
                            $v['distribution'] = $request_item['distribution'];
                            $v['sharing_group_id'] = $request_item['sharing_group_id'] ?? 0;
                        }
                        $template['ObjectTemplateElement'][] = $v;
                        unset($v['uuid']); // force creating a new attribute if template element entry gets reused
                    } else {
                        $template['warnings'][] = 'Missing attribute type "' . $v['type'] . '" found. Omitted template element ("' . $v['object_relation'] . '") that would not pass validation due to this.';
                    }
                }
            }
        }
        return $template;
    }

    /**
     * Clean the attribute list up from artifacts introduced by the object form
     * @param array $attributes
     * @return array
     * @throws InternalErrorException
     * @throws Exception
     */
    public function attributeCleanup(array $attributes)
    {
        if (empty($attributes['Attribute'])) {
            return $attributes;
        }
        foreach ($attributes['Attribute'] as $k => $attribute) {
            if (isset($attribute['save']) && $attribute['save'] == 0) {
                unset($attributes['Attribute'][$k]);
                continue;
            }
            if (isset($attribute['value_select'])) {
                if ($attribute['value_select'] !== 'Enter value manually') {
                    $attributes['Attribute'][$k]['value'] = $attribute['value_select'];
                }
                unset($attributes['Attribute'][$k]['value_select']);
            }
            if (isset($attribute['Attachment'])) {
                // Check if there were problems with the file upload
                // only keep the last part of the filename, this should prevent directory attacks
                if ((isset($attribute['Attachment']['error']) && $attribute['Attachment']['error'] == 0) ||
                    (!empty($attribute['Attachment']['tmp_name']) && $attribute['Attachment']['tmp_name'] != 'none')
                ) {
                    if (!is_uploaded_file($attribute['Attachment']['tmp_name'])) {
                        throw new InternalErrorException('PHP says file was not uploaded. Are you attacking me?');
                    }
                } else {
                    throw new InternalErrorException('Issues with the file attachment for the ' . $attribute['object_relation'] . ' attribute. The error code returned is ' . $attribute['Attachment']['error']);
                }
                $attributes['Attribute'][$k]['value'] = $attribute['Attachment']['name'];
                unset($attributes['Attribute'][$k]['Attachment']);
                $attributes['Attribute'][$k]['encrypt'] = $attribute['type'] === 'malware-sample' ? 1 : 0;
                $attributes['Attribute'][$k]['data'] = base64_encode(FileAccessTool::readAndDelete($attribute['Attachment']['tmp_name']));
            }
            if (!isset($attributes['Attribute'][$k]['first_seen'])) {
                $attributes['Attribute'][$k]['first_seen'] = null;
            }
            if (!isset($attributes['Attribute'][$k]['last_seen'])) {
                $attributes['Attribute'][$k]['last_seen'] = null;
            }
            unset($attributes['Attribute'][$k]['save']);
        }
        return $attributes;
    }

    /**
     * @param array $user
     * @param int $eventId
     * @param array $attributes
     * @param array $template
     * @param int $threshold
     * @return array
     */
    public function findSimilarObjects(array $user, $eventId, array $attributes, array $template, $threshold = 15)
    {
        $attributeValues = array_column($attributes, 'value');
        $conditions = array(
            'event_id' => $eventId,
            'value1' => $attributeValues,
            'object_id !=' => 0,
        );
        $similarObjects = $this->Attribute->find('all', array(
            'conditions' => $conditions,
            'recursive' => -1,
            'fields' => 'object_id, count(object_id) as similarity_amount',
            'group' => 'object_id',
            'order' => 'similarity_amount DESC'
        ));

        if (empty($similarObjects)) {
            return [0, [], [], []];
        }

        $similar_object_ids = array();
        $similar_object_similarity_amount = array();
        foreach ($similarObjects as $obj) {
            $similar_object_ids[] = $obj['Attribute']['object_id'];
            $similar_object_similarity_amount[$obj['Attribute']['object_id']] = (int)$obj[0]['similarity_amount'];
        }
        $similar_objects_count = count($similar_object_ids);
        $similar_object_ids = array_slice($similar_object_ids, 0, $threshold); // slice to honor the threshold
        $similar_objects = $this->fetchObjects($user, array(
            'conditions' => array(
                'Object.id' => $similar_object_ids,
                'Object.template_uuid' => $template['ObjectTemplate']['uuid']
            )
        ));
        foreach ($similar_objects as $key => $obj) {
            $similar_objects[$key]['Object']['similarity_amount'] = $similar_object_similarity_amount[$obj['Object']['id']]; // sorting function cannot use external variables
        }
        usort($similar_objects, function ($a, $b) { // fetch Object returns object sorted by IDs, force the sort by the similarity amount
            if ($a['Object']['similarity_amount'] == $b['Object']['similarity_amount']) {
                return 0;
            }
            return ($a['Object']['similarity_amount'] > $b['Object']['similarity_amount']) ? -1 : 1;
        });

        $simple_flattened_attribute = [];
        $simple_flattened_attribute_noval = [];
        foreach ($attributes as $k => $attribute) {
            $curFlat = $attribute['object_relation'] . '.' . $attribute['type'] . '.' .$attribute['value'];
            $simple_flattened_attribute[$curFlat] = $k;
            $curFlatNoval = $attribute['object_relation'] . '.' . $attribute['type'];
            $simple_flattened_attribute_noval[$curFlatNoval] = $k;
        }

        return [$similar_objects_count, $similar_objects, $simple_flattened_attribute, $simple_flattened_attribute_noval];
    }

    // Set Object's *-seen (and ObjectAttribute's *-seen and ObjectAttribute's value if requested) to the provided *-seen value
    // Therefore, synchronizing the 3 values
    public function syncObjectAndAttributeSeen($object, $forcedSeenOnElements, $applyOnAttribute=True) {
        if (empty($forcedSeenOnElements)) {
            return $object;
        }
        if (isset($forcedSeenOnElements['first_seen'])) {
            $object['Object']['first_seen'] = $forcedSeenOnElements['first_seen'];
        }
        if (isset($forcedSeenOnElements['last_seen'])) {
            $object['Object']['last_seen'] = $forcedSeenOnElements['last_seen'];
        }
        if ($applyOnAttribute) {
            if (isset($object['Attribute'])) {
                $attributes = $object['Attribute'];
            } else {
                $attributes = $this->find('first', array(
                    'conditions' => array('id' => $object['Object']['id']),
                    'contain' => array('Attribute')
                ))['Attribute'];
            }
            foreach($attributes as $i => $attribute) {
                if (isset($forcedSeenOnElements['first_seen'])) {
                    $attributes[$i]['first_seen'] = $forcedSeenOnElements['first_seen'];
                    if ($attribute['object_relation'] == 'first-seen') {
                        $attributes[$i]['value'] = $forcedSeenOnElements['first_seen'];
                    }
                }
                if (isset($forcedSeenOnElements['last_seen'])) {
                    $attributes[$i]['last_seen'] = $forcedSeenOnElements['last_seen'];
                    if ($attribute['object_relation'] == 'last-seen') {
                        $attributes[$i]['value'] = $forcedSeenOnElements['last_seen'];
                    }
                }
            }
            $object['Attribute'] = $attributes;
        }
        return $object;
    }

    /**
     * @param array $object
     * @param array $objectToSave
     * @param bool $onlyAddNewAttribute
     * @param array $user
     * @return array|int
     * @throws JsonException
     */
    public function deltaMerge(array $object, array $objectToSave, $onlyAddNewAttribute=false, array $user)
    {
        if (!isset($objectToSave['Object'])) {
            $dataToBackup = array('ObjectReferences', 'Attribute', 'ShadowAttribute');
            $backup = array();
            foreach ($dataToBackup as $dtb) {
                if (isset($objectToSave[$dtb])) {
                    $backup[$dtb] = $objectToSave[$dtb];
                    unset($objectToSave[$dtb]);
                }
            }
            $objectToSave = array('Object' => $objectToSave);
            foreach ($dataToBackup as $dtb) {
                if (isset($backup[$dtb])) {
                    $objectToSave[$dtb] = $backup[$dtb];
                }
            }
            unset($dataToBackup);
        }
        if (isset($objectToSave['Object']['comment'])) {
            $object['Object']['comment'] = $objectToSave['Object']['comment'];
        }
        if (isset($objectToSave['Object']['template_version'])) {
            $object['Object']['template_version'] = $objectToSave['Object']['template_version'];
        }
        if (isset($objectToSave['Object']['distribution'])) {
            $object['Object']['distribution'] = $objectToSave['Object']['distribution'];
            if ($object['Object']['distribution'] == 4) {
                $object['Object']['sharing_group_id'] = $objectToSave['Object']['sharing_group_id'];
                $object['Object'] = $this->SharingGroup->restrictElementToUsableGroup(
                    $user,
                    $object['Object']
                );
            }
        }
        $time = time();
        $object['Object']['timestamp'] = $time;
        $forcedSeenOnElements = array();
        if (isset($objectToSave['Object']['first_seen'])) {
            $forcedSeenOnElements['first_seen'] = $objectToSave['Object']['first_seen'];
        }
        if (isset($objectToSave['Object']['last_seen'])) {
            $forcedSeenOnElements['last_seen'] = $objectToSave['Object']['last_seen'];
        }
        $object = $this->syncObjectAndAttributeSeen($object, $forcedSeenOnElements, false);
        $saveResult = $this->save($object);
        if ($saveResult === false) {
            return $this->validationErrors;
        }

        $this->Event->captureAnalystData($user, $objectToSave['Object'], 'Object', $saveResult['Object']['uuid']);

        if (!$onlyAddNewAttribute) {
            $checkFields = array('category', 'value', 'to_ids', 'distribution', 'sharing_group_id', 'comment', 'disable_correlation', 'first_seen', 'last_seen');
            if (!empty($objectToSave['Attribute'])) {
                foreach ($objectToSave['Attribute'] as $newKey => $newAttribute) {
                    foreach ($object['Attribute'] as $origKey => $originalAttribute) {
                        if (!empty($newAttribute['uuid'])) {
                            if ($newAttribute['uuid'] == $originalAttribute['uuid']) {
                                $different = false;
                                foreach ($checkFields as $f) {
                                    if ($f == 'sharing_group_id' && empty($newAttribute[$f])) {
                                        $newAttribute[$f] = 0;
                                    }
                                    if (isset($newAttribute[$f]) && $this->attributeValueDifferent($originalAttribute[$f], $newAttribute[$f], $f)) {
                                        $different = true;
                                    }
                                }
                                if ($different) {
                                    $newAttribute['id'] = $originalAttribute['id'];
                                    $newAttribute['event_id'] = $object['Object']['event_id'];
                                    $newAttribute['object_id'] = $object['Object']['id'];
                                    $newAttribute['timestamp'] = $time;
                                    $result = $this->Event->Attribute->save(array('Attribute' => $newAttribute), array('fieldList' => MispAttribute::EDITABLE_FIELDS));
                                    if ($result) {
                                        $this->Event->Attribute->AttributeTag->handleAttributeTags($user, $newAttribute, $newAttribute['event_id'], $capture=true);
                                    } else {
                                        $this->Event->Attribute->logDropped($user, $newAttribute, 'edit');
                                    }
                                }
                                unset($object['Attribute'][$origKey]);
                                continue 2;
                            }
                        }
                    }
                    $newAttribute['event_id'] = $object['Object']['event_id'];
                    $newAttribute['object_id'] = $object['Object']['id'];
                    unset($newAttribute['id']);
                    
                    // Set seen of object at attribute level
                    if (isset($forcedSeenOnElements['first_seen'])) {
                        $newAttribute['first_seen'] = empty($newAttribute['first_seen']) ? $forcedSeenOnElements['first_seen'] : $newAttribute['first_seen'];
                        if ($newAttribute['object_relation'] == 'first-seen') {
                            $newAttribute['value'] = $forcedSeenOnElements['first_seen'];
                        }
                    }
                    if (isset($forcedSeenOnElements['last_seen'])) {
                        $newAttribute['last_seen'] = empty($newAttribute['last_seen']) ? $forcedSeenOnElements['last_seen'] : $newAttribute['last_seen'];
                        if ($newAttribute['object_relation'] == 'last-seen') {
                            $newAttribute['value'] = $forcedSeenOnElements['last_seen'];
                        }
                    }
                    if (!isset($newAttribute['distribution'])) {
                        $newAttribute['distribution'] = $this->Event->Attribute->defaultDistribution();
                    }
                    $this->Event->Attribute->create();
                    unset($newAttribute[$this->Event->Attribute->alias]);
                    $saveResult = $this->Event->Attribute->save($newAttribute);
                    if ($saveResult) {
                        $newAttribute['id'] = $this->Event->Attribute->id;
                        $this->Event->Attribute->AttributeTag->handleAttributeTags($user, $newAttribute, $newAttribute['event_id'], $capture=true);
                    } else {
                        $this->Event->Attribute->logDropped($user, $newAttribute, 'add');
                    }
                    unset($objectToSave['Attribute'][$newKey]);
                }
                foreach ($object['Attribute'] as $originalAttribute) {
                    $originalAttribute['deleted'] = 1;
                    $this->Event->Attribute->save($originalAttribute, array('fieldList' => MispAttribute::EDITABLE_FIELDS));
                }
            }
        } else { // we only add the new attribute
            $newAttribute = $objectToSave['Attribute'][0];
            $newAttribute['event_id'] = $object['Object']['event_id'];
            $newAttribute['object_id'] = $object['Object']['id'];
            unset($newAttribute['id']);
            // Set seen of object at attribute level
            if (
                (!array_key_exists('first_seen', $newAttribute) || is_null($newAttribute['first_seen'])) &&
                (array_key_exists('first_seen', $object['Object']) && !is_null($object['Object']['first_seen']))
            ) {
                $newAttribute['first_seen'] = $object['Object']['first_seen'];
            }
            if (
                (!array_key_exists('last_seen', $newAttribute) || is_null($newAttribute['last_seen'])) &&
                (array_key_exists('last_seen', $object['Object']) && !is_null($object['Object']['last_seen']))
            ) {
                $newAttribute['last_seen'] = $object['Object']['last_seen'];
            }
            $saveAttributeResult = $this->Attribute->saveAttributes(array($newAttribute), $user);
            return $saveAttributeResult ? $this->id : $this->Attribute->validationErrors;
        }
        return $this->id;
    }

    /**
     * @param array $objects Objects, flat or under the Object key
     * @return array Their attributes, flat
     */
    public function objectAttributes(array $objects)
    {
        $attributes = [];
        foreach ($objects as $object) {
            $object = $object['Object'] ?? $object;
            if (!empty($object['Attribute']) && is_array($object['Attribute'])) {
                foreach ($object['Attribute'] as $attribute) {
                    $attributes[] = $attribute;
                }
            }
        }
        return $attributes;
    }

    /**
     * @param array $object
     * @param int $eventId
     * @param array $user
     * @param bool $unpublish
     * @param false $breakOnDuplicate
     * @param array|false $parentEvent
     * @return bool|string
     * @throws Exception
     */
    public function captureObject($object, $eventId, $user, $unpublish = true, $breakOnDuplicate = false, $parentEvent = false)
    {
        $this->create();
        if (!isset($object['Object'])) {
            $object = array('Object' => $object);
        }
        // Event::__captureObjects() checks the group of flat objects only
        $object['Object'] = $this->SharingGroup->restrictElementToUsableGroup(
            $user,
            $object['Object']
        );
        $duplicationCheckCacheKey = null;
        if (!empty($object['Object']['breakOnDuplicate']) || $breakOnDuplicate) {
            $duplicatedObjectId = null;
            $duplicateObjectUuid = null;
            $duplicate = $this->checkForDuplicateObjects($object, $eventId, $duplicatedObjectId, $duplicateObjectUuid, $duplicationCheckCacheKey);
            if ($duplicate) {
                $this->loadLog()->createLogEntry($user, 'add', 'Object', 0,
                    __('Object dropped due to it being a duplicate (ID: %s, UUID: %s) and breakOnDuplicate being requested for Event %s', $duplicatedObjectId, $duplicateObjectUuid, $eventId),
                    'Duplicate object found.'
                );
                return true;
            }
        }
        unset($object['Object']['id']);
        $object['Object']['event_id'] = $eventId;
        if (!$this->save($object)) {
            // The object never made it into the database, so it must not stand in as the original
            // for later duplicates in the same batch - they would be dropped in favour of an object
            // that does not exist, and logged against an empty ID/UUID.
            $this->forgetDuplicationCheckCacheEntry($object, $duplicationCheckCacheKey);
            $this->loadLog()->createLogEntry($user, 'add', 'Object', 0,
                'Object dropped due to validation for Event ' . $eventId . ' failed: ' . $object['Object']['name'],
                'Validation errors: ' . json_encode($this->validationErrors) . ' Full Object: ' . json_encode($object)
            );
            return 'fail';
        }
        if ($unpublish) {
            $this->Event->unpublishEvent($eventId);
        }
        $objectId = $this->id;
        if (!empty($object['Object']['Attribute'])) {
            $primed = $this->Attribute->primeValues($object['Object']['Attribute']);
            try {
                foreach ($object['Object']['Attribute'] as $attribute) {
                    if (!empty($object['Object']['deleted'])) {
                        $attribute['deleted'] = 1;
                    }
                    $this->Attribute->captureAttribute($attribute, $eventId, $user, $objectId, false, $parentEvent);
                }
            } finally {
                $this->Attribute->releaseValues($primed);
            }
        }
        if (empty($object['Object']['uuid'])) {
            $t = $this->find('first', [
                'recursive' => -1,
                'fields' => ['uuid'],
                'conditions' => ['id' => $objectId]
            ]);
            $object['Object']['uuid'] = $t['Object']['uuid'];
        }
        if ($duplicationCheckCacheKey !== null) {
            $templateUuid = $object['Object']['template_uuid'];
            $this->__objectDuplicationCheckCache['new'][$templateUuid][$duplicationCheckCacheKey]['id'] = $objectId;
            $this->__objectDuplicationCheckCache['new'][$templateUuid][$duplicationCheckCacheKey]['uuid'] = $object['Object']['uuid'];
        }
        $this->Event->captureAnalystData($user, $object['Object'], 'Object', $object['Object']['uuid']);
        return true;
    }

    /**
     * @param array $object An object with its `template_uuid` and `Attribute`s
     * @param int $eventId
     * @return string|null The uuid of the object the event already holds with
     *   the same template and attributes
     */
    public function duplicateObjectUuid(array $object, $eventId)
    {
        $duplicatedObjectId = $duplicateObjectUuid = null;
        $duplicate = $this->checkForDuplicateObjects(['Object' => $object], $eventId, $duplicatedObjectId, $duplicateObjectUuid);
        return $duplicate ? $duplicateObjectUuid : null;
    }

    /**
     * Drop an intra-batch duplication check cache entry that was registered by
     * checkForDuplicateObjects() for an object that subsequently failed to save.
     *
     * @param array $object
     * @param int|null $cacheKey
     * @return void
     */
    private function forgetDuplicationCheckCacheEntry($object, $cacheKey)
    {
        if ($cacheKey === null || !isset($object['Object']['template_uuid'])) {
            return;
        }
        unset($this->__objectDuplicationCheckCache['new'][$object['Object']['template_uuid']][$cacheKey]);
    }

    public function editObject($object, array $event, $user, $log, $force = false, &$nothingToChange = false, $server = null)
    {
        $eventId = $event['Event']['id'];
        $object['event_id'] = $eventId;
        $distributionSent = isset($object['distribution']);
        if ($distributionSent && $object['distribution'] == 4) {
            if (!empty($object['SharingGroup'])) {
                $object['sharing_group_id'] = $this->SharingGroup->captureSG($object['SharingGroup'], $user);
            } elseif (!empty($object['sharing_group_id'])) {
                $object['sharing_group_id'] = $this->SharingGroup->authorisedIdFromInput(
                    $user,
                    $object['sharing_group_id']
                );
            }
            if (empty($object['sharing_group_id'])) {
                $object_short = (isset($object['meta-category']) ? $object['meta-category'] : 'N/A') . '/' . (isset($object['name']) ? $object['name'] : 'N/A') . ' ' . (isset($object['uuid']) ? $object['uuid'] : 'N/A');
                $this->loadLog()->createLogEntry($user, 'edit', 'MispObject', 0,
                    'Object dropped due to invalid sharing group for Event ' . $eventId . ' failed: ' . $object_short,
                    'Validation errors: ' . json_encode($this->validationErrors) . ' Full Object: ' . json_encode($object)
                );
                return 'Invalid sharing group choice.';
            }
        }
        if (isset($object['uuid'])) {
            $existingObject = $this->find('first', array(
                'recursive' => -1,
                'conditions' => array('Object.uuid' => $object['uuid'])
            ));
            if (empty($existingObject)) {
                return $this->captureObject($object, $eventId, $user);
            } else {
                if ($existingObject['Object']['event_id'] != $eventId) {
                    $change = 'An object was blocked from being saved due to a duplicate UUID. The uuid in question is: ' . $object['uuid'] . '. This can also be due to the same object (or an object with the same UUID) existing in a different event)';
                    $this->loadLog()->createLogEntry($user, 'edit','MispObject', 0, 'Duplicate UUID found in object', $change);
                    return true;
                }
                if (isset($object['timestamp'])) {
                    if ($force || $existingObject['Object']['timestamp'] >= $object['timestamp']) {
                        $nothingToChange = true;
                        return true;
                    }
                } else {
                    $object['timestamp'] = time();
                }
            }
        } else {
            return $this->captureObject($object, $eventId, $user);
        }
        // At this point we have an existingObject that we can edit
        $recoverFields = array(
            'name',
            'meta-category',
            'description',
            'template_uuid',
            'template_version',
            'distribution',
            'sharing_group_id',
            'comment',
            'deleted'
        );
        foreach ($recoverFields as $rF) {
            if (!isset($object[$rF])) {
                $object[$rF] = $existingObject['Object'][$rF];
            }
        }
        $object['id'] = $existingObject['Object']['id'];
        $object['uuid'] = $existingObject['Object']['uuid'];
        $object['event_id'] = $eventId;
        unset($object[$this->alias]);
        // The stored object's distribution skipped the check above
        if (!$distributionSent && $object['distribution'] == 4) {
            $sharingGroupId = empty($object['SharingGroup'])
                ? $this->SharingGroup->authorisedIdFromInput($user, $object['sharing_group_id'])
                : $this->SharingGroup->captureSG($object['SharingGroup'], $user);
            if (empty($sharingGroupId)) {
                $this->loadLog()->createLogEntry($user, 'edit', 'MispObject', 0,
                    'Object dropped due to invalid sharing group for Event ' . $eventId . ' failed: ' . $object['name'],
                    'Full Object: ' . json_encode($object)
                );
                return 'Invalid sharing group choice.';
            }
            $object['sharing_group_id'] = $sharingGroupId;
        }
        if (!$this->save($object)) {
            $this->loadLog()->createLogEntry($user, 'edit', 'MispObject', 0,
                'Object dropped due to validation for Event ' . $eventId . ' failed: ' . $object['name'],
                'Validation errors: ' . json_encode($this->validationErrors) . ' Full Object: ' . json_encode($object)
            );
            return $this->validationErrors;
        }
        $this->Event->captureAnalystData($user, $object, 'Object', $object['uuid']);
        if (!empty($object['Attribute'])) {
            $attributes = [];
            foreach ($object['Attribute'] as $attribute) {
                if (!empty($object['deleted'])) {
                    $attribute['deleted'] = 1;
                }
                $result = $this->Attribute->editAttribute($attribute, $event, $user, $object['id'], false, $force);
                if (is_array($result)) {
                    $attributes[] = $result;
                }
            }
            $this->Attribute->editAttributeBulk($attributes, $event, $user, $server);
        }
        return true;
    }

    public function deleteObject(array $object, $hard=false, $unpublish=true)
    {
        $id = $object['Object']['id'];
        if ($hard) {
            // For a hard delete, simply run the delete, it will cascade
            $this->delete($id);
        } else {
            // For soft deletes, sanitise the object first if the setting is enabled
            if (Configure::read('Security.sanitise_attribute_on_delete')) {
                $object['Object']['name'] = 'N/A';
                $object['Object']['category'] = 'N/A';
                $object['Object']['description'] = 'N/A';
                $object['Object']['template_uuid'] = 'N/A';
                $object['Object']['template_version'] = 0;
                $object['Object']['comment'] = '';
            }
            $date = new DateTime();
            $object['Object']['deleted'] = 1;
            $object['Object']['timestamp'] = $date->getTimestamp();
            $saveResult = $this->save($object);
            if (!$saveResult) {
                return $saveResult;
            }
            foreach ($object['Attribute'] as $attribute) {
                if (Configure::read('Security.sanitise_attribute_on_delete')) {
                    $attribute['category'] = 'Other';
                    $attribute['type'] = 'comment';
                    $attribute['value'] = 'deleted';
                    $attribute['comment'] = '';
                    $attribute['to_ids'] = 0;
                }
                $attribute['deleted'] = 1;
                $attribute['timestamp'] = $date->getTimestamp();
                $this->Attribute->save(array('Attribute' => $attribute));
                $this->Event->ShadowAttribute->deleteAll(
                    array('ShadowAttribute.old_id' => $attribute['id']),
                    false
                );
            }
            if ($unpublish) {
                $this->Event->unpublishEvent($object['Event']['id']);
            }
            $object_refs = $this->ObjectReference->find('all', array(
                'conditions' => array(
                    'ObjectReference.referenced_type' => 1,
                    'ObjectReference.referenced_id' => $id,
                    'ObjectReference.deleted' => 0,
                ),
                'recursive' => -1
            ));
            foreach ($object_refs as $ref) {
                $ref['ObjectReference']['deleted'] = 1;
                // Stamped as the object is, so restoreObject() brings them back with it.
                $ref['ObjectReference']['timestamp'] = $date->getTimestamp();
                $this->ObjectReference->save($ref);
            }
        }
        return true;
    }

    /**
     * Undo a soft deletion: the object comes back with the attributes and the
     * references to it that deleteObject() removed with it, all stamped with
     * the object's own timestamp. What was deleted earlier on its own carries
     * an older one and stays deleted.
     *
     * @param int $id
     * @return bool
     * @throws Exception
     */
    public function restoreObject($id)
    {
        $object = $this->find('first', [
            'conditions' => ['Object.id' => $id, 'Object.deleted' => 1],
            'recursive' => -1,
        ]);
        if (empty($object)) {
            return false;
        }
        $deletedAt = (int)$object['Object']['timestamp'];
        $now = time();
        $object['Object']['deleted'] = 0;
        $object['Object']['timestamp'] = $now;
        if (!$this->save($object)) {
            return false;
        }

        $attributes = $this->Attribute->find('all', [
            'conditions' => [
                'Attribute.object_id' => $id,
                'Attribute.deleted' => 1,
                'Attribute.timestamp >=' => $deletedAt,
            ],
            'recursive' => -1,
        ]);
        $restored = 0;
        foreach ($attributes as $attribute) {
            $attribute['Attribute']['deleted'] = 0;
            $attribute['Attribute']['timestamp'] = $now;
            if ($this->Attribute->save($attribute)) {
                $restored++;
            }
        }
        if ($restored > 0) {
            $this->Event->updateAll(
                ['Event.attribute_count' => 'Event.attribute_count + ' . $restored],
                ['Event.id' => $object['Object']['event_id']]
            );
        }

        $references = $this->ObjectReference->find('all', [
            'conditions' => [
                'ObjectReference.referenced_type' => 1,
                'ObjectReference.referenced_id' => $id,
                'ObjectReference.deleted' => 1,
                'ObjectReference.timestamp >=' => $deletedAt,
            ],
            'recursive' => -1,
        ]);
        foreach ($references as $reference) {
            $reference['ObjectReference']['deleted'] = 0;
            $reference['ObjectReference']['timestamp'] = $now;
            $this->ObjectReference->save($reference);
        }

        $this->Event->unpublishEvent($object['Object']['event_id']);
        return true;
    }

    /**
     * @param int $id
     * @param false|int $timestamp
     * @return array|bool|mixed|null
     * @throws Exception
     */
    public function updateTimestamp($id, $timestamp = false)
    {
        $object = [
            'Object' => [
                'id' => $id,
                'timestamp' => $timestamp === false ? time() : $timestamp,
                'skip_zmq' => 1,
                'skip_kafka' => 1,
            ],
        ];
        return $this->save($object, ['fieldList' => ['timestamp'], 'skipAuditLog' => true]);
    }

    // Hunt down all LEDA and CASTOR clones
    public function removeOrphanedObjects()
    {
        $orphans = $this->find('list', array(
            'fields' => array('Object.id', 'Object.id'),
            'conditions' => array('Event.id' => null),
            'contain' => array('Event' => array('fields' => array('id')))
        ));
        foreach ($orphans as $orphan) {
            $this->delete($orphan);
        }
        return count($orphans);
    }

    /**
     * @param array $user
     * @param int $eventId
     * @param array $selectedAttributeIds
     * @return array|array[]
     * @throws Exception
     */
    public function validObjectsFromAttributeTypes(array $user, $eventId, array $selectedAttributeIds)
    {
        $attributes = $this->Attribute->fetchAttributesSimple($user, [
            'conditions' => [
                'Attribute.id' => $selectedAttributeIds,
                'Attribute.event_id' => $eventId,
                'Attribute.object_id' => 0,
            ],
            'fields' => ['Attribute.type'],
        ]);
        if (empty($attributes)) {
            return array('templates' => array(), 'types' => array());
        }

        $attributeTypes = array_column(array_column($attributes, 'Attribute'), 'type');
        return $this->ObjectTemplate->fetchPossibleTemplatesBasedOnTypes($attributeTypes);
    }

    public function groupAttributesIntoObject(array $user, $event_id, array $object, $template, array $selected_attribute_ids, array $selected_object_relation_mapping, $hard_delete_attribute)
    {
        $saved_object_id = $this->saveObject($object, $event_id, $template, $user);
        if (!is_numeric($saved_object_id)) {
            return $saved_object_id;
        }

        $existing_attributes = $this->Attribute->fetchAttributes($user, array('conditions' => array(
            'Attribute.id' => $selected_attribute_ids,
            'Attribute.event_id' => $event_id,
            'Attribute.object_id' => 0
        )));

        if (empty($existing_attributes)) {
            return __('Selected Attributes do not exist.');
        }
        $event = array('Event' => $existing_attributes[0]['Event']);

        // Duplicate the attribute and its context, otherwise connected instances will drop the duplicated UUID
        foreach ($existing_attributes as $existing_attribute) {
            if (isset($selected_object_relation_mapping[$existing_attribute['Attribute']['id']])) {
                $sightings = $this->Event->Sighting->attachToEvent($event, $user, $existing_attribute['Attribute']['id']);
                $object_relation = $selected_object_relation_mapping[$existing_attribute['Attribute']['id']];
                $created_attribute = $existing_attribute['Attribute'];
                $original_id = $created_attribute['id'];
                unset($created_attribute['timestamp']);
                unset($created_attribute['id']);
                unset($created_attribute['uuid']);
                $created_attribute['object_relation'] = $object_relation;
                $created_attribute['object_id'] = $saved_object_id;
                if (isset($existing_attribute['AttributeTag'])) {
                    $created_attribute['AttributeTag'] = $existing_attribute['AttributeTag'];
                }
                if (!empty($sightings)) {
                    $created_attribute['Sighting'] = $sightings;
                }
                // The copy is the same record, so it keeps the original's creation time.
                $this->Attribute->carryCreated = isset($existing_attribute['Attribute']['created'])
                    ? (int)$existing_attribute['Attribute']['created']
                    : null;
                try {
                    $saved_attribute = $this->Attribute->captureAttribute($created_attribute, $event_id, $user, $saved_object_id);
                } finally {
                    $this->Attribute->carryCreated = null;
                }
                if (!empty($saved_attribute)) {
                    $new_id = $this->Attribute->id;
                    $this->loadAttachmentTool()->changeID($saved_attribute['event_id'], $original_id, $new_id);
                    $this->Attribute->deleteAttribute($existing_attribute['Attribute']['id'], $user, $hard_delete_attribute);
                }
            }
        }
        return $saved_object_id;
    }

    public function resolveUpdatedTemplate($template, $object, $update_template_available = false)
    {
        $toReturn = array(
            'updateable_attribute' => false,
            'not_updateable_attribute' => false,
            'newer_template_version' => false,
            'original_template_unknown' => false,
            'template' => $template
        );
        $newer_template = $this->ObjectTemplate->find('first', array(
            'conditions' => array(
                'ObjectTemplate.uuid' => $object['Object']['template_uuid'],
                'ObjectTemplate.version >' => $object['Object']['template_version'],
            ),
            'recursive' => -1,
            'contain' => array(
                'ObjectTemplateElement'
            ),
            'order' => array('ObjectTemplate.version DESC')
        ));
        $template_difference = array();
        if (!empty($newer_template)) {
            $toReturn['newer_template_version'] = $newer_template['ObjectTemplate']['version'];
            $newer_template_temp = Hash::remove(Hash::remove($newer_template['ObjectTemplateElement'], '{n}.id'), '{n}.object_template_id');
            if (!empty($template)) {
                // ignore IDs for comparison
                $cur_template_temp = Hash::remove(Hash::remove($template['ObjectTemplateElement'], '{n}.id'), '{n}.object_template_id');

                // check how current template is included in the newer
                foreach ($cur_template_temp as $cur_obj_rel) {
                    $flag_sim = false;
                    foreach ($newer_template_temp as $newer_obj_rel) {
                        $tmp = Hash::diff($cur_obj_rel, $newer_obj_rel);
                        if (count($tmp) == 0) {
                            $flag_sim = true;
                            break;
                        }
                    }
                    if (!$flag_sim) {
                        $template_difference[] = $cur_obj_rel;
                    }
                }
            } else { // original template unknown
                $toReturn['original_template_unknown'] = true;
                $unmatched_attributes = array();
                foreach ($object['Attribute'] as $i => $attribute) {
                    $flag_match = false;
                    foreach ($newer_template_temp as $newer_obj_rel) {
                        if (
                            $newer_obj_rel['object_relation'] == $attribute['object_relation'] &&
                            $newer_obj_rel['type'] == $attribute['type']
                        ) {
                            $flag_match = true;
                            break;
                        }
                    }
                    if (!$flag_match) {
                        $unmatched_attributes[] = $attribute;
                    }
                }

                // simulate unknown template from the attribute
                foreach ($unmatched_attributes as $unmatched_attribute) {
                    $template_difference[] = [
                        'object_relation' => $unmatched_attribute['object_relation'],
                        'type' => $unmatched_attribute['type']
                    ];
                }
            }
            $toReturn['updateable_attribute'] = $object['Attribute'];
            $toReturn['not_updateable_attribute'] = array();

            if (!empty($template_difference)) { // older template not completely embedded in newer
                foreach ($template_difference as $temp_diff_element) {
                    foreach ($object['Attribute'] as $i => $attribute) {
                        if (
                            $attribute['object_relation'] == $temp_diff_element['object_relation']
                            && $attribute['type'] == $temp_diff_element['type']
                        ) { // This attribute cannot be merged automatically
                            $attribute['merge-possible'] = false;
                            $toReturn['not_updateable_attribute'][] = $attribute;
                            unset($toReturn['updateable_attribute'][$i]);
                        }
                    }
                }
            }
        }

        if ($update_template_available) { // template version bump requested
            $toReturn['template'] = $newer_template; // bump the template version
        }
        return $toReturn;
    }

    public function reviseObject($revised_object, $object, $template)
    {
        $revised_object_both = array('mergeable' => array(), 'notMergeable' => array());

        // Loop through attributes to inject and perform the correct action
        // (inject, duplicate, add warnings, ...) when applicable
        foreach ($revised_object['Attribute'] as $attribute_to_inject) {
            $flag_no_collision = true;
            foreach ($object['Attribute'] as $attribute) {
                if (
                    $attribute['object_relation'] == $attribute_to_inject['object_relation']
                    && $attribute['type'] == $attribute_to_inject['type']
                    && $attribute['value'] !== $attribute_to_inject['value']
                ) { // Collision on value
                    $multiple = !empty(Hash::extract($template['ObjectTemplateElement'], sprintf('{n}[object_relation=%s][type=%s][multiple=true]', $attribute['object_relation'], $attribute['type'])));
                    if ($multiple) { // if multiple is set, check if an entry exists already
                        $flag_entry_exists = false;
                        foreach ($object['Attribute'] as $attr) {
                            if (
                                $attr['object_relation'] == $attribute_to_inject['object_relation']
                                && $attr['type'] == $attribute_to_inject['type']
                                && $attr['value'] === $attribute_to_inject['value']
                            ) {
                                $flag_entry_exists = true;
                                break;
                            }
                        }
                        if (!$flag_entry_exists) { // entry does no exists, can be duplicated
                            $attribute_to_inject['is_multiple'] = true;
                            $revised_object_both['mergeable'][] = $attribute_to_inject;
                            $object['Attribute'][] = $attribute_to_inject;
                        }
                    } else { // Collision on value, multiple not set => propose overwrite
                        $attribute_to_inject['current_value'] = $attribute['value'];
                        $attribute_to_inject['merge-possible'] = true; // the user can still swap value
                        $revised_object_both['notMergeable'][] = $attribute_to_inject;
                    }
                    $flag_no_collision = false;
                } else if (
                    $attribute['object_relation'] == $attribute_to_inject['object_relation']
                     && $attribute['type'] == $attribute_to_inject['type']
                     && $attribute['value'] === $attribute_to_inject['value']
                ) { // all good, they are basically the same, do nothing
                    $revised_object_both['mergeable'][] = $attribute_to_inject;
                    $flag_no_collision = false;
                }
            }
            if ($flag_no_collision) { // no collision, nor equalities => inject it straight away
                $revised_object_both['mergeable'][] = $attribute_to_inject;
                $object['Attribute'][] = $attribute_to_inject;
            }
        }
        return array(
            'object' => $object,
            'revised_object_both' => $revised_object_both
        );
    }

    /**
     * @param array|null $complexQuery the `query` tree, checked and passed only by AppController::restSearch()
     */
    public function restSearch($user, $returnFormat, $filters, $paramsOnly = false, $jobId = false, &$elementCounter = 0, &$renderView = false, &$skippedElementsCounter = 0, $complexQuery = null)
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
        if (method_exists($exportTool, 'setDefaultFilters')) {
            $exportTool->setDefaultFilters($filters);
        }
        if (empty($exportTool->non_restrictive_export)) {
            if (!isset($filters['to_ids'])) {
                $filters['to_ids'] = 1;
            }
            if (!isset($filters['published'])) {
                $filters['published'] = 1;
            }
            $filters['allow_proposal_blocking'] = 1;
        }
        if (!empty($filters['quickFilter'])) {
            $filters['searchall'] = $filters['quickFilter'];
            if (!empty($filters['value'])) {
                unset($filters['value']);
            }
        }
        if (!empty($exportTool->renderView)) {
            $renderView = $exportTool->renderView;
        }
        if (isset($filters['searchall'])) {
            if (!empty($filters['value'])) {
                $filters['wildcard'] = $filters['value'];
                unset($filters['value']);
            } else {
                $filters['wildcard'] = $filters['searchall'];
            }
        }
        $subqueryElements = $this->Event->harvestSubqueryElements($filters);
        $filters = $this->Event->addFiltersFromSubqueryElements($filters, $subqueryElements, $user);
        $filters = $this->Event->addFiltersFromUserSettings($user, $filters);
        $conditions = $this->buildFilterConditions($user, $filters);
        $blockedTagIds = [];
        if ($complexQuery !== null) {
            App::uses('ComplexObjectQueryTool', 'Tools');
            $tool = new ComplexObjectQueryTool($this->Attribute, $user, ComplexQueryTool::limitsFromConfig());
            if (!empty($filters['order'])) {
                // objects cannot be sorted
                $tool->validateOrder($filters['order'], []);
            }
            $conditions['AND'][] = $tool->conditions($complexQuery);
            $blockedTagIds = $tool->blockedTagIds();
        }
        // Same rules as fetchAttributes(); fetchObjects() itself keeps
        // returning soft-deleted objects to its other callers
        if (isset($filters['deleted']) && $filters['deleted'] === 'only') {
            $conditions['AND'][] = ['Object.deleted' => 1];
            if (!$user['Role']['perm_sync']) {
                $conditions['AND'][] = ['Event.org_id' => $user['org_id']];
            }
        } elseif (!$user['Role']['perm_sync'] || empty($filters['deleted'])) {
            $conditions['AND'][] = ['Object.deleted' => 0];
        }
        if ($returnFormat === 'count' && !$paramsOnly) {
            // counted in the database: CountExport only counts attributes and events
            $elementCounter = $this->fetchObjects($user, ['conditions' => $conditions, 'count' => true]);
            $tmpfile = new TmpFileTool();
            $tmpfile->write((string)$elementCounter);
            return $tmpfile;
        }
        $params = array(
            'conditions' => $conditions,
            'fields' => array('Attribute.*', 'Event.org_id', 'Event.distribution', 'Object.*'),
            'withAttachments' => !empty($filters['withAttachments']) ? $filters['withAttachments'] : 0,
            'enforceWarninglist' => !empty($filters['enforceWarninglist']) ? $filters['enforceWarninglist'] : 0,
            'includeAllTags' => !empty($filters['includeAllTags']) ? $filters['includeAllTags'] : 0,
            'includeEventUuid' => !empty($filters['includeEventUuid']) ? $filters['includeEventUuid'] : 0,
            'includeWarninglistHits' => !empty($filters['includeWarninglistHits']) ? $filters['includeWarninglistHits'] : 0,
            'includeSightings' => !empty($filters['includeSightings']) ? $filters['includeSightings'] : 0,
            'includeSightingdb' => !empty($filters['includeSightingdb']) ? $filters['includeSightingdb'] : 0,
            'includeCorrelations' => !empty($filters['includeCorrelations']) ? $filters['includeCorrelations'] : 0,
            'includeDecayScore' => !empty($filters['includeDecayScore']) ? $filters['includeDecayScore'] : 0,
            'includeFullModel' => !empty($filters['includeFullModel']) ? $filters['includeFullModel'] : 0,
            'allow_proposal_blocking' => !empty($filters['allow_proposal_blocking']) ? $filters['allow_proposal_blocking'] : 0,
            'metadata' => !empty($filters['metadata']) ? $filters['metadata'] : 0,
        );
        if (isset($filters['include_event_uuid'])) {
            $params['includeEventUuid'] = $filters['include_event_uuid'];
        }
        if (isset($filters['limit'])) {
            $params['limit'] = $filters['limit'];
            if (!isset($filters['page'])) {
                // Cake keeps an offset on page 1; only next to a limit, as without one the fetch loop steps by page
                if ((int)$filters['limit'] > 0 && isset($filters['offset'])) {
                    $params['offset'] = $this->restSearchOffset($filters, (int)$filters['limit']);
                }
                $filters['page'] = 1;
            }
        }
        if (isset($filters['page'])) {
            $params['page'] = $filters['page'];
        }
        if (isset($filters['deleted'])) {
            $params['deleted'] = $filters['deleted'];
        }
        if (!empty($filters['excludeDecayed'])) {
            $params['excludeDecayed'] = $filters['excludeDecayed'];
            $params['includeDecayScore'] = 1;
        }
        if (!empty($filters['decayingModel'])) {
            $params['decayingModel'] = $filters['decayingModel'];
        }
        if (!empty($filters['modelOverrides'])) {
            $params['modelOverrides'] = $filters['modelOverrides'];
        }
        if (!empty($filters['score'])) {
            $params['score'] = $filters['score'];
        }
        if (!empty($filters['metadata'])) {
            $params['metadata'] = $filters['metadata'];
        }
        if (!empty($blockedTagIds)) {
            $params['blockedAttributeTags'] = $blockedTagIds;
        }
        if ($paramsOnly) {
            return $params;
        }
        if (method_exists($exportTool, 'modify_params')) {
            $params = $exportTool->modify_params($user, $params);
        }
        $exportToolParams = array(
            'user' => $user,
            'params' => $params,
            'returnFormat' => $returnFormat,
            'scope' => 'Object',
            'filters' => $filters
        );
        if (!empty($exportTool->additional_params)) {
            $params = array_merge_recursive(
                $params,
                $exportTool->additional_params
            );
        }
        $tmpfile = new TmpFileTool();
        $tmpfile->write($exportTool->header($exportToolParams));
        $loop = false;
        if (empty($params['limit'])) {
            $memory_in_mb = $this->convert_to_memory_limit_to_mb(ini_get('memory_limit'));
            $default_attribute_memory_coefficient = Configure::check('MISP.default_attribute_memory_coefficient') ? Configure::read('MISP.default_attribute_memory_coefficient') : 80;
            $memory_scaling_factor = isset($exportTool->memory_scaling_factor) ? $exportTool->memory_scaling_factor : $default_attribute_memory_coefficient;
            // The idea is that we use the memory scaling factor for attributes and divide by 10
            $params['limit'] = $memory_in_mb * $memory_scaling_factor / 10;
            // However, this can lead to absolutely massive data sets. Sadly for objects, we fetch the objects and attributes separately and reassemble it after the fact. Optionally admins can now put a cap on the hard limit of objects fetched and moved to an iterated fetch beyond that.
            $hard_limit = Configure::check('MISP.object_fetch_hard_limit') ? Configure::read('MISP.object_fetch_hard_limit') : 0;
            if (intval($hard_limit) >= 1) {
                $params['limit'] = $params['limit'] > $hard_limit ? $hard_limit : $params['limit'];
            }
            $loop = true;
            $params['page'] = 1;
        }
        $this->__iteratedFetch($user, $params, $loop, $tmpfile, $exportTool, $exportToolParams, $elementCounter);
        $footer = $exportTool->footer($exportToolParams);
        if ($footer instanceof TmpFileTool) {
            return $footer; // export built the whole file itself
        }
        $tmpfile->write($footer);
        return $tmpfile;
    }

    private function __iteratedFetch($user, &$params, &$loop, TmpFileTool $tmpfile, $exportTool, $exportToolParams, &$elementCounter = 0)
    {
        $continue = true;
        while ($continue) {
            $temp = '';
            $results = $this->fetchObjects($user, $params);
            if (empty($results)) {
                $loop = false;
                return true;
            }
            if ($elementCounter !== 0 && !empty($results)) {
                $temp .= $exportTool->separator($exportToolParams);
            }
            if ($params['includeSightingdb']) {
                $this->Sightingdb = ClassRegistry::init('Sightingdb');
                $results = $this->Sightingdb->attachToObjects($results, $user);
            }
            $params['page'] += 1;
            $results = array_values($results);
            $i = 0;
            foreach ($results as $object) {
                $elementCounter++;
                $handlerResult = $exportTool->handler($object, $exportToolParams);
                $temp .= $handlerResult;
                if ($handlerResult !== '') {
                    if ($i != count($results) -1) {
                        $temp .= $exportTool->separator($exportToolParams);
                    }
                }
                $i++;
            }
            if (!$loop || count($results) < $params['limit']) {
                $continue = false;
            }
            $tmpfile->write($temp);
        }
        return true;
    }

    private function attributeValueDifferent($newValue, $originalValue, $field)
    {
        if (in_array($field, ['first_seen', 'last_seen'])) {
            return new DateTime($newValue) != new DateTime($originalValue);
        } else {
            return $newValue != $originalValue;
        }
    }

    private function getObjectAttributeHash($attribute)
    {
        if ($attribute['type'] === 'malware-sample') {
            if (!str_contains($attribute['value'], '|') && !empty($attribute['data'])) {
                $attribute['value'] = $attribute['value'] . '|' . md5(base64_decode($attribute['data']));
            }
        }
        $attributeValueAfterModification = AttributeValidationTool::modifyBeforeValidation($attribute['type'], $attribute['value']);
        $attributeValueAfterModification = $this->Attribute->runRegexp($attribute['type'], $attributeValueAfterModification);

        return sha1($attribute['object_relation'] . $attribute['category'] . $attribute['type'] . $attributeValueAfterModification, true);
    }
}
