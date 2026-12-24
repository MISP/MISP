<?php
App::uses('AppModel', 'Model');
App::uses('TmpFileTool', 'Tools');
App::uses('ComplexQueryTool', 'Tools');
App::uses('LegacyStixIngest', 'Tools');

/**
 * @property Tag $Tag
 * @property Galaxy $Galaxy
 * @property GalaxyClusterRelation $GalaxyClusterRelation
 * @property GalaxyElement $GalaxyElement
 * @property SharingGroup $SharingGroup
 */
class GalaxyCluster extends AppModel
{
    const GRAPH_RELATION_BUDGET = 500;

    const REST_SEARCH_ORDER_FIELDS = [
        'GalaxyCluster' => ['id', 'version', 'type', 'value', 'distribution', 'orgc_id', 'org_id', 'tag_name', 'galaxy_id'],
    ];

    /**
     * The fields of the restSearch `query` tree (ComplexQueryTool). As in the
     * other scopes, sharing_group_id is not one of them.
     */
    const QUERY_FIELDS = [
        'id' => ['kind' => 'int', 'column' => 'GalaxyCluster.id', 'level' => ['galaxy_cluster']],
        'uuid' => ['kind' => 'string', 'column' => 'GalaxyCluster.uuid', 'ops' => ComplexQueryTool::EXACT_STRING_OPS, 'level' => ['galaxy_cluster']],
        'type' => ['kind' => 'string', 'column' => 'GalaxyCluster.type', 'level' => ['galaxy_cluster']],
        'value' => ['kind' => 'string', 'column' => 'GalaxyCluster.value', 'level' => ['galaxy_cluster']],
        'tag_name' => ['kind' => 'string', 'column' => 'GalaxyCluster.tag_name', 'level' => ['galaxy_cluster']],
        'description' => ['kind' => 'string', 'column' => 'GalaxyCluster.description', 'nullable' => 'GalaxyCluster.description', 'level' => ['galaxy_cluster']],
        'source' => ['kind' => 'string', 'column' => 'GalaxyCluster.source', 'level' => ['galaxy_cluster']],
        'authors' => ['kind' => 'string', 'column' => 'GalaxyCluster.authors', 'level' => ['galaxy_cluster']],
        'version' => ['kind' => 'int', 'column' => 'GalaxyCluster.version', 'nullable' => 'GalaxyCluster.version', 'level' => ['galaxy_cluster']],
        'distribution' => ['kind' => 'int', 'column' => 'GalaxyCluster.distribution', 'level' => ['galaxy_cluster']],
        'org_id' => ['kind' => 'int', 'column' => 'GalaxyCluster.org_id', 'level' => ['galaxy_cluster']],
        'orgc_id' => ['kind' => 'int', 'column' => 'GalaxyCluster.orgc_id', 'level' => ['galaxy_cluster']],
        'org' => [
            'kind' => 'string', 'column' => ['Orgc.name', 'Orgc.uuid'], 'lower' => true, 'via' => ['Orgc', 'GalaxyCluster.orgc_id'],
            // MISP's own clusters, creator 0, shown as Organisation::GENERIC_MISP_ORGANISATION
            'reserved' => [['MISP'], ['GalaxyCluster.orgc_id' => 0]],
            'ops' => ComplexQueryTool::EXACT_STRING_OPS, 'level' => ['galaxy_cluster'],
        ],
        'galaxy_id' => ['kind' => 'int', 'column' => 'GalaxyCluster.galaxy_id', 'level' => ['galaxy_cluster']],
        'galaxy_uuid' => [
            'kind' => 'string', 'column' => 'Galaxy.uuid', 'via' => ['Galaxy', 'GalaxyCluster.galaxy_id'],
            'ops' => ComplexQueryTool::EXACT_STRING_OPS, 'level' => ['galaxy'],
        ],
        'galaxy_name' => ['kind' => 'string', 'column' => 'Galaxy.name', 'via' => ['Galaxy', 'GalaxyCluster.galaxy_id'], 'level' => ['galaxy']],
        'galaxy_namespace' => ['kind' => 'string', 'column' => 'Galaxy.namespace', 'via' => ['Galaxy', 'GalaxyCluster.galaxy_id'], 'level' => ['galaxy']],
        'collection_uuid' => ['kind' => 'string', 'column' => 'GalaxyCluster.collection_uuid', 'ops' => ComplexQueryTool::EXACT_STRING_OPS, 'level' => ['galaxy_cluster']],
        'extends_uuid' => [
            'kind' => 'string', 'column' => 'GalaxyCluster.extends_uuid', 'nullable' => 'GalaxyCluster.extends_uuid',
            'ops' => ComplexQueryTool::EXACT_STRING_OPS, 'level' => ['galaxy_cluster'],
        ],
        'extends_version' => ['kind' => 'int', 'column' => 'GalaxyCluster.extends_version', 'nullable' => 'GalaxyCluster.extends_version', 'level' => ['galaxy_cluster']],
        'default' => ['kind' => 'bool', 'column' => 'GalaxyCluster.default', 'level' => ['galaxy_cluster']],
        'locked' => ['kind' => 'bool', 'column' => 'GalaxyCluster.locked', 'level' => ['galaxy_cluster']],
        'published' => ['kind' => 'bool', 'column' => 'GalaxyCluster.published', 'level' => ['galaxy_cluster']],
        'deleted' => ['kind' => 'bool', 'column' => 'GalaxyCluster.deleted', 'level' => ['galaxy_cluster']],
        'meta.*' => [
            'kind' => 'string', 'column' => 'GalaxyElement.value', 'key_column' => 'GalaxyElement.key',
            'via' => ['GalaxyElement', 'GalaxyCluster.id', 'galaxy_cluster_id'], 'level' => ['galaxy_element'],
        ],
    ];

    public $useTable = 'galaxy_clusters';

    public $recursive = -1;

    public $actsAs = array(
        'AuditLog',
        'SysLogLogable.SysLogLogable' => array( // TODO Audit, logable
            'userModel' => 'User',
            'userKey' => 'user_id',
            'change' => 'full'),
        'Containable',
        'AnalystDataParent',
    );

    private $__assetCache = array();

    public $validate = array(
        'value' => array(
            'stringNotEmpty' => array(
                'rule' => array('stringNotEmpty')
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
                'required' => 'create'
            )
        ),
        'distribution' => array(
            'rule' => array('inList', array('0', '1', '2', '3', '4')),
            'message' => 'Options: Your organisation only, This community only, Connected communities, All communities, Sharing group',
            'required' => true
        ),
        'published' => array(
            'boolean' => array(
                'rule' => array('boolean'),
            ),
        ),
    );

    public $belongsTo = array(
        'Galaxy' => array(
            'className' => 'Galaxy',
            'foreignKey' => 'galaxy_id',
        ),
        'Tag' => array(
            'foreignKey' => false,
            'conditions' => array('GalaxyCluster.tag_name = Tag.name')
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

    // What captureCluster() may write: never `default`; an update also keeps org_id and orgc_id.
    private const CAPTURE_FIELDS = [
        'uuid', 'collection_uuid', 'type', 'value', 'tag_name', 'description', 'galaxy_id',
        'source', 'authors', 'version', 'distribution', 'sharing_group_id', 'org_id', 'orgc_id',
        'locked', 'extends_uuid', 'extends_version', 'published', 'deleted',
    ];

    private $__clusterCache = array();
    private $deletedClusterUUID;
    public $bulkEntry = false;

    public $hasMany = array(
        'GalaxyElement' => array('dependent' => true),
        'GalaxyClusterRelation' => array(
            'className' => 'GalaxyClusterRelation',
            'foreignKey' => 'galaxy_cluster_id',
            'dependent' => true,
        ),
        'TargetingClusterRelation' => array(
            'className' => 'GalaxyClusterRelation',
            'foreignKey' => 'referenced_galaxy_cluster_id',
        ),
    );

    public $validFormats = array(
        'json' => array('json', 'JsonExport', 'json'),
        'count' => array('txt', 'CountExport', 'txt'),
    );

    public function __construct($id = false, $table = null, $ds = null)
    {
        parent::__construct();
        $this->schema();
        $this->_schema['distribution']['default'] = Configure::read('MISP.default_galaxy_distribution') ?? 1;
    }

    public function beforeValidate($options = array())
    {
        $cluster = &$this->data['GalaxyCluster'];
        if (!isset($cluster['description'])) {
            $cluster['description'] = '';
        }
        if (isset($cluster['distribution']) && $cluster['distribution'] != 4) {
            $cluster['sharing_group_id'] = null;
        }
        if (!isset($cluster['published'])) {
            $cluster['published'] = false;
        }
        if (!isset($cluster['collection_uuid'])) {
            $cluster['collection_uuid'] = '';
        }
        if (!isset($cluster['authors'])) {
            $cluster['authors'] = '';
        } elseif (is_array($cluster['authors'])) {
            $cluster['authors'] = JsonTool::encode($cluster['authors']);
        }
        return true;
    }

    public function afterFind($results, $primary = false)
    {
        foreach ($results as $k => $result) {
            if (isset($result[$this->alias]['authors'])) {
                $results[$k][$this->alias]['authors'] = json_decode($result[$this->alias]['authors'], true);
            }
            if (isset($result[$this->alias]['distribution']) && $result[$this->alias]['distribution'] != 4) {
                unset($results[$k]['SharingGroup']);
            }
            if (isset($result[$this->alias]['org_id']) && $result[$this->alias]['org_id'] == 0) {
                if (isset($results[$k]['Org'])) {
                    $results[$k]['Org'] = Organisation::GENERIC_MISP_ORGANISATION;
                }
            }
            if (isset($result[$this->alias]['orgc_id']) && $result[$this->alias]['orgc_id'] == 0) {
                if (isset($results[$k]['Orgc'])) {
                    $results[$k]['Orgc'] = Organisation::GENERIC_MISP_ORGANISATION;
                }
            }

            if (!empty($result['GalaxyClusterRelation'])) {
                foreach ($result['GalaxyClusterRelation'] as $i => $relation) {
                    if (isset($relation['distribution']) && $relation['distribution'] != 4) {
                        unset($results[$k]['GalaxyClusterRelation'][$i]['SharingGroup']);
                    }
                }
            }
        }
        return $results;
    }

    public function afterSave($created, $options = array())
    {
        // Update all relations IDs that are unknown but saved
        if (!$this->bulkEntry) {
            $cluster = $this->data[$this->alias];
            $cluster = $this->fetchAndSetUUID($cluster);
            $this->GalaxyClusterRelation->updateAll(
                array('GalaxyClusterRelation.referenced_galaxy_cluster_id' => (int)$cluster['id']),
                array('GalaxyClusterRelation.referenced_galaxy_cluster_uuid' => $cluster['uuid'])
            );
        }
    }

    public function afterDelete()
    {
        // Remove all relations IDs now that the cluster is unknown
        if (!empty($this->deletedClusterUUID)) {
            $this->GalaxyClusterRelation->updateAll(
                array('GalaxyClusterRelation.referenced_galaxy_cluster_id' => 0),
                array('GalaxyClusterRelation.referenced_galaxy_cluster_uuid' => $this->deletedClusterUUID)
            );
            $this->GalaxyElement->deleteAll(array('GalaxyElement.galaxy_cluster_id' => $this->id));
            $this->GalaxyClusterRelation->deleteAll(array('GalaxyClusterRelation.galaxy_cluster_uuid' => $this->deletedClusterUUID));
        }
    }

    public function beforeDelete($cascade = true)
    {
        $cluster = $this->find('first', array(
            'conditions' => array('id' => $this->id),
            'fields' => array('uuid'),
        ));
        if (!empty($cluster)) {
            $this->deletedClusterUUID = $cluster[$this->alias]['uuid'];
        } else {
            $this->deletedClusterUUID = null;
        }
    }

    /**
     * arrangeData Move linked data into the cluster model key
     *
     * @return array The arranged cluster
     */
    public function arrangeData($cluster)
    {
        $models = array('Galaxy', 'SharingGroup', 'GalaxyElement', 'GalaxyClusterRelation', 'Org', 'Orgc', 'TargetingClusterRelation', 'Note', 'Opinion', 'Relationship', 'RelationshipInbound');
        foreach ($models as $model) {
            if (isset($cluster[$model])) {
                $cluster['GalaxyCluster'][$model] = $cluster[$model];
                unset($cluster[$model]);
            }
        }
        return $cluster;
    }

    /**
     * Point every relation at the cluster its referenced UUID names. An id of 0
     * is a target that did not exist yet when the relation was saved; an id of a
     * row that is gone is a target a galaxy update replaced, since that update
     * deletes and re-inserts clusters without callbacks.
     *
     * @return array repointed, cleared: how many relations changed
     */
    public function generateMissingRelations()
    {
        $stale = $this->GalaxyClusterRelation->find('all', [
            'recursive' => -1,
            'fields' => [
                'DISTINCT GalaxyClusterRelation.referenced_galaxy_cluster_uuid',
                'GalaxyClusterRelation.referenced_galaxy_cluster_id',
            ],
            'joins' => [[
                'table' => 'galaxy_clusters',
                'alias' => 'Target',
                'type' => 'LEFT',
                'conditions' => ['Target.id = GalaxyClusterRelation.referenced_galaxy_cluster_id'],
            ]],
            'conditions' => ['OR' => [
                'GalaxyClusterRelation.referenced_galaxy_cluster_id' => 0,
                'Target.id' => null,
                'Target.uuid != GalaxyClusterRelation.referenced_galaxy_cluster_uuid',
            ]],
        ]);
        $stale = array_column($stale, 'GalaxyClusterRelation');
        $targets = [];
        foreach (array_chunk(array_values(array_unique(array_column($stale, 'referenced_galaxy_cluster_uuid'))), 1000) as $uuids) {
            $rows = $this->find('all', [
                'recursive' => -1,
                'fields' => ['GalaxyCluster.uuid', 'MAX(GalaxyCluster.id) AS id'],
                'conditions' => ['GalaxyCluster.uuid' => $uuids],
                'group' => ['GalaxyCluster.uuid'],
            ]);
            foreach ($rows as $row) {
                $targets[$row['GalaxyCluster']['uuid']] = (int)$row[0]['id'];
            }
        }

        $changed = ['repointed' => 0, 'cleared' => 0];
        foreach (self::relationTargetRepairs($stale, $targets) as $uuid => $repair) {
            $this->GalaxyClusterRelation->updateAll(
                ['GalaxyClusterRelation.referenced_galaxy_cluster_id' => $repair['to']],
                [
                    'GalaxyClusterRelation.referenced_galaxy_cluster_uuid' => $uuid,
                    'GalaxyClusterRelation.referenced_galaxy_cluster_id' => $repair['from'],
                ]
            );
            $changed[$repair['to'] ? 'repointed' : 'cleared'] += $this->GalaxyClusterRelation->getAffectedRows();
        }
        return $changed;
    }

    /**
     * @param array $stale relations whose target id is 0, gone, or a cluster with another UUID:
     *        each referenced_galaxy_cluster_uuid, referenced_galaxy_cluster_id
     * @param array $targets UUID => id of the newest cluster carrying it
     * @return array UUID => [from => ids to replace, to => id, 0 when no cluster carries the UUID]
     */
    public static function relationTargetRepairs(array $stale, array $targets)
    {
        $repairs = [];
        foreach ($stale as $relation) {
            $uuid = $relation['referenced_galaxy_cluster_uuid'];
            $from = (int)$relation['referenced_galaxy_cluster_id'];
            $to = $targets[$uuid] ?? 0;
            if ($from === $to) {
                continue;
            }
            $repairs[$uuid]['to'] = $to;
            $repairs[$uuid]['from'][] = $from;
        }
        return $repairs;
    }

    public function fetchAndSetUUID($cluster)
    {
        if (!isset($cluster['uuid'])) {
            $alias = $this->alias;
            $tmp = $this->find('first', array(
                'recursive' => -1,
                'fields' => array("${alias}.id", "${alias}.uuid"),
                'conditions' => array("${alias}.id" => $cluster['id'])
            ));
            $cluster['uuid'] = $tmp[$alias]['uuid'];
        }
        return $cluster;
    }

    /**
     * saveCluster Respecting ACL saves a cluster, its elements, relations and set correct fields where applicable
     *
     * @param  array $user
     * @param  array $cluster
     * @param  bool $allowEdit redirects to the edit function
     * @return array The errors if any
     */
    public function saveCluster(array $user, array $cluster, $allowEdit=false)
    {
        $errors = array();
        if (!$user['Role']['perm_galaxy_editor'] && !$user['Role']['perm_site_admin']) {
            $errors[] = __('Incorrect permission');
            return $errors;
        }
        $galaxy = $this->Galaxy->fetchGalaxyById($user, $cluster['GalaxyCluster']['galaxy_id']);
        if (empty($galaxy)) {
            $errors[] = __('Galaxy not found');
            return $errors;
        } else {
            $galaxy = $galaxy['Galaxy'];
        }
        unset($cluster['GalaxyCluster']['id']);
        $cluster['GalaxyCluster']['locked'] = false;

        if (isset($cluster['GalaxyCluster']['uuid'])) {
            $this->GalaxyClusterBlocklist = ClassRegistry::init('GalaxyClusterBlocklist');
            if ($this->GalaxyClusterBlocklist->checkIfBlocked($cluster['GalaxyCluster']['uuid'])) {
                $errors[] = __('Blocked by blocklist');
                return $errors;
            }

            // check if the uuid already exists
            $existingGalaxyCluster = $this->find('first', array('conditions' => array('GalaxyCluster.uuid' => $cluster['GalaxyCluster']['uuid'])));
            if ($existingGalaxyCluster) {
                if ($existingGalaxyCluster['GalaxyCluster']['galaxy_id'] != $galaxy['id']) { // cluster already exists in another galaxy
                    $errors[] = __('Cluster already exists in another galaxy');
                    return $errors;
                }
                if ($existingGalaxyCluster['GalaxyCluster']['default']) {
                    $errors[] = __('Edit not allowed on default clusters');
                    return $errors;
                }
                if (!$allowEdit) {
                    $errors[] = __('Edit not allowed');
                    return $errors;
                }
                $errors = $this->editCluster($user, $cluster);
                return $errors;
            }
        } else {
            $cluster['GalaxyCluster']['uuid'] = CakeText::uuid();
        }
        if (!isset($cluster['GalaxyCluster']['default'])) {
            $cluster['GalaxyCluster']['default'] = false;
        }
        if (!isset($cluster['GalaxyCluster']['published'])) {
            $cluster['GalaxyCluster']['published'] = false;
        }
        if (!empty($cluster['GalaxyCluster']['extends_uuid'])) {
            $forkedCluster = $this->find('first', array('conditions' => array('GalaxyCluster.uuid' => $cluster['GalaxyCluster']['extends_uuid'])));
            if (!empty($forkedCluster) && $forkedCluster['GalaxyCluster']['galaxy_id'] != $galaxy['id']) {
                $errors[] = __('Cluster forks have to belong to the same galaxy as the parent');
                return $errors;
            }
        } else {
            $cluster['GalaxyCluster']['extends_version'] = null;
        }
        if (!isset($cluster['GalaxyCluster']['distribution'])) {
            $cluster['GalaxyCluster']['distribution'] = Configure::read('MISP.default_event_distribution'); // use default event distribution
        }
        if ($cluster['GalaxyCluster']['distribution'] != 4) {
            $cluster['GalaxyCluster']['sharing_group_id'] = null;
        }

        // In contrary to the capture context, we make sure the cluster belongs to the organisation initiating the save
        $cluster['GalaxyCluster']['org_id'] = $user['Organisation']['id'];
        $cluster['GalaxyCluster']['orgc_id'] = $user['Organisation']['id'];

        if ($user['Role']['perm_sync']) {
            if (isset($cluster['GalaxyCluster']['distribution']) && $cluster['GalaxyCluster']['distribution'] == 4 && !$this->SharingGroup->checkIfAuthorised($user, $cluster['GalaxyCluster']['sharing_group_id'])) {
                $errors[] = __('The sync user has to have access to the sharing group in order to be able to edit it');
                return $errors;
            }
        }

        $cluster['GalaxyCluster']['type'] = $galaxy['type'];
        if (!isset($cluster['GalaxyCluster']['version'])) {
            $date = new DateTime();
            $cluster['GalaxyCluster']['version'] = $date->getTimestamp();
        }
        $cluster['GalaxyCluster']['tag_name'] = sprintf('misp-galaxy:%s="%s"', $galaxy['type'], $cluster['GalaxyCluster']['uuid']);
        $this->create();
        $saveSuccess = $this->save($cluster);
        if ($saveSuccess) {
            $savedCluster = $this->find('first', array(
                'conditions' => array('id' =>  $this->id),
                'recursive' => -1
            ));

            if (!empty($cluster['GalaxyCluster']['GalaxyElement'])) {
                $elementsToSave = array();
                foreach ($cluster['GalaxyCluster']['GalaxyElement'] as $element) { // transform cluster into Galaxy meta format
                    $elementsToSave[$element['key']][] = $element['value'];
                }
                $this->GalaxyElement->updateElements(-1, $savedCluster['GalaxyCluster']['id'], $elementsToSave);
            }
            if (!empty($cluster['GalaxyCluster']['GalaxyClusterRelation'])) {
                $this->GalaxyClusterRelation->saveRelations($user, $cluster['GalaxyCluster'], $cluster['GalaxyCluster']['GalaxyClusterRelation'], $captureTag=true);
            }
        } else {
            foreach ($this->validationErrors as $validationError) {
                $errors[] = $validationError[0];
            }
        }
        return $errors;
    }

    /**
     * editCluster Respecting ACL edits a cluster, its elements, relations and set correct fields where applicable
     *
     * @param  array $user
     * @param  array $cluster
     * @param  array $fieldList Only edit the fields provided
     * @param  bool  $deleteOldElements Should already existing element be deleted or not
     * @return array The errors if any
     */
    public function editCluster(array $user, array $cluster, array $fieldList = array(), $deleteOldElements=true)
    {
        $this->SharingGroup = ClassRegistry::init('SharingGroup');
        $errors = array();
        if (!$user['Role']['perm_galaxy_editor'] && !$user['Role']['perm_site_admin']) {
            $errors[] = __('Incorrect permission');
        }
        if (isset($cluster['GalaxyCluster']['uuid']) && is_string($cluster['GalaxyCluster']['uuid'])) {
            $existingCluster = $this->find('first', array('conditions' => array_merge(
                array('GalaxyCluster.uuid' => $cluster['GalaxyCluster']['uuid']),
                $this->buildConditions($user)
            )));
        } else {
            $errors[] = __('UUID not provided');
        }
        if (empty($existingCluster)) {
            $errors[] = __('Unknown UUID');
        } else {
            // For users that are of the creating org of the cluster, always allow the edit
            // For users that are sync users, only allow the edit if the cluster is locked
            if (
                $existingCluster['GalaxyCluster']['orgc_id'] === $user['org_id'] ||
                ($user['Role']['perm_sync'] && $existingCluster['GalaxyCluster']['locked']) || $user['Role']['perm_site_admin']
            ) {
                if ($user['Role']['perm_sync']) {
                    if (
                        isset($cluster['GalaxyCluster']['distribution']) && $cluster['GalaxyCluster']['distribution'] == 4 && !$this->SharingGroup->checkIfAuthorised($user, $cluster['GalaxyCluster']['sharing_group_id'])
                    ) {
                        $errors[] = array(__('Galaxy Cluster could not be saved: The sync user has to have access to the sharing group in order to be able to edit it.'));
                    }
                }
            } else {
                $errors[] = array(__('Galaxy Cluster could not be saved: The user used to edit the cluster is not authorised to do so. This can be caused by the user not being of the same organisation as the original creator of the cluster whilst also not being a site administrator.'));
            }
            $cluster['GalaxyCluster']['id'] = $existingCluster['GalaxyCluster']['id'];

            if (empty($errors)) {
                $date = new DateTime();
                $cluster['GalaxyCluster']['version'] = $date->getTimestamp();
                $cluster['GalaxyCluster']['default'] = false;
                if (!isset($cluster['GalaxyCluster']['published'])) {
                    $cluster['GalaxyCluster']['published'] = false;
                }
                if (isset($cluster['GalaxyCluster']['distribution']) && $cluster['GalaxyCluster']['distribution'] != 4) {
                    $cluster['GalaxyCluster']['sharing_group_id'] = null;
                }
                if (empty($fieldList)) {
                    $fieldList = array('value', 'description', 'version', 'source', 'authors', 'distribution', 'sharing_group_id', 'default', 'published');
                }
                $saveSuccess = $this->save($cluster, array('fieldList' => $fieldList));
                if ($saveSuccess) {
                    if (isset($cluster['GalaxyCluster']['GalaxyElement'])) {
                        $elementsToSave = array();
                        foreach ($cluster['GalaxyCluster']['GalaxyElement'] as $element) { // transform cluster into Galaxy meta format
                            $elementsToSave[$element['key']][] = $element['value'];
                        }
                        $this->GalaxyElement->updateElements($cluster['GalaxyCluster']['id'], $cluster['GalaxyCluster']['id'], $elementsToSave, $delete=$deleteOldElements);
                    }
                    if (!empty($cluster['GalaxyCluster']['GalaxyClusterRelation'])) {
                        $this->GalaxyClusterRelation->saveRelations($user, $cluster['GalaxyCluster'], $cluster['GalaxyCluster']['GalaxyClusterRelation'], $captureTag=true, $force=true);
                    }
                } else {
                    foreach ($this->validationErrors as $validationError) {
                        $errors[] = $validationError[0];
                    }
                }
            }
        }
        return $errors;
    }

    /**
     * publishRouter
     *
     * @param  array $user
     * @param  mixed $cluster
     * @param  int|null $passAlong The server id from which the publish is issued
     * @return mixed The process id or the publish result depending on background jobs
     */
    public function publishRouter(array $user, $cluster, $passAlong=null)
    {
        if (Configure::read('MISP.background_jobs')) {
            if (is_numeric($cluster)) {
                $clusterId = $cluster;
            } elseif (isset($cluster['GalaxyCluster'])) {
                $clusterId = $cluster['GalaxyCluster']['id'];
            } else {
                return false;
            }

            /** @var Job $job */
            $job = ClassRegistry::init('Job');
            $jobId = $job->createJob(
                'SYSTEM',
                Job::WORKER_PRIO,
                'publish_galaxy_clusters',
                'Cluster ID: ' . $clusterId,
                'Publishing.'
            );

            return $this->getBackgroundJobsTool()->enqueue(
                BackgroundJobsTool::PRIO_QUEUE,
                BackgroundJobsTool::CMD_EVENT,
                [
                    'publish_galaxy_clusters',
                    $clusterId,
                    $jobId,
                    $user['id'],
                    $passAlong
                ],
                true,
                $jobId
            );

        } else {
            $result = $this->publish($cluster, $passAlong=$passAlong);
            return $result;
        }
    }

    /**
     * publish
     *
     * @param  mixed $cluster
     * @param  int|null $passAlong The server id from which the publish is issued
     * @return bool The success of the publish operation
     */
    public function publish($cluster, $passAlong=null)
    {
        if (is_numeric($cluster)) {
            $clusterId = $cluster;
        } elseif (isset($cluster['GalaxyCluster'])) {
            $clusterId = $cluster['GalaxyCluster']['id'];
        }
        $this->id = $clusterId;
        $saved = $this->saveField('published', True);
        if ($saved['GalaxyCluster']['published']) {
            $this->uploadClusterToServersRouter($clusterId);
            return true;
        }
        return false;
    }

    public function unpublish($cluster)
    {
        if (isset($cluster['GalaxyCluster'])) {
            $cluster = $cluster['GalaxyCluster']['id'];
        }
        if (!is_numeric($cluster)) {
            return false;
        }
        $this->id = (int)$cluster;
        return $this->saveField('published', False);
    }

    /**
     * deleteCluster Delete the cluster. Also creates an entry in the cluster blocklist when hard-deleting
     *
     * @param  int  $id
     * @param  bool $hard
     * @return bool
     */
    public function deleteCluster($id, $hard=false)
    {
        if ($hard) {
            $cluster = $this->find('first', array('conditions' => array('id' => $id), 'recursive' => -1));
            $this->GalaxyClusterBlocklist = ClassRegistry::init('GalaxyClusterBlocklist');
            $this->GalaxyClusterBlocklist->create();
            if (!empty($cluster['GalaxyCluster']['orgc_id'])) {
                $orgc = $this->Orgc->find('first', array(
                    'conditions' => array('Orgc.id' => $cluster['GalaxyCluster']['orgc_id']),
                    'recursive' => -1,
                    'fields' => array('Orgc.name')
                ));
            } else {
                $orgc = ['Orgc' => ['name' => 'MISP']];
            }
            $this->GalaxyClusterBlocklist->save(array('cluster_uuid' => $cluster['GalaxyCluster']['uuid'], 'cluster_info' => $cluster['GalaxyCluster']['value'], 'cluster_orgc' => $orgc['Orgc']['name']));
            $deleteResult = $this->delete($id, true);
            return $deleteResult;
        } else {
            $version = (new DateTime())->getTimestamp();
            return $this->save(array(
                'id' => $id,
                'published' => false,
                'version' => $version,
                'deleted' => true,
            ), array('fieldList' => array('published', 'deleted', 'version')));
        }
    }

    public function restoreCluster($id)
    {
        $version = (new DateTime())->getTimestamp();
        return $this->save(array(
            'id' => $id,
            'published' => false,
            'version' => $version,
            'deleted' => false,
        ), array('fieldList' => array('published', 'deleted', 'version')));
    }

    public function touchTimestamp($id)
    {
        $version = (new DateTime())->getTimestamp();
        return $this->save(array(
            'id' => (int)$id,
            'version' => $version,
        ), array('fieldList' => array('version')));
    }

    /**
     * wipe_default Delete all default galaxy clusters and their associations.
     *  Relying on the cake's recursive deletion for the associations adds a non-negligible overhead.
     *  Same for cake's before/afterDelete callbacks. We do it by hand to speed up the process
     *
     */
    public function wipe_default()
    {
        $clusters = $this->find('all', [
            'conditions' => ['default' => true],
            'fields' => ['id', 'uuid']
        ]);
        $cluster_ids = Hash::extract($clusters, '{n}.GalaxyCluster.id');
        $cluster_uuids = Hash::extract($clusters, '{n}.GalaxyCluster.uuid');
        $relation_ids = $this->GalaxyClusterRelation->find('list', [
            'conditions' => ['galaxy_cluster_id' => $cluster_ids],
            'fields' => ['id']
        ]);
        $this->deleteAll(['GalaxyCluster.default' => true], false, false);
        $this->GalaxyElement->deleteAll(['GalaxyElement.galaxy_cluster_id' => $cluster_ids], false, false);
        $this->GalaxyClusterRelation->deleteAll(['GalaxyClusterRelation.galaxy_cluster_id' => $cluster_ids], false, false);
        $this->GalaxyClusterRelation->updateAll(
            ['GalaxyClusterRelation.referenced_galaxy_cluster_id' => 0],
            ['GalaxyClusterRelation.referenced_galaxy_cluster_uuid' => $cluster_uuids] // For all default clusters being referenced
        );
        $this->GalaxyClusterRelation->GalaxyClusterRelationTag->deleteAll(['GalaxyClusterRelationTag.galaxy_cluster_relation_id' => $relation_ids], false, false);
        $this->Log = ClassRegistry::init('Log');
        $this->Log->createLogEntry('SYSTEM', 'wipe_default', 'GalaxyCluster', 0, "Wiping default galaxy clusters");

    }

    /**
     * uploadClusterToServersRouter Upload the cluster to all remote servers
     *
     * @param  int $clusterId
     * @param  int|null $passAlong The server id from which the publish is issued
     * @return bool the upload result
     */
    private function uploadClusterToServersRouter($clusterId, $passAlong=null)
    {
        $clusterOrgcId = $this->find('first', array(
            'conditions' => array('GalaxyCluster.id' => $clusterId),
            'recursive' => -1,
            'fields' => array('GalaxyCluster.orgc_id')
        ));
        $elevatedUser = array(
            'Role' => array(
                'perm_site_admin' => 1,
                'perm_sync' => 1,
                'perm_audit' => 0,
            ),
            'org_id' => $clusterOrgcId['GalaxyCluster']['orgc_id']
        );
        $cluster = $this->fetchGalaxyClusters($elevatedUser, array('minimal' => true, 'conditions' => array("{$this->alias}.id" => $clusterId)), $full=false);
        if (empty($cluster)) {
            return true;
        }
        $cluster = $cluster[0];

        $this->Server = ClassRegistry::init('Server');
        $conditions = array('push' => 1, 'push_galaxy_clusters' => 1); // Notice: Cluster will be pushed only for servers having both these conditions
        if ($passAlong) {
            $conditions[] = array('Server.id !=' => $passAlong);
        }
        $servers = $this->Server->find('all', array(
            'conditions' => $conditions,
            'order' => array('Server.priority ASC', 'Server.id ASC')
        ));
        // iterate over the servers and upload the event
        if (empty($servers)) {
            return true;
        }
        $uploaded = false;
        foreach ($servers as $server) {
            if ((!isset($server['Server']['internal']) || !$server['Server']['internal']) && $cluster['GalaxyCluster']['distribution'] < 2) {
                continue;
            }
            $fakeSyncUser = array(
                'id' => 0,
                'email' => 'fakeSyncUser@user.test',
                'org_id' => $server['Server']['remote_org_id'],
                'Organisation' => array(
                    'id' => $server['Server']['remote_org_id'],
                    'name' => 'fakeSyncOrg',
                ),
                'Role' => array(
                    'perm_site_admin' => 0,
                    'perm_sync' => 1
                )
            );
            $cluster = $this->fetchGalaxyClusters($fakeSyncUser, array('conditions' => array('GalaxyCluster.id' => $clusterId)), $full=true);
            if (empty($cluster)) {
                continue;
            }
            $cluster = $cluster[0];
            $serverSync = new ServerSyncTool($server, $this->setupSyncRequest($server));
            $result = $this->uploadClusterToServer($cluster, $server, $serverSync, $fakeSyncUser);
            if ($result === 'Success') {
                $uploaded = true;
            }
        }
        return $uploaded;
    }

    public function unsetFieldsForExport($clusters)
    {
        foreach ($clusters as $k => $cluster) {
            unset($clusters[$k]['GalaxyCluster']['galaxy_id']);
            $modelsToUnset = array('GalaxyCluster', 'Galaxy', 'Org', 'Orgc');
            foreach ($modelsToUnset as $modelName) {
                unset($clusters[$k][$modelName]['id']);
            }
            $modelsToUnset = array('GalaxyClusterRelation', 'TargetingClusterRelation');
            foreach ($modelsToUnset as $modelName) {
                if (!empty($cluster['GalaxyCluster'][$modelName])) {
                    foreach ($cluster['GalaxyCluster'][$modelName] as $i => $relation) {
                        unset($clusters[$k]['GalaxyCluster'][$modelName][$i]['id']);
                        unset($clusters[$k]['GalaxyCluster'][$modelName][$i]['galaxy_cluster_id']);
                        unset($clusters[$k]['GalaxyCluster'][$modelName][$i]['referenced_galaxy_cluster_id']);
                        if (isset($relation['Tag'])) {
                            foreach ($relation['Tag'] as $j => $tags) {
                                unset($clusters[$k]['GalaxyCluster'][$modelName][$i]['Tag'][$j]['id']);
                                unset($clusters[$k]['GalaxyCluster'][$modelName][$i]['Tag'][$j]['org_id']);
                                unset($clusters[$k]['GalaxyCluster'][$modelName][$i]['Tag'][$j]['user_id']);
                            }
                        }
                    }
                }
            }
            foreach ($cluster['GalaxyCluster']['GalaxyElement'] as $i => $element) {
                unset($clusters[$k]['GalaxyCluster']['GalaxyElement'][$i]['id']);
                unset($clusters[$k]['GalaxyCluster']['GalaxyElement'][$i]['galaxy_cluster_id']);
            }
        }
        return $clusters;
    }

    /**
     * Gets a cluster then save it.
     *
     * @param array $user
     * @param array $cluster Cluster to be saved
     * @param bool  $fromPull If the current capture is performed from a PULL sync
     * @param int   $orgId The organisation id that should own the cluster
     * @param array $server The server for which to capture is ongoing
     * @return array Result of the capture including successes, fails and errors
     */
    public function captureCluster(array $user, $cluster, $fromPull=false, $orgId=0, $server=false)
    {
        $results = array('success' => false, 'imported' => 0, 'ignored' => 0, 'failed' => 0, 'errors' => array());

        if ($fromPull) {
            $cluster['GalaxyCluster']['org_id'] = $orgId;
        } else {
            $cluster['GalaxyCluster']['org_id'] = $user['Organisation']['id'];
        }

        $this->GalaxyClusterBlocklist = ClassRegistry::init('GalaxyClusterBlocklist');
        if ($this->GalaxyClusterBlocklist->checkIfBlocked($cluster['GalaxyCluster']['uuid'])) {
            $results['errors'][] = __('Blocked by blocklist');
            $results['ignored']++;
            return $results;
        }

        if (!$user['Role']['perm_sync'] && !$user['Role']['perm_site_admin']) {
            // Only sync users and site admins create clusters on behalf of other organisations;
            // captureOrganisationAndSG() would take the creator from Orgc
            unset($cluster['Orgc'], $cluster['GalaxyCluster']['Orgc']);
            $cluster['GalaxyCluster']['orgc_id'] = $cluster['GalaxyCluster']['org_id'];
        } elseif (!isset($cluster['GalaxyCluster']['orgc_id']) && !isset($cluster['GalaxyCluster']['Orgc'])) {
            $cluster['GalaxyCluster']['orgc_id'] = $cluster['GalaxyCluster']['org_id'];
        }

        if (!Configure::check('MISP.enableOrgBlocklisting') || Configure::read('MISP.enableOrgBlocklisting') !== false) {
            $this->OrgBlocklist = ClassRegistry::init('OrgBlocklist');
            if (!isset($cluster['GalaxyCluster']['Orgc']['uuid'])) {
                $orgc = $this->Orgc->find('first', array('conditions' => array('Orgc.id' => $cluster['GalaxyCluster']['orgc_id']), 'fields' => array('Orgc.uuid'), 'recursive' => -1));
            } else {
                $orgc = array('Orgc' => array('uuid' => $cluster['GalaxyCluster']['Orgc']['uuid']));
            }
            if ($cluster['GalaxyCluster']['orgc_id'] != 0 && $this->OrgBlocklist->hasAny(array('OrgBlocklist.org_uuid' => $orgc['Orgc']['uuid']))) {
                $results['errors'][] = __('Organisation blocklisted (%s)', $orgc['Orgc']['uuid']);
                $results['ignored']++;
                return $results;
            }
        }

        if ($cluster['GalaxyCluster']['default']) {
            $results['errors'][] = __('Only non-default clusters can be saved');
            $results['failed']++;
            return $results;
        }

        $existingGalaxyCluster = $this->find('first', array('conditions' => array(
            'GalaxyCluster.uuid' => $cluster['GalaxyCluster']['uuid']
        )));
        if (!empty($existingGalaxyCluster)) {
            if (!$existingGalaxyCluster['GalaxyCluster']['locked'] && empty($server['Server']['internal'])) {
                $results['errors'][] = __('Blocked an edit to a cluster that was created locally. This can happen if a synchronised cluster that was created on this instance was modified by an administrator on the remote side.');
                $results['failed']++;
                return $results;
            }
            if (!$this->__mayUpdateCapturedCluster($user, $existingGalaxyCluster['GalaxyCluster'])) {
                $results['errors'][] = __('Blocked an update to cluster (%s): only its owner organisation, a sync user that can see it or a site admin may update it.', $cluster['GalaxyCluster']['uuid']);
                $results['failed']++;
                return $results;
            }
        }
        $cluster = $this->captureOrganisationAndSG($cluster, 'GalaxyCluster', $user);
        if (!isset($cluster['GalaxyCluster']['distribution'])) {
            $cluster['GalaxyCluster']['distribution'] = Configure::read('MISP.default_event_distribution'); // use default event distribution
        }
        if ($cluster['GalaxyCluster']['distribution'] != 4) {
            $cluster['GalaxyCluster']['sharing_group_id'] = null;
        }
        if (!isset($cluster['GalaxyCluster']['published'])) {
            $cluster['GalaxyCluster']['published'] = false;
        }
        if (empty($existingGalaxyCluster)) {
            $galaxy = $this->Galaxy->captureGalaxy($user, $cluster['GalaxyCluster']['Galaxy'], $fromPull, $orgId, $server);
            if (empty($galaxy['Galaxy']['id'])) {
                $results['errors'][] = __('Could not save Galaxy');
                $results['failed']++;
                return $results;
            }
            $cluster['GalaxyCluster'] = self::__placeInGalaxy(
                $cluster['GalaxyCluster'],
                $galaxy['Galaxy'],
                true
            );
            // Cake adds the primary key to any fieldList: dropping or forcing the id is what pins the row.
            unset($cluster['GalaxyCluster']['id']);
            $this->create();
            $saveSuccess = $this->save($cluster, ['fieldList' => self::CAPTURE_FIELDS]);
        } else {
            if ($cluster['GalaxyCluster']['version'] > $existingGalaxyCluster['GalaxyCluster']['version']) {
                $existing = $existingGalaxyCluster['GalaxyCluster'];
                $localGalaxy = $this->Galaxy->find('first', [
                    'recursive' => -1,
                    'fields' => [
                        'Galaxy.id', 'Galaxy.type', 'Galaxy.default',
                    ],
                    'conditions' => ['Galaxy.id' => $existing['galaxy_id']],
                ]);
                $cluster['GalaxyCluster']['id'] = $existing['id'];
                $cluster['GalaxyCluster'] = self::__placeInGalaxy(
                    $cluster['GalaxyCluster'],
                    $localGalaxy['Galaxy'] ?? [
                        'id' => $existing['galaxy_id'],
                        'type' => $existing['type'],
                    ],
                    !empty($cluster['GalaxyCluster']['GalaxyElement'])
                );
                $saveSuccess = $this->save($cluster, [
                    'fieldList' => array_values(array_diff(self::CAPTURE_FIELDS, ['org_id', 'orgc_id'])),
                ]);
            } else {
                $results['errors'][] = __('Remote version is not newer than local one for cluster (%s)', $cluster['GalaxyCluster']['uuid']);
                $results['ignored']++;
                return $results;
            }
        }
        if ($saveSuccess) {
            $results['imported']++;
            $savedCluster = $this->find('first', array(
                'conditions' => array('uuid' =>  $cluster['GalaxyCluster']['uuid']),
                'recursive' => -1
            ));
            if (!empty($cluster['GalaxyCluster']['GalaxyElement'])) {
                $this->GalaxyElement->deleteAll(array('GalaxyElement.galaxy_cluster_id' => $savedCluster['GalaxyCluster']['id']));
                $this->GalaxyElement->captureElements($user, $cluster['GalaxyCluster']['GalaxyElement'], $savedCluster['GalaxyCluster']['id']);
            }
            if (!empty($cluster['GalaxyCluster']['GalaxyClusterRelation'])) {
                $this->GalaxyClusterRelation->deleteAll(array('GalaxyClusterRelation.galaxy_cluster_id' => $savedCluster['GalaxyCluster']['id']));
                $saveResult = $this->GalaxyClusterRelation->captureRelations($user, $savedCluster, $cluster['GalaxyCluster']['GalaxyClusterRelation'], $fromPull=$fromPull);
                if ($saveResult['failed'] > 0) {
                    $results['errors'][] = __('Issues while capturing relations have been logged.');
                }
            }
            if ($savedCluster['GalaxyCluster']['published']) {
                $passAlong = isset($server['Server']['id']) ? $server['Server']['id'] : null;
                $this->publishRouter($user, $savedCluster['GalaxyCluster']['id'], $passAlong);
            }
        } else {
            $results['failed']++;
            foreach ($this->validationErrors as $validationError) {
                $results['errors'][] = $validationError[0];
            }
        }
        $results['success'] = $results['imported'] > 0;
        return $results;
    }

    /**
     * A captured cluster goes into a local galaxy: its galaxy, type and cluster
     * tag are that galaxy's, whichever galaxy type the payload names. A
     * legacy STIX cluster placed in its STIX galaxy keeps its spec version.
     *
     * @param array $cluster The payload cluster, without its model alias
     * @param array $galaxy The local galaxy, at least its id and type
     * @param bool $writesElements Whether the capture writes the elements:
     *   a new cluster, or a payload replacing them
     * @return array
     */
    private static function __placeInGalaxy(
        array $cluster,
        array $galaxy,
        $writesElements
    ) {
        $specVersion = LegacyStixIngest::specVersionElement($cluster, $galaxy);
        if ($specVersion !== null && $writesElements) {
            $cluster['GalaxyElement'][] = $specVersion;
        }
        $cluster['galaxy_id'] = $galaxy['id'];
        $cluster['type'] = $galaxy['type'];
        $cluster['tag_name'] = sprintf(
            'misp-galaxy:%s="%s"',
            $galaxy['type'],
            $cluster['uuid']
        );
        return $cluster;
    }

    /**
     * A captured cluster may replace an existing one only for a site admin, the
     * cluster's owner organisation or a sync user that can see it.
     */
    private function __mayUpdateCapturedCluster(array $user, array $existing)
    {
        if ($user['Role']['perm_site_admin'] || $existing['org_id'] == $user['org_id']) {
            return true;
        }
        if (!$user['Role']['perm_sync']) {
            return false;
        }
        return $this->hasAny(array_merge(
            ['GalaxyCluster.id' => $existing['id']],
            $this->buildConditions($user)
        ));
    }

    public function captureOrganisationAndSG($element, $model, $user)
    {
        $this->Event = ClassRegistry::init('Event');
        if (isset($element[$model]['distribution']) && $element[$model]['distribution'] == 4) {
            $element[$model] = $this->Event->captureSGForElement($element[$model], $user);
        }
        // first we want to see how the creator organisation is encoded
        // The options here are either by passing an organisation object along or simply passing a string along
        if (isset($element[$model]['Orgc'])) {
            $element[$model]['orgc_id'] = $this->Orgc->captureOrg($element[$model]['Orgc'], $user);
            unset($element[$model]['Orgc']);
        } else {
            // Can't capture the Orgc, default to the current user
            $element[$model]['orgc_id'] = $user['org_id'];
        }
        return $element;
    }

    /**
     * @param array $user
     * @param array $clusters
     * @return void
     */
    public function attachExtendByInfo(array $user, array &$clusters)
    {
        if (empty($clusters)) {
            return;
        }

        $clusterUuids = array_column(array_column($clusters, 'GalaxyCluster'), 'uuid');
        $extensions = $this->fetchGalaxyClusters($user, [
            'conditions' => ['extends_uuid' => $clusterUuids],
        ]);
        foreach ($clusters as &$cluster) {
            $extendedBy = [];
            foreach ($extensions as $extension) {
                if ($cluster['GalaxyCluster']['uuid'] === $extension['GalaxyCluster']['extends_uuid']) {
                    $extendedBy[] = $extension;
                }
            }
            $cluster['GalaxyCluster']['extended_by'] = $extendedBy;
        }
    }

    /**
     * What the clusters index's cards show beyond the row: each cluster's
     * external ids and kill chain phases, the relations it holds to clusters
     * the user can see and how many such clusters point to it.
     *
     * @param array $user
     * @param array $clusterIds
     * @param int $sample relations kept per cluster
     * @return array cluster id => ['external_id' => [], 'kill_chain' => [],
     *               'out' => [[type, id, value]], 'out_count' => int, 'in_count' => int]
     */
    public function indexCardFacts(array $user, array $clusterIds, $sample = 6)
    {
        $clusterIds = array_values(array_unique(array_map('intval', $clusterIds)));
        if (empty($clusterIds)) {
            return [];
        }
        $facts = array_fill_keys($clusterIds, [
            'external_id' => [],
            'kill_chain' => [],
            'out' => [],
            'out_count' => 0,
            'in_count' => 0,
        ]);
        $elements = $this->GalaxyElement->find('all', [
            'recursive' => -1,
            'fields' => ['GalaxyElement.galaxy_cluster_id', 'GalaxyElement.key', 'GalaxyElement.value'],
            'conditions' => [
                'GalaxyElement.galaxy_cluster_id' => $clusterIds,
                'GalaxyElement.key' => ['external_id', 'kill_chain'],
            ],
            'order' => ['GalaxyElement.id'],
        ]);
        foreach ($elements as $element) {
            $e = $element['GalaxyElement'];
            $facts[(int)$e['galaxy_cluster_id']][$e['key']][] = (string)$e['value'];
        }

        $Relation = ClassRegistry::init('GalaxyClusterRelation');
        $out = $Relation->find('all', [
            'recursive' => -1,
            'fields' => [
                'GalaxyClusterRelation.galaxy_cluster_id',
                'GalaxyClusterRelation.referenced_galaxy_cluster_type',
                'TargetCluster.id',
                'TargetCluster.value',
            ],
            'joins' => [[
                'table' => 'galaxy_clusters',
                'alias' => 'TargetCluster',
                'type' => 'INNER',
                'conditions' => ['TargetCluster.id = GalaxyClusterRelation.referenced_galaxy_cluster_id'],
            ]],
            // The source clusters are the page's own, already allowed
            'conditions' => ['AND' => [
                $Relation->buildConditions($user, false),
                $this->buildConditions($user, true, 'TargetCluster'),
                'GalaxyClusterRelation.galaxy_cluster_id' => $clusterIds,
                'TargetCluster.deleted' => 0,
            ]],
            'order' => ['GalaxyClusterRelation.id'],
            'callbacks' => false,
        ]);
        foreach ($out as $row) {
            $id = (int)$row['GalaxyClusterRelation']['galaxy_cluster_id'];
            $facts[$id]['out_count']++;
            if (count($facts[$id]['out']) < $sample) {
                $facts[$id]['out'][] = [
                    'type' => (string)$row['GalaxyClusterRelation']['referenced_galaxy_cluster_type'],
                    'id' => (int)$row['TargetCluster']['id'],
                    'value' => (string)$row['TargetCluster']['value'],
                ];
            }
        }

        $in = $Relation->find('all', [
            'recursive' => -1,
            'fields' => ['GalaxyClusterRelation.referenced_galaxy_cluster_id', 'COUNT(GalaxyClusterRelation.id) AS n'],
            'joins' => [[
                'table' => 'galaxy_clusters',
                'alias' => 'SourceCluster',
                'type' => 'INNER',
                'conditions' => ['SourceCluster.id = GalaxyClusterRelation.galaxy_cluster_id'],
            ]],
            // The relation's conditions cover its source cluster
            'conditions' => ['AND' => [
                $Relation->buildConditions($user),
                'GalaxyClusterRelation.referenced_galaxy_cluster_id' => $clusterIds,
                'SourceCluster.deleted' => 0,
            ]],
            'group' => ['GalaxyClusterRelation.referenced_galaxy_cluster_id'],
            'callbacks' => false,
        ]);
        foreach ($in as $row) {
            $facts[(int)$row['GalaxyClusterRelation']['referenced_galaxy_cluster_id']]['in_count'] = (int)$row[0]['n'];
        }
        return $facts;
    }

    /**
     * What the Filters panel of a galaxy's clusters index filters and counts
     * on (GalaxyClusterIndexFilters), for every cluster the other conditions
     * keep: where it comes from, who made it, its relations to and from
     * clusters the user can see, and whether events the user can see carry it.
     *
     * @param array $user
     * @param int $galaxyId
     * @param array $conditions on GalaxyCluster: ACL, context, search
     * @return array ['rows' => cluster id => facet => string[],
     *                'labels' => ['orgc' => id => name, 'relatedgalaxy' => id => Galaxy]]
     */
    public function indexFilterRows(array $user, $galaxyId, array $conditions)
    {
        $galaxyId = (int)$galaxyId;
        $clusters = $this->find('all', [
            'recursive' => -1,
            'fields' => [
                'GalaxyCluster.id',
                'GalaxyCluster.default',
                'GalaxyCluster.published',
                'GalaxyCluster.orgc_id',
                'GalaxyCluster.distribution',
                'GalaxyCluster.tag_name',
            ],
            'conditions' => $conditions,
            'callbacks' => false,
        ]);
        $rows = [];
        $byTag = [];
        foreach ($clusters as $cluster) {
            $c = $cluster['GalaxyCluster'];
            $id = (int)$c['id'];
            $rows[$id] = [
                'origin' => [$c['default'] ? 'library' : 'local'],
                // Only what is made here is published or not
                'published' => $c['default'] ? [] : [$c['published'] ? '1' : '0'],
                'orgc' => [(string)(int)$c['orgc_id']],
                'distribution' => [(string)(int)$c['distribution']],
                'relations' => [],
                'relationtype' => [],
                'relatedgalaxy' => [],
                'usage' => [],
            ];
            $byTag[mb_strtolower((string)$c['tag_name'])][] = $id;
        }
        $labels = ['orgc' => [], 'relatedgalaxy' => []];
        if (empty($rows)) {
            return ['rows' => [], 'labels' => $labels];
        }

        $Relation = ClassRegistry::init('GalaxyClusterRelation');
        $join = function ($alias, $field) {
            return [
                'table' => 'galaxy_clusters',
                'alias' => $alias,
                'type' => 'INNER',
                'conditions' => [$alias . '.id = GalaxyClusterRelation.' . $field],
            ];
        };
        $out = $Relation->find('all', [
            'recursive' => -1,
            'fields' => [
                'GalaxyClusterRelation.galaxy_cluster_id',
                'GalaxyClusterRelation.referenced_galaxy_cluster_type',
                'TargetCluster.galaxy_id',
            ],
            'joins' => [
                $join('SourceCluster', 'galaxy_cluster_id'),
                $join('TargetCluster', 'referenced_galaxy_cluster_id'),
            ],
            'conditions' => ['AND' => [
                $Relation->buildConditions($user),
                $this->buildConditions($user, true, 'TargetCluster'),
                'SourceCluster.galaxy_id' => $galaxyId,
                'TargetCluster.deleted' => 0,
            ]],
            'group' => [
                'GalaxyClusterRelation.galaxy_cluster_id',
                'GalaxyClusterRelation.referenced_galaxy_cluster_type',
                'TargetCluster.galaxy_id',
            ],
            'callbacks' => false,
        ]);
        foreach ($out as $relation) {
            $id = (int)$relation['GalaxyClusterRelation']['galaxy_cluster_id'];
            if (!isset($rows[$id])) {
                continue;
            }
            $type = (string)$relation['GalaxyClusterRelation']['referenced_galaxy_cluster_type'];
            $target = (string)(int)$relation['TargetCluster']['galaxy_id'];
            $rows[$id]['relations']['out'] = 'out';
            $rows[$id]['relationtype'][$type] = $type;
            $rows[$id]['relatedgalaxy'][$target] = $target;
        }
        // EXISTS stops at a cluster's first relation: a library cluster can
        // be pointed to by dozens, and each would cost a look at its source.
        $db = $Relation->getDataSource();
        $fromVisibleCluster = $db->buildStatement([
            'fields' => ['1'],
            'table' => $db->fullTableName($Relation),
            'alias' => 'GalaxyClusterRelation',
            'joins' => [$join('SourceCluster', 'galaxy_cluster_id')],
            // The relation's conditions cover its source cluster
            'conditions' => ['AND' => [
                'GalaxyClusterRelation.referenced_galaxy_cluster_id = GalaxyCluster.id',
                ['SourceCluster.deleted' => 0],
                $Relation->buildConditions($user),
            ]],
            'limit' => null,
            'offset' => null,
            'order' => null,
            'group' => null,
        ], $Relation);
        $pointedTo = $this->find('column', [
            'recursive' => -1,
            'fields' => ['GalaxyCluster.id'],
            'conditions' => [
                'GalaxyCluster.galaxy_id' => $galaxyId,
                'EXISTS (' . $fromVisibleCluster . ')',
            ],
            'callbacks' => false,
        ]);
        foreach ($pointedTo as $id) {
            if (isset($rows[(int)$id])) {
                $rows[(int)$id]['relations']['in'] = 'in';
            }
        }

        // Tag names match whatever their case, as the database compares them
        $Tag = ClassRegistry::init('Tag');
        $tags = $Tag->find('list', [
            'recursive' => -1,
            'conditions' => $Tag->nameCondition(array_keys($byTag)),
            'fields' => ['Tag.id', 'Tag.name'],
        ]);
        $eventCounts = $Tag->EventTag->countForTags(array_keys($tags), $user);
        foreach ($tags as $tagId => $name) {
            if (empty($eventCounts[$tagId])) {
                continue;
            }
            foreach ($byTag[mb_strtolower($name)] ?? [] as $id) {
                $rows[$id]['usage']['events'] = 'events';
            }
        }

        $orgIds = [];
        $galaxyIds = [];
        foreach ($rows as $id => &$row) {
            if (empty($row['relations'])) {
                $row['relations'] = ['none'];
            }
            if (empty($row['usage'])) {
                $row['usage'] = ['none'];
            }
            foreach (['relations', 'relationtype', 'relatedgalaxy', 'usage'] as $facet) {
                $row[$facet] = array_values($row[$facet]);
            }
            $orgIds[$row['orgc'][0]] = true;
            foreach ($row['relatedgalaxy'] as $target) {
                $galaxyIds[$target] = true;
            }
        }
        unset($row);

        $labels['orgc'] = ClassRegistry::init('Organisation')->find('list', [
            'recursive' => -1,
            'fields' => ['Organisation.id', 'Organisation.name'],
            'conditions' => ['Organisation.id' => array_keys($orgIds)],
        ]);
        // The library's clusters are made by no organisation of this instance
        if (isset($orgIds['0'])) {
            $labels['orgc'][0] = Organisation::GENERIC_MISP_ORGANISATION['name'];
        }
        if (!empty($galaxyIds)) {
            foreach ($this->Galaxy->find('all', [
                'recursive' => -1,
                'fields' => ['Galaxy.id', 'Galaxy.name', 'Galaxy.icon'],
                'conditions' => ['AND' => [
                    $this->Galaxy->buildConditions($user),
                    'Galaxy.id' => array_keys($galaxyIds),
                ]],
            ]) as $galaxy) {
                $labels['relatedgalaxy'][(int)$galaxy['Galaxy']['id']] = $galaxy['Galaxy'];
            }
        }
        return ['rows' => $rows, 'labels' => $labels];
    }

    public function attachExtendFromInfo($user, $cluster)
    {
        if (!empty($cluster['GalaxyCluster']['extends_uuid'])) {
            $extensions = $this->fetchGalaxyClusters($user, array('conditions' => array("{$this->alias}.uuid" => $cluster['GalaxyCluster']['extends_uuid'])));
            if (!empty($extensions)) {
                $cluster['GalaxyCluster']['extended_from'] = $extensions[0];
            } else {
                $cluster['GalaxyCluster']['extended_from'] = array();
            }
        }
        return $cluster;
    }

    /**
     * @param string|int $name Cluster name or ID
     * @param array $user
     * @return array|mixed
     */
    public function getCluster($name, $user)
    {
        if (isset($this->__clusterCache[$name])) {
            return $this->__clusterCache[$name];
        }
        if (is_numeric($name)) {
            $conditions = array('GalaxyCluster.id' => $name);
        } else {
            $isGalaxyTag = str_starts_with($name, 'misp-galaxy:');
            if (!$isGalaxyTag) {
                return null;
            }
            $conditions = array('GalaxyCluster.tag_name' => $name);
        }
        $cluster = $this->fetchGalaxyClusters($user, array(
            'conditions' => $conditions,
            'first' => true
        ), true);

        if (!empty($cluster)) {
            $cluster = $this->postprocess($cluster);
        }
        if (!empty($cluster) && $cluster['GalaxyCluster']['default']) { // only cache default clusters
            $this->__clusterCache[$name] = $cluster;
        }
        return $cluster;
    }

    /**
     * @param array $tagNames Cluster tag names with tag ID in key
     * @param array $user
     * @param bool $postProcess If true, self::postprocess method will be called.
     * @param bool $fetchFullCluster
     * @return array
     */
    public function getClustersByTags(array $tagNames, array $user, $postProcess = true, $fetchFullCluster = true, $fetchFullRelationship = false)
    {
        $options = [
            'conditions' => ['GalaxyCluster.tag_name' => $tagNames],
        ];
        if (!$fetchFullCluster) {
            $options['contain'] = ['Galaxy', 'GalaxyElement'];
        }

        $clusters = $this->fetchGalaxyClusters($user, $options, $fetchFullCluster, $fetchFullRelationship);
        if (!empty($clusters) && $postProcess) {
            $tagIds = array_change_key_case(array_flip($tagNames));
            foreach ($clusters as $k => $cluster) {
                $tagName = strtolower($cluster['GalaxyCluster']['tag_name']);
                $clusters[$k] = $this->postprocess($cluster, $tagIds[$tagName] ?? null);
            }
        }

        return $clusters;
    }

    public function buildConditions($user, $useGalaxyContainedIDsConditions=false, $alias = false)
    {
        $conditions = array();
        if (!$user['Role']['perm_site_admin']) {
            $sgids = $this->SharingGroup->authorizedIds($user);
            $alias = $alias ? $alias : $this->alias;
            if ($useGalaxyContainedIDsConditions) {
                $galaxyIDs = $this->Galaxy->fetchGalaxies($user, ['column' => true]);
                $galaxyIDs = !empty($galaxyIDs) ? $galaxyIDs : [-1];
                $galaxyConditions = [
                    'AND' => [
                        "{$alias}.galaxy_id IN" => $galaxyIDs,
                    ]
                ];
            } else {
                $galaxyConditions = $this->Galaxy->buildConditions($user);
                $subquery_options = [
                    'fields' => ['id'],
                    'conditions' => $galaxyConditions,
                ];
                $lookup_field = 'galaxy_id';
                $galaxyConditions = $this->subQueryGenerator($this->Galaxy, $subquery_options, $lookup_field);
            }
            $conditions['AND'] = [
                $galaxyConditions,
                'OR' => [
                    "{$alias}.org_id" => $user['org_id'],
                    [
                        'AND' => [
                            "{$alias}.distribution >" => 0,
                            "{$alias}.distribution <" => 4
                        ],
                    ],
                    [
                        'AND' => [
                            "{$alias}.sharing_group_id" => $sgids,
                            "{$alias}.distribution" => 4
                        ],
                    ],
                ]
            ];
        }
        return $conditions;
    }

    /**
     * Conditions matching a cluster name the way a search box is expected to,
     * rather than the way a bare LIKE does.
     *
     * `galaxy_clusters` is a utf8mb3_bin table, so `value LIKE '%apt%'` is case
     * sensitive and never reaches `APT 28` — every comparison here goes
     * through LOWER() instead, the same way LogsController searches the
     * (equally binary) `logs` table. The query is then cut into fragments on
     * separators and on letter/digit boundaries, and each fragment has to
     * appear in one of $fields, so "apt 28", "28 apt", "apt-28" and "apt28"
     * all reach "APT 28".
     * Cutting on everything that is not a letter or a digit also drops the LIKE
     * wildcards % and _, keeping a typed one from matching the whole catalogue.
     *
     * @param  string $q      the raw user query
     * @param  array  $fields columns to match, ORed together per fragment
     * @return array  a list of condition branches to AND together, empty when
     *                the query holds nothing searchable
     */
    public function valueSearchConditions(
        $q,
        array $fields = ['GalaxyCluster.value']
    ) {
        $fragments = preg_split(
            '/[^\p{L}\p{N}]+|(?<=\p{L})(?=\p{N})|(?<=\p{N})(?=\p{L})/u',
            mb_strtolower((string)$q),
            -1,
            PREG_SPLIT_NO_EMPTY
        ) ?: [];
        /* One LIKE per fragment — cap it so a pasted paragraph stays cheap */
        $fragments = array_slice($fragments, 0, 8);

        $branches = [];
        foreach ($fragments as $fragment) {
            $branch = [];
            foreach ($fields as $field) {
                $branch['LOWER(' . $field . ') LIKE'] = '%' . $fragment . '%';
            }
            if (empty($branch)) {
                continue;
            }
            $branches[] = count($branch) > 1 ? ['OR' => $branch] : $branch;
        }
        return $branches;
    }

    /**
     * fetchGalaxyClusters Very flexible, it's basically a replacement for find, with the addition that it restricts access based on user
     *
     * @param  mixed $user
     * @param  mixed $options
     * @param  bool  $full
     * @return array
     */
    public function fetchGalaxyClusters(array $user, array $options, $full=false, $includeFullClusterRelationship=false)
    {
        $params = array(
            'conditions' => $this->buildConditions($user),
            'recursive' => -1,
            'contain' => ['Galaxy'],
        );
        if ($full) {
            $params['contain'] = array(
                'Galaxy',
                'GalaxyElement',
                'Orgc',
                'Org',
                'SharingGroup'
            );
            // Fixes issue where CakePHP 2 overrides 'recursive' => -1 when using 'contain' with hasMany associations,
            // unintentionally fetching deeper related models not explicitly listed in 'contain'.
            // TargetingClusterRelation is collected later on as a separate step.
            $this->unbindModel(
                ['hasMany' => ['TargetingClusterRelation']]
            );
            $this->unbindModel(
                ['hasMany' => ['GalaxyClusterRelation']]
            );
        }
        if (!empty($options['contain'])) {
            $params['contain'] = $options['contain'];
        }
        if (isset($options['fields'])) {
            $params['fields'] = $options['fields'];
        }
        if (isset($options['conditions'])) {
            $params['conditions']['AND'][] = $options['conditions'];
        }
        if (isset($options['group'])) {
            $params['group'] = $options['group'];
        }
        if (!empty($options['order'])) {
            $params['order'] = $this->findOrder(
                $options['order'],
                'GalaxyCluster',
                self::REST_SEARCH_ORDER_FIELDS['GalaxyCluster']
            );
            // id breaks ties, in the last key's direction, so pages neither overlap nor skip
            if (!empty($params['order']) && !preg_grep('/^GalaxyCluster\.id /', $params['order'])) {
                $params['order'][] = 'GalaxyCluster.id ' . explode(' ', end($params['order']))[1];
            }
        }
        if (isset($options['page'])) {
            $params['page'] = $options['page'];
        }
        if (isset($options['limit'])) {
            $params['limit'] = $options['limit'];
            if (isset($options['offset'])) {
                $params['offset'] = $options['offset'];
            }
        }
        if (isset($options['list']) && $options['list']) {
            return $this->find('list', $params);
        }
        if (isset($options['first']) && $options['first']) {
            $clusters = $this->find('first', $params);
        } else if (isset($options['count']) && $options['count']) {
            return $this->find('count', $params);
        } else {
            $clusters = $this->find('all', $params);
        }
        if (empty($clusters)) {
            return $clusters;
        }

        if (isset($options['first']) && $options['first']) {
            $clusters = [$clusters];
        }

        // moved the galaxyClusterRelation to a separate part of the function
        if ($full && empty($options['count']) && empty($options['list'])) {
            // we'll build a lookup table for faster processing
            $gCRLookupTable = [];
            $gCR = ClassRegistry::init('GalaxyClusterRelation');
            $relationContain = [
                'GalaxyClusterRelationTag',
                'SharingGroup',
                'SourceCluster'
            ];
            if (!empty($includeFullClusterRelationship)) {
                $relationContain['TargetCluster'] =
                    $gCR->targetClusterContain($user);
            }
            foreach ($clusters as $k => $cluster) {
                if (isset($gCRLookupTable[$cluster['GalaxyCluster']['id']])) {
                    $clusters[$k]['GalaxyClusterRelation'] = $gCRLookupTable[$cluster['GalaxyCluster']['id']];
                    continue;
                }
                $galaxyClusterRelationParams = [
                    'conditions' => [
                        'GalaxyClusterRelation.galaxy_cluster_id' => $cluster['GalaxyCluster']['id']
                    ],
                    'recursive' => -1,
                    'contain' => $relationContain,
                ];
                $temp = $this->GalaxyClusterRelation->buildConditions($user, false, 'SourceCluster');
                if ($temp) {
                    $galaxyClusterRelationParams['conditions'][] = $temp;
                }
                $gCRData = $gCR->find('all', $galaxyClusterRelationParams);
                $gCRData = array_map(function ($element) {
                    $temp = $element['GalaxyClusterRelation'];
                    unset($element['GalaxyClusterRelation']);
                    $element = array_merge($element, $temp);
                    return $element;
                }, $gCRData);

                $gCRLookupTable[$cluster['GalaxyCluster']['id']] = $gCRData;
                $clusters[$k]['GalaxyClusterRelation'] = $gCRLookupTable[$cluster['GalaxyCluster']['id']];
            }
            unset($gCRLookupTable);
        }

        if ($full) {
            $clusterIds = array_column(array_column($clusters, 'GalaxyCluster'), 'id');
            $targetingClusterRelations = $this->TargetingClusterRelation->fetchRelations($user, array(
                'contain' => array(
                    'GalaxyClusterRelationTag',
                    'SharingGroup',
                ),
                'conditions' => array(
                    'TargetingClusterRelation.referenced_galaxy_cluster_id' => $clusterIds,
                )
            ));

            $tagsToFetch = Hash::extract($clusters, "{n}.GalaxyClusterRelation.{n}.GalaxyClusterRelationTag.{n}.tag_id");
            $tagsToFetch = array_merge($tagsToFetch, Hash::extract($targetingClusterRelations, "GalaxyClusterRelationTag.{n}.tag_id"));

            if (!empty($tagsToFetch)) {
                $tags = $this->GalaxyClusterRelation->GalaxyClusterRelationTag->Tag->find('all', [
                    'conditions' => ['id' => array_unique($tagsToFetch, SORT_REGULAR)],
                    'recursive' => -1,
                ]);
                $tags = array_column(array_column($tags, 'Tag'), null, 'id');
            } else {
                $tags = [];
            }

            foreach ($targetingClusterRelations as $k => $targetingClusterRelation) {
                if (!empty($targetingClusterRelation['GalaxyClusterRelationTag'])) {
                    foreach ($targetingClusterRelation['GalaxyClusterRelationTag'] as $relationTag) {
                        if (isset($tags[$relationTag['tag_id']])) {
                            $targetingClusterRelation['TargetingClusterRelation']['Tag'][] = $tags[$relationTag['tag_id']];
                        }
                    }
                }
                unset($targetingClusterRelation['GalaxyClusterRelationTag']);
                if (!empty($targetingClusterRelation['SharingGroup']['id'])) {
                    $targetingClusterRelation['TargetingClusterRelation']['SharingGroup'] = $targetingClusterRelation['SharingGroup'];
                }
                if ($includeFullClusterRelationship) {
                    $targetingClusterRelation['TargetingClusterRelation']['GalaxyCluster'] = $targetingClusterRelation['SourceCluster'];
                }
                $targetingClusterRelations[$k] = $targetingClusterRelation['TargetingClusterRelation'];
            }
        }

        $this->Event = ClassRegistry::init('Event');
        $sharingGroupData = $this->Event->__cacheSharingGroupData($user, true);
        foreach ($clusters as $i => $cluster) {
            if (!empty($cluster['GalaxyCluster']['sharing_group_id']) && isset($sharingGroupData[$cluster['GalaxyCluster']['sharing_group_id']])) {
                $clusters[$i]['SharingGroup'] = $sharingGroupData[$cluster['GalaxyCluster']['sharing_group_id']];
            }
            if (isset($cluster['GalaxyClusterRelation'])) {
                foreach ($cluster['GalaxyClusterRelation'] as $j => $relation) {
                    if (!empty($relation['sharing_group_id']) && isset($sharingGroupData[$relation['sharing_group_id']])) {
                        $clusters[$i]['GalaxyClusterRelation'][$j]['SharingGroup'] = $sharingGroupData[$relation['sharing_group_id']];
                    }
                    foreach ($relation['GalaxyClusterRelationTag'] as $relationTag) {
                        if (isset($tags[$relationTag['tag_id']])) {
                            $clusters[$i]['GalaxyClusterRelation'][$j]['Tag'][] = $tags[$relationTag['tag_id']];
                        }
                    }
                    unset($clusters[$i]['GalaxyClusterRelation'][$j]['GalaxyClusterRelationTag']);
                }
            }
            if ($full) {
                foreach ($targetingClusterRelations as $targetingClusterRelation) {
                    if ($targetingClusterRelation['referenced_galaxy_cluster_id'] == $cluster['GalaxyCluster']['id']) {
                        $clusters[$i]['TargetingClusterRelation'][] = $targetingClusterRelation;
                    }
                }
            }
            $clusters[$i] = $this->arrangeData($clusters[$i]);
        }

        if (isset($options['first']) && $options['first']) {
            return $clusters[0];
        }

        return $clusters;
    }

    /**
     * @param array|null $complexQuery the `query` tree, checked and passed only by AppController::restSearch()
     */
    public function restSearch(array $user, $returnFormat, $filters, $paramsOnly=false, $jobId = false, &$elementCounter = 0, &$renderView = false, &$skippedElementsCounter = 0, $complexQuery = null)
    {
        if (!isset($this->validFormats[$returnFormat][1])) {
            throw new NotFoundException('Invalid output format.');
        }
        $conditions = $this->buildFilterConditions($user, $filters);
        if ($complexQuery !== null) {
            $tool = new ComplexQueryTool($this, ComplexQueryTool::limitsFromConfig(), self::QUERY_FIELDS);
            if (!empty($filters['order'])) {
                $tool->validateOrder($filters['order'], self::REST_SEARCH_ORDER_FIELDS, 'GalaxyCluster');
            }
            $conditions['AND'][] = $tool->conditions($complexQuery);
        }
        if ($returnFormat === 'count' && !$paramsOnly) {
            // one COUNT rather than CountExport's walk over every cluster
            $elementCounter = $this->fetchGalaxyClusters($user, ['conditions' => $conditions, 'count' => true]);
            $tmpfile = new TmpFileTool();
            $tmpfile->write((string)$elementCounter);
            return $tmpfile;
        }
        App::uses($this->validFormats[$returnFormat][1], 'Export');
        $exportTool = new $this->validFormats[$returnFormat][1]();
        $params = array(
            'conditions' => $conditions,
            'full' => !empty($filters['full']) ? $filters['full'] : (!empty($filters['minimal']) ? !$filters['minimal'] : true),
            'minimal' => !empty($filters['minimal']) ? $filters['minimal'] : (!empty($filters['full']) ? !$filters['full'] : false),
        );
        if (!empty($filters['order'])) {
            $params['order'] = $filters['order'];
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

        $default_cluster_memory_coefficient = 80;
        if ($params['full']) {
            $default_cluster_memory_coefficient = 0.5; // Complete cluster can be massive
        }
        if ($params['minimal']) {
            $default_cluster_memory_coefficient = 100;
            $params['fields'] = array('uuid', 'version');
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
            'scope' => 'GalaxyCluster',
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
            $memory_scaling_factor = $default_cluster_memory_coefficient / 10;
            $params['limit'] = intval($memory_in_mb * $memory_scaling_factor);
            $loop = true;
            $params['page'] = 1;
        }
        $this->__iteratedFetch($user, $params, $loop, $tmpfile, $exportTool, $exportToolParams, $elementCounter);
        $tmpfile->write($exportTool->footer($exportToolParams));
        return $tmpfile;
    }

    private function __iteratedFetch($user, $params, $loop, TmpFileTool $tmpfile, $exportTool, $exportToolParams, &$elementCounter = 0)
    {
        $elementCounter = 0;
        $separator = $exportTool->separator($exportToolParams);
        do {
            $results = $this->fetchGalaxyClusters($user, $params, $full=$params['full']);
            if (empty($results)) {
                break; // nothing found, skip rest
            }
            $resultCount = count($results);
            $elementCounter += $resultCount;
            foreach ($results as $cluster) {
                $handlerResult = $exportTool->handler($cluster, $exportToolParams);
                if ($handlerResult !== '') {
                    $tmpfile->writeWithSeparator($handlerResult, $separator);
                }
            }
            if ($resultCount < $params['limit']) {
                break;
            }
            $params['page'] += 1;
        } while ($loop);
        return true;
    }

    public function buildFilterConditions($user, $filters)
    {
        $conditions = $this->buildConditions($user);
        if (isset($filters['org_id'])) {
            $this->Organisation = ClassRegistry::init('Organisation');
            if (!is_array($filters['org_id'])) {
                $filters['org_id'] = array($filters['org_id']);
            }
            foreach ($filters['org_id'] as $k => $org_id) {
                if (Validation::uuid($org_id)) {
                    $org = $this->Organisation->find('first', array('conditions' => array('Organisation.uuid' => $org_id), 'recursive' => -1, 'fields' => array('Organisation.id')));
                    if (empty($org)) {
                        $filters['org_id'][$k] = -1;
                    } else {
                        $filters['org_id'][$k] = $org['Organisation']['id'];
                    }
                }
            }
            $conditions['AND']['GalaxyCluster.org_id'] = $filters['org_id'];
        }
        if (isset($filters['orgc_id'])) {
            $this->Organisation = ClassRegistry::init('Organisation');
            if (!is_array($filters['orgc_id'])) {
                $filters['orgc_id'] = array($filters['orgc_id']);
            }
            foreach ($filters['orgc_id'] as $k => $orgc_id) {
                if (Validation::uuid($orgc_id)) {
                    $org = $this->Organisation->find('first', array('conditions' => array('Organisation.uuid' => $orgc_id), 'recursive' => -1, 'fields' => array('Organisation.id')));
                    if (empty($org)) {
                        $filters['orgc_id'][$k] = -1;
                    } else {
                        $filters['orgc_id'][$k] = $org['Organisation']['id'];
                    }
                }
            }
            $conditions['AND']['GalaxyCluster.orgc_id'] = $filters['orgc_id'];
        }

        if (isset($filters['galaxy_uuid'])) {
            $galaxyIds = $this->Galaxy->find('list', array(
                'recursive' => -1,
                'conditions' => array('Galaxy.uuid' => $filters['galaxy_uuid']),
                'fields' => array('id')
            ));
            if (!empty($galaxyIds)) {
                $filters['galaxy_id'] = array_values($galaxyIds);
            } else {
                $filters['galaxy_id'] = -1;
            }
        }

        if (isset($filters['eventid'])) {
            $clusterUUIDs = $this->getClusterUUIDsFromAttachedTags($user, $filters['eventid']);
            if (!empty($clusterUUIDs)) {
                $filters['uuid'] = array_values($clusterUUIDs);
            } else {
                $filters['uuid'] = -1;
            }
        }

        if (isset($filters['elements'])) {
            $matchingIDs = $this->GalaxyElement->getClusterIDsFromMatchingElements($user, $filters['elements']);
            if (empty($matchingIDs)) {
                $matchingIDs = -1;
            }
            $filters['id'] = $matchingIDs;
        }
        
        $simpleParams = array(
            'uuid', 'galaxy_id', 'version', 'distribution', 'type', 'value', 'default', 'tag_name', 'published', 'id',
        );
        foreach ($simpleParams as $k => $simpleParam) {
            if (isset($filters[$simpleParam])) {
                $current_filter = $filters[$simpleParam];
                if (!is_array($current_filter)) {
                    $current_filter = array($current_filter);
                }
                $temp = [];
                foreach ($current_filter as $v) {
                    if (strpos($v, '%') !== false) {
                        $temp[] = ["GalaxyCluster." . $simpleParam . " LIKE" => $v];
                    } else {
                        $temp[] = ["GalaxyCluster." . $simpleParam => $v];
                    }
                }
                $conditions['AND'][] = ['OR' => $temp];
            }
        }

        if (isset($filters['custom'])) {
            $conditions['AND']['GalaxyCluster.default'] = !$filters['custom'];
        }
        return $conditions;
    }

    /**
     * getClusterUUIDsFromAttachedTags Extract UUIDs from clusters contained in the provided event
     *
     * @param  array $user
     * @param  int $eventId
     * @return array list of cluster UUIDs
     */
    private function getClusterUUIDsFromAttachedTags(array $user, $eventId)
    {
        $models = array('Attribute', 'Event');
        $clusterUUIDs = array();
        foreach ($models as $model) {
            $modelLower = strtolower($model);
            $joinCondition2 = array('table' => "${modelLower}_tags",
                'alias' => "${model}Tag",
                'type' => 'inner',
                'conditions' => array(
                    "Tag.id = ${model}Tag.tag_id",
                    "${model}Tag.event_id" => $eventId,
                )
            );
            if ($model == 'Attribute') {
                // We have to make sure users have access to the event/attributes
                // Otherwise, they might enumerate and fetch tags from event/attributes they can't see
                $this->Attribute = ClassRegistry::init('MispAttribute');
                $attributes = $this->Attribute->fetchAttributes($user, array(
                    'conditions' => array('Attribute.event_id' => $eventId),
                    'fields' => array('Attribute.id'),
                    'flatten' => 1
                ));
                if (!empty($attributes)) {
                    $attributeIds = Hash::extract($attributes, '{n}.Attribute.id');
                } else { // no attributes accessible
                    $attributeIds = -1;
                }
                $joinCondition2['conditions']["${model}Tag.attribute_id"] = $attributeIds;
            }
            $options = array(
                'joins' => array(
                    array('table' => 'tags',
                        'alias' => 'Tag',
                        'type' => 'inner',
                        'conditions' => array(
                            'GalaxyCluster.tag_name = Tag.name'
                        )
                    ),
                    $joinCondition2
                ),
                'fields' => array('GalaxyCluster.uuid'),
                'recursive' => -1,
            );
            $tmp = $this->find('list', $options);
            $clusterUUIDs = array_merge($clusterUUIDs, array_values($tmp));
        }
        $clusterUUIDs = array_unique($clusterUUIDs);
        return $clusterUUIDs;
    }

    /**
     * Simple ACL-aware method to fetch a cluster by Id or UUID
     *
     * @param array $user
     * @param int|string $clusterId Cluster ID or UUID
     * @param bool $throwErrors
     * @param bool $full
     * @return array
     */
    public function fetchClusterById(array $user, $clusterId, $throwErrors=true, $full=false)
    {
        $alias = $this->alias;
        if (Validation::uuid($clusterId)) {
            $conditions = array("${alias}.uuid" => $clusterId);
        } elseif (is_numeric($clusterId)) {
            $conditions = array("${alias}.id" => $clusterId);
        } else{
            if ($throwErrors) {
                throw new NotFoundException(__('Invalid galaxy cluster'));
            }
            return array();
        }

        return $this->fetchGalaxyClusters($user, ['conditions' => $conditions], $full=$full);
    }


    /**
     * Fetches a cluster and checks if the user has the authorization to perform the requested operation
     *
     * @param  array $user
     * @param  int|string|array $cluster
     * @param  mixed $authorizations the requested actions to be performed on the cluster
     * @param  bool  $throwErrors Should the function throws exception if users is not allowed to perform the action
     * @param  bool  $full
     * @return array The cluster or an error message
     */
    public function fetchIfAuthorized(array $user, $cluster, $authorizations, $throwErrors=true, $full=false)
    {
        $authorizations = is_array($authorizations) ? $authorizations : array($authorizations);
        $possibleAuthorizations = array('view', 'edit', 'delete', 'publish');
        if (!empty(array_diff($authorizations, $possibleAuthorizations))) {
            throw new NotFoundException(__('Invalid authorization requested'));
        }
        if (is_array($cluster)) {
            // A record passed in only names the cluster: authorise the stored row, not the caller's copy.
            $record = isset($cluster[$this->alias]) ? $cluster[$this->alias] : $cluster;
            $cluster = $record['uuid'] ?? $record['id'] ?? null;
        }
        $cluster = $this->fetchClusterById($user, $cluster, $throwErrors=$throwErrors, $full=$full);
        if (empty($cluster)) {
            $message = __('Invalid galaxy cluster');
            if ($throwErrors) {
                throw new NotFoundException($message);
            }
            return array('authorized' => false, 'error' => $message);
        }
        $cluster = $cluster[0];
        $tag_id = $this->Tag->find(
            'first',
            array(
                'conditions' => array(
                    'Tag.name' => $cluster[$this->alias]['tag_name']
                ),
                'recursive' => -1,
                'fields' => array('Tag.id')
            )
        );
        $cluster[$this->alias]['tag_id'] = empty($tag_id) ? null : $tag_id['Tag']['id'];
        if ($user['Role']['perm_site_admin']) {
            return $cluster;
        }

        if (in_array('view', $authorizations) && count($authorizations) === 1) {
            return $cluster;
        } else {
            if (!$user['Role']['perm_galaxy_editor']) {
                $message = __('You don\'t have the permission to do that.');
                if ($throwErrors) {
                    throw new MethodNotAllowedException($message);
                }
                return array('authorized' => false, 'error' => $message);
            }
            if (in_array('edit', $authorizations) || in_array('delete', $authorizations)) {
                if ($cluster[$this->alias]['orgc_id'] != $user['org_id']) {
                    $message = __('Only the creator organisation can modify the galaxy cluster');
                    if ($throwErrors) {
                        throw new MethodNotAllowedException($message);
                    }
                    return array('authorized' => false, 'error' => $message);
                }
            }
            if (in_array('publish', $authorizations)) {
                if ($cluster[$this->alias]['orgc_id'] != $user['org_id']) {
                    $message = __('Only the creator organisation with publishing capabilities can publish the galaxy cluster');
                    if ($throwErrors) {
                        throw new MethodNotAllowedException($message);
                    }
                    return array('authorized' => false, 'error' => $message);
                }
            }
            return $cluster;
        }
    }

    /**
     * @param array $user
     * @param array $events
     * @param bool $replace Remove galaxy cluster tags
     * @return array
     */
    public function attachClustersToEventIndex(array $user, array $events, $replace = false)
    {
        $clusterTagNames = [];
        foreach ($events as $event) {
            foreach ($event['EventTag'] as $eventTag) {
                if ($eventTag['Tag']['is_galaxy']) {
                    $clusterTagNames[$eventTag['Tag']['id']] = $eventTag['Tag']['name'];
                }
            }
        }

        if (empty($clusterTagNames)) {
            return $events;
        }

        $options = [
            'conditions' => ['GalaxyCluster.tag_name' => $clusterTagNames],
            'contain' => ['Galaxy', 'GalaxyElement'],
        ];

        $clusters = $this->fetchGalaxyClusters($user, $options);
        $clustersByTagName = [];
        foreach ($clusters as $cluster) {
            $clustersByTagName[strtolower($cluster['GalaxyCluster']['tag_name'])] = $cluster;
        }

        foreach ($events as $k => $event) {
            foreach ($event['EventTag'] as $k2 => $eventTag) {
                if (!$eventTag['Tag']['is_galaxy']) {
                    continue;
                }
                $tagName = strtolower($eventTag['Tag']['name']);
                if (isset($clustersByTagName[$tagName])) {
                    $cluster = $this->postprocess($clustersByTagName[$tagName], $eventTag['Tag']['id']);
                    $cluster['GalaxyCluster']['local'] = $eventTag['local'];
                    $cluster['GalaxyCluster']['relationship_type'] = $eventTag['relationship_type'];
                    $events[$k]['GalaxyCluster'][] = $cluster['GalaxyCluster'];
                    if ($replace) {
                        unset($events[$k]['EventTag'][$k2]);
                    }
                }
            }
        }
        return $events;
    }

    /**
     * @param array $cluster
     * @param int|null $tagId
     * @return array
     */
    private function postprocess(array $cluster, $tagId = null)
    {
        $cluster = $this->arrangeData($cluster);

        if (isset($cluster['GalaxyCluster']['GalaxyElement'])) {
            $elements = array();
            foreach ($cluster['GalaxyCluster']['GalaxyElement'] as $element) {
                if (!isset($elements[$element['key']])) {
                    $elements[$element['key']] = array($element['value']);
                } else {
                    $elements[$element['key']][] = $element['value'];
                }
            }
            unset($cluster['GalaxyCluster']['GalaxyElement']);
            $cluster['GalaxyCluster']['meta'] = $elements;
        }

        if ($tagId) {
            $cluster['GalaxyCluster']['tag_id'] = $tagId;
        } else {
            $this->Tag = ClassRegistry::init('Tag');
            $tag_id = $this->Tag->find(
                'first',
                array(
                    'conditions' => $this->Tag->nameCondition($cluster['GalaxyCluster']['tag_name']),
                    'recursive' => -1,
                    'fields' => array('Tag.id')
                )
            );
            if (!empty($tag_id)) {
                $cluster['GalaxyCluster']['tag_id'] = $tag_id['Tag']['id'];
            }
        }

        return $cluster;
    }

    public function getClusterTagsFromMeta($galaxyElements, $user)
    {
        // AND operator between cluster metas
        $tmpResults = array();
        foreach ($galaxyElements as $galaxyElementKey => $galaxyElementValue) {
            $tmpResults[] = array_values($this->GalaxyElement->find('list', array(
                'conditions' => array(
                    'LOWER(GalaxyElement.key)' => strtolower($galaxyElementKey),
                    'LOWER(GalaxyElement.value)' => strtolower($galaxyElementValue),
                ),
                'fields' => array('galaxy_cluster_id'),
                'recursive' => -1
            )));
        }
        $clusterTags = array();
        if (!empty($tmpResults)) {
            // Get all Clusters matching all conditions
            $matchingClusters = $tmpResults[0];
            array_shift($tmpResults);
            foreach ($tmpResults as $tmpResult) {
                $matchingClusters = array_intersect($matchingClusters, $tmpResult);
            }
            $clusterTags = $this->fetchGalaxyClusters($user, array(
                'conditions' => array('id' => $matchingClusters),
                'fields' => array('GalaxyCluster.tag_name'),
                'list' => true,
            ), $full=false);
        }
        return array_values($clusterTags);
    }

    public function getEligibleClustersToPush($user, $conditions=array(), $full=false)
    {
        $options = array(
            'conditions' => array(
                'GalaxyCluster.default' => 0,
                'GalaxyCluster.published' => 1,
            ),
        );
        $options['conditions'] = array_merge($options['conditions'], $conditions);
        if (!$full) {
            $options['fields'] = array('uuid', 'version');
            $options['list'] = true;
        }
        $clusters = $this->fetchGalaxyClusters($user, $options, $full=$full);
        return $clusters;
    }

    public function getEligibleLocalClustersToUpdate($user)
    {
        $options = array(
            'conditions' => array(
                'GalaxyCluster.default' => 0,
                'GalaxyCluster.locked' => 1,
            ),
            'fields' => array('uuid', 'version'),
            'list' => true,
        );
        $clusters = $this->fetchGalaxyClusters($user, $options, $full=false);
        return $clusters;
    }

    /**
     * @return string|bool The result of the upload. True if success, a string otherwise
     * @throws Exception
     */
    public function uploadClusterToServer(array $cluster, array $server, ServerSyncTool $serverSync, array $user)
    {
        $cluster_id = $cluster['GalaxyCluster']['id'];
        $cluster = $this->__prepareForPushToServer($cluster, $server);
        if (is_numeric($cluster)) {
            return $cluster;
        }

        try {
            if (!$serverSync->isSupported(ServerSyncTool::PERM_SYNC) || !$serverSync->isSupported(ServerSyncTool::PERM_GALAXY_EDITOR)) {
                return __('The remote user does not have the permission to manipulate galaxies - the upload of the galaxy clusters has been blocked.');
            }
            $serverSync->pushGalaxyCluster($cluster)->json();
        } catch (Exception $e) {
            $title = __('Uploading GalaxyCluster (%s) to Server (%s)', $cluster_id, $server['Server']['id']);
            $this->loadLog()->createLogEntry($user, 'push', 'GalaxyCluster', $cluster_id, $title, $e->getMessage());

            $this->logException("Could not push galaxy cluster to remote server {$serverSync->serverId()}", $e);
            return $e->getMessage();
        }

        return 'Success';
    }

    /**
     * __prepareForPushToServer Check distribution and alter the cluster for sync
     *
     * @param  array $cluster
     * @param  array $server
     * @return array|int The cluster ready to be pushed
     */
    private function __prepareForPushToServer(array $cluster, array $server)
    {
        if ($cluster['GalaxyCluster']['distribution'] == 4) {
            if (!empty($cluster['GalaxyCluster']['SharingGroup']['SharingGroupServer'])) {
                $found = false;
                foreach ($cluster['GalaxyCluster']['SharingGroup']['SharingGroupServer'] as $sgs) {
                    if ($sgs['server_id'] == $server['Server']['id']) {
                        $found = true;
                    }
                }
                if (!$found) {
                    return 403;
                }
            } elseif (empty($cluster['GalaxyCluster']['SharingGroup']['roaming'])) {
                return 403;
            }
        }
        $this->Event = ClassRegistry::init('Event');
        if ($this->Event->checkDistributionForPush($cluster, $server, 'GalaxyCluster')) {
            return $this->__updateClusterForSync($cluster, $server);
        }
        return 403;
    }

    /**
     * __updateClusterForSync Cleanup the cluster and adapt data for sync
     *
     * @param  array $cluster
     * @param  array $server
     * @return array The cluster ready do be sync
     */
    private function __updateClusterForSync(array $cluster, array $server)
    {
        $this->Event = ClassRegistry::init('Event');
        // cleanup the array from things we do not want to expose
        foreach (array('org_id', 'orgc_id', 'id', 'galaxy_id') as $field) {
            unset($cluster['GalaxyCluster'][$field]);
        }
        // Add the local server to the list of instances in the SG
        if (isset($cluster['GalaxyCluster']['SharingGroup']) && isset($cluster['GalaxyCluster']['SharingGroup']['SharingGroupServer'])) {
            foreach ($cluster['GalaxyCluster']['SharingGroup']['SharingGroupServer'] as &$s) {
                if ($s['server_id'] == 0) {
                    $s['Server'] = array(
                        'id' => 0,
                        'url' => $this->Event->__getAnnounceBaseurl(),
                        'name' => $this->Event->__getAnnounceBaseurl()
                    );
                }
            }
        }
        $cluster = $this->__prepareElementsForSync($cluster, $server);
        $cluster = $this->__prepareRelationsForSync($cluster, $server);

        // Downgrade the event from connected communities to community only
        if (!$server['Server']['internal'] && $cluster['GalaxyCluster']['distribution'] == 2) {
            $cluster['GalaxyCluster']['distribution'] = 1;
        }
        return $cluster;
    }

    private function __prepareElementsForSync($cluster, $server)
    {
        if (!empty($cluster['GalaxyCluster']['GalaxyElement'])) {
            foreach ($cluster['GalaxyCluster']['GalaxyElement'] as $k => $element) {
                $cluster['GalaxyCluster']['GalaxyElement'][$k] = $this->__updateElementForSync($element, $server);
            }
        }
        return $cluster;
    }

    private function __prepareRelationsForSync($cluster, $server)
    {
        $this->Event = ClassRegistry::init('Event');
        if (!empty($cluster['GalaxyCluster']['GalaxyClusterRelation'])) {
            foreach ($cluster['GalaxyCluster']['GalaxyClusterRelation'] as $k => $relation) {
                $cluster['GalaxyCluster']['GalaxyClusterRelation'][$k] = $this->__updateRelationsForSync($relation, $server);
                if (empty($cluster['GalaxyCluster']['GalaxyClusterRelation'][$k])) {
                    unset($cluster['GalaxyCluster']['GalaxyClusterRelation'][$k]);
                } else {
                    $cluster['GalaxyCluster']['GalaxyClusterRelation'][$k] = $this->Event->__removeNonExportableTags($cluster['GalaxyCluster']['GalaxyClusterRelation'][$k], 'GalaxyClusterRelation');
                }
            }
            $cluster['GalaxyCluster']['GalaxyClusterRelation'] = array_values($cluster['GalaxyCluster']['GalaxyClusterRelation']);
        }
        return $cluster;
    }

    private function __updateElementForSync($element, $server)
    {
        unset($element['id']);
        unset($element['galaxy_cluster_id']);
        return $element;
    }

    private function __updateRelationsForSync($relation, $server)
    {
        // do not keep attributes that are private, nor cluster
        if (!$server['Server']['internal'] && $relation['distribution'] < 2) {
            return false;
        }
        // Downgrade the attribute from connected communities to community only
        if (!$server['Server']['internal'] && $relation['distribution'] == 2) {
            $relation['distribution'] = 1;
        }

        $this->Event = ClassRegistry::init('Event');
        // If the attribute has a sharing group attached, make sure it can be transferred
        if ($relation['distribution'] == 4) {
            if (!$server['Server']['internal'] && $this->Event->checkDistributionForPush(array('GalaxyClusterRelation' => $relation), $server, 'GalaxyClusterRelation') === false) {
                return false;
            }
            // Add the local server to the list of instances in the SG
            if (!empty($relation['SharingGroup']['SharingGroupServer'])) {
                foreach ($relation['SharingGroup']['SharingGroupServer'] as &$s) {
                    if ($s['server_id'] == 0) {
                        $s['Server'] = array(
                            'id' => 0,
                            'url' => $this->Event->__getAnnounceBaseurl(),
                            'name' => $this->Event->__getAnnounceBaseurl()
                        );
                    }
                }
            }
        }
        unset($relation['id']);
        unset($relation['galaxy_cluster_id']);
        unset($relation['referenced_galaxy_cluster_id']);
        return $relation;
    }

    /**
     * pullGalaxyClusters
     *
     * @param array $user
     * @param ServerSyncTool $serverSync
     * @param string|int $technique The technique strategy used for pulling
     *      allowed:
     *          - int <event id>                    event containing the clusters to pulled
     *          - string <full>                     pull everything
     *          - string <update>                   pull updates of cluster present locally
     *          - string <pull_relevant_clusters>   pull clusters based on tags present locally
     * @return int The number of pulled clusters
     * @throws HttpSocketHttpException
     * @throws HttpSocketJsonException
     */
    public function pullGalaxyClusters(array $user, ServerSyncTool $serverSync, $technique = 'full')
    {
        $compatible = $serverSync->isSupported(ServerSyncTool::FEATURE_EDIT_OF_GALAXY_CLUSTER);
        if (!$compatible) {
            return 0;
        }

        $serverSync->debug("Pulling galaxy clusters with technique $technique");

        $clusterIds = $this->getClusterIdListBasedOnPullTechnique($user, $technique, $serverSync);
        $successes = 0;
        // now process the $clusterIds to pull each of the events sequentially
        if (!empty($clusterIds)) {
            // download each cluster
            foreach ($clusterIds as $clusterId) {
                if ($this->__pullGalaxyCluster($clusterId, $serverSync, $user)) {
                    $successes++;
                }
            }
        }
        return $successes;
    }

    /**
     * Collect the list of remote cluster IDs to be pulled based on the technique
     *
     * @param  array $user
     * @param  string|int $technique
     * @param  ServerSyncTool $serverSync
     * @return array cluster ID list to be pulled
     */
    private function getClusterIdListBasedOnPullTechnique(array $user, $technique, ServerSyncTool $serverSync)
    {
        $this->Server = ClassRegistry::init('Server');
        try {
            if ("update" === $technique) {
                $localClustersToUpdate = $this->getEligibleLocalClustersToUpdate($user);
                $clusterIds = $this->Server->getEligibleClusterIdsFromServerForPull($serverSync, $onlyUpdateLocalCluster = true, $eligibleClusters = $localClustersToUpdate);
            } elseif ("pull_relevant_clusters" === $technique) {
                // Fetch all local custom cluster tags then fetch their corresponding clusters on the remote end
                $tagNames = $this->Tag->find('column', array(
                    'conditions' => array(
                        'Tag.is_custom_galaxy' => true
                    ),
                    'fields' => array('Tag.name'),
                ));
                $clusterUUIDs = array();
                $re = '/^misp-galaxy:[^:="]+="(?<uuid>[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12})"$/m';
                foreach ($tagNames as $tagName) {
                    preg_match($re, $tagName, $matches);
                    if (isset($matches['uuid'])) {
                        $clusterUUIDs[$matches['uuid']] = true;
                    }
                }
                $localClustersToUpdate = $this->getEligibleLocalClustersToUpdate($user);
                $conditions = array('uuid' => array_keys($clusterUUIDs));
                $clusterIds = $this->Server->getEligibleClusterIdsFromServerForPull($serverSync, $onlyUpdateLocalCluster = false, $eligibleClusters = $localClustersToUpdate, $conditions = $conditions);
            } elseif (is_numeric($technique)) {
                $conditions = array('eventid' => $technique);
                $clusterIds = $this->Server->getEligibleClusterIdsFromServerForPull($serverSync, $onlyUpdateLocalCluster = false, $eligibleClusters = array(), $conditions = $conditions);
            } else {
                $clusterIds = $this->Server->getEligibleClusterIdsFromServerForPull($serverSync, $onlyUpdateLocalCluster = false);
            }
        } catch (HttpSocketHttpException $e) {
            if ($e->getCode() !== 403) {
                $this->logException("Could not get eligible cluster IDs from server {$serverSync->serverId()} for pull.", $e);
            }
            return [];
        } catch (Exception $e) {
            $this->logException("Could not get eligible cluster IDs from server {$serverSync->serverId()} for pull.", $e);
            return [];
        }
        return $clusterIds;
    }

    private function __pullGalaxyCluster($clusterId, ServerSyncTool $serverSync, array $user)
    {
        try {
            $cluster = $serverSync->fetchGalaxyCluster($clusterId)->json();
        } catch (Exception $e) {
            $this->logException("Could not fetch galaxy cluster $clusterId from server {$serverSync->serverId()}", $e);
            return false;
        }

        $remoteUser = $serverSync->cachedUserInfo();
        $remotePermSyncInternal = !empty($remoteUser['Role']['perm_sync_internal']);

        $cluster = $this->updatePulledClusterBeforeInsert($cluster, $serverSync->server(), $user, $remotePermSyncInternal);
        $result = $this->captureCluster($user, $cluster, $fromPull=true, $orgId=$serverSync->server()['Server']['org_id']);
        return $result['success'];
    }

    private function updatePulledClusterBeforeInsert($cluster, $server, $user, $remotePermSyncInternal = false)
    {
        // The cluster came from a pull, so it should be locked and distribution should be adapted.
        $cluster['GalaxyCluster']['locked'] = true;
        if (!isset($cluster['GalaxyCluster']['distribution'])) {
            $cluster['GalaxyCluster']['distribution'] = '1';
        }

        if (empty(Configure::read('MISP.host_org_id')) || !$server['Server']['internal'] || Configure::read('MISP.host_org_id') != $server['Server']['org_id'] || !$remotePermSyncInternal) {
            switch ($cluster['GalaxyCluster']['distribution']) {
                case 1:
                    $cluster['GalaxyCluster']['distribution'] = 0; // if community only, downgrade to org only after pull
                    break;
                case 2:
                    $cluster['GalaxyCluster']['distribution'] = 1; // if connected communities downgrade to community only
                    break;
            }

            if (!empty($cluster['GalaxyCluster']['GalaxyClusterRelation'])) {
                foreach ($cluster['GalaxyCluster']['GalaxyClusterRelation'] as $k => $relation) {
                    switch ($relation['distribution']) {
                        case 1:
                            $cluster['GalaxyCluster']['GalaxyClusterRelation'][$k]['distribution'] = 0;
                            break;
                        case 2:
                            $cluster['GalaxyCluster']['GalaxyClusterRelation'][$k]['distribution'] = 1;
                            break;
                    }
                }
            }
        }
        return $cluster;
    }

    /**
     * The clusters one cluster's galaxy relations join it to: the relations
     * stored on it, or with $inbound those other clusters hold towards it.
     * A far cluster is resolved by id: one uuid can name a cluster in several
     * galaxies. A relation the user may not see, or whose far end they may
     * not see or this instance lacks, is left out.
     *
     * @param array $user
     * @param int|string $clusterId ID or UUID
     * @param bool $inbound
     * @return array list of ['relation' => string, 'cluster' => array]
     */
    public function clusterRelations(array $user, $clusterId, $inbound = false)
    {
        $cluster = $this->fetchIfAuthorized($user, $clusterId, 'view');
        return $this->relationsOf($user, $cluster['GalaxyCluster']['id'], $inbound);
    }

    /**
     * What the Pivot Explorer opens a cluster's graph on: the cluster with its
     * elements and analyst data, and its galaxy relations both ways, each
     * direction capped at GRAPH_RELATION_BUDGET, newest first.
     *
     * @param array $user
     * @param int|string $clusterId ID or UUID
     * @return array
     */
    public function graphSeed(array $user, $clusterId)
    {
        $backup = [$this->includeAnalystData, $this->includeAnalystDataRecursive];
        $this->includeAnalystData = true;
        $this->includeAnalystDataRecursive = true;
        try {
            $cluster = $this->fetchIfAuthorized($user, $clusterId, 'view');
        } finally {
            list($this->includeAnalystData, $this->includeAnalystDataRecursive) = $backup;
        }
        $cluster = $cluster['GalaxyCluster'];
        $cluster['GalaxyElement'] = array_column($this->GalaxyElement->find('all', [
            'conditions' => ['GalaxyElement.galaxy_cluster_id' => $cluster['id']],
            'fields' => ['GalaxyElement.key', 'GalaxyElement.value'],
            'recursive' => -1,
        ]), 'GalaxyElement');
        $budget = self::GRAPH_RELATION_BUDGET;
        return [
            'cluster' => $cluster,
            'outbound' => $this->relationsOf($user, $cluster['id'], false, $budget),
            'inbound' => $this->relationsOf($user, $cluster['id'], true, $budget),
            'totals' => [
                'outbound' => $this->relationCount($user, $cluster['id'], false),
                'inbound' => $this->relationCount($user, $cluster['id'], true),
            ],
            'budget' => $budget,
        ];
    }

    /**
     * @param array $user
     * @param int $clusterId
     * @param bool $inbound
     * @return array
     */
    private function relationConditions(array $user, $clusterId, $inbound)
    {
        $near = $inbound ? 'referenced_galaxy_cluster_id' : 'galaxy_cluster_id';
        $far = $inbound ? 'galaxy_cluster_id' : 'referenced_galaxy_cluster_id';
        return ['AND' => [
            ["GalaxyClusterRelation.$near" => $clusterId],
            ["GalaxyClusterRelation.$far >" => 0],
            $this->GalaxyClusterRelation->buildConditions($user, false),
        ]];
    }

    /**
     * @param array $user
     * @param int $clusterId
     * @param bool $inbound
     * @return int
     */
    private function relationCount(array $user, $clusterId, $inbound)
    {
        return $this->GalaxyClusterRelation->find('count', [
            'conditions' => $this->relationConditions($user, $clusterId, $inbound),
            'recursive' => -1,
        ]);
    }

    /**
     * @param array $user
     * @param int $clusterId
     * @param bool $inbound
     * @param int|null $limit
     * @return array list of ['relation' => string, 'cluster' => array]
     */
    private function relationsOf(array $user, $clusterId, $inbound, $limit = null)
    {
        $far = $inbound ? 'galaxy_cluster_id' : 'referenced_galaxy_cluster_id';
        $relations = $this->GalaxyClusterRelation->find('all', [
            'conditions' => $this->relationConditions($user, $clusterId, $inbound),
            'fields' => [
                "GalaxyClusterRelation.$far",
                'GalaxyClusterRelation.referenced_galaxy_cluster_type',
            ],
            'order' => ['GalaxyClusterRelation.id' => 'DESC'],
            'limit' => $limit,
            'recursive' => -1,
        ]);
        if (empty($relations)) {
            return [];
        }
        $farIds = array_unique(array_column(
            array_column($relations, 'GalaxyClusterRelation'),
            $far
        ));
        $clusters = $this->fetchGalaxyClusters($user, [
            'conditions' => [
                'GalaxyCluster.id' => array_values($farIds),
                'GalaxyCluster.deleted' => 0,
            ],
            'fields' => [
                'GalaxyCluster.id', 'GalaxyCluster.uuid', 'GalaxyCluster.value',
                'GalaxyCluster.type', 'GalaxyCluster.tag_name',
            ],
            'contain' => ['Galaxy' => ['fields' => ['Galaxy.name']]],
        ]);
        $byId = [];
        foreach ($clusters as $cluster) {
            $galaxy = $cluster['GalaxyCluster']['Galaxy'] ?? $cluster['Galaxy'] ?? [];
            unset($cluster['GalaxyCluster']['Galaxy']);
            $byId[$cluster['GalaxyCluster']['id']] = $cluster['GalaxyCluster'] + [
                'galaxy_name' => $galaxy['name'] ?? null,
            ];
        }
        $result = [];
        foreach ($relations as $relation) {
            $relation = $relation['GalaxyClusterRelation'];
            if (isset($byId[$relation[$far]])) {
                $result[] = [
                    'relation' => $relation['referenced_galaxy_cluster_type'],
                    'cluster' => $byId[$relation[$far]],
                ];
            }
        }
        return $result;
    }

    public function attachClusterToRelations($user, $cluster, $both=true)
    {
        if (!empty($cluster['GalaxyCluster']['GalaxyClusterRelation'])) {
            foreach ($cluster['GalaxyCluster']['GalaxyClusterRelation'] as $k => $relation) {
                $conditions = array('conditions' => array('GalaxyCluster.uuid' => $relation['referenced_galaxy_cluster_uuid']));
                $relatedCluster = $this->fetchGalaxyClusters($user, $conditions, false);
                if (!empty($relatedCluster)) {
                    $cluster['GalaxyCluster']['GalaxyClusterRelation'][$k]['GalaxyCluster'] = $relatedCluster[0]['GalaxyCluster'];
                }
            }
        }
        if ($both) {
            if (!empty($cluster['GalaxyCluster']['TargetingClusterRelation'])) {
                foreach ($cluster['GalaxyCluster']['TargetingClusterRelation'] as $k => $relation) {
                    $conditions = array('conditions' => array('GalaxyCluster.uuid' => $relation['galaxy_cluster_uuid']));
                    $relatedCluster = $this->fetchGalaxyClusters($user, $conditions, false);
                    if (!empty($relatedCluster)) {
                        $cluster['GalaxyCluster']['TargetingClusterRelation'][$k]['GalaxyCluster'] = $relatedCluster[0]['GalaxyCluster'];
                    }
                }
            }
        }
        return $cluster;
    }

    public function cacheGalaxyClusterIDs($user)
    {
        if (isset($this->__assetCache['gcids'])) {
            return $this->__assetCache['gcids'];
        } else {
            $gcids = $this->fetchGalaxyClusters($user, array(
                'fields' => 'id',
            ), false);
            $alias = $this->alias;
            $gcids = Hash::extract($gcids, "{n}.${alias}.id");
            if (empty($gcids)) {
                $gcids = array(-1);
            }
            $this->__assetCache['gcids'] = $gcids;
            return $gcids;
        }
    }
    public function cacheGalaxyClusterOwnerIDs($user)
    {
        if (isset($this->__assetCache['gcOwnerIds'])) {
            return $this->__assetCache['gcOwnerIds'];
        } else {
            $alias = $this->alias;
            $gcOwnerIds = [];
            $gcOwnerIds = $this->find('list', [
                'fields' => 'id',
                'recursive' => -1,
                'conditions' => [
                    "{$alias}.org_id" => $user['org_id']
                ]
            ]);
            $gcOwnerIds = array_values($gcOwnerIds);
            if (empty($gcOwnerIds)) {
                $gcOwnerIds = array(-1);
            }
            $this->__assetCache['gcOwnerIds'] = $gcOwnerIds;
            return $gcOwnerIds;
        }
    }
    public function getTagIdByClusterId($cluster_id)
    {
        $cluster = $this->find('first', [
            'recursive' => -1,
            'conditions' => ['GalaxyCluster.id' => $cluster_id],
            'contain' => ['Tag']
        ]);
        return empty($cluster['Tag']['id']) ? false : $cluster['Tag']['id'];
    }

    /**
     * convertGalaxyClustersToTags
     *
     * @param array $user
     * @param array $galaxies
     * @param array|null $result Capture counts and errors
     * @return array The tag names extracted from galaxy clusters
     */
    public function convertGalaxyClustersToTags($user, $galaxies, ?array &$result = null)
    {
        $galaxyClusters = [];
        $tag_names = [];
        foreach ($galaxies as $galaxy) {
            if (empty($galaxy['GalaxyCluster'])) {
                continue;
            }
            $clusters = $galaxy['GalaxyCluster'];
            unset($galaxy['GalaxyCluster']);
            foreach ($clusters as $cluster) {
                $cluster['Galaxy'] = $galaxy;
                $galaxyClusters[] = array('GalaxyCluster' => $cluster);
                $tag_names[] = !empty($cluster['tag_name']) ? $cluster['tag_name'] : 'misp-galaxy:' . $cluster['type'] . '="' . $cluster['uuid'] . '"';
            }
        }
        $result = $this->Galaxy->importGalaxyAndClusters($user, $galaxyClusters);
        return $tag_names;
    }
}
