<?php
App::uses('AppModel', 'Model');
App::uses('LegacyStixGalaxies', 'Tools');
App::uses('LegacyStixIngest', 'Tools');

/**
 * @property GalaxyCluster $GalaxyCluster
 * @property Galaxy $Galaxy
 */
class Galaxy extends AppModel
{
    public $useTable = 'galaxies';

    public $recursive = -1;

    /**
     * A galaxy's icon is a Font Awesome icon name and nothing else. It reaches
     * the correlation graph as a class token, so anything outside this
     * alphabet is refused on save and dropped on capture.
     */
    const ICON_NAME_PATTERN = '/^[a-z0-9-]*$/';

    public $actsAs = array(
        'AuditLog',
        'SysLogLogable.SysLogLogable' => array( // TODO Audit, logable
            'userModel' => 'User',
            'userKey' => 'user_id',
            'change' => 'full'),
        'Containable',
    );

    public $hasMany = array(
        'GalaxyCluster' => array('dependent' => true)
    );

    public $belongsTo = [
        'Org' => [
            'className' => 'Organisation',
            'foreignKey' => 'org_id'
        ],
        'Orgc' => [
            'className' => 'Organisation',
            'foreignKey' => 'orgc_id'
        ],
    ];

    public $validate = [
        'name' => [
            'notBlank' => [
                'rule' => 'notBlank',
                'required' => 'create',
                'allowEmpty' => false,
                'message' => 'Please provide a name for the galaxy',
            ],
        ],
        'uuid' => [
            'uuid' => [
                'rule' => 'uuid',
                'message' => 'Please provide a valid RFC 4122 UUID'
            ],
            'unique' => [
                'rule' => 'isUnique',
                'message' => 'The UUID provided is not unique',
                'on' => 'create'
            ],
        ],
        'kill_chain_order' => [
            'rule' => 'valueIsJson',
            'message' => 'The provided Kill Chain Order is not a valid json format',
            'required' => false,
            'allowEmpty' => true
        ],
        'icon' => [
            'iconName' => [
                'rule' => ['custom', self::ICON_NAME_PATTERN],
                'message' => 'The icon must be a Font Awesome icon name: lowercase letters, digits and dashes only',
                'required' => false,
                'allowEmpty' => true,
            ],
        ],
    ];

    public function __construct($id = false, $table = null, $ds = null)
    {
        parent::__construct();
        $this->schema();
        $this->_schema['distribution']['default'] = Configure::read('MISP.default_galaxy_distribution') ?? 1;
    }

    /**
     * @param mixed $icon
     * @return bool True for an empty icon or a Font Awesome icon name
     */
    public static function isValidIconName($icon)
    {
        return is_string($icon) && preg_match(self::ICON_NAME_PATTERN, $icon) === 1;
    }


    public function beforeValidate($options = array())
    {
        parent::beforeValidate();
        if (empty($this->data['Galaxy']['uuid'])) {
            $this->data['Galaxy']['uuid'] = CakeText::uuid();
        }
        if (isset($this->data['Galaxy']['kill_chain_order'])) {
            if (is_array($this->data['Galaxy']['kill_chain_order'])) {
                $json = json_encode($this->data['Galaxy']['kill_chain_order']);
            } else {
                $json = $this->data['Galaxy']['kill_chain_order'];
            }
            if ($json !== null) {
                $this->data['Galaxy']['kill_chain_order'] = $json;
            } else {
                unset($this->data['Galaxy']['kill_chain_order']);
            }
        }
        return true;
    }

    public function beforeSave($options = [])
    {
        parent::beforeSave($options);
        if (empty($this->data['Galaxy']['created']) || $this->data['Galaxy']['created'] === '0000-00-00 00:00:00') {
            $this->data['Galaxy']['created'] = (new DateTime())->format('Y-m-d H:i:s');
            $this->data['Galaxy']['created'] = (new DateTime($this->data['Galaxy']['created'], new DateTimeZone('UTC')))->format('Y-m-d H:i:s');
        }
        if (empty($this->data['Galaxy']['modified']) || $this->data['Galaxy']['modified'] === '0000-00-00 00:00:00') {
            $this->data['Galaxy']['modified'] = (new DateTime())->format('Y-m-d H:i:s');
            $this->data['Galaxy']['modified'] = (new DateTime($this->data['Galaxy']['modified'], new DateTimeZone('UTC')))->format('Y-m-d H:i:s');
        }
        if (empty($this->data['Galaxy']['type'])) {
            $this->data['Galaxy']['type'] =  $this->data['Galaxy']['uuid'];
        }
        if (empty($this->data['Galaxy']['version'])) {
            $date = new DateTime();
            $this->data['Galaxy']['version'] = $date->getTimestamp();
        }

        if (!isset($this->data['Galaxy']['default'])) {
            $this->data['Galaxy']['default'] = false;
        }
        if (!isset($this->data['Galaxy']['description'])) {
            $this->data['Galaxy']['description'] = '';
        }
        return true;
    }

    public function beforeDelete($cascade = true)
    {
        $this->GalaxyCluster->deleteAll(array('GalaxyCluster.galaxy_id' => $this->id));
    }

    public function afterFind($results, $primary = false)
    {
        foreach ($results as $k => $v) {
            if (isset($v['Galaxy']['kill_chain_order']) && $v['Galaxy']['kill_chain_order'] !== '') {
                $results[$k]['Galaxy']['kill_chain_order'] = json_decode($v['Galaxy']['kill_chain_order'], true);
            } else {
                $results[$k]['Galaxy']['kill_chain_order'] = null;
            }
            if (isset($v['Galaxy']['org_id']) && $v['Galaxy']['org_id'] == 0) {
                if (isset($results[$k]['Org'])) {
                    $results[$k]['Org'] = Organisation::GENERIC_MISP_ORGANISATION;
                }
            }
            if (isset($v['Galaxy']['orgc_id']) && $v['Galaxy']['orgc_id'] == 0) {
                if (isset($results[$k]['Orgc'])) {
                    $results[$k]['Orgc'] = Organisation::GENERIC_MISP_ORGANISATION;
                }
            }
        }
        return $results;
    }

    /**
     * @param bool $force
     * @param array $otherGalaxyIds Set to the galaxies that were not bundled
     *  galaxies before this update (ID => ID)
     * @return array Galaxy type => ID of the bundled galaxy of that type
     * @throws Exception
     */
    private function __load_galaxies($force = false, &$otherGalaxyIds = [])
    {
        $files = new GlobIterator(APP . 'files' . DS . 'misp-galaxy' . DS . 'galaxies' . DS . '*.json');
        $galaxies = array();
        foreach ($files as $file) {
            $galaxies[] = FileAccessTool::readJsonFromFile($file->getPathname());
        }
        $existingGalaxies = $this->find('all', array(
            'fields' => array('uuid', 'version', 'id', 'icon', 'default'),
            'recursive' => -1
        ));
        $existingGalaxies = array_column(array_column($existingGalaxies, 'Galaxy'), null, 'uuid');
        $otherGalaxyIds = array_column($existingGalaxies, 'id', 'id');
        $bundledIds = [];
        foreach ($galaxies as $galaxy) {
            $galaxy['default'] = true;
            $galaxy['org_id'] = 0;
            $galaxy['orgc_id'] = 0;
            $galaxy['distribution'] = 3;
            if (!isset($existingGalaxies[$galaxy['uuid']])) {
                $this->create();
                if ($this->save($galaxy)) {
                    $bundledIds[$galaxy['type']] = $this->id;
                }
                continue;
            }
            $existing = $existingGalaxies[$galaxy['uuid']];
            if ($existing['default']) {
                unset($otherGalaxyIds[$existing['id']]);
            } else {
                $galaxy['enabled'] = true;
                $galaxy['local_only'] = false;
            }
            // A galaxy holding a bundled uuid becomes that bundled galaxy
            if (
                $force ||
                !$existing['default'] ||
                $existing['version'] < $galaxy['version'] ||
                (
                    !empty($galaxy['icon']) &&
                    $existing['icon'] != $galaxy['icon']
                )
            ) {
                $galaxy['id'] = $existing['id'];
                if (!$this->save($galaxy) && !$existing['default']) {
                    continue;
                }
            }
            $bundledIds[$galaxy['type']] = $existing['id'];
        }
        return $bundledIds;
    }

    private function __update_prepare_template(array $cluster_package, array $galaxies)
    {
        return [
            'source' => isset($cluster_package['source']) ? $cluster_package['source'] : '',
            'authors' => json_encode(isset($cluster_package['authors']) ? $cluster_package['authors'] : array()),
            'collection_uuid' => isset($cluster_package['uuid']) ? $cluster_package['uuid'] : '',
            'galaxy_id' => $galaxies[$cluster_package['type']],
            'type' => $cluster_package['type'],
            'tag_name' => 'misp-galaxy:' . $cluster_package['type'] . '="'
        ];
    }

    /**
     * @param array $galaxies
     * @param array $cluster_package
     * @return array
     */
    private function __getPreExistingClusters(array $galaxies, array $cluster_package)
    {
        $temp = $this->GalaxyCluster->find('all', array(
            'conditions' => array(
                'GalaxyCluster.default' => true,
                'GalaxyCluster.galaxy_id' => $galaxies[$cluster_package['type']]
            ),
            'recursive' => -1,
            'fields' => array('version', 'id', 'value', 'uuid')
        ));
        return array_column(array_column($temp, 'GalaxyCluster'), null, 'value');
    }

    private function __deleteOutdated(bool $force, array $cluster_package, array $existingClusters)
    {
        // Delete all existing outdated clusters
        $cluster_ids_to_delete = array();
        $cluster_uuids_to_delete = array();
        foreach ($cluster_package['values'] as $k => $cluster) {
            if (empty($cluster['value'])) {
                continue;
            }
            if (isset($cluster['version'])) {
            } elseif (!empty($cluster_package['version'])) {
                $cluster_package['values'][$k]['version'] = $cluster_package['version'];
            } else {
                $cluster_package['values'][$k]['version'] = 0;
            }
            if (isset($existingClusters[$cluster['value']])) {
                $existing = $existingClusters[$cluster['value']];
                if ($force || $existing['version'] < $cluster_package['values'][$k]['version']) {
                    $cluster_ids_to_delete[] = $existing['id'];
                    $cluster_uuids_to_delete[] = $existing['uuid'];
                } else {
                    unset($cluster_package['values'][$k]);
                }
            }
        }
        if (!empty($cluster_ids_to_delete)) {
            $this->GalaxyCluster->GalaxyElement->deleteAll(array('GalaxyElement.galaxy_cluster_id' => $cluster_ids_to_delete), false);
            $this->GalaxyCluster->GalaxyClusterRelation->deleteAll(array('GalaxyClusterRelation.galaxy_cluster_uuid' => $cluster_uuids_to_delete));
            $this->GalaxyCluster->deleteAll(array('GalaxyCluster.id' => $cluster_ids_to_delete), false);
        }
        return $cluster_package;
    }

    private function __createClusters($cluster_package, $template)
    {
        $relations = [];
        $elements = [];
        $saved = 0;
        $this->GalaxyCluster->bulkEntry = true;

        // Start transaction
        $this->getDataSource()->begin();

        // Build every row first, then insert them in batches. The clusters used
        // to be saved one Model::save() at a time, which is ~55k round trips for
        // a full misp-galaxy and dominated `cake Admin updateJSON`.
        $rows = [];
        $pending = [];
        foreach ($cluster_package['values'] as $cluster) {
            if (empty($cluster['version'])) {
                $cluster['version'] = 1;
            }
            $template['version'] = $cluster['version'];
            $cluster_to_save = $template;
            if (isset($cluster['description'])) {
                $cluster_to_save['description'] = $cluster['description'];
                unset($cluster['description']);
            }
            $cluster_to_save['value'] = $cluster['value'];
            $cluster_to_save['tag_name'] = $cluster_to_save['tag_name'] . $cluster['value'] . '"';
            if (!empty($cluster['uuid'])) {
                $cluster_to_save['uuid'] = $cluster['uuid'];
            }
            unset($cluster['value']);
            if (empty($cluster_to_save['description'])) {
                $cluster_to_save['description'] = '';
            }
            $cluster_to_save['distribution'] = 3;
            $cluster_to_save['default'] = true;
            $cluster_to_save['published'] = false;
            $cluster_to_save['org_id'] = 0;
            $cluster_to_save['orgc_id'] = 0;
            $rows[] = $cluster_to_save;
            $pending[] = $cluster;
        }

        $clusterIds = $this->__bulkInsertClusters($rows);

        foreach ($pending as $i => $cluster) {
            // null means the row could not be inserted; it was logged already.
            if (!isset($clusterIds[$i])) {
                continue;
            }
            $saved++;
            $galaxyClusterId = $clusterIds[$i];
            if (isset($cluster['meta'])) {
                foreach ($cluster['meta'] as $key => $value) {
                    if (!is_array($value)) {
                        $value = [$value];
                    }
                    foreach ($value as $v) {
                        if (is_array($v)) {
                            $this->Log = ClassRegistry::init('Log');
                            $this->Log->create();
                            $this->Log->saveOrFailSilently(array(
                                'org' => 'SYSTEM',
                                'model' => 'Galaxy',
                                'model_id' => 0,
                                'email' => 0,
                                'action' => 'error',
                                'title' => sprintf('Found a malformed galaxy cluster (%s) during the update, skipping. Reason: Malformed meta field, embedded array found.', $cluster['uuid']),
                                'change' => ''
                            ));
                        } else {
                            $elements[] = array(
                                $galaxyClusterId,
                                $key,
                                (string)$v
                            );
                        }
                    }
                }
            }
            if (isset($cluster['related'])) {
                foreach ($cluster['related'] as $relation) {
                    $relations[] = [
                        'galaxy_cluster_id' => $galaxyClusterId,
                        'galaxy_cluster_uuid' => $cluster['uuid'],
                        'referenced_galaxy_cluster_uuid' => $relation['dest-uuid'],
                        'referenced_galaxy_cluster_type' => $relation['type'],
                        'default' => true,
                        'distribution' => 3,
                        'tags' => $relation['tags'] ?? []
                    ];
                }
            }
        }

        // Commit transaction
        $this->getDataSource()->commit();

        return [$elements, $relations, $saved];
    }

    /**
     * Insert prepared galaxy cluster rows in batches, returning the ids assigned
     * to them positionally aligned with $rows (null where the row was skipped).
     *
     * The ids cannot be recovered by looking the clusters up by uuid afterwards:
     * misp-galaxy ships duplicate cluster uuids - 1033 across the corpus when
     * this was written, 7 of them within a single galaxy - so uuid is not a key
     * here. InnoDB does assign one contiguous block of auto increment values to
     * a single multi row INSERT whose row count it knows up front, so the block
     * beginning at LAST_INSERT_ID() maps onto the batch by position.
     *
     * If a batch cannot be inserted the whole batch is retried one row at a
     * time, so that a single malformed cluster is skipped and logged rather than
     * taking the other rows of its batch down with it - which is what saving
     * row by row used to do.
     *
     * @param array $rows
     * @return array
     */
    private function __bulkInsertClusters(array $rows)
    {
        $fields = [
            'uuid', 'collection_uuid', 'type', 'value', 'tag_name', 'description',
            'galaxy_id', 'source', 'authors', 'version', 'distribution',
            'org_id', 'orgc_id', 'default', 'published',
        ];
        $db = $this->getDataSource();
        $ids = [];
        foreach (array_chunk($rows, 1000, true) as $chunk) {
            $values = [];
            foreach ($chunk as $row) {
                $value = [];
                foreach ($fields as $field) {
                    $value[] = isset($row[$field]) ? $row[$field] : ($field === 'uuid' ? '' : null);
                }
                $values[] = $value;
            }
            $inserted = false;
            try {
                $inserted = $db->insertMulti('galaxy_clusters', $fields, $values);
            } catch (Exception $e) {
                $inserted = false;
            }
            if ($inserted) {
                $firstId = (int)$db->lastInsertId();
                $offset = 0;
                foreach (array_keys($chunk) as $key) {
                    $ids[$key] = $firstId + $offset;
                    $offset++;
                }
                continue;
            }
            // Slow path: one row at a time, so one bad row only costs itself.
            foreach ($chunk as $key => $row) {
                $this->GalaxyCluster->create();
                if ($this->GalaxyCluster->save($row, ['atomic' => false, 'validate' => false])) {
                    $ids[$key] = $this->GalaxyCluster->id;
                } else {
                    $uuid = isset($row['uuid']) ? $row['uuid'] : '';
                    $this->log("Could not save galaxy cluster with UUID {$uuid}.");
                    $ids[$key] = null;
                }
            }
        }
        return $ids;
    }

    /**
     * Deletes the copies of bundled clusters that earlier updates wrote into
     * other galaxies, where the bundled galaxy holds the same cluster.
     *
     * @param array $galaxies Galaxy type => ID of the bundled galaxy
     * @param array $otherIds Galaxies that may hold such copies
     */
    private function __removeMisplacedClusters(array $galaxies, array $otherIds)
    {
        if (empty($galaxies) || empty($otherIds)) {
            return;
        }
        $Cluster = $this->GalaxyCluster;
        $found = $Cluster->find('all', [
            'conditions' => [
                'GalaxyCluster.galaxy_id' => array_values($otherIds),
                'GalaxyCluster.default' => true,
                'GalaxyCluster.type' => array_keys($galaxies),
            ],
            'fields' => ['id', 'uuid', 'type', 'galaxy_id'],
            'recursive' => -1,
        ]);
        $copies = [];
        foreach (array_column($found, 'GalaxyCluster') as $cluster) {
            $bundledId = $galaxies[$cluster['type']] ?? null;
            if ($bundledId !== null && $bundledId != $cluster['galaxy_id']) {
                $copies[$bundledId][$cluster['uuid']][] = $cluster['id'];
            }
        }
        $ids = [];
        foreach ($copies as $bundledId => $copiesByUuid) {
            $uuids = $Cluster->find('column', [
                'conditions' => [
                    'GalaxyCluster.galaxy_id' => $bundledId,
                    'GalaxyCluster.default' => true,
                    'GalaxyCluster.uuid' => array_keys($copiesByUuid),
                ],
                'fields' => ['GalaxyCluster.uuid'],
            ]);
            foreach (array_unique($uuids) as $uuid) {
                if (isset($copiesByUuid[$uuid])) {
                    array_push($ids, ...$copiesByUuid[$uuid]);
                }
            }
        }
        if (empty($ids)) {
            return;
        }
        // By id only: the bundled clusters share the uuids of their copies
        $Relation = $Cluster->GalaxyClusterRelation;
        $relationIds = $Relation->find('column', [
            'conditions' => ['GalaxyClusterRelation.galaxy_cluster_id' => $ids],
            'fields' => ['GalaxyClusterRelation.id'],
        ]);
        if (!empty($relationIds)) {
            $Relation->GalaxyClusterRelationTag->deleteAll(
                ['galaxy_cluster_relation_id' => $relationIds],
                false
            );
            $Relation->deleteAll(
                ['GalaxyClusterRelation.id' => $relationIds],
                false
            );
        }
        $Relation->updateAll(
            ['GalaxyClusterRelation.referenced_galaxy_cluster_id' => 0],
            ['GalaxyClusterRelation.referenced_galaxy_cluster_id' => $ids]
        );
        $Cluster->GalaxyElement->deleteAll(
            ['GalaxyElement.galaxy_cluster_id' => $ids],
            false
        );
        $Cluster->deleteAll(['GalaxyCluster.id' => $ids], false);
    }

    public function update($force = false)
    {
        $galaxies = $this->__load_galaxies($force, $otherGalaxyIds);
        $files = new GlobIterator(APP . 'files' . DS . 'misp-galaxy' . DS . 'clusters' . DS . '*.json');
        $force = (bool)$force;
        $allRelations = [];
        $imported = [];
        // One summary log entry for the import, not one row per cluster and relation
        $silenced = $this->__disableRowLogging();
        try {
            foreach ($files as $file) {
                $cluster_package = FileAccessTool::readJsonFromFile($file->getPathname());
                if (!isset($galaxies[$cluster_package['type']])) {
                    continue;
                }
                $template = $this->__update_prepare_template($cluster_package, $galaxies);
                $existingClusters = $this->__getPreExistingClusters($galaxies, $cluster_package);
                $cluster_package = $this->__deleteOutdated($force, $cluster_package, $existingClusters);

                // create all clusters
                list($elements, $relations, $saved) = $this->__createClusters($cluster_package, $template);
                if ($saved > 0) {
                    $imported[$cluster_package['type']] = $saved;
                }
                if (!empty($elements)) {
                    $db = $this->getDataSource();
                    $fields = array('galaxy_cluster_id', 'key', 'value');
                    $db->insertMulti('galaxy_elements', $fields, $elements);
                }
                array_push($allRelations, ...$relations);
            }
            // Save relation as last part when all clusters are created
            if (!empty($allRelations)) {
                $this->GalaxyCluster->GalaxyClusterRelation->bulkSaveRelations($allRelations);
            }
        } finally {
            foreach ($silenced as list($model, $behavior)) {
                $model->Behaviors->enable($behavior);
            }
        }
        $this->__removeMisplacedClusters($galaxies, $otherGalaxyIds);
        // Probably unnecessary anymore
        $this->GalaxyCluster->generateMissingRelations();
        (new LegacyStixGalaxies())->fold();
        if (!empty($imported)) {
            $breakdown = [];
            foreach ($imported as $type => $count) {
                $breakdown[] = "$type ($count)";
            }
            $this->loadLog()->createLogEntry(
                'SYSTEM',
                'update',
                'Galaxy',
                0,
                __('Galaxy update imported %s clusters and %s relations', array_sum($imported), count($allRelations)),
                implode(', ', $breakdown)
            );
        }
        return true;
    }

    /**
     * @return array [model, behavior] pairs switched off, for update() to switch back on
     */
    private function __disableRowLogging()
    {
        $disabled = [];
        foreach ([$this->GalaxyCluster, $this->GalaxyCluster->GalaxyClusterRelation] as $model) {
            foreach (['AuditLog', 'SysLogLogable'] as $behavior) {
                if ($model->Behaviors->enabled($behavior)) {
                    $model->Behaviors->disable($behavior);
                    $disabled[] = [$model, $behavior];
                }
            }
        }
        return $disabled;
    }

    /**
     * Capture the Galaxy
     *
     * @param array $user
     * @param array $galaxy The galaxy to be captured
     * @return array|false the captured galaxy or false on error
     */
    public function captureGalaxy(array $user, array $galaxy, $fromPull=false, $orgId=0)
    {
        if (empty($galaxy['uuid'])) {
            return false;
        }

        if (!$user['Role']['perm_site_admin'] && !$user['Role']['perm_galaxy_editor']) {
            return false; // user has no permission to modify galaxy
        }

        if ($fromPull) {
            $galaxy['org_id'] = $orgId;
        } else {
            $galaxy['org_id'] = $user['Organisation']['id'];
        }

        if (!$user['Role']['perm_sync'] && !$user['Role']['perm_site_admin']) {
            // Only sync users and site admins create galaxies on behalf of other organisations;
            // captureOrganisationAndSG() would take the creator from Orgc
            unset($galaxy['Orgc']);
            $galaxy['orgc_id'] = $galaxy['org_id'];
        } elseif (!isset($galaxy['orgc_id']) && !isset($galaxy['Orgc'])) {
            $galaxy['orgc_id'] = $galaxy['org_id'];
        }

        if (!Configure::check('MISP.enableOrgBlocklisting') || Configure::read('MISP.enableOrgBlocklisting') !== false) {
            $OrgBlocklist = ClassRegistry::init('OrgBlocklist');
            if (!isset($galaxy['Orgc']['uuid'])) {
                $orgc = $this->Orgc->find('first', array('conditions' => array('Orgc.id' => $galaxy['orgc_id']), 'fields' => array('Orgc.uuid'), 'recursive' => -1));
            } else {
                $orgc = array('Orgc' => array('uuid' => $galaxy['Orgc']['uuid']));
            }
            if ($galaxy['orgc_id'] != 0 && $OrgBlocklist->hasAny(array('OrgBlocklist.org_uuid' => $orgc['Orgc']['uuid']))) {
                return false;
            }
        }

        // A Legacy STIX galaxy is never recreated once its STIX galaxy exists
        $stixGalaxyId = LegacyStixIngest::current()
            ->stixGalaxyId($galaxy['type'] ?? null);
        $existingGalaxy = $this->find('first', [
            'recursive' => -1,
            'conditions' => $stixGalaxyId === null
                ? ['Galaxy.uuid' => $galaxy['uuid']]
                : ['Galaxy.id' => $stixGalaxyId],
        ]);
        if (!empty($existingGalaxy) && !$this->__mayUpdateCapturedGalaxy($user, $existingGalaxy['Galaxy'])) {
            // Refusing the update must not refuse the clusters: they still go into the galaxy as it is.
            return $existingGalaxy;
        }

        $galaxy = $this->GalaxyCluster->captureOrganisationAndSG(['Galaxy' => $galaxy], 'Galaxy', $user);
        $galaxy = $galaxy['Galaxy'];
        if (isset($galaxy['icon']) && !self::isValidIconName($galaxy['icon'])) {
            // A peer's icon that is not an icon name is never stored
            $galaxy['icon'] = '';
        }

        unset($galaxy['id']);
        $galaxy['default'] = false;
        if (!empty($existingGalaxy)) {
            // check if provided galaxy has the same fields as galaxy that are saved in database
            $fieldsToSave = [];
            // keep these
            $fieldsToSave['Galaxy']['id'] = $existingGalaxy['Galaxy']['id'];
            $fieldsToSave['Galaxy']['uuid'] = $existingGalaxy['Galaxy']['uuid'];
            $fieldsToSave['Galaxy']['type'] = $existingGalaxy['Galaxy']['type'];
            $fieldsToSave['Galaxy']['created'] = $existingGalaxy['Galaxy']['created'];
            // Unset these so they don't get updated
            unset($existingGalaxy['Galaxy']['id'], $existingGalaxy['Galaxy']['uuid'], $existingGalaxy['Galaxy']['type'], $existingGalaxy['Galaxy']['created']);
            unset($existingGalaxy['Galaxy']['org_id'], $existingGalaxy['Galaxy']['orgc_id'], $existingGalaxy['Galaxy']['default']);
            foreach (array_keys(array_intersect_key($existingGalaxy['Galaxy'], $galaxy)) as $key) {
                if ($existingGalaxy['Galaxy'][$key] != $galaxy[$key]) {
                    $fieldsToSave['Galaxy'][$key] = $galaxy[$key];
                }
            }
        } else {
            $fieldsToSave = $galaxy;
        }

        if (empty($fieldsToSave) && !empty($existingGalaxy)) {
            return $existingGalaxy; // galaxy already exists and galaxy fields are the same
        }

        if (empty($existingGalaxy)) {
            $this->create();
        }

        $this->save($fieldsToSave);
        return $this->find('first', [
            'recursive' => -1,
            'conditions' => ['Galaxy.id' => $this->id],
        ]);
    }

    /**
     * A captured galaxy may change an existing one only if that is not a default
     * galaxy (those change only through the misp-galaxy update), and only for a
     * site admin, its owner organisation or a sync user that can see it.
     */
    private function __mayUpdateCapturedGalaxy(array $user, array $existing)
    {
        if ($existing['default']) {
            return false;
        }
        if ($user['Role']['perm_site_admin'] || $existing['org_id'] == $user['org_id']) {
            return true;
        }
        if (!$user['Role']['perm_sync']) {
            return false;
        }
        return $this->hasAny(array_merge(['Galaxy.id' => $existing['id']], $this->buildConditions($user)));
    }

    /**
     * Names an entry of an import payload in an error message: whatever of the
     * usual identifiers it carries, so the reader can find the offending entry
     * in the document they submitted.
     *
     * @param array $entry
     * @return string
     */
    private function __describeCluster(array $entry)
    {
        foreach (['value', 'name', 'uuid', 'type'] as $field) {
            if (!empty($entry[$field]) && is_scalar($entry[$field])) {
                return (string)$entry[$field];
            }
        }
        return __('unnamed');
    }

    /**
     * Import all clusters into the Galaxy they are shipped with, creating the galaxy if not existant.
     *
     * This function is meant to be used with manual import or push from remote instance
     * @param array $user
     * @param array $clusters clusters to import
     * @return array The import result with errors if any
     */
    public function importGalaxyAndClusters(array $user, array $clusters)
    {
        $results = array('success' => false, 'imported' => 0, 'ignored' => 0, 'failed' => 0, 'errors' => array());
        // A misp-galaxy repository file - and an export in that format - is a
        // single object carrying its clusters under `values`, not a list of
        // clusters. Without this the loop below walks that object key by key
        // and answers with one "Galaxy not found" per key, which says nothing
        // about what is actually wrong with the document.
        if (isset($clusters['values']) && (isset($clusters['type']) || isset($clusters['name']))) {
            $results['failed']++;
            $results['errors'][] = __('This is a MISP-galaxy format document (a galaxy with a "values" list), which cannot be imported. Use a galaxy cluster export from a MISP instance: a list of {"GalaxyCluster": {...}} entries.');
            return $results;
        }
        // A single cluster - what viewing one as JSON hands back - is taken as
        // a list of one. A list always keys from 0, so the two never overlap.
        if (isset($clusters['GalaxyCluster'])) {
            $clusters = array($clusters);
        }
        $notClusters = 0;
        foreach ($clusters as $key => $cluster) {
            if (!is_array($cluster) || empty($cluster['GalaxyCluster'])) {
                $results['failed']++;
                $notClusters++;
                $results['errors'][] = __('Entry "%s" is not a galaxy cluster', $key);
                continue;
            }
            if (!empty($cluster['GalaxyCluster']['Galaxy'])) {
                $existingGalaxy = $this->captureGalaxy($user, $cluster['GalaxyCluster']['Galaxy']);
                // captureGalaxy answers false when the user may not create the
                // galaxy, and an empty result when what it assembled did not
                // validate - reading an id off either is a fatal.
                if (empty($existingGalaxy['Galaxy']['id'])) {
                    $results['failed']++;
                    $results['errors'][] = __('Galaxy "%s" could not be captured', $this->__describeCluster($cluster['GalaxyCluster']['Galaxy']));
                    continue;
                }
            } elseif (!empty($cluster['GalaxyCluster']['type'])) {
                // The whole row rather than the id: captureCluster() needs the
                // galaxy itself for a cluster that carries only its type.
                $type = $cluster['GalaxyCluster']['type'];
                $stixGalaxyId = LegacyStixIngest::current()
                    ->stixGalaxyId($type);
                $existingGalaxy = $this->find('first', array(
                    'recursive' => -1,
                    'conditions' => $stixGalaxyId === null
                        ? array('Galaxy.type' => $type)
                        : array('Galaxy.id' => $stixGalaxyId),
                ));
                if (empty($existingGalaxy)) { // We don't have enough info to create the galaxy
                    $results['failed']++;
                    $results['errors'][] = __('Galaxy of type "%s" not found, and the cluster does not carry the galaxy to create it from', $cluster['GalaxyCluster']['type']);
                    continue;
                }
            } else { // We don't have the galaxy nor can create it
                $results['failed']++;
                $results['errors'][] = __('Cluster "%s" names neither a galaxy nor a galaxy type', $this->__describeCluster($cluster['GalaxyCluster']));
                continue;
            }
            $cluster['GalaxyCluster']['galaxy_id'] = $existingGalaxy['Galaxy']['id'];
            $cluster['GalaxyCluster']['locked'] = true;
            // captureCluster() reads both of these for a cluster it has never
            // seen, whichever of the two the document named its galaxy with:
            // without the type the insert reaches the database without one,
            // and without the galaxy it calls captureGalaxy() with nothing.
            // Both are the galaxy just resolved above.
            if (empty($cluster['GalaxyCluster']['type']) && !empty($existingGalaxy['Galaxy']['type'])) {
                $cluster['GalaxyCluster']['type'] = $existingGalaxy['Galaxy']['type'];
            }
            if (empty($cluster['GalaxyCluster']['Galaxy'])) {
                $cluster['GalaxyCluster']['Galaxy'] = $existingGalaxy['Galaxy'];
            }
            $saveResult = $this->GalaxyCluster->captureCluster($user, $cluster, $fromPull=false);
            if (empty($saveResult['errors'])) {
                $results['imported'] += $saveResult['imported'];
            } else {
                $results['ignored'] += $saveResult['ignored'];
                $results['failed'] += $saveResult['failed'];
                $results['errors'] = array_merge($results['errors'], $saveResult['errors']);
            }
        }
        // Nothing in the document was a cluster: that is one wrong document,
        // not one problem per entry, and saying so once is what tells the
        // reader they submitted the wrong kind of file.
        if ($notClusters > 0 && $notClusters === count($clusters)) {
            $results['errors'] = array(__('This document holds no galaxy cluster. Import expects a galaxy cluster export from a MISP instance: one {"GalaxyCluster": {...}} object, or a list of them.'));
        }
        $results['success'] = !($results['failed'] > 0 && $results['imported'] == 0);
        return $results;
    }

    /**
     * Fetches a galaxy and checks if the user has the authorization to perform the requested operation
     *
     * @param  array $user
     * @param  int|string|array $galaxy
     * @param  mixed $authorizations the requested actions to be performed on the galaxy
     * @param  bool  $throwErrors Should the function throws exception if users is not allowed to perform the action
     * @param  bool  $full
     * @return array The galaxy or an error message
     */
    public function fetchIfAuthorized(array $user, $galaxy, $authorizations, $throwErrors=true, $full=false, $rearrangeData=true)
    {
        $authorizations = is_array($authorizations) ? $authorizations : [$authorizations];
        $possibleAuthorizations = ['view', 'edit', 'delete'];
        if (!empty(array_diff($authorizations, $possibleAuthorizations))) {
            throw new NotFoundException(__('Invalid authorization requested'));
        }
        if (isset($galaxy['uuid'])) {
            $galaxy[$this->alias] = $galaxy;
        }
        if (!isset($galaxy[$this->alias]['uuid'])) {
            $galaxy = $this->fetchGalaxyById($user, $galaxy, $throwErrors, $full, $rearrangeData);
            if (empty($galaxy)) {
                $message = __('Invalid galaxy');
                if ($throwErrors) {
                    throw new NotFoundException($message);
                }
                return array('authorized' => false, 'error' => $message);
            }
        }
        if ($user['Role']['perm_site_admin']) {
            return $galaxy;
        }

        if (in_array('view', $authorizations) && count($authorizations) === 1) {
            return $galaxy;
        } else {
            if (!$user['Role']['perm_galaxy_editor']) {
                $message = __('You don\'t have the permission to do that.');
                if ($throwErrors) {
                    throw new MethodNotAllowedException($message);
                }
                return array('authorized' => false, 'error' => $message);
            }
            if (in_array('edit', $authorizations) || in_array('delete', $authorizations)) {
                if ($galaxy[$this->alias]['orgc_id'] != $user['org_id']) {
                    $message = __('Only the creator organisation can modify the galaxy');
                    if ($throwErrors) {
                        throw new MethodNotAllowedException($message);
                    }
                    return array('authorized' => false, 'error' => $message);
                }
            }
            if (in_array('publish', $authorizations)) {
                if ($galaxy[$this->alias]['orgc_id'] != $user['org_id']) {
                    $message = __('Only the creator organisation with publishing capabilities can publish the galaxy');
                    if ($throwErrors) {
                        throw new MethodNotAllowedException($message);
                    }
                    return array('authorized' => false, 'error' => $message);
                }
            }
            return $galaxy;
        }
    }

    /**
     * Simple ACL-aware method to fetch a galaxy by Id or UUID
     *
     * @param array $user
     * @param int|string $id Galaxy ID or UUID
     * @param bool $throwErrors
     * @param bool $full
     * @return array
     */
    public function fetchGalaxyById(array $user, $id, $throwErrors=true, $full=false, $rearrangeData=true)
    {
        $alias = $this->alias;
        if (Validation::uuid($id)) {
            $conditions = array("{$alias}.uuid" => $id);
        } elseif (is_numeric($id)) {
            $conditions = array("{$alias}.id" => $id);
        } else{
            if ($throwErrors) {
                throw new NotFoundException(__('Invalid galaxy'));
            }
            return array();
        }

        return $this->fetchGalaxies($user, ['conditions' => $conditions, 'first' => true], $full=$full, false, $rearrangeData);
    }

    /**
     * fetchGalaxies Very flexible, it's basically a replacement for find, with the addition that it restricts access based on user
     *
     * @param  mixed $user
     * @param  mixed $options
     * @param  bool  $full
     * @return array
     */
    public function fetchGalaxies(array $user, array $options, $full=false, $includeFullClusterRelationship=false, $rearrangeData=true)
    {
        $params = [
            'conditions' => $this->buildConditions($user),
            'recursive' => -1,
            'contain' => [
                'Orgc',
                'Org',
            ],
        ];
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
                ['id', 'version', 'name', 'namespace', 'distribution', 'orgc_id', 'org_id']
            );
        }
        if (isset($options['page'])) {
            $params['page'] = $options['page'];
        }
        if (isset($options['limit'])) {
            $params['limit'] = $options['limit'];
        }
        if (isset($options['list']) && $options['list']) {
            return $this->find('list', $params);
        }

        if (isset($options['first']) && $options['first']) {
            $galaxies = $this->find('first', $params);
        } else if (isset($options['count']) && $options['count']) {
            return $this->find('count', $params);
        } else if (isset($options['column']) && $options['column']) {
            $galaxies = $this->find('all', $params);
            return Hash::extract($galaxies, '{n}.Galaxy.id');
        } else {
            $galaxies = $this->find('all', $params);
        }

        if (empty($galaxies)) {
            return $galaxies;
        }

        if (isset($options['first']) && $options['first']) {
            $galaxies = [$galaxies];
        }

        if ($full) {
            foreach ($galaxies as $i => $galaxy) {
                $clusters = $this->GalaxyCluster->fetchGalaxyClusters($user, [
                    'conditions' => [
                        'galaxy_id' => $galaxy['Galaxy']['id'],
                    ],
                ], true);
                $galaxies[$i]['GalaxyCluster'] = array_map(function($cluster) {
                    return $cluster['GalaxyCluster'];
                }, $clusters);
            }
        }

        if (!empty($rearrangeData)) {
            foreach ($galaxies as $i => $galaxy) {
                $galaxies[$i] = $this->arrangeData($galaxies[$i]);
            }
        }
        if (isset($options['first']) && $options['first']) {
            return $galaxies[0];
        }

        return $galaxies;
    }

    public function buildConditions($user)
    {
        $conditions = array();
        if (!$user['Role']['perm_site_admin']) {
            $alias = $this->alias;
            $conditions['AND']['OR'] = [
                "{$alias}.default" => true,
                "{$alias}.org_id" => $user['org_id'],
                [
                    'AND' => [
                        "{$alias}.distribution >" => 0,
                        "{$alias}.distribution <" => 4
                    ],
                ],
            ];
        }
        return $conditions;
    }


    /**
     * arrangeData Move linked data into the galaxy model key
     *
     * @return array The arranged galaxy
     */
    public function arrangeData($galaxy)
    {
        $models = ['GalaxyCluster', 'Org', 'Orgc',];
        foreach ($models as $model) {
            if (isset($galaxy[$model])) {
                $galaxy['Galaxy'][$model] = $galaxy[$model];
                unset($galaxy[$model]);
            }
        }
        return $galaxy;
    }

    public function editGalaxy($user, $galaxy)
    {
        $errors = [];
        if (!$user['Role']['perm_galaxy_editor'] && !$user['Role']['perm_site_admin']) {
            $errors[] = __('Incorrect permission');
        }
        if (isset($galaxy['Galaxy']['uuid']) && is_string($galaxy['Galaxy']['uuid'])) {
            $existingGalaxy = $this->find('first', [
                'conditions' => array_merge(
                    array('Galaxy.uuid' => $galaxy['Galaxy']['uuid']),
                    $this->buildConditions($user)
                )
            ]);
        } else {
            $errors[] = __('UUID not provided');
        }
        if (empty($existingGalaxy)) {
            $errors[] = __('Unknown UUID');
        } else {
            if (!empty($existingGalaxy['Galaxy']['default'])) {
                $errors[] = __('Cannot edit default Galaxy');
            }
            if (!($existingGalaxy['Galaxy']['orgc_id'] === $user['org_id'] || $user['Role']['perm_site_admin'])) {
                $errors[] = [
                    __('Galaxy could not be saved: The user used to edit the galaxy is not authorised to do so. This can be caused by the user not being of the same organisation as the original creator of the galaxy whilst also not being a site administrator.')
                ];
            }
            $galaxy['Galaxy']['id'] = $existingGalaxy['Galaxy']['id'];

            if (empty($errors)) {
                $date = new DateTime();
                $galaxy['Galaxy']['version'] = $date->getTimestamp();
                if (empty($fieldList)) {
                    $fieldList = ['name', 'namespace', 'description', 'version', 'distribution', 'icon', 'enabled', 'kill_chain_order'];
                }
                $saveSuccess = $this->save($galaxy, ['fieldList' => $fieldList]);
                if (!$saveSuccess) {
                    foreach ($this->validationErrors as $validationError) {
                        $errors[] = $validationError[0];
                    }
                }
            }
        }
        return $errors;
    }

    /**
     * @param array $user
     * @param string $targetType
     * @param int $targetId
     * @return array
     */
    public function fetchTarget(array $user, $targetType, $targetId)
    {
        $this->Tag = ClassRegistry::init('Tag');
        if ($targetType === 'event') {
            return $this->Tag->EventTag->Event->fetchSimpleEvent($user, $targetId);
        } elseif ($targetType === 'attribute') {
            return $this->Tag->AttributeTag->Attribute->fetchAttributeSimple($user, array('conditions' => array('Attribute.id' => $targetId)));
        } elseif ($targetType === 'tag_collection') {
            $target = $this->Tag->TagCollectionTag->TagCollection->fetchTagCollection($user, array('conditions' => array('TagCollection.id' => $targetId)));
            if (!empty($target)) {
                $target = $target[0];
            }
            return $target;
        } else {
            throw new InvalidArgumentException("Invalid target type $targetType");
        }
    }

    /**
     * @param array $user
     * @param string $targetType Can be 'event', 'attribute' or 'tag_collection'
     * @param array $target
     * @param int $cluster_id
     * @param bool $local
     * @return string
     * @throws Exception
     */
    public function attachCluster(array $user, $targetType, array $target, $cluster_id, $local = false)
    {
        $connectorModel = Inflector::camelize($targetType) . 'Tag';
        $local = $local == 1 || $local === true ? 1 : 0;
        $cluster_alias = $this->GalaxyCluster->alias;
        $galaxy_alias = $this->alias;
        $cluster = $this->GalaxyCluster->fetchGalaxyClusters($user, array(
            'first' => true,
            'conditions' => array("${cluster_alias}.id" => $cluster_id),
            'contain' => array('Galaxy'),
            'fields' => array('tag_name', 'id', 'value', "${galaxy_alias}.local_only"),
        ));

        if (empty($cluster)) {
            throw new NotFoundException(__('Invalid Galaxy cluster'));
        }
        $local_only = $cluster['GalaxyCluster']['Galaxy']['local_only'];
        if ($local_only && !$local) {
            throw new MethodNotAllowedException(__("This Cluster can only be attached in a local scope"));
        }
        $this->Tag = ClassRegistry::init('Tag');
        $tag_id = $this->Tag->captureTag(array('name' => $cluster['GalaxyCluster']['tag_name'], 'colour' => '#0088cc', 'exportable' => 1, 'local_only' => $local_only), $user, true);
        if ($targetType === 'event') {
            $target_id = $target['Event']['id'];
        } elseif ($targetType === 'attribute') {
            $target_id = $target['Attribute']['id'];
        } else {
            $target_id = $target['TagCollection']['id'];
        }
        $existingTag = $this->Tag->$connectorModel->hasAny(array($targetType . '_id' => $target_id, 'tag_id' => $tag_id));
        if ($existingTag) {
            return 'Cluster already attached.';
        }
        $this->Tag->$connectorModel->create();
        $toSave = array($targetType . '_id' => $target_id, 'tag_id' => $tag_id, 'local' => $local);
        if ($targetType === 'attribute') {
            $toSave['event_id'] = $target['Attribute']['event_id'];
        }
        $result = $this->Tag->$connectorModel->save($toSave);
        if ($result) {
            if (!$local) {
                if ($targetType === 'attribute') {
                    $this->Tag->AttributeTag->Attribute->touch($target_id);
                } elseif ($targetType === 'event') {
                    $this->Tag->EventTag->Event->touch($target_id);
                }
            }
            if ($targetType === 'attribute' || $targetType === 'event') {
                $this->Tag->EventTag->Event->insertLock($user, $target['Event']['id']);
            }
            $logTitle = 'Attached ' . $cluster['GalaxyCluster']['value'] . ' (' . $cluster['GalaxyCluster']['id'] . ') to ' . $targetType . ' (' . $target_id . ')';
            $this->loadLog()->createLogEntry($user, 'galaxy', ucfirst($targetType), $target_id, $logTitle);
            return 'Cluster attached.';
        }
        return 'Could not attach the cluster';
    }

    public function detachCluster($user, $target_type, $target_id, $cluster_id)
    {
        $cluster = $this->GalaxyCluster->find('first', array(
            'recursive' => -1,
            'conditions' => array('id' => $cluster_id),
            'fields' => array('tag_name', 'id', 'value')
        ));
        $this->Tag = ClassRegistry::init('Tag');
        if ($target_type === 'event') {
            $target = $this->Tag->EventTag->Event->fetchEvent($user, array('eventid' => $target_id, 'metadata' => 1));
            if (empty($target)) {
                throw new NotFoundException(__('Invalid %s.', $target_type));
            }
            $target = $target[0];
            $event = $target;
            $org_id = $event['Event']['org_id'];
            $orgc_id = $event['Event']['orgc_id'];
        } elseif ($target_type === 'attribute') {
            $target = $this->Tag->AttributeTag->Attribute->fetchAttributes($user, array('conditions' => array('Attribute.id' => $target_id), 'flatten' => 1));
            if (empty($target)) {
                throw new NotFoundException(__('Invalid %s.', $target_type));
            }
            $target = $target[0];
            $event_id = $target['Attribute']['event_id'];
            $event = $this->Tag->EventTag->Event->fetchEvent($user, array('eventid' => $event_id, 'metadata' => 1));
            if (empty($event)) {
                throw new NotFoundException(__('Invalid event'));
            }
            $event = $event[0];
            $org_id = $event['Event']['org_id'];
            $orgc_id = $event['Event']['orgc_id'];
        } elseif ($target_type === 'tag_collection') {
            $target = $this->Tag->TagCollectionTag->TagCollection->fetchTagCollection($user, array('conditions' => array('TagCollection.id' => $target_id)));
            if (empty($target)) {
                throw new NotFoundException(__('Invalid %s.', $target_type));
            }
            $target = $target[0];
            $org_id = $target['org_id'];
            $orgc_id = $org_id;
        }

        // No sync exemption: replication never detaches through here
        if (!$user['Role']['perm_site_admin']) {
            if (
                ($target_type === 'tag_collection' && !$user['Role']['perm_tag_editor']) ||
                ($target_type !== 'tag_collection' && !$user['Role']['perm_tagger']) ||
                ($user['org_id'] !== $org_id && $user['org_id'] !== $orgc_id)
            ) {
                throw new MethodNotAllowedException('Invalid ' . Inflector::humanize($target_type) . '.');
            }
        }
        if ($target_type !== 'tag_collection') {
            $this->Tag->EventTag->Event->assertNotProtectedFromSyncUser($user, $event);
        }

        $tag_id = $this->Tag->captureTag(array('name' => $cluster['GalaxyCluster']['tag_name'], 'colour' => '#0088cc', 'exportable' => 1), $user);

        $connectorModel = Inflector::camelize($target_type) . 'Tag';
        if ($target_type === 'attribute') {
            $existingTargetTag = $this->Tag->AttributeTag->find('first', array(
                'conditions' => array('AttributeTag.tag_id' => $tag_id, 'AttributeTag.attribute_id' => $target_id),
                'recursive' => -1,
                'contain' => array('Tag')
            ));
        } elseif ($target_type === 'event') {
            $existingTargetTag = $this->Tag->EventTag->find('first', array(
                'conditions' => array('EventTag.tag_id' => $tag_id, 'EventTag.event_id' => $target_id),
                'recursive' => -1,
                'contain' => array('Tag')
            ));
        } elseif ($target_type === 'tag_collection') {
            $existingTargetTag = $this->Tag->TagCollectionTag->TagCollection->find('first', array(
                'conditions' => array('tag_id' => $tag_id, 'tag_collection_id' => $target_id),
                'recursive' => -1,
                'contain' => array('Tag')
            ));
        }

        if (empty($existingTargetTag)) {
            return 'Cluster not attached.';
        }
        $local = isset($existingTargetTag[$connectorModel]['local']) ? $existingTargetTag[$connectorModel]['local'] : 0;

        if ($target_type === 'event') {
            $result = $this->Tag->EventTag->delete($existingTargetTag['EventTag']['id']);
            if (!$local) {
                $this->GalaxyCluster->Tag->EventTag->Event->touch($target_id);
            }
        } elseif ($target_type === 'attribute') {
            $result = $this->Tag->AttributeTag->delete($existingTargetTag['AttributeTag']['id']);
            if (!$local) {
                $this->GalaxyCluster->Tag->AttributeTag->Attribute->touch($target_id);
            }
        } elseif ($target_type === 'tag_collection') {
            $result = $this->Tag->TagCollectionTag->delete($existingTargetTag['TagCollectionTag']['id']);
        }

        if ($result) {
            if ($target_type !== 'tag_collection') {
                $this->Tag->EventTag->Event->insertLock($user, $event['Event']['id']);
                $this->Tag->EventTag->Event->unpublishEvent($event);
            }

            $logTitle = 'Detached ' . $cluster['GalaxyCluster']['value'] . ' (' . $cluster['GalaxyCluster']['id'] . ') to ' . $target_type . ' (' . $target_id . ')';
            $this->loadLog()->createLogEntry($user, 'galaxy', ucfirst($target_type), $target_id, $logTitle);
            return 'Cluster detached';
        } else {
            return 'Could not detach cluster';
        }
    }

    /**
     * @param array $user
     * @param int $targetId
     * @param string $targetType Can be 'attribute', 'event' or 'tag_collection'
     * @param int $tagId
     * @return void
     * @throws Exception
     */
    public function detachClusterByTagId(array $user, $targetId, $targetType, $tagId)
    {
        $local = false;
        if ($targetType === 'attribute') {
            $attribute = $this->GalaxyCluster->Tag->EventTag->Event->Attribute->find('first', array(
                'recursive' => -1,
                'fields' => array('id', 'event_id'),
                'conditions' => array('Attribute.id' => $targetId)
            ));
            if (empty($attribute)) {
                throw new NotFoundException('Invalid Attribute.');
            }
            $targetId = (int)$attribute['Attribute']['id'];
            $event_id = $attribute['Attribute']['event_id'];
        } elseif ($targetType === 'event') {
            $event_id = $targetId;
        } elseif ($targetType !== 'tag_collection') {
            throw new InvalidArgumentException('Invalid target type');
        }

        if ($targetType === 'tag_collection') {
            $tag_collection = $this->GalaxyCluster->Tag->TagCollectionTag->TagCollection->fetchTagCollection($user, array(
                'conditions' => array('TagCollection.id' => $targetId),
                'recursive' => -1,
            ));
            if (empty($tag_collection)) {
                throw new NotFoundException('Invalid Tag Collection');
            }
            $tag_collection = $tag_collection[0];
            if (!$user['Role']['perm_site_admin']) {
                if (!$user['Role']['perm_tag_editor'] || $user['org_id'] !== $tag_collection['TagCollection']['org_id']) {
                    throw new NotFoundException('Invalid Tag Collection');
                }
            }
            $targetId = (int)$tag_collection['TagCollection']['id'];
        } else {
            $event = $this->GalaxyCluster->Tag->EventTag->Event->fetchSimpleEvent($user, $event_id);
            if (empty($event)) {
                throw new NotFoundException('Invalid Event.');
            }
            // No sync exemption: replication never detaches through here
            if (!$user['Role']['perm_site_admin']) {
                if (!$user['Role']['perm_tagger'] || ($user['org_id'] !== $event['Event']['org_id'] && $user['org_id'] !== $event['Event']['orgc_id'])) {
                    throw new NotFoundException('Invalid Event.');
                }
            }
            $this->GalaxyCluster->Tag->EventTag->Event->assertNotProtectedFromSyncUser($user, $event);
            if ($targetType === 'event') {
                // The event may have been named by a uuid: act on the authorised row's id only.
                $targetId = (int)$event['Event']['id'];
            }
        }
        $connectorModel = Inflector::camelize($targetType) . 'Tag';
        if ($targetType === 'attribute') {
            $existingTargetTag = $this->GalaxyCluster->Tag->AttributeTag->find('first', array(
                'conditions' => array('AttributeTag.tag_id' => $tagId, 'AttributeTag.attribute_id' => $targetId),
                'recursive' => -1,
                'contain' => array('Tag')
            ));

        } elseif ($targetType === 'event') {
            $existingTargetTag = $this->GalaxyCluster->Tag->EventTag->find('first', array(
                'conditions' => array('EventTag.tag_id' => $tagId, 'EventTag.event_id' => $targetId),
                'recursive' => -1,
                'contain' => array('Tag')
            ));
        } elseif ($targetType === 'tag_collection') {
            $existingTargetTag = $this->GalaxyCluster->Tag->TagCollectionTag->find('first', array(
                'conditions' => array('TagCollectionTag.tag_id' => $tagId, 'TagCollectionTag.tag_collection_id' => $targetId),
                'recursive' => -1,
                'contain' => array('Tag')
            ));
        }

        if (empty($existingTargetTag)) {
            throw new NotFoundException('Galaxy not attached.');
        }
        $local = isset($existingTargetTag[$connectorModel]['local']) ? $existingTargetTag[$connectorModel]['local'] : 0;
        $cluster = $this->GalaxyCluster->find('first', array(
            'recursive' => -1,
            'conditions' => array('GalaxyCluster.tag_name' => $existingTargetTag['Tag']['name'])
        ));
        if (empty($cluster)) {
            throw new NotFoundException('Tag is not cluster');
        }

        if ($targetType === 'event') {
            $result = $this->GalaxyCluster->Tag->EventTag->delete($existingTargetTag['EventTag']['id']);
            $this->GalaxyCluster->Tag->EventTag->Event->touch($targetId);
        } elseif ($targetType === 'attribute') {
            $result = $this->GalaxyCluster->Tag->AttributeTag->delete($existingTargetTag['AttributeTag']['id']);
            if (!$local) {
                $this->GalaxyCluster->Tag->AttributeTag->Attribute->touch($targetId);
            }
        } elseif ($targetType === 'tag_collection') {
            $result = $this->GalaxyCluster->Tag->TagCollectionTag->delete($existingTargetTag['TagCollectionTag']['id']);
        }
        if (!$result) {
            throw new RuntimeException('Could not detach galaxy from event.');
        }

        if ($targetType !== 'tag_collection') {
            $this->GalaxyCluster->Tag->EventTag->Event->unpublishEvent($event);
        }

        $logTitle = 'Detached ' . $cluster['GalaxyCluster']['value'] . ' (' . $cluster['GalaxyCluster']['id'] . ') from ' . $targetType . ' (' . $targetId . ')';
        $this->loadLog()->createLogEntry($user, 'galaxy', ucfirst($targetType), $targetId, $logTitle);
    }

    public function getMitreAttackGalaxyId(
        $type = 'mitre-attack-pattern',
        $namespace = null
    )
    {
        // Bundled galaxies only: misp-galaxy renames namespaces, and a custom
        // galaxy can reuse the type with a far higher (timestamp) version.
        $conditions = [
            'Galaxy.type' => $type,
            'Galaxy.default' => true,
        ];
        if ($namespace !== null) {
            $conditions['Galaxy.namespace'] = $namespace;
        }
        $galaxy = $this->find('first', [
            'recursive' => -1,
            'fields' => ['Galaxy.id'],
            'conditions' => $conditions,
            'order' => ['Galaxy.version DESC', 'Galaxy.id ASC'],
        ]);
        return empty($galaxy) ? 0 : $galaxy['Galaxy']['id'];
    }

    /**
     * A matrix galaxy's attached clusters laid out on its kill chain, each
     * tactic listing the clusters whose `kill_chain` names it. The tactics are
     * those of the platforms (kill_chain_order keys) the clusters come from,
     * so an enterprise technique does not bring in the ICS columns. A cluster
     * with no kill chain lands in a trailing tactic keyed ''.
     *
     * @param array $galaxy Galaxy fields plus a GalaxyCluster list carrying
     *                      `meta` (as getClustersByTags() returns them)
     * @return array id, name, icon, description, techniques (distinct
     *               clusters), covered (tactics holding one), tactics
     */
    public function tacticCoverage(array $galaxy)
    {
        $order = $galaxy['kill_chain_order'] ?? [];
        if (is_string($order)) {
            $order = json_decode($order, true);
        }
        $order = (array)$order;

        $entries = [];
        $placements = [];
        $platforms = [];
        foreach ($galaxy['GalaxyCluster'] ?? [] as $cluster) {
            $externalId = $cluster['meta']['external_id'][0] ?? '';
            $name = (string)($cluster['value'] ?? '');
            $suffix = ' - ' . $externalId;
            if ($externalId !== '' && substr($name, -strlen($suffix)) === $suffix) {
                $name = substr($name, 0, -strlen($suffix));
            }
            $entry = [
                'id' => (int)$cluster['id'],
                'name' => $name,
                'external_id' => $externalId,
                'description' => (string)($cluster['description'] ?? ''),
                'local' => !empty($cluster['local']),
            ];
            $entries[$entry['id']] = $entry;

            $killChains = $cluster['meta']['kill_chain'] ?? [];
            foreach ($killChains as $killChain) {
                $at = strrpos($killChain, ':');
                $platforms[$at === false ? '' : substr($killChain, 0, $at)] = true;
                $tactic = $at === false ? $killChain : substr($killChain, $at + 1);
                $placements[$tactic][$entry['id']] = true;
            }
            if (empty($killChains)) {
                $placements[''][$entry['id']] = true;
            }
        }

        // Platforms share most tactics: insert each one after its
        // predecessor so a tactic missing from the first list keeps its place.
        $keys = [];
        foreach (array_intersect_key($order, $platforms) ?: $order as $columns) {
            $previous = null;
            foreach ((array)$columns as $column) {
                if (!in_array($column, $keys, true)) {
                    $at = $previous === null
                        ? 0
                        : array_search($previous, $keys, true) + 1;
                    array_splice($keys, $at, 0, [$column]);
                }
                $previous = $column;
            }
        }
        foreach (array_keys($placements) as $tactic) {
            if ($tactic !== '' && !in_array((string)$tactic, $keys, true)) {
                $keys[] = (string)$tactic;
            }
        }
        if (isset($placements[''])) {
            $keys[] = '';
        }

        $result = [];
        $covered = 0;
        foreach ($keys as $key) {
            $clusters = array_values(
                array_intersect_key($entries, $placements[$key] ?? [])
            );
            usort($clusters, function ($a, $b) {
                return strcasecmp($a['name'], $b['name']);
            });
            $covered += empty($clusters) ? 0 : 1;
            $result[] = [
                'key' => $key,
                'label' => $key === '' ? __('No tactic') : self::tacticLabel($key),
                'clusters' => $clusters,
            ];
        }

        return [
            'id' => (int)$galaxy['id'],
            'name' => (string)$galaxy['name'],
            'icon' => (string)($galaxy['icon'] ?? ''),
            'description' => (string)($galaxy['description'] ?? ''),
            'techniques' => count($entries),
            'covered' => $covered,
            'tactics' => $result,
        ];
    }

    /**
     * One platform (a kill_chain_order key) of a matrix galaxy, every
     * technique in it, with the event's marked: `event` when attached to the
     * event itself, `indicator` when only its attributes carry it. A revoked
     * technique is left out unless the event uses it, and a sub-technique
     * (T1566.001) nests under its parent when both sit in the same column.
     *
     * @param array $user
     * @param array $galaxy Galaxy fields: id, name, icon, kill_chain_order
     * @param array $onEvent cluster id => true, for the event's own clusters
     * @param array $onIndicators tag name => number of attributes carrying it
     * @param int|null $platform position of the kill_chain_order key; null
     *                           picks the platform using the most techniques
     * @return array galaxy, platforms (key, label, used, size), platform (position),
     *               columns (key, label, total, used, cells)
     */
    public function eventMatrix(array $user, array $galaxy, array $onEvent, array $onIndicators, $platform = null)
    {
        $order = $galaxy['kill_chain_order'] ?? [];
        if (is_string($order)) {
            $order = json_decode($order, true);
        }
        $order = (array)$order;

        $rows = $this->GalaxyCluster->fetchGalaxyClusters($user, [
            'conditions' => [
                'GalaxyCluster.galaxy_id' => $galaxy['id'],
                'GalaxyCluster.deleted' => 0,
            ],
            'fields' => ['GalaxyCluster.id', 'GalaxyCluster.value', 'GalaxyCluster.tag_name'],
            'contain' => ['GalaxyElement' => [
                'fields' => ['GalaxyElement.galaxy_cluster_id', 'GalaxyElement.key', 'GalaxyElement.value'],
                'conditions' => ['GalaxyElement.key' => ['kill_chain', 'external_id']],
            ]],
        ]);
        $revoked = empty($rows) ? [] : ClassRegistry::init('GalaxyClusterRelation')->find('list', [
            'recursive' => -1,
            'fields' => ['galaxy_cluster_id', 'galaxy_cluster_id'],
            'conditions' => [
                'galaxy_cluster_id' => array_column(array_column($rows, 'GalaxyCluster'), 'id'),
                'referenced_galaxy_cluster_type' => 'revoked-by',
            ],
        ]);

        $techniques = [];
        foreach ($rows as $row) {
            $cluster = $row['GalaxyCluster'];
            $externalId = '';
            $placements = [];
            foreach ($cluster['GalaxyElement'] ?? $row['GalaxyElement'] ?? [] as $element) {
                if ($element['key'] === 'external_id') {
                    $externalId = $element['value'];
                    continue;
                }
                $at = strrpos($element['value'], ':');
                if ($at !== false) {
                    $placements[substr($element['value'], 0, $at)][substr($element['value'], $at + 1)] = true;
                }
            }
            $indicators = $onIndicators[$cluster['tag_name']] ?? 0;
            $state = isset($onEvent[$cluster['id']]) ? 'event' : ($indicators ? 'indicator' : '');
            if (empty($placements) || ($state === '' && isset($revoked[$cluster['id']]))) {
                continue;
            }
            $name = $cluster['value'];
            $suffix = ' - ' . $externalId;
            if ($externalId !== '' && substr($name, -strlen($suffix)) === $suffix) {
                $name = substr($name, 0, -strlen($suffix));
            }
            $techniques[$cluster['id']] = [
                'id' => (int)$cluster['id'],
                'name' => $name,
                'external_id' => $externalId,
                'state' => $state,
                'indicators' => $indicators,
                'placements' => $placements,
            ];
        }

        // Ties on usage go to the larger platform: an enterprise technique
        // sits on a dozen of them, and Windows is a better pick than Containers.
        $keys = array_keys($order);
        $platforms = [];
        foreach ($keys as $key) {
            $used = $size = 0;
            foreach ($techniques as $technique) {
                if (isset($technique['placements'][$key])) {
                    $size++;
                    $used += $technique['state'] !== '' ? 1 : 0;
                }
            }
            $platforms[] = ['key' => $key, 'label' => self::platformLabel($key), 'used' => $used, 'size' => $size];
        }
        if ($platform === null || !isset($keys[$platform])) {
            $platform = 0;
            foreach ($platforms as $i => $candidate) {
                if ([$candidate['used'], $candidate['size']] > [$platforms[$platform]['used'], $platforms[$platform]['size']]) {
                    $platform = $i;
                }
            }
        }

        $columns = [];
        $platformKey = $keys[$platform] ?? null;
        foreach ($platformKey === null ? [] : (array)$order[$platformKey] as $tactic) {
            $cells = [];
            $byExternalId = [];
            foreach ($techniques as $id => $technique) {
                if (isset($technique['placements'][$platformKey][$tactic])) {
                    unset($technique['placements']);
                    $cells[$id] = $technique + ['subs' => []];
                    $byExternalId[$technique['external_id']] = $id;
                }
            }
            foreach ($cells as $id => $cell) {
                $dot = strrpos($cell['external_id'], '.');
                $parent = $dot === false ? null : ($byExternalId[substr($cell['external_id'], 0, $dot)] ?? null);
                if ($parent !== null && $parent !== $id) {
                    $cells[$parent]['subs'][] = $cell;
                    unset($cells[$id]);
                }
            }
            $used = 0;
            foreach ($cells as $id => $cell) {
                usort($cells[$id]['subs'], function ($a, $b) {
                    return strnatcmp($a['external_id'], $b['external_id']);
                });
                $cells[$id]['subs_used'] = count(array_filter($cell['subs'], function ($sub) {
                    return $sub['state'] !== '';
                }));
                if ($cell['state'] !== '' || $cells[$id]['subs_used']) {
                    $used++;
                }
            }
            $cells = array_values($cells);
            usort($cells, function ($a, $b) {
                return strcasecmp($a['name'], $b['name']);
            });
            $columns[] = [
                'key' => $tactic,
                'label' => self::tacticLabel($tactic),
                'total' => count($cells),
                'used' => $used,
                'cells' => $cells,
            ];
        }

        return [
            'galaxy' => [
                'id' => (int)$galaxy['id'],
                'name' => (string)$galaxy['name'],
                'icon' => (string)($galaxy['icon'] ?? ''),
            ],
            'platforms' => $platforms,
            'platform' => $platform,
            'columns' => $columns,
        ];
    }

    /**
     * @param string $key kill-chain tactic, e.g. command-and-control
     * @return string e.g. Command And Control
     */
    public static function tacticLabel($key)
    {
        return preg_replace_callback('/\b(ai|ml)\b/i', function ($m) {
            return strtoupper($m[1]);
        }, ucwords(str_replace('-', ' ', (string)$key)));
    }

    /**
     * @param string $key kill_chain_order key, e.g. mobile-attack-Android
     * @return string e.g. Mobile · Android
     */
    public static function platformLabel($key)
    {
        if (preg_match('/^(?:(mobile|ics|pre)-)?attack(?:-(.+))?$/i', (string)$key, $m)) {
            $families = ['' => 'Enterprise', 'mobile' => 'Mobile', 'ics' => 'ICS', 'pre' => 'PRE-ATT&CK'];
            $family = $families[strtolower($m[1] ?? '')];
            return empty($m[2]) ? $family : $family . ' · ' . str_replace('-', ' ', $m[2]);
        }
        return ucfirst(str_replace(['-', '_'], ' ', (string)$key));
    }

    public function getAllowedMatrixGalaxies(array $user)
    {
        $conditions = array(
            'NOT' => array(
                'kill_chain_order' => ''
            ),
            $this->buildConditions($user),
        );
        $galaxies = $this->find('all', array(
            'recursive' => -1,
            'conditions' => $conditions,
        ));
        return $galaxies;
    }

    public function getUnknownClustersDetails(): array
    {
        $allGalaxyTags = $this->GalaxyCluster->Tag->find('list', [
            'recursive' => -1,
            'conditions' => [
                'is_galaxy' => true,
            ],
            'fields' => ['name'],
        ]);
        $allCreatedClusterTags = $this->GalaxyCluster->find('list', [
            'recursive' => -1,
            'conditions' => [],
            'fields' => ['tag_name'],
            'joins' => [
                [
                    'table' => 'tags',
                    'alias' => 'Tag',
                    'type' => 'INNER',
                    'conditions' => [
                        'Tag.name = GalaxyCluster.tag_name',
                    ],
                ]
            ]
        ]);
        $flippedCreatedClusterTags = array_flip($allCreatedClusterTags);
        $count = [
            'unknownCustomClusters' => 0,
            'unknownCustomClustersSamples' => [],
            'unknownDefaultClusters' => 0,
            'unknownDefaultClustersSamples' => [],
        ];
        foreach ($allGalaxyTags as $tagName) {
            if (empty($flippedCreatedClusterTags[$tagName])) {
                if (!preg_match($this->GalaxyCluster->Tag::RE_CUSTOM_CLUSTER_FROM_DEFAULT_GALAXY, $tagName)) {
                    $count['unknownCustomClusters'] += 1;
                    if (count($count['unknownCustomClustersSamples']) < 5) {
                        $count['unknownCustomClustersSamples'][] = $tagName;
                    }
                } else {
                    $count['unknownDefaultClusters'] += 1;
                    if (count($count['unknownDefaultClustersSamples']) < 5) {
                        $count['unknownDefaultClustersSamples'][] = $tagName;
                    }
                }
            }
        }
        $count['unknownClusters'] = $count['unknownCustomClusters'] + $count['unknownDefaultClusters'];
        return $count;
    }

    public function getMatrix($user, $galaxy_id, $scores=[])
    {
        $sectionInEnterprise = ['attack-PRE', 'attack-Windows', 'attack-Linux', 'attack-macOS', 'attack-Office-365', 'attack-Azure-AD', 'attack-Google-Workspace', 'attack-SaaS', 'attack-IaaS', 'attack-Network', 'attack-Containers'];
        $conditions = ['Galaxy.id' => $galaxy_id, 'AND' => $this->buildConditions($user)];
        $contains = [
            'GalaxyCluster' => ['GalaxyElement'],
        ];

        $galaxy = $this->find('first', array(
                'recursive' => -1,
                'contain' => $contains,
                'conditions' => $conditions,
        ));

        $mispUUID = Configure::read('MISP')['uuid'];

        if (!isset($galaxy['Galaxy']['kill_chain_order'])) {
            throw new MethodNotAllowedException(__("Galaxy cannot be represented as a matrix"));
        }
        $matrixData = array(
            'killChain' => $galaxy['Galaxy']['kill_chain_order'],
            'tabs' => array(),
            'matrixTags' => array(),
            'instance-uuid' => $mispUUID,
            'galaxy' => $galaxy['Galaxy']
        );

        $clusters = $galaxy['GalaxyCluster'];
        $cols = array();

        // FIXME: temporary fix: create a fake tab to have an unfiltered view of mitre-attach-pattern galaxy
        $mitreAttackGalaxyId = $this->getMitreAttackGalaxyId();
        if ($galaxy_id == $mitreAttackGalaxyId) {
            $tabs['attack-enterprise'] = [];
            $killChainEnterpriseColumn = [];
            foreach ($matrixData['killChain'] as $tabname => $columns) {
                if (in_array($tabname, $sectionInEnterprise)) {
                    foreach ($columns as $column) {
                        $killChainEnterpriseColumn[$column] = 1;
                    }
                }
            }
            $matrixData['killChain'] = ['attack-enterprise' => array_keys($killChainEnterpriseColumn)] + $matrixData['killChain'];
        }
        // end FIXME

        foreach ($clusters as $cluster) {
            if (empty($cluster['GalaxyElement'])) {
                continue;
            }

            $toBeAdded = false;
            $clusterType = $cluster['type'];
            $galaxyElements = $cluster['GalaxyElement'];
            $uniqueClusterForColumn = [];
            foreach ($galaxyElements as $element) {
                // add cluster if kill_chain is present
                if ($element['key'] == 'kill_chain') {
                    $kc = explode(":", $element['value']);
                    $galaxyType = $kc[0];
                    $kc = $kc[1];
                    $cols[$galaxyType][$kc][] = $cluster;
                    $toBeAdded = true;

                    // FIXME: temporary fix: create a fake tab to have an unfiltered view of mitre-attach-pattern galaxy
                    $uniqueClusterKey = sprintf('%s_%s', $kc, $cluster['uuid']);
                    if (
                        $galaxy_id == $mitreAttackGalaxyId && in_array($galaxyType, $sectionInEnterprise) &&
                        empty($uniqueClusterForColumn[$uniqueClusterKey])
                    ) {
                        $cols['attack-enterprise'][$kc][] = $cluster;
                        $uniqueClusterForColumn[$uniqueClusterKey] = true;
                    }
                    // end FIXME
                }
                if ($element['key'] == 'external_id') {
                    $cluster['external_id'] = $element['value'];
                }
                if ($toBeAdded) {
                    $matrixData['matrixTags'][$cluster['tag_name']] = 1;
                }
            }
        }
        $matrixData['tabs'] = $cols;

        $this->sortMatrixByScore($matrixData['tabs'], $scores);
        // #FIXME temporary fix: retrieve tag name of deprecated mitre galaxies (for the stats)
        if ($galaxy['Galaxy']['id'] == $this->getMitreAttackGalaxyId()) {
            $names = array('Enterprise Attack - Attack Pattern', 'Pre Attack - Attack Pattern', 'Mobile Attack - Attack Pattern');
            $tag_names = array();
            $gals = $this->find('all', array(
                    'recursive' => -1,
                    'contain' => array('GalaxyCluster.tag_name'),
                    'conditions' => array('Galaxy.name' => $names)
            ));
            foreach ($gals as $gal => $temp) {
                foreach ($temp['GalaxyCluster'] as $value) {
                    $matrixData['matrixTags'][$value['tag_name']] = 1;
                }
            }
        }
        // end FIXME

        $matrixData['matrixTags'] = array_keys($matrixData['matrixTags']);
        return $matrixData;
    }

    public function sortMatrixByScore(&$tabs, $scores)
    {
        foreach (array_keys($tabs) as $i) {
            foreach (array_keys($tabs[$i]) as $j) {
                // major ordering based on score, minor based on alphabetical
                usort($tabs[$i][$j], function ($a, $b) use ($scores) {
                    if ($a['tag_name'] == $b['tag_name']) {
                        return 0;
                    }
                    if (isset($scores[$a['tag_name']]) && isset($scores[$b['tag_name']])) {
                        if ($scores[$a['tag_name']] < $scores[$b['tag_name']]) {
                            $ret = 1;
                        } elseif ($scores[$a['tag_name']] == $scores[$b['tag_name']]) {
                            $ret = strcmp($a['value'], $b['value']);
                        } else {
                            $ret = -1;
                        }
                    } elseif (isset($scores[$a['tag_name']])) {
                        $ret = -1;
                    } elseif (isset($scores[$b['tag_name']])) {
                        $ret = 1;
                    } else { // none are set
                        $ret = strcmp($a['value'], $b['value']);
                    }
                    return $ret;
                });
            }
        }
    }

    /**
     * generateForkTree
     *
     * @param  mixed $clusters The accessible cluster for the user to be arranged into a fork tree
     * @param  mixed $galaxy The galaxy for which the fork tree is generated
     * @param  bool $pruneRootLeaves Should the nonforked clusters be removed from the tree
     * @return array The generated fork tree where the children of a node are contained in the `children` key
     */
    public function generateForkTree(array $clusters, array $galaxy, $pruneRootLeaves=true)
    {
        $tree = array();
        $lookup = array();
        $lastNodeAdded = array();
        // generate the lookup table used to immediately get the correct cluster
        foreach ($clusters as $i => $cluster) {
            $clusters[$i]['children'] = array();
            $lookup[$cluster['GalaxyCluster']['id']] = &$clusters[$i];
        }
        foreach ($clusters as $i => $cluster) {
            if (!empty($cluster['GalaxyCluster']['extended_from'])) {
                $parent = $cluster['GalaxyCluster']['extended_from'];
                $clusterVersion = $cluster['GalaxyCluster']['extends_version'];
                $parentVersion = $lookup[$parent['GalaxyCluster']['id']]['GalaxyCluster']['version'];
                if ($clusterVersion == $parentVersion) {
                    $lookup[$parent['GalaxyCluster']['id']]['children'][] = &$clusters[$i];
                } else {
                    // version differs, insert version node between child and parent
                    $lastVersionNode = array(
                        'isVersion' => true,
                        'isLast' => true,
                        'version' => $parentVersion,
                        'parentUuid' => $parent['GalaxyCluster']['uuid'],
                        'children' => array()
                    );
                    $versionNode = array(
                        'isVersion' => true,
                        'isLast' => false,
                        'version' => $clusterVersion,
                        'parentUuid' => $parent['GalaxyCluster']['uuid'],
                        'children' => array(&$clusters[$i])
                    );
                    $lookup[$parent['GalaxyCluster']['id']]['children'][] = $versionNode;
                    if (!isset($lastNodeAdded[$parent['GalaxyCluster']['id']])) {
                        $lookup[$parent['GalaxyCluster']['id']]['children'][] = $lastVersionNode;
                        $lastNodeAdded[$parent['GalaxyCluster']['id']] = true;
                    }
                }
            } else {
                $tree[] = &$clusters[$i];
            }
        }

        if ($pruneRootLeaves) {
            foreach ($tree as $i => $node) {
                if (empty($node['children'])) {
                    unset($tree[$i]);
                }
            }
        }

        $tree = array(array(
            'Galaxy' => $galaxy['Galaxy'],
            'children' => array_values($tree)
        ));
        return $tree;
    }

    /**
     * convertToMISPGalaxyFormat
     *
     * @param  array $galaxy
     * @param  array $clusters
     * @return array the converted clusters into the misp-galaxy format
     *
     * Special cases:
     *  - authors: (since all clusters have their own, takes all of them)
     *  - version: Takes the higher version number of all clusters
     *  - uuid: Is actually the collection_uuid. Takes the last one
     *  - source (since all clusters have their own, takes the last one)
     *  - category (neither saved in MISP nor used)
     *  - description (not used as the description in the galaxy.json is used instead)
     */
    public function convertToMISPGalaxyFormat($galaxy, $clusters)
    {
        $converted = [];
        $converted['name'] = $galaxy['Galaxy']['name'];
        $converted['type'] = $galaxy['Galaxy']['type'];
        $converted['authors'] = [];
        $converted['version'] = 0;
        $values = [];
        $fieldsToSave = ['description', 'uuid', 'value'];
        foreach ($clusters as $i => $cluster) {
            foreach ($fieldsToSave as $field) {
                $values[$i][$field] = $cluster['GalaxyCluster'][$field];
            }
            $converted['uuid'] = $cluster['GalaxyCluster']['collection_uuid'];
            $converted['source'] = $cluster['GalaxyCluster']['source'];
            if (!empty($cluster['GalaxyCluster']['authors'])) {
                foreach ($cluster['GalaxyCluster']['authors'] as $author) {
                    if (!is_null($author) && $author != 'null') {
                        $converted['authors'][$author] = $author;
                    }
                }
            }
            $converted['version'] = max($converted['version'], $cluster['GalaxyCluster']['version']);
            foreach ($cluster['GalaxyCluster']['GalaxyElement'] as $element) {
                if (isset($values[$i]['meta'][$element['key']])) {
                    if (is_array($values[$i]['meta'][$element['key']])) {
                        $values[$i]['meta'][$element['key']][] = $element['value'];
                    } else {
                        $values[$i]['meta'][$element['key']] = [$values[$i]['meta'][$element['key']], $element['value']];
                    }
                } else {
                    $values[$i]['meta'][$element['key']] = $element['value'];
                }
            }
            foreach ($cluster['GalaxyCluster']['GalaxyClusterRelation'] as $j => $relation) {
                $values[$i]['related'][$j] = [
                    'dest-uuid' => $relation['referenced_galaxy_cluster_uuid'],
                    'type' => $relation['referenced_galaxy_cluster_type'],
                ];
                if (!empty($relation['Tag'])) {
                    foreach ($relation['Tag'] as $tag) {
                        $values[$i]['related'][$j]['tags'][] = $tag['name'];
                    }
                }
            }
        }
        $converted['authors'] = array_values($converted['authors']);
        $converted['values'] = $values;
        return $converted;
    }
}
