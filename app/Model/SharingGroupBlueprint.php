<?php
App::uses('AppModel', 'Model');
App::uses('EncryptedValue', 'Tools');

class SharingGroupBlueprint extends AppModel
{
    public $actsAs = [
        'AuditLog',
        'SysLogLogable.SysLogLogable' => [
            'roleModel' => 'Role',
            'roleKey' => 'role_id',
            'change' => 'full'
        ],
        'Containable'
    ];

    public $belongsTo = array(
        'SharingGroup',
        'Organisation' => array(
            'className' => 'Organisation',
            'foreignKey' => 'org_id'
        )
    );

    public $validFilters = [
        'org' => [
            'org_id' => 'id',
            'org_uuid' => 'uuid',
            'org_name' => 'name',
            'org_nationality' => 'nationality',
            'org_sector' => 'sector',
            'org_type' => 'type'
        ],
        'sharing_group' => [
            'sharing_group_id' => 'id',
            'sharing_group_uuid' => 'uuid'
        ]
    ];

    public $operands = [
        'OR',
        'AND',
        'NOT'
    ];

    public function beforeSave($options = array())
    {
        $this->data['SharingGroupBlueprint']['timestamp'] = time();
        $this->data['SharingGroupBlueprint']['rules'] = json_decode($this->data['SharingGroupBlueprint']['rules']);
        $this->data['SharingGroupBlueprint']['rules'] = json_encode($this->data['SharingGroupBlueprint']['rules']);
        return true;
    }

    public function afterFind($results, $primary = false)
    {
        return $results;
    }

    public function execute($sharingGroupBlueprints)
    {
        $stats = [
            'changed' => 0,
            'created' => 0,
            'failed' => 0
        ];
        $updated = $failed = 0;
        foreach ($sharingGroupBlueprints as $sharingGroupBlueprint) {
            // we create a fake user to restrict the visible sharing groups to the creator of the SharingGroupBlueprint, in case an admin wants to update it
            $fake_user = [
                'Role' => [
                    'perm_site_admin' => false
                ],
                'org_id' => $sharingGroupBlueprint['SharingGroupBlueprint']['org_id'],
                'id' => 1
            ];
            $result = $this->updateSharingGroup($sharingGroupBlueprint, $fake_user);
            foreach (array_keys($stats) as $field) {
                $stats[$field] += $result[$field];
            }

        }
        return $stats;
    }

    public function updateSharingGroup($sharingGroupBlueprint, $user)
    {
        $this->Organisation = ClassRegistry::init('Organisation');
        $data = $this->evaluateSharingGroupBlueprint($sharingGroupBlueprint, $user);
        $failed = 0;
        if (empty($sharingGroupBlueprint['SharingGroupBlueprint']['sharing_group_id'])) {
            $created = true;
            $this->SharingGroup->create();
            $org_uuid = $this->SharingGroup->Organisation->find('first', [
                'recursive' => -1,
                'conditions' => ['Organisation.id' => $sharingGroupBlueprint['SharingGroupBlueprint']['org_id']],
                'fields' => ['Organisation.uuid']
            ]);
            if (empty($org_uuid)) {
                throw new MethodNotAllowedException(__('Invalid owner organisation.'));
            }
            $org_uuid = $org_uuid['Organisation']['uuid'];
            $sg = [
                'name' => $sharingGroupBlueprint['SharingGroupBlueprint']['name'],
                'description' => __('Generated based on Sharing Group Blueprint rules'),
                'org_id' => $user['org_id'],
                'organisation_uuid' => $org_uuid,
                'releasability' => __('Generated based on Sharing Group Blueprint rules'),
                'local' => 1,
                'roaming' => 1,
                'active' => 1
            ];
            if ($this->SharingGroup->save($sg)) {
                $id = $this->SharingGroup->id;
                $sharingGroupBlueprint['SharingGroupBlueprint']['sharing_group_id'] = $id;
                $existingOrgs = [];
                $this->save($sharingGroupBlueprint);
            } else {
                $failed++;
            }

        } else {
            $created = false;
            $sg = $this->SharingGroup->find('first', [
                'recursive' => -1,
                'contain' => ['SharingGroupOrg'],
                'conditions' => [
                    'SharingGroup.id' => $sharingGroupBlueprint['SharingGroupBlueprint']['sharing_group_id']
                ]
            ]);
            $existingOrgs = [];
            $id = $sharingGroupBlueprint['SharingGroupBlueprint']['sharing_group_id'];
            if (empty($sg)) {
                $failed++;
            } else {
                $editors = [
                    $sg['SharingGroup']['org_id']
                ];
                foreach ($sg['SharingGroupOrg'] as $sgo) {
                    $existingOrgs[] = $sgo['org_id'];
                    if (!empty($sgo['extend'])) {
                        $editors[] = $sgo['org_id'];
                    }
                }
                $existingOrgs = array_unique($existingOrgs);
                $id = $sg['SharingGroup']['id'];
                // the blueprint's organisation may have lost its right to extend the group since it was added
                if (!in_array($sharingGroupBlueprint['SharingGroupBlueprint']['org_id'], $editors)) {
                    $failed++;
                }
            }
        }
        return [
            'id' => $id,
            'changed' => $failed ? false : ($this->__handleSharingGroupOrgs($existingOrgs, $data['orgs'], $id) || $created),
            'created' => $created,
            'failed' => $failed
        ];
    }

    private function __handleSharingGroupOrgs($existingOrgs, $newOrgs, $id)
    {
        $added = 0;
        $removed = 0;
        $this->Log = ClassRegistry::init('Log');
        foreach ($existingOrgs as $existingOrg) {
            if (!in_array($existingOrg, $newOrgs)) {
                $this->SharingGroup->SharingGroupOrg->deleteAll([
                    'sharing_group_id' => $id,
                    'org_id' => $existingOrg
                ], false);
                $removed++;
            }
        }
        foreach ($newOrgs as $newOrg) {
            if (!in_array($newOrg, $existingOrgs)) {
                $sgo = [
                    'sharing_group_id' => $id,
                    'org_id' => $newOrg,
                    'extend' => false
                ];
                $this->SharingGroup->SharingGroupOrg->create();
                $this->SharingGroup->SharingGroupOrg->save($sgo);
                $added++;
            }
        }
        if ($added || $removed) {
            $this->Log->create();
            $entry = array(
                'org' => 'SYSTEM',
                'model' => 'SharingGroup',
                'model_id' => $id,
                'email' => 'SYSTEM',
                'action' => 'execute_blueprint',
                'user_id' => 0,
                'title' => 'Updated the sharing group.',
                'change' => __('Updated sharing group. Added %s and removed %s organisations', $added, $removed)
            );
            $this->Log->saveOrFailSilently($entry);
            return true;
        }
        return false;
    }

    // Walking on water and developing software from a specification are easy if both are frozen - Edward V Berard
    public function evaluateSharingGroupBlueprint($sharingGroupBlueprint, $user)
    {
        $data = [];
        $rules = json_decode($sharingGroupBlueprint['SharingGroupBlueprint']['rules'], true);
        $data = $this->__recursiveEvaluate($user, $rules, 'OR');
        return $data;
    }

    private function __recursiveEvaluate($user, $rules, $operand)
    {
        if (!empty($rules)) {
            $data = [];
            foreach ($rules as $key => $value) {
                if (in_array($key, $this->operands)) {
                    if ($operand === 'NOT') {
                        throw new MethodNotAllowedException(__('Boolean branches within a NOT branch are not supported.'));
                    }
                    $temp = $this->__recursiveEvaluate($user, $rules[$key], $key);
                } else {
                    $negation = $operand === 'NOT';
                    $temp = $this->__evaluateLeaf($user, $key, $value, $negation);
                }
                if ($operand === 'OR') {
                    if (!isset($data['orgs'])) {
                        $data['orgs'] = [];
                    }
                    $data['orgs'] = array_merge(
                        $data['orgs'],
                        isset($temp['orgs']) ? $temp['orgs'] : []
                    );
                } else if ($operand === 'AND' || $operand === 'NOT') {
                    if (!isset($data['orgs'])) {
                        $data['orgs'] = $temp['orgs'];
                    } else {
                        $data['orgs'] = array_intersect($data['orgs'], $temp['orgs']);
                    }
                }
            }
        }
        return $data;
    }

    private function __evaluateLeaf($user, $key, $value, $negation = false)
    {
        if (substr($key, 0, strlen('org')) === 'org') {
            return $this->__evaluateOrgLeaf(
                $user,
                substr($key, (strlen('org_'))),
                $value,
                $negation
            );
        } else if (substr($key, 0, strlen('sharing_group')) === 'sharing_group') {
            return $this->__evaluateSGLeaf(
                $user,
                substr($key, (strlen('sharing_group_'))),
                $value,
                $negation
            );
        }
        return [];
    }

    private function __evaluateOrgLeaf($user, $key, $value, $negation)
    {
        if (in_array($key, $this->validFilters['org'])) {
            $conditions = [$key => $value];
            if ($negation) {
                $conditions = ['NOT' => $conditions];
            }
            $orgs = $this->SharingGroup->Organisation->find('list', [
                'fields' => ['id', 'id'],
                'recursive' => -1,
                'conditions' => $conditions
            ]);
            $orgs = array_values($orgs);
            if (empty($orgs)) {
                $orgs = [-1];
            }
            return [
                'orgs' => $orgs
            ];
        }
        return [];
    }

    private function __evaluateSGLeaf($user, $key, $value, $negation)
    {
        $orgs = [];
        if (in_array($key, $this->validFilters['sharing_group'])) {
            $conditions = [$key => $value];
            if ($negation) {
                $conditions = ['NOT' => $conditions];
            }
            $sgs = $this->SharingGroup->find('all', [
                'fields' => ['id', 'uuid', 'name', 'org_id'],
                'contain' => ['SharingGroupOrg.org_id'],
                'recursive' => -1,
                'conditions' => $conditions
            ]);
            foreach ($sgs as $sg) {
                if ($this->SharingGroup->checkIfAuthorised($user, $sg['SharingGroup']['id'])) {
                    $orgs[$sg['SharingGroup']['org_id']] = true;
                    foreach ($sg['SharingGroupOrg'] as $sgo) {
                        $orgs[$sgo['org_id']] = true;
                    }
                }
            }
            $orgs = array_keys($orgs);
            if (empty($orgs)) {
                $orgs = [-1];
            }
            return [
                'orgs' => $orgs
            ];
        }
        return [];
    }

    /**
     * What the rules card says beside the rules: how many organisations each
     * top-level condition selects, evaluated as $user, and what each value a
     * filter names stands for.
     *
     * @param array $sharingGroupBlueprint
     * @param array $user
     * @return array ['branches' => [key => int|null], 'values' => [filter => [lowercased value => facts]]]
     */
    public function ruleFacts(array $sharingGroupBlueprint, array $user)
    {
        $facts = ['branches' => [], 'values' => []];
        $rules = json_decode((string)$sharingGroupBlueprint['SharingGroupBlueprint']['rules'], true);
        if (!is_array($rules)) {
            return $facts;
        }
        foreach ($rules as $key => $value) {
            try {
                $orgs = $this->__recursiveEvaluate($user, [$key => $value], 'OR')['orgs'] ?? [];
                $facts['branches'][$key] = count(array_filter(array_unique(array_map('intval', $orgs)), function ($id) {
                    return $id > 0;
                }));
            } catch (Exception $e) {
                $facts['branches'][$key] = null;
            }
        }

        $named = [];
        $collect = function (array $node) use (&$collect, &$named) {
            foreach ($node as $key => $value) {
                if (in_array($key, $this->operands, true)) {
                    if (is_array($value)) {
                        $collect($value);
                    }
                    continue;
                }
                foreach ((array)$value as $item) {
                    if (is_scalar($item) && (string)$item !== '') {
                        $named[$key][] = (string)$item;
                    }
                }
            }
        };
        $collect($rules);

        $Organisation = $this->SharingGroup->Organisation;
        foreach ($this->validFilters['org'] as $filter => $column) {
            if (empty($named[$filter])) {
                continue;
            }
            $values = array_values(array_unique($named[$filter]));
            if (in_array($column, ['id', 'uuid', 'name'], true)) {
                $orgs = $Organisation->find('all', [
                    'recursive' => -1,
                    'conditions' => ['Organisation.' . $column => $values],
                    'fields' => ['Organisation.id', 'Organisation.uuid', 'Organisation.name', 'Organisation.local'],
                ]);
                foreach ($orgs as $org) {
                    $facts['values'][$filter][mb_strtolower((string)$org['Organisation'][$column])] = ['org' => $org['Organisation']];
                }
                continue;
            }
            $counts = $Organisation->find('all', [
                'recursive' => -1,
                'conditions' => ['Organisation.' . $column => $values],
                'fields' => ['Organisation.' . $column, 'COUNT(Organisation.id) AS org_count'],
                'group' => ['Organisation.' . $column],
            ]);
            foreach ($counts as $count) {
                $stored = (string)$count['Organisation'][$column];
                $facts['values'][$filter][mb_strtolower($stored)] = [
                    'count' => (int)$count[0]['org_count'],
                    'country_code' => $column === 'nationality' ? $Organisation->getCountryCode($stored) : null,
                ];
            }
        }

        foreach ($this->validFilters['sharing_group'] as $filter => $column) {
            if (empty($named[$filter])) {
                continue;
            }
            $sgs = $this->SharingGroup->find('all', [
                'recursive' => -1,
                'conditions' => ['SharingGroup.' . $column => array_values(array_unique($named[$filter]))],
                'fields' => ['SharingGroup.id', 'SharingGroup.uuid', 'SharingGroup.name', 'SharingGroup.org_id'],
                'contain' => ['SharingGroupOrg.org_id'],
            ]);
            foreach ($sgs as $sg) {
                $orgIds = array_column($sg['SharingGroupOrg'], 'org_id');
                $orgIds[] = $sg['SharingGroup']['org_id'];
                $facts['values'][$filter][mb_strtolower((string)$sg['SharingGroup'][$column])] = [
                    'sg' => ['id' => (int)$sg['SharingGroup']['id'], 'name' => $sg['SharingGroup']['name']],
                    'count' => count(array_filter(array_unique(array_map('intval', $orgIds)), function ($id) {
                        return $id > 0;
                    })),
                    // __evaluateSGLeaf() skips a group the evaluating organisation cannot see.
                    'visible' => $this->SharingGroup->checkIfAuthorised($user, $sg['SharingGroup']['id']),
                ];
            }
        }
        return $facts;
    }

    /**
     * What the index shows of each blueprint, evaluated as its owner the way
     * a run evaluates it: the shape of its rules, the organisations they
     * select, and the sharing group it keeps against them.
     *
     * @param array $blueprints index rows, SharingGroupBlueprint (and SharingGroup)
     * @return array blueprint id => [
     *   'conditions' => int, 'filters' => [filter key => values named],
     *   'selects' => ['count', 'local']|null (null: rules cannot be evaluated),
     *   'group' => 'none'|'missing'|'live', 'members' => int|null,
     *   'add' => int|null, 'remove' => int|null]
     */
    public function indexFacts(array $blueprints)
    {
        $realIds = function (array $ids) {
            return array_values(array_unique(array_filter(array_map('intval', $ids), function ($id) {
                return $id > 0;
            })));
        };
        $sgIds = array_values(array_filter(array_map('intval', Hash::extract($blueprints, '{n}.SharingGroupBlueprint.sharing_group_id'))));
        $members = [];
        $existing = [];
        if (!empty($sgIds)) {
            $existing = array_flip(array_map('intval', $this->SharingGroup->find('column', [
                'conditions' => ['SharingGroup.id' => $sgIds],
                'fields' => ['SharingGroup.id'],
            ])));
            $rows = $this->SharingGroup->SharingGroupOrg->find('all', [
                'recursive' => -1,
                'conditions' => ['SharingGroupOrg.sharing_group_id' => array_keys($existing), 'SharingGroupOrg.org_id >' => 0],
                'fields' => ['SharingGroupOrg.sharing_group_id', 'SharingGroupOrg.org_id'],
            ]);
            foreach ($rows as $row) {
                $members[(int)$row['SharingGroupOrg']['sharing_group_id']][] = (int)$row['SharingGroupOrg']['org_id'];
            }
        }
        $Organisation = $this->SharingGroup->Organisation;
        $facts = [];
        foreach ($blueprints as $blueprint) {
            $b = $blueprint['SharingGroupBlueprint'];
            $rules = json_decode((string)($b['rules'] ?? ''), true);
            $rules = is_array($rules) ? $rules : [];
            $filters = [];
            $walk = function (array $node) use (&$walk, &$filters) {
                foreach ($node as $key => $value) {
                    if (in_array($key, $this->operands, true)) {
                        $walk(is_array($value) ? $value : []);
                        continue;
                    }
                    $filters[$key] = ($filters[$key] ?? 0) + count((array)$value);
                }
            };
            $walk($rules);

            $owner = ['Role' => ['perm_site_admin' => false], 'org_id' => $b['org_id'], 'id' => 1];
            try {
                $wanted = $realIds($this->__recursiveEvaluate($owner, $rules, 'OR')['orgs'] ?? []);
                $selects = [
                    'count' => count($wanted),
                    'local' => empty($wanted) ? 0 : $Organisation->find('count', [
                        'recursive' => -1,
                        'conditions' => ['Organisation.id' => $wanted, 'Organisation.local' => 1],
                    ]),
                ];
            } catch (Exception $e) {
                $wanted = null;
                $selects = null;
            }

            $sgId = (int)($b['sharing_group_id'] ?? 0);
            $group = $sgId === 0 ? 'none' : (isset($existing[$sgId]) ? 'live' : 'missing');
            $current = $group === 'live' ? ($members[$sgId] ?? []) : null;
            $facts[(int)$b['id']] = [
                'conditions' => count($rules),
                'filters' => $filters,
                'selects' => $selects,
                'group' => $group,
                'members' => $current === null ? null : count($current),
                'add' => $current === null || $wanted === null ? null : count(array_diff($wanted, $current)),
                'remove' => $current === null || $wanted === null ? null : count(array_diff($current, $wanted)),
            ];
        }
        return $facts;
    }

    public function validateBlueprintPermissions($sg, $user)
    {
        if ($user['Role']['perm_site_admin']) {
            // site admins can do anything
            return true;
        }
        // creating a new sharing group, always allowed
        if (!empty($sg['sharing_group_id'])) {
            if (!$this->SharingGroup->checkIfAuthorisedExtend($user, $sg['sharing_group_id'])) {
                return false;
            }
        }
        return true;
    }
}
