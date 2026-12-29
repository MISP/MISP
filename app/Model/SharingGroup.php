<?php
App::uses('AppModel', 'Model');
App::uses('Server', 'Model');

/**
 * @property SharingGroupOrg $SharingGroupOrg
 * @property SharingGroupServer $SharingGroupServer
 * @property Organisation $Organisation
 * @property Event $Event
 * @property MispAttribute $Attribute
 */
class SharingGroup extends AppModel
{
    public $actsAs = array(
        'AuditLog',
            'Containable',
            'SysLogLogable.SysLogLogable' => array( // TODO Audit, logable
                    'roleModel' => 'SharingGroup',
                    'roleKey' => 'sharing_group_id',
                    'change' => 'full'
            ),
    );

    public $validate = array(
        'name' => array(
            'unique' => array(
                'rule' => 'isUnique',
                'message' => 'A sharing group with this name already exists.'
            ),
            'valueNotEmpty' => array(
                'rule' => array('valueNotEmpty'),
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
        )
    );

    public $hasMany = array(
        'SharingGroupOrg' => array(
            'className' => 'SharingGroupOrg',
            'foreignKey' => 'sharing_group_id',
            'dependent' => true,    // cascade deletes
        ),
        'SharingGroupServer' => array(
            'className' => 'SharingGroupServer',
            'foreignKey' => 'sharing_group_id',
            'dependent' => true,    // cascade deletes
        ),
        'Event',
        'Attribute' => [
            'className' => 'MispAttribute',
            'foreignKey' => 'sharing_group_id',
            'dependent' => false,
        ],
    );

    public $belongsTo = array(
        'Organisation' => array(
            'className' => 'Organisation',
            'foreignKey' => 'org_id',
        )
    );

    private $__sgAuthorisationCache = array(
        'save' => array(),
        'access' => array()
    );

    private $authorizedIds = [];

    /**
     * Memoisation of captureSG() results, keyed by user, server, sharing group uuid and the incoming modified date.
     * captureSG is invoked once per sharing group distributed element of an event, always with the same blob,
     * so without this the same sharing group is re-resolved for every attribute and object.
     *
     * @var array
     */
    private $__capturedSGCache = array();
    /** @var array|null While a pull or a feed captures data: whether the link is internal, and the remote's org id */
    private static $remoteCapture = null;

    public function beforeValidate($options = array())
    {
        if (empty($this->data['SharingGroup']['uuid'])) {
            $this->data['SharingGroup']['uuid'] = CakeText::uuid();
        } else {
            $this->data['SharingGroup']['uuid'] = strtolower($this->data['SharingGroup']['uuid']);
        }
        $date = date('Y-m-d H:i:s');
        if (empty($this->data['SharingGroup']['created'])) {
            $this->data['SharingGroup']['created'] = $date;
        }
        if (!isset($this->data['SharingGroup']['active'])) {
            $this->data['SharingGroup']['active'] = 0;
        }
        $this->data['SharingGroup']['modified'] = $date;
        if (!isset($this->data['SharingGroup']['id']) && $this->hasAny(['SharingGroup.name' => $this->data['SharingGroup']['name']])) {
            $this->data['SharingGroup']['name'] = $this->data['SharingGroup']['name'] . '_' . mt_rand(0, 9999);
        }
        return true;
    }

    public function beforeDelete($cascade = false)
    {
        if ($this->Event->hasAny(['sharing_group_id' => $this->id])) {
            return false;
        }
        if ($this->Attribute->hasAny(['sharing_group_id' => $this->id])) {
            return false;
        }
        if ($this->Attribute->Object->hasAny(['sharing_group_id' => $this->id])) {
            return false;
        }
        if ($this->Event->EventReport->hasAny(['sharing_group_id' => $this->id])) {
            return false;
        }
        return true;
    }

    /**
     * Returns a list of all sharing groups that the user is allowed to see.
     * Scope can be:
     *  - full: Entire SG object with all organisations and servers attached
     *  - simplified: Just important fields from SG, organisations and servers
     *  - sharing_group: specific scope that fetch just necessary information for generating distribution graph
     *  - name: array in ID => name format
     *  - uuid: array in ID => uuid format
     *
     * @param array $user
     * @param string|false $scope
     * @param bool $active If true, return only active sharing groups
     * @param int|array|false $id
     * @return array
     */
    public function fetchAllAuthorised(array $user, $scope = false, $active = false, $id = false)
    {
        $authorizedIds = $this->authorizedIds($user);
        if ($authorizedIds === [-1]) { // hack
            return [];
        }

        if ($id) {
            $id = self::idFromInput($id);
            if ($id === false || !in_array($id, array_map('intval', $authorizedIds), true)) {
                return []; // user is not authorized to see that sharing group
            }
            $conditions['SharingGroup.id'] = $id;
        } else {
            $conditions = ['SharingGroup.id' => $authorizedIds];
        }
        if ($active !== false) {
            $conditions['SharingGroup.active'] = $active;
        }
        if ($scope === 'full') {
            $sgs = $this->find('all', array(
                'contain' => array('SharingGroupServer' => array('Server'), 'SharingGroupOrg' => array('Organisation'), 'Organisation'),
                'conditions' => $conditions,
                'order' => 'SharingGroup.name ASC'
            ));
            return $sgs;
        } elseif ($scope === 'simplified') {
            $fieldsOrg = array('id', 'name', 'uuid');
            $fieldsServer = array('id', 'url', 'name');
            //$permissionTree = ($user['Role']['perm_site_admin'] || $user['Role']['perm_sync']) ? 1 : 0;
            //Temporary fix: read only users used for pulling were stripping organisation data from sharing groups
            $permissionTree = 1;
            $fieldsSharingGroup = array(
                array(
                    'fields' => array(
                        'SharingGroup.id',
                        'SharingGroup.uuid',
                        'SharingGroup.modified',
                        'SharingGroup.name',
                        'SharingGroup.releasability',
                        'SharingGroup.description',
                        'SharingGroup.org_id'
                    ),
                    'contain' => array()
                ),
                array(
                    'fields' => array('SharingGroup.*'),
                    'contain' => array(
                        'SharingGroupOrg',
                        'SharingGroupServer',
                    )
                )
            );
            $sgs = $this->find('all', array(
                'contain' => $fieldsSharingGroup[$permissionTree]['contain'],
                'conditions' => $conditions,
                'fields' => $fieldsSharingGroup[$permissionTree]['fields'],
                'order' => 'SharingGroup.name ASC'
            ));
            return $this->appendOrgsAndServers($sgs, $fieldsOrg, $fieldsServer);
        } elseif ($scope === 'distribution_graph') {
            // Specific scope that fetch just necessary information for distribution graph
            // @see DistributionGraphTool
            $canSeeOrgs = $user['Role']['perm_sharing_group'] || !Configure::read('Security.hide_organisations_in_sharing_groups');
            $sgs = $this->find('all', array(
                'contain' => $canSeeOrgs ? ['SharingGroupOrg' => ['org_id']] : [],
                'conditions' => $conditions,
                'fields' => ['SharingGroup.id', 'SharingGroup.name', 'SharingGroup.org_id'],
                'order' => 'SharingGroup.name ASC'
            ));
            if ($canSeeOrgs) {
                return $this->appendOrgsAndServers($sgs, ['id', 'name'], []);
            }
            foreach ($sgs as &$sg) {
                $sg['SharingGroupOrg'] = [];
            }
            return $sgs;
        } elseif ($scope === 'name') {
            $sgs = $this->find('list', array(
                'recursive' => -1,
                'fields' => array('SharingGroup.id', 'SharingGroup.name'),
                'order' => 'SharingGroup.id ASC',
                'conditions' => $conditions,
            ));
            return $sgs;
        } elseif ($scope === 'uuid') {
            $sgs = $this->find('list', array(
                'recursive' => -1,
                'fields' => array('SharingGroup.id', 'SharingGroup.uuid'),
                'conditions' => $conditions,
            ));
            return $sgs;
        }
        throw new InvalidArgumentException("Invalid scope $scope");
    }

    /**
     * @param array $sharingGroups
     * @param array|null $orgFields
     * @param array|null $serverFields
     * @return array
     */
    private function appendOrgsAndServers(array $sharingGroups, $orgFields = null, $serverFields = null)
    {
        $orgsToFetch = [];
        $serverToFetch = [];
        foreach ($sharingGroups as $sg) {
            if (isset($sg['SharingGroup']['org_id'])) {
                $orgsToFetch[$sg['SharingGroup']['org_id']] = true;
            }
            if (isset($sg['SharingGroupOrg'])) {
                foreach ($sg['SharingGroupOrg'] as $sgo) {
                    $orgsToFetch[$sgo['org_id']] = true;
                }
            }
            if (isset($sg['SharingGroupServer'])) {
                foreach ($sg['SharingGroupServer'] as $sgs) {
                    if ($sgs['server_id'] == 0) { // local server
                        continue;
                    }
                    $serverToFetch[$sgs['server_id']] = true;
                }
            }
        }

        $orgsById = [];
        if (!empty($orgsToFetch)) {
            $orgs = $this->Organisation->find('all', [
                'recursive' => -1,
                'fields' => $orgFields,
                'conditions' => ['id' => array_keys($orgsToFetch)],
            ]);
            $orgsById = array_column(array_column($orgs, 'Organisation'), null, 'id');
        }

        $serversById = [];
        if (!empty($serverToFetch)) {
            $servers = $this->SharingGroupServer->Server->find('all', [
                'recursive' => -1,
                'fields' => $serverFields,
                'conditions' => ['id' => array_keys($serverToFetch)],
            ]);
            $serversById = array_column(array_column($servers, 'Server'), null, 'id');
        }

        foreach ($sharingGroups as &$sg) {
            if (isset($sg['SharingGroup']['org_id']) && isset($orgsById[$sg['SharingGroup']['org_id']])) {
                $sg['Organisation'] = $orgsById[$sg['SharingGroup']['org_id']];
            }

            if (isset($sg['SharingGroupOrg'])) {
                foreach($sg['SharingGroupOrg'] as &$sgo) {
                    if (isset($orgsById[$sgo['org_id']])) {
                        $sgo['Organisation'] = $orgsById[$sgo['org_id']];
                    }
                }
            }
            if (isset($sg['SharingGroupServer'])) {
                foreach($sg['SharingGroupServer'] as &$sgs) {
                    if (isset($serversById[$sgs['server_id']])) {
                        $sgs['Server'] = $serversById[$sgs['server_id']];
                    }
                }
            }
        }

        return $sharingGroups;
    }

    /**
     * Who can create a new sharing group with the elements pre-defined (via REST for example)?
     * 1. site admins
     * 2. Sharing group enabled users
     *   a. as long as they are creator or extender of the SG object
     * 3. Sync users
     *  a. as long as they are at least users of the SG (they can circumvent the extend rule to
     *     avoid situations where no one can create / edit an SG on an instance after a push)
     * @param array $user
     * @param array $sg
     * @return bool
     */
    private function checkIfAuthorisedToSave(array $user, array $sg)
    {
        if (isset($sg[0])) {
            $sg = $sg[0];
        }
        if ($user['Role']['perm_site_admin']) {
            return true;
        }
        if (!$user['Role']['perm_sharing_group']) {
            return false;
        }
        // First let us find out if we already have the SG
        $local = empty($sg['uuid']) ? null : $this->find('first', array(
            'recursive' => -1,
            'conditions' => array('uuid' => $sg['uuid']),
            'fields' => ['id'],
        ));
        if (empty($local)) {
            $orgCheck = false;
            $serverCheck = false;
            if (isset($sg['SharingGroupOrg'])) {
                foreach ($sg['SharingGroupOrg'] as $org) {
                    if (isset($org['Organisation'][0])) {
                        $org['Organisation'] = $org['Organisation'][0];
                    }
                    if ($org['Organisation']['uuid'] == $user['Organisation']['uuid']) {
                        if ($user['Role']['perm_sync'] || $org['extend'] == 1) {
                            $orgCheck = true;
                            break;
                        }
                    }
                }
            }
            if (!empty($sg['SharingGroupServer'])) {
                foreach ($sg['SharingGroupServer'] as $server) {
                    if (isset($server['Server'][0])) {
                        $server['Server'] = $server['Server'][0];
                    }
                    if (Server::isLocalInstanceUrl($server['Server']['url'] ?? null)) {
                        $serverCheck = true;
                        if ($user['Role']['perm_sync'] && $server['all_orgs']) {
                            $orgCheck = true;
                        }
                    }
                }
            } else {
                $serverCheck = true;
            }
            if ($serverCheck && $orgCheck) {
                return true;
            }
        } else {
            return $this->checkIfAuthorisedExtend($user, $local['SharingGroup']['id']);
        }
        return false;
    }

    // Who is authorised to extend a sharing group?
    // 1. Site admins
    // 2. Sharing group permission enabled users that:
    //    a. Belong to the organisation that created the SG
    //    b. Have an organisation entry in the SG with the extend flag set
    // 3. Sync users that can see an SG received through sync (not local)
    public function checkIfAuthorisedExtend(array $user, $id)
    {
        if ($user['Role']['perm_site_admin']) {
            return true;
        }
        if (!$user['Role']['perm_sharing_group']) {
            return false;
        }
        if ($this->checkIfOwner($user, $id)) {
            return true;
        }
        $sg = $this->find('first', [
            'recursive' => -1,
            'conditions' => ['SharingGroup.id' => $id],
            'fields' => ['local'],
        ]);
        if (empty($sg)) {
            return false;
        }
        if ($user['Role']['perm_sync'] && empty($sg['SharingGroup']['local'])) {
            if ($this->checkIfAuthorised($user, $id)) {
                return true;
            }
        }

        return $this->SharingGroupOrg->hasAny(array(
            'sharing_group_id' => $id,
            'org_id' => $user['org_id'],
            'extend' => 1,
        ));
    }

    public function checkIfExists($uuid)
    {
        return $this->hasAny(['SharingGroup.uuid' => $uuid]);
    }

    /**
     * Returns true if the SG exists and the user is allowed to see it
     * @param array $user
     * @param int|string $id SG ID or UUID
     * @param bool $adminCheck
     * @return bool|mixed
     */
    public function checkIfAuthorised($user, $id, $adminCheck = true)
    {
        $adminCheck = (bool)$adminCheck;
        $isUuid = is_string($id) && Validation::uuid($id);
        if (!$isUuid) {
            // A float would read a truncated cache key and be rounded by the database
            $id = self::idFromInput($id);
            if ($id === false) {
                return false;
            }
        }
        if (isset($this->__sgAuthorisationCache['access'][$adminCheck][$id])) {
            return $this->__sgAuthorisationCache['access'][$adminCheck][$id];
        }
        if ($isUuid) {
            $sgid = $this->find('first', array(
                'conditions' => array('SharingGroup.uuid' => $id),
                'recursive' => -1,
                'fields' => array('SharingGroup.id')
            ));
            if (empty($sgid)) {
                return false;
            }
            $uuid = $id;
            $id = $sgid['SharingGroup']['id'];
        } else {
            if (!$this->exists($id)) {
                return false;
            }
        }
        if (!isset($user['id'])) {
            throw new MethodNotAllowedException('Invalid user.');
        }
        $sg_org_id = $this->find('first', [
            'recursive' => -1,
            'fields' => ['SharingGroup.org_id'],
            'conditions' => ['SharingGroup.id' => $id]
        ]);
        $authorized = ($adminCheck && $user['Role']['perm_site_admin']) ||
            $user['org_id'] === $sg_org_id['SharingGroup']['org_id'] ||
            $this->SharingGroupServer->checkIfAuthorised($id) ||
            $this->SharingGroupOrg->checkIfAuthorised($id, $user['org_id']);
        $this->__sgAuthorisationCache['access'][$adminCheck][$id] = $authorized;
        if (isset($uuid)) {
            // If uuid was provided, cache also result by UUID to make check faster
            $this->__sgAuthorisationCache['access'][$adminCheck][$uuid] = $authorized;
        }
        return $authorized;
    }

    /**
     * A sharing group id from request data as a positive integer, or false
     *
     * @param mixed $id
     * @return int|false
     */
    public static function idFromInput($id)
    {
        if (is_string($id) && ctype_digit($id)) {
            $id = (int)$id;
        }
        return is_int($id) && $id > 0 ? $id : false;
    }

    /**
     * The id under which data from request may be stored in the sharing group it names, or false
     *
     * @param array $user
     * @param mixed $id
     * @return int|false
     */
    public function authorisedIdFromInput(array $user, $id)
    {
        $id = self::idFromInput($id);
        return $id !== false && $this->checkIfAuthorised($user, $id) ? $id : false;
    }

    /**
     * An element shared with a sharing group the user may not use falls back to distribution 0,
     * as Event::captureSGForElement() does for imports
     *
     * @param array $user
     * @param array $element
     * @return array
     */
    public function restrictElementToUsableGroup(array $user, array $element)
    {
        if (!isset($element['distribution']) || $element['distribution'] != 4) {
            return $element;
        }
        $id = $this->authorisedIdFromInput($user, $element['sharing_group_id'] ?? null);
        if ($id === false) {
            $element['distribution'] = 0;
            $element['sharing_group_id'] = 0;
        } else {
            $element['sharing_group_id'] = $id;
        }
        return $element;
    }

    /**
     * Whether $user is allowed to place data into the sharing group $id.
     *
     * The single authority for that question. Every caller that needs to decide
     * whether a submitted sharing_group_id may be used should come through here
     * rather than reimplementing it - the check had drifted across four
     * controller actions and two model backstops, and each copy had to be fixed
     * separately.
     *
     * An empty id is refused rather than waved through. fetchAllAuthorised()
     * reads a falsy id as "no filter" and answers with the user's entire
     * authorised list, so asking it about a sharing group that was never
     * supplied returns a non-empty result - and therefore "yes" - for anyone who
     * belongs to any sharing group at all. That is a fail-open answer to a
     * question nobody asked; callers that have no id do not have authorisation.
     *
     * @param array $user
     * @param int|string|null $id
     * @return bool
     */
    public function canUse(array $user, $id)
    {
        // A JSON true would match any authorised list loosely and read as group 1
        $id = self::idFromInput($id);
        if ($id === false) {
            return false;
        }
        return !empty($this->fetchAllAuthorised($user, 'name', true, $id));
    }

    /**
     * Returns true if the SG exists and the user is allowed to see it, from the parent element
     * @param array $user
     * @param array $element Parent element containing the SG data
     * @return bool|str
     * @throws MethodNotAllowedException
     */
    public function checkIfCanBeUsed($user, $isRest, $element, $modelKey=false)
    {
        $object = !empty($modelKey) ? $element[$modelKey] : $element;
        $sharingGroupId = isset($object['sharing_group_id']) ? $object['sharing_group_id'] : null;
        if ($user['Role']['perm_sync'] && $isRest) {
            if (isset($object['SharingGroup'])) {
                if (!isset($object['SharingGroup']['uuid'])) {
                    return __('Invalid Sharing Group or not authorised.');
                } else {
                    if (
                        $this->checkIfExists($object['SharingGroup']['uuid']) &&
                        !$this->checkIfAuthorised($user, $object['SharingGroup']['uuid'])
                    ) {
                        return __('Invalid Sharing Group or not authorised (Sync user is not contained in the Sharing group).');
                    }
                }
            } else if (!$this->canUse($user, $sharingGroupId)) {
                return __('Invalid Sharing Group or not authorised.');
            }
        } else {
            if (!$this->canUse($user, $sharingGroupId)) {
                return __('Invalid Sharing Group or not authorised.');
            }
        }
        return true;
    }

    /**
     * Returns sharing groups IDs that the user is allowed to see it
     * @param array $user
     * @param bool $useCache
     * @return int[]
     */
    public function authorizedIds(array $user, $useCache = true)
    {
        $cacheKey = "{$user['Role']['perm_site_admin']}-{$user['org_id']}";
        if ($useCache && isset($this->authorizedIds[$cacheKey])) {
            return $this->authorizedIds[$cacheKey];
        }

        if ($user['Role']['perm_site_admin']) {
            $sgids = $this->find('column', [
                'fields' => ['id'],
            ]);
            $sgids = array_map('intval', $sgids);
        } else {
            $sgids = array_unique(array_merge(
                $this->SharingGroupServer->fetchAllAuthorised(),
                $this->SharingGroupOrg->fetchAllAuthorised($user['org_id'])
            ), SORT_REGULAR);
        }
        if (empty($sgids)) {
            $sgids = [-1];
        }
        if ($useCache) {
            $this->authorizedIds[$cacheKey] = $sgids;
        }
        return $sgids;
    }

    /**
     * @param array $user
     * @param string|int $id Sharing group ID or UUID
     * @return bool False if sharing group doesn't exists or user org is not sharing group owner
     */
    public function checkIfOwner(array $user, $id)
    {
        if (!isset($user['id'])) {
            throw new MethodNotAllowedException('Invalid user.');
        }
        $sg = $this->find('first', array(
            'conditions' => Validation::uuid($id) ? ['SharingGroup.uuid' => $id] : ['SharingGroup.id' => $id],
            'recursive' => -1,
            'fields' => array('org_id'),
        ));
        if (empty($sg)) {
            return false;
        }
        if ($user['Role']['perm_site_admin']) {
            return true;
        }
        return $sg['SharingGroup']['org_id'] == $user['org_id'];
    }

    /**
     * Get all organisation ids that can see a SG.
     * @param int $id Sharing group ID
     * @return array|bool
     */
    public function getOrgsWithAccess($id)
    {
        $sg = $this->find('first', array(
            'conditions' => array('SharingGroup.id' => $id),
            'recursive' => -1,
            'fields' => array('id', 'org_id'),
            'contain' => array(
                'SharingGroupOrg' => array('fields' => array('id', 'org_id')),
                'SharingGroupServer' => array('fields' => array('id', 'server_id', 'all_orgs')),
            )
        ));
        if (empty($sg)) {
            return array();
        }
        // if the current server is marked as "all orgs" in the sharing group, just return true
        foreach ($sg['SharingGroupServer'] as $sgs) {
            if ($sgs['server_id'] == 0) {
                if ($sgs['all_orgs']) {
                    return true;
                }
            }
        }
        // return a list of arrays with all organisations tied to the SG.
        return array_column($sg['SharingGroupOrg'], 'org_id');
    }

    public function checkIfServerInSG($sg, $server)
    {
        $conditional = false;
        if (isset($sg['SharingGroupServer']) && !empty($sg['SharingGroupServer']) && (empty($sg['SharingGroup']['roaming']) && empty($sg['roaming']))) {
            foreach ($sg['SharingGroupServer'] as $s) {
                if ($s['server_id'] == $server['Server']['id']) {
                    if ($s['all_orgs']) {
                        return true;
                    } else {
                        $conditional = true;
                    }
                }
            }
            if ($conditional === false && empty($server['Server']['internal'])) {
                return false;
            }
        }
        if (isset($sg['SharingGroupOrg']) && !empty($sg['SharingGroupOrg'])) {
            foreach ($sg['SharingGroupOrg'] as $org) {
                if (isset($org['Organisation']['uuid'], $server['RemoteOrg']['uuid']) && $org['Organisation']['uuid'] === $server['RemoteOrg']['uuid']) {
                    return true;
                }
            }
        }
        return false;
    }

    /*
     * Capture a sharing group
     * Return false if something goes wrong
     * Return an integer with the sharing group's ID, irregardless of the need to update or not
     *
     * @param array $sg
     * @param array $user
     * @param array $server
     * @param bool $createLocal Create a new SG as local: not updatable by sync
     * @return int || false
     */
    public function captureSG($sg, $user, $server = false, $createLocal = false)
    {
        $syncLocal = false;
        if (!empty($server) && !empty($server['Server']['local'])) {
            $syncLocal = true;
        }
        $cacheKey = null;
        if (!empty($sg['uuid'])) {
            $cacheKey = (isset($user['id']) ? $user['id'] : '') . '|' .
                (!empty($server['Server']['id']) ? $server['Server']['id'] : '') . '|' .
                $sg['uuid'] . '|' .
                (isset($sg['modified']) ? $sg['modified'] : '');
            if (array_key_exists($cacheKey, $this->__capturedSGCache)) {
                return $this->__capturedSGCache[$cacheKey];
            }
        }
        $existingSG = !isset($sg['uuid']) ? null : $this->find('first', array(
                'recursive' => -1,
                'conditions' => array('SharingGroup.uuid' => $sg['uuid']),
                'contain' => array(
                    'Organisation',
                    'SharingGroupServer' => array('Server'),
                    'SharingGroupOrg' => array('Organisation')
                )
        ));
        $forceUpdate = false;
        if (empty($existingSG)) {
            if (!$user['Role']['perm_sharing_group']) {
                return false;
            }
            $sg_id = $this->captureSGNew($user, $sg, $syncLocal, $createLocal);
            if ($sg_id === false) {
                return false;
            }
        } else {
            $existingCaptureResult = $this->captureSGExisting($user, $existingSG, $sg);
            if ($existingCaptureResult !== true) {
                if ($cacheKey !== null) {
                    $this->__capturedSGCache[$cacheKey] = $existingCaptureResult;
                }
                return $existingCaptureResult;
            }
            $sg_id = $existingSG['SharingGroup']['id'];
            $forceUpdate = true;
        }
        unset($sg['Organisation']);
        $updateOrgDetails = $forceUpdate && $this->__mayUpdateOrgDetails($user);
        $creatorOrgFound = $this->captureSGOrgs($user, $sg, $sg_id, $forceUpdate, $updateOrgDetails);
        $creatorOrgFound = $this->captureSGServers($user, $sg, $sg_id, $forceUpdate) || $creatorOrgFound;
        // A non-admin who creates a group must be in it, or they could not see or manage it
        $createdHere = $createLocal && empty($existingSG) && !$user['Role']['perm_site_admin'];
        if (!$creatorOrgFound && (!empty($server) || $createdHere)) {
            $this->captureCreatorOrg($user, $sg_id);
        }
        if (!empty($existingSG)) {
            if ($cacheKey !== null) {
                $this->__capturedSGCache[$cacheKey] = $existingSG[$this->alias]['id'];
            }
            return $existingSG[$this->alias]['id'];
        }
        if ($cacheKey !== null) {
            $this->__capturedSGCache[$cacheKey] = $this->id;
        }
        return $this->id;
    }

    /**
     * Pulls and feeds run as the admin who started them, so the role cannot tell their data from the
     * admin's own: they capture through here.
     *
     * @param array|null $server The server pulled from, null for a feed
     * @param callable $capture
     * @return mixed What $capture returns
     */
    public static function captureRemote($server, callable $capture)
    {
        $previous = self::$remoteCapture;
        self::$remoteCapture = [
            'internal' => !empty($server['Server']['internal']),
            'remote_org_id' => empty($server['Server']['remote_org_id']) ? null : (int)$server['Server']['remote_org_id'],
        ];
        try {
            return $capture();
        } finally {
            self::$remoteCapture = $previous;
        }
    }

    /**
     * Organisation details in a sharing group (sector, nationality, contacts, ...) update existing
     * organisations only for internal sync and site admins; regular sync, other pulls and feeds only
     * reference them.
     *
     * @param array $user
     * @return bool
     */
    private function __mayUpdateOrgDetails(array $user)
    {
        if (self::$remoteCapture !== null) {
            return self::$remoteCapture['internal'];
        }
        return !empty($user['Role']['perm_site_admin']) || !empty($user['Role']['perm_sync_internal']);
    }

    /**
     * A pull over a link that is not internal updates an existing sharing group only when the group is
     * not local and the pulled-from server's organisation belongs to it, as for a push by its sync
     * user; a feed only attaches to existing groups.
     *
     * @param array $existingSG
     * @return bool
     */
    private function __remoteMayUpdate(array $existingSG)
    {
        if (self::$remoteCapture['internal']) {
            return true;
        }
        $remoteOrgId = self::$remoteCapture['remote_org_id'];
        if ($remoteOrgId === null || !empty($existingSG['SharingGroup']['local'])) {
            return false;
        }
        if ((int)$existingSG['SharingGroup']['org_id'] === $remoteOrgId) {
            return true;
        }
        foreach ($existingSG['SharingGroupOrg'] as $sgOrg) {
            if ((int)$sgOrg['org_id'] === $remoteOrgId) {
                return true;
            }
        }
        foreach ($existingSG['SharingGroupServer'] as $sgServer) {
            if ((int)$sgServer['server_id'] === 0 && $sgServer['all_orgs']) {
                return true;
            }
        }
        return false;
    }

    /*
     * Capture updates for an existing sharing group
     * Return true if updates are occurring
     * Return false if something goes wrong
     * Return an integer if no update is done but the sharing group can be attached
     *
     * @param array $user
     * @param array $existingSG
     * @param array $sg
     * @return int || false || true
     */
    private function captureSGExisting($user, $existingSG, $sg)
    {
        if (!$this->checkIfAuthorised($user, $existingSG['SharingGroup']['id'])) {
            return false;
        }
        if (empty($sg['modified']) || $sg['modified'] > $existingSG['SharingGroup']['modified']) {
            if (self::$remoteCapture !== null && !$this->__remoteMayUpdate($existingSG)) {
                return $existingSG['SharingGroup']['id'];
            }
            if ($this->checkIfAuthorisedToUpdate($user, $existingSG)) {
                $editedSG = $existingSG['SharingGroup'];
                $attributes = ['name', 'releasability', 'description', 'created', 'modified', 'roaming', 'active'];
                foreach ($attributes as $a) {
                    if (isset($sg[$a])) {
                        $editedSG[$a] = $sg[$a];
                    }
                }
                $this->save($editedSG);
                return true;
            } else {
                return $existingSG['SharingGroup']['id'];
            }
        } else {
            return $existingSG['SharingGroup']['id'];
        }
    }

    /**
     * Who may change an existing sharing group's own fields (name, releasability, ...)
     *
     * @param array $user
     * @param array $sharingGroup with the SharingGroup row
     * @return bool
     */
    public function checkIfAuthorisedToUpdate(array $user, array $sharingGroup)
    {
        if ($user['Role']['perm_site_admin']) {
            return true;
        }
        // consider the local field being set to be equivalent to an event's locked == 0 state
        if ($user['Role']['perm_sync']) {
            return empty($sharingGroup['SharingGroup']['local']);
        }
        // TODO: reconsider this, org admins will be blocked from legitimate edits if they have sync permissions.
        // We need a mechanism to check whether we're in sync context.
        // Event import reaches here too: using a group in data is not managing it
        return !empty($user['Role']['perm_sharing_group'])
            && $sharingGroup['SharingGroup']['org_id'] == $user['org_id'];
    }

    /**
     * Capture a new sharing group, rather than update an existing one
     *
     * @param array $user
     * @param array $sg
     * @param boolean $syncLocal
     * @param bool $createLocal
     * @return int|false
     * @throws Exception
     */
    private function captureSGNew(
        array $user,
        array $sg,
        $syncLocal,
        $createLocal
    ) {
        // check if current user is contained in the SG and we are in a local sync setup
        if (!empty($sg['uuid'])) {
            if (isset($this->__sgAuthorisationCache['save'][boolval($syncLocal)][$sg['uuid']])) {
                $authorisedToSave = $this->__sgAuthorisationCache['save'][boolval($syncLocal)][$sg['uuid']];
            } else {
                $authorisedToSave = $this->checkIfAuthorisedToSave($user, $sg);
                $this->__sgAuthorisationCache['save'][boolval($syncLocal)][$sg['uuid']] = $authorisedToSave;
            }
        } elseif ($createLocal && !$user['Role']['perm_sync']) {
            // A new local group captures nothing, and below it is owned by the creator's org
            $authorisedToSave = true;
        } else {
            $authorisedToSave = $this->checkIfAuthorisedToSave($user, $sg);
        }
        if (!$user['Role']['perm_site_admin'] &&
            !($user['Role']['perm_sync'] && $syncLocal) &&
            !$authorisedToSave
        ) {
            $uuid = $sg['uuid'] ?? '';
            $this->loadLog()->createLogEntry($user, 'error', 'SharingGroup', 0, "Tried to save a sharing group with UUID '$uuid' but the user does not belong to it.");
            return false;
        }
        if (empty($sg['name'])) {
            return false;
        }
        $this->create();
        $date = date('Y-m-d H:i:s');
        $newSG = [
            'name' => $sg['name'],
            'releasability' => !isset($sg['releasability']) ? '' : $sg['releasability'],
            'description' => !isset($sg['description']) ? '' : $sg['description'],
            'uuid' => !isset($sg['uuid']) ? CakeText::uuid() : $sg['uuid'],
            // For a non-sync user the owning org is always their own (org_id is forced to it
            // below), so pin organisation_uuid to match - otherwise a client could spoof the
            // SG's owner-org identity (the uuid used to attribute ownership across instances)
            // while org_id stays their own. Mirrors org_id's gating and the non-REST add path.
            // Sync keeps the captured remote value so pulled SGs retain their real owner org.
            'organisation_uuid' => $user['Role']['perm_sync'] ? (!isset($sg['organisation_uuid']) ? $user['Organisation']['uuid'] : $sg['organisation_uuid']) : $user['Organisation']['uuid'],
            'created' => !isset($sg['created']) ? $date : $sg['created'],
            'modified' => !isset($sg['modified']) ? $date : $sg['modified'],
            'active' => !isset($sg['active']) ? 1 : $sg['active'],
            'roaming' => !isset($sg['roaming']) ? false : $sg['roaming'],
            'local' => $createLocal ? 1 : 0,
            'sync_user_id' => $createLocal ? 0 : $user['id'],
            'org_id' => $user['Role']['perm_sync'] ? $this->__retrieveOrgIdFromCapturedSG($user, $sg) : $user['org_id']
        ];
        if (empty($newSG['org_id'])) {
            return false;
        }
        if (!$this->save($newSG)) {
            return false;
        }
        return (int)$this->id;
    }

    /*
     * When trying to capture a sharing group, capture the org_id
     * For older MISP instances (<2.4.86) we might need to deduce it from the org list
     *
     * @param array $user
     * @param array $sg
     * @return int || false
     */
    private function __retrieveOrgIdFromCapturedSG($user, $sg)
    {
        if (!isset($sg['Organisation'])) {
            if (!isset($sg['SharingGroupOrg'])) {
                $sg['SharingGroupOrg'] = array(array(
                    'extend' => 1,
                    'uuid' => $user['Organisation']['uuid'],
                    'name' => $user['Organisation']['name'],
                ));
                return $user['org_id'];
            } else {
                foreach ($sg['SharingGroupOrg'] as $k => $org) {
                    if (!isset($org['Organisation'])) {
                        $org['Organisation'] = $org;
                    }
                    if (isset($org['Organisation'][0])) {
                        $org['Organisation'] = $org['Organisation'][0];
                    }
                    if (isset($sg['organisation_uuid'])) {
                        if ($org['Organisation']['uuid'] == $sg['organisation_uuid']) {
                            return $this->Organisation->captureOrg($org['Organisation'], $user);
                        }
                    } else {
                        return $user['org_id'];
                    }
                }
            }
        } else {
            return $this->Organisation->captureOrg($sg['Organisation'], $user);
        }
        return false;
    }

    /*
     * we've pulled a sharing group from a remote server, but are not part of the SG
     * This can happen when we have access to the data on the remote by being inherently included in the exchange
     * Add our org to the sharing group!
     *
     * @param array $user
     * @param int $sg_id
     * @return void
     */
    public function captureCreatorOrg(array $user, int $sg_id)
    {
        $this->SharingGroupOrg->create();
        $this->SharingGroupOrg->save(
            [
                'sharing_group_id' => $sg_id,
                'org_id' => $user['org_id'],
                'extend' => false
            ]
        );
    }

    /*
     * Capture orgs of a sharing group. If the creator org is contained in the list, return true
     * Otherwise return false
     *
     * @param array $user
     * @param array $sg
     * @param int $sg_id
     * @param bool $force
     * @param bool $updateOrgDetails
     * @return void
     */
    public function captureSGOrgs(array $user, array $sg, int $sg_id, bool $force, bool $updateOrgDetails = false)
    {
        $creatorOrgFound = false;
        if (!empty($sg['SharingGroupOrg'])) {
            if (isset($sg['SharingGroupOrg']['id'])) {
                $temp = $sg['SharingGroupOrg'];
                unset($sg['SharingGroupOrg']);
                $sg['SharingGroupOrg'][0] = $temp;
            }
            foreach ($sg['SharingGroupOrg'] as $k => $org) {
                if (empty($org['Organisation'])) {
                    $org['Organisation'] = $org;
                }
                if (isset($org['Organisation'][0])) {
                    $org['Organisation'] = $org['Organisation'][0];
                }
                $sg['SharingGroupOrg'][$k]['org_id'] = $this->Organisation->captureOrg($org['Organisation'], $user, $updateOrgDetails);
                if ($sg['SharingGroupOrg'][$k]['org_id'] == $user['org_id']) {
                    $creatorOrgFound = true;
                }
                unset($sg['SharingGroupOrg'][$k]['Organisation']);
                if ($force) {
                    // we are editing not creating here
                    $temp = $this->SharingGroupOrg->find('first', array(
                        'recursive' => -1,
                        'conditions' => array(
                            'sharing_group_id' => $sg_id,
                            'org_id' => $sg['SharingGroupOrg'][$k]['org_id']
                        ),
                    ));
                    if (empty($temp)) {
                        $this->SharingGroupOrg->create();
                        $this->SharingGroupOrg->save(array('sharing_group_id' => $sg_id, 'org_id' => $sg['SharingGroupOrg'][$k]['org_id'], 'extend' => $org['extend']));
                    } else {
                        if ($temp['SharingGroupOrg']['extend'] != $sg['SharingGroupOrg'][$k]['extend']) {
                            $temp['SharingGroupOrg']['extend'] = $sg['SharingGroupOrg'][$k]['extend'];
                            $this->SharingGroupOrg->save($temp['SharingGroupOrg']);
                        }
                    }
                } else {
                    $this->SharingGroupOrg->create();
                    $this->SharingGroupOrg->save(array('sharing_group_id' => $sg_id, 'org_id' => $sg['SharingGroupOrg'][$k]['org_id'], 'extend' => $org['extend']));
                }
            }
        }
        return $creatorOrgFound;
    }

    public function captureSGServers(array $user, array $sg, int $sg_id, bool $force)
    {
        $creatorOrgFound = false;
        if (!empty($sg['SharingGroupServer'])) {
            if (isset($sg['SharingGroupServer']['id'])) {
                $temp = $sg['SharingGroupServer'];
                unset($sg['SharingGroupServer']);
                $sg['SharingGroupServer'][0] = $temp;
            }
            foreach ($sg['SharingGroupServer'] as $k => $server) {
                // Sync payloads carry all_orgs next to Server, not inside it
                $allOrgs = !empty($server['all_orgs']);
                if (isset($server['Server'])) {
                    $server = $server['Server'];
                }
                if (isset($server[0])) {
                    $server = $server[0];
                }
                $allOrgs = $allOrgs || !empty($server['all_orgs']);
                $sg['SharingGroupServer'][$k]['all_orgs'] = $allOrgs ? 1 : 0;
                $sg['SharingGroupServer'][$k]['server_id'] = $this->SharingGroupServer->Server->captureServer($server, $user, $force);
                if ($sg['SharingGroupServer'][$k]['server_id'] === 0 && $allOrgs) {
                    $creatorOrgFound = true;
                }
                if ($sg['SharingGroupServer'][$k]['server_id'] === false) {
                    unset($sg['SharingGroupServer'][$k]);
                } else {
                    if ($force) {
                        // we are editing not creating here
                        $temp = $this->SharingGroupServer->find('first', array(
                            'recursive' => -1,
                            'conditions' => array(
                                'sharing_group_id' => $sg_id,
                                'server_id' => $sg['SharingGroupServer'][$k]['server_id']
                            ),
                        ));
                        if (empty($temp)) {
                            $this->SharingGroupServer->create();
                            $this->SharingGroupServer->save(array('sharing_group_id' => $sg_id, 'server_id' => $sg['SharingGroupServer'][$k]['server_id'], 'all_orgs' => $sg['SharingGroupServer'][$k]['all_orgs']));
                        } else {
                            if ((int)$temp['SharingGroupServer']['all_orgs'] !== $sg['SharingGroupServer'][$k]['all_orgs']) {
                                $temp['SharingGroupServer']['all_orgs'] = $sg['SharingGroupServer'][$k]['all_orgs'];
                                $this->SharingGroupServer->save($temp['SharingGroupServer']);
                            }
                        }
                    } else {
                        $this->SharingGroupServer->create();
                        $this->SharingGroupServer->save(array('sharing_group_id' => $sg_id, 'server_id' => $sg['SharingGroupServer'][$k]['server_id'], 'all_orgs' => $sg['SharingGroupServer'][$k]['all_orgs']));
                    }
                }
            }
        }
        return $creatorOrgFound;
    }

    // Correct an issue that existed pre 2.4.49 where a pulled sharing group can end up not being visible to the sync user
    // This could happen if a sharing group visible to all organisations on the remote end gets pulled and for some reason (mismatch in the baseurl string for example)
    // the instance cannot be associated with a local sync link. This method checks all non-local sharing groups if the assigned sync user has access to it, if not
    // it adds the organisation of the sync user (as the only way for them to pull the event is if it is visible to them in the first place remotely).
    public function correctSyncedSharingGroups()
    {
        $sgs = $this->find('all', array(
                'recursive' => -1,
                'conditions' => array('local' => 0),
        ));
        $this->Log = ClassRegistry::init('Log');
        $this->User = ClassRegistry::init('User');
        $syncUsers = array();
        foreach ($sgs as $sg) {
            if (!isset($syncUsers[$sg['SharingGroup']['sync_user_id']])) {
                $syncUsers[$sg['SharingGroup']['sync_user_id']] = $this->User->getAuthUser($sg['SharingGroup']['sync_user_id']);
                if (empty($syncUsers[$sg['SharingGroup']['sync_user_id']])) {
                    $this->Log->create();
                    $entry = array(
                            'org' => 'SYSTEM',
                            'model' => 'SharingGroup',
                            'model_id' => $sg['SharingGroup']['id'],
                            'email' => 'SYSTEM',
                            'action' => 'error',
                            'user_id' => 0,
                            'title' => 'Tried to update a sharing group as part of the 2.4.49 update, but the user used for creating the sharing group locally doesn\'t exist any longer.'
                    );
                    $this->Log->saveOrFailSilently($entry);
                    unset($syncUsers[$sg['SharingGroup']['sync_user_id']]);
                    continue;
                }
            }
            if (!$this->checkIfAuthorised($syncUsers[$sg['SharingGroup']['sync_user_id']], $sg['SharingGroup']['id'], false)) {
                $sharingGroupOrg = array('sharing_group_id' => $sg['SharingGroup']['id'], 'org_id' => $syncUsers[$sg['SharingGroup']['sync_user_id']]['org_id'], 'extend' => 0);
                $result = $this->SharingGroupOrg->save($sharingGroupOrg);
                if (!$result) {
                    $this->Log->create();
                    $entry = array(
                            'org' => 'SYSTEM',
                            'model' => 'SharingGroup',
                            'model_id' => $sg['SharingGroup']['id'],
                            'email' => 'SYSTEM',
                            'action' => 'error',
                            'user_id' => 0,
                            'title' => 'Tried to update a sharing group as part of the 2.4.49 update, but saving the changes has resulted in the following error: ' . json_encode($this->SharingGroupOrg->validationErrors)
                    );
                    $this->Log->saveOrFailSilently($entry);
                }
            }
        }
    }

    public function updateRoaming()
    {
        $sgs = $this->find('all', array(
                'recursive' => -1,
                'conditions' => array('local' => 1, 'roaming' => 0),
                'contain' => array('SharingGroupServer')
        ));
        foreach ($sgs as $sg) {
            if (empty($sg['SharingGroupServer'])) {
                $sg['SharingGroup']['roaming'] = 1;
                $this->save($sg);
            }
        }
    }

    // Fetch the Sharing Group passed as ID/uuid. Can be queried for read only and for write operations.
    public function fetchSG($id, $user, $readOnly = true)
    {
        if (empty($id)) {
            return false;
        }
        if (Validation::uuid($id)) {
            $id = $this->find('first', array(
                'conditions' => array('SharingGroup.uuid' => $id),
                'recursive' => -1,
                'fields' => array('SharingGroup.id')
            ));
            if (empty($id)) {
                return false;
            } else {
                $id = $id['SharingGroup']['id'];
            }
        }
        if ($readOnly) {
            if (!$this->checkIfAuthorised($user, $id)) {
                return false;
            }
        } else {
            if (!$this->checkIfAuthorisedExtend($user, $id)) {
                return false;
            }
        }
        $sg = $this->fetchAllAuthorised($user, 'full', false, $id);
        if (empty($sg)) {
            return false;
        }
        return $sg[0];
    }

    /**
     * fetchAllSharingGroup collect all saved sharing group ignore ACL checks
     *
     * @return array
     */
    public function fetchAllSharingGroup(): array
    {
        return $this->find('all', [
            'recursive' => -1,
        ]);
    }
}
