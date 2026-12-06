<?php
App::uses('AppController', 'Controller');
App::uses('SharingGroupBlueprintRailCards', 'Tools/RailCards');

class SharingGroupBlueprintsController extends AppController
{
    public $components = array('Session', 'RequestHandler');

    public function beforeFilter()
    {
        parent::beforeFilter();
    }

    public $paginate = array(
            'limit' => 60,
            'maxLimit' => 9999
    );

    public function index()
    {
        $conditions = [];
        if (!$this->Auth->user('Role')['perm_site_admin']) {
            $conditions['SharingGroupBlueprint.org_id'] = $this->Auth->user('org_id');
        }
        $params = [
            'filters' => ['name', 'uuid'],
            'quickFilters' => ['name'],
            'conditions' => $conditions
        ];
        if (!$this->_isRest()) {
            $params['afterFind'] = function ($results) {    
                foreach ($results as &$v) {
                    if (isset($v['SharingGroupBlueprint']['rules'])) {
                        $v['SharingGroupBlueprint']['rules'] = json_encode(json_decode($v['SharingGroupBlueprint']['rules']), JSON_PRETTY_PRINT);
                    }
                }
                return $results;
            };
        }
        $this->CRUD->index($params);
        if ($this->IndexFilter->isRest()) {
            return $this->restResponsePayload;
        }
        if ($this->theme === 'Overmind') {
            $this->set('blueprintFacts', $this->SharingGroupBlueprint->indexFacts($this->viewVars['data'] ?? []));
            $this->set('filterLabels', $this->__filterLabels());
        }
        $this->set('menuData', array('menuList' => 'globalActions', 'menuItem' => 'indexMG'));
    }

    public function add()
    {
        $currentUser = $this->Auth->user();
        $model = $this->SharingGroupBlueprint;
        $params = [
            'beforeSave' => function($data) use ($currentUser, $model) {
                $data['SharingGroupBlueprint']['uuid'] = CakeText::uuid();
                $data['SharingGroupBlueprint']['user_id'] = $currentUser['id'];
                $data['SharingGroupBlueprint']['org_id'] = $currentUser['org_id'];
                if (!empty($data['SharingGroupBlueprint']['sharing_group_id'])) {
                    if (!$model->validateBlueprintPermissions($data['SharingGroupBlueprint'], $currentUser)) {
                        throw new MethodNotAllowedException(__('You are not allowed to modify the target sharing group.'));
                    }
                }
                return $data;
            }
        ];
        $this->CRUD->add($params);
        if ($this->restResponsePayload) {
            return $this->restResponsePayload;
        }
        if ($this->theme === 'Overmind') {
            $this->layout = false;
        }
        $this->__setRuleVocabulary();
        $this->set('menuData', array('menuList' => 'globalActions', 'menuItem' => 'addMG'));
    }

    /**
     * The rule editor builds its filter palette and validates the keys the user
     * types against the model, so the form cannot drift from what
     * SharingGroupBlueprint::__evaluateLeaf() actually understands.
     */
    private function __setRuleVocabulary()
    {
        $this->set('validFilters', $this->SharingGroupBlueprint->validFilters);
        $this->set('operands', $this->SharingGroupBlueprint->operands);
    }

    public function edit($id)
    {
        $this->set('menuData', array('menuList' => 'globalActions', 'menuItem' => 'editMG'));
        $this->set('id', $id);
        $conditions = [];
        if (!$this->_isSiteAdmin()) {
            $conditions['SharingGroupBlueprint.org_id'] = $this->Auth->user('org_id');
        }
        $params = [
            'fields' => ['rules', 'name'],
            'conditions' => $conditions
        ];
        $this->CRUD->edit($id, $params);
        if ($this->IndexFilter->isRest()) {
            return $this->restResponsePayload;
        }
        if ($this->theme === 'Overmind') {
            $this->layout = false;
        }
        $this->__setRuleVocabulary();
        $this->render('add');
    }

    public function delete($id)
    {
        $conditions = [];
        if (!$this->_isSiteAdmin()) {
            $conditions['SharingGroupBlueprint.org_id'] = $this->Auth->user('org_id');
        }
        $this->CRUD->delete($id, ['conditions' => $conditions]);
        if ($this->IndexFilter->isRest()) {
            return $this->restResponsePayload;
        }
    }

    public function deleteSelection($id = null)
    {
        return $this->CRUD->deleteSelection($id, [
            'modelName' => 'SharingGroupBlueprint',
            'restName' => 'SharingGroupBlueprints',
            'itemName' => 'SharingGroupBlueprint',
            'view' => 'ajax/sharingGroupBlueprintDeleteConfirmationForm',
            'checkModifyCallback' => function($itemId) {
                return $this->userRole['perm_site_admin'];
            },
            'multiSuccessMessageCallback' => function($count) {
                return __n('%s SharingGroupBlueprint deleted.', '%s SharingGroupBlueprints deleted.', $count, $count);
            }
        ]);
    }

    public function view($id)
    {
        $this->set('menuData', ['menuList' => 'sync', 'menuItem' => 'view_cerebrate']);
        $conditions = [];
        if (!$this->Auth->user('Role')['perm_site_admin']) {
            $conditions['SharingGroupBlueprint.org_id'] = $this->Auth->user('org_id');
        }
        $params = [
            'contain' => ['Organisation.name', 'Organisation.uuid', 'Organisation.id', 'SharingGroup.id', 'SharingGroup.name'],
            'conditions' => $conditions
        ];
        if (!$this->_isRest()) {
            $params['afterFind'] = function ($result) {    
                if (isset($result['SharingGroupBlueprint']['rules'])) {
                    $result['SharingGroupBlueprint']['rules'] = json_encode(json_decode($result['SharingGroupBlueprint']['rules']), JSON_PRETTY_PRINT);
                }
                return $result;
            };
        }
        $this->CRUD->view($id, $params);
        if ($this->IndexFilter->isRest()) {
            return $this->restResponsePayload;
        }
        if ($this->theme === 'Overmind') {
            $railCards = new SharingGroupBlueprintRailCards();
            $this->set('railCards', RailCard::byId([
                $railCards->slot('blueprint-pending', $this->viewVars['data']['SharingGroupBlueprint']['id']),
                $railCards->result($this->Auth->user(), $this->viewVars['data']),
            ]));
        }
        $this->set('id', $id);
        $this->set('menuData', array('menuList' => 'globalActions', 'menuItem' => 'viewMG'));
        $this->__setRuleVocabulary();
        $generatedId = $this->viewVars['data']['SharingGroup']['id'] ?? null;
        $generatedMemberIds = null;
        if (!empty($generatedId)) {
            $generatedMemberIds = array_values(array_filter(array_map('intval', $this->SharingGroupBlueprint->SharingGroup->SharingGroupOrg->find('column', [
                'conditions' => ['SharingGroupOrg.sharing_group_id' => $generatedId],
                'fields' => ['SharingGroupOrg.org_id'],
            ])), function ($orgId) {
                return $orgId > 0;
            }));
        }
        $this->set('generatedMemberIds', $generatedMemberIds);
        $this->set('generatedMemberCount', $generatedMemberIds === null ? null : count($generatedMemberIds));
        $this->set('ruleFacts', $this->SharingGroupBlueprint->ruleFacts($this->viewVars['data'], $this->__ownerUser($this->viewVars['data'])));
        $Organisation = $this->SharingGroupBlueprint->SharingGroup->Organisation;
        $countryCodes = [];
        try {
            $orgIds = $this->__matchingOrgIds($this->viewVars['data']);
            $matchingOrgs = empty($orgIds) ? [] : $Organisation->find('all', [
                'recursive' => -1,
                'fields' => ['id', 'uuid', 'name', 'sector', 'type', 'nationality', 'local'],
                'conditions' => ['id' => $orgIds],
                'order' => ['Organisation.name'],
            ]);
            foreach ($matchingOrgs as $org) {
                $nationality = trim((string)$org['Organisation']['nationality']);
                if ($nationality !== '' && !array_key_exists($nationality, $countryCodes)) {
                    $countryCodes[$nationality] = $Organisation->getCountryCode($nationality);
                }
            }
            $this->set('matchingOrgs', $matchingOrgs);
            $this->set('matchingOrgCount', count($matchingOrgs));
        } catch (Exception $e) {
            $this->set('matchingOrgs', null);
            $this->set('matchingOrgCount', null);
        }
        $this->set('countryCodes', $countryCodes);
        $this->set('filterLabels', $this->__filterLabels());
    }

    /**
     * Each rule filter in words, with its icon and the kind of value it names:
     * what the index and the view call it.
     *
     * @return array filter key => ['label', 'icon', 'kind' => org|country|count|sg]
     */
    private function __filterLabels()
    {
        $org = 'misp-icon misp-icon-organisation misp-simple';
        $sg = 'misp-icon misp-icon-sharing-group misp-simple';
        return [
            'org_id' => ['label' => __('Organisation'), 'icon' => $org, 'kind' => 'org'],
            'org_uuid' => ['label' => __('Organisation'), 'icon' => $org, 'kind' => 'org'],
            'org_name' => ['label' => __('Organisation'), 'icon' => $org, 'kind' => 'org'],
            'org_nationality' => ['label' => __('Country'), 'icon' => 'fas fa-flag', 'kind' => 'country'],
            'org_sector' => ['label' => __('Sector'), 'icon' => 'fas fa-industry', 'kind' => 'count'],
            'org_type' => ['label' => __('Type'), 'icon' => 'fas fa-shapes', 'kind' => 'count'],
            'sharing_group_id' => ['label' => __('Members of'), 'icon' => $sg, 'kind' => 'sg'],
            'sharing_group_uuid' => ['label' => __('Members of'), 'icon' => $sg, 'kind' => 'sg'],
        ];
    }

    /**
     * The organisations the blueprint selects, evaluated as its creator org so
     * an admin looking at it sees what its owner would get.
     *
     * @param array $sharingGroupBlueprint
     * @return array organisation ids
     */
    private function __matchingOrgIds(array $sharingGroupBlueprint)
    {
        $creator = $this->__ownerUser($sharingGroupBlueprint);
        $rules = $sharingGroupBlueprint['SharingGroupBlueprint']['rules'];
        $sharingGroupBlueprint['SharingGroupBlueprint']['rules'] = json_encode(json_decode($rules, true));
        $result = $this->SharingGroupBlueprint->evaluateSharingGroupBlueprint($sharingGroupBlueprint, $creator);
        return array_values(array_unique($result['orgs'] ?? []));
    }

    /**
     * The blueprint's owner organisation as a plain user, the way a run
     * evaluates its rules.
     *
     * @param array $sharingGroupBlueprint
     * @return array
     */
    private function __ownerUser(array $sharingGroupBlueprint)
    {
        return [
            'Role' => ['perm_site_admin' => false],
            'org_id' => $sharingGroupBlueprint['SharingGroupBlueprint']['org_id'],
            'id' => 1,
        ];
    }

    /**
     * One of the blueprint page's lazy rail cards.
     *
     * @param int $id
     * @param string $cardId
     */
    public function railCard($id, $cardId)
    {
        $conditions = ['SharingGroupBlueprint.id' => $id];
        if (!$this->_isSiteAdmin()) {
            $conditions['SharingGroupBlueprint.org_id'] = $this->Auth->user('org_id');
        }
        $blueprint = $this->SharingGroupBlueprint->find('first', [
            'recursive' => -1,
            'conditions' => $conditions,
        ]);
        if (empty($blueprint)) {
            throw new NotFoundException(__('Invalid Sharing Group Blueprint'));
        }
        $this->_renderRailCard((new SharingGroupBlueprintRailCards())->lazy($cardId, $blueprint));
    }

    public function viewOrgs($id)
    {
        $conditions = ['SharingGroupBlueprint.id' => $id];
        if (!$this->_isSiteAdmin()) {
            $conditions['SharingGroupBlueprint.org_id'] = $this->Auth->user('org_id');
        }
        $sharingGroupBlueprint = $this->SharingGroupBlueprint->find('first', ['conditions' => $conditions]);
        if (empty($sharingGroupBlueprint)) {
            throw new NotFoundException(__('Invalid Sharing Group Blueprint'));
        }
        $orgs = $this->SharingGroupBlueprint->SharingGroup->Organisation->find('all', [
            'recursive' => -1,
            'fields' => ['id', 'uuid', 'name', 'sector', 'type', 'nationality'],
            'conditions' => ['id' => $this->__matchingOrgIds($sharingGroupBlueprint)]
        ]);
        if ($this->IndexFilter->isRest()) {
            return $this->RestResponse->viewData($orgs, 'json');
        } else {
            $this->set('data', $orgs);
            $this->set('menuData', array('menuList' => 'SharingGroupBlueprints', 'menuItem' => 'viewOrgs'));
        }
    }

    public function execute($id = false)
    {
        $conditions = [];
        if (!empty($id)) {
            $conditions['SharingGroupBlueprint.id'] = $id;
        }
        if (!$this->Auth->user('Role')['perm_site_admin']) {
            $conditions['SharingGroupBlueprint.org_id'] = $this->Auth->user('org_id');
        }
        $sharingGroupBlueprints = $this->SharingGroupBlueprint->find('all', ['conditions' => $conditions, 'recursive' => 0]);
        if (empty($sharingGroupBlueprints)) {
            throw new NotFoundException(__('No valid blueprints found.'));
        }
        if ($this->request->is('post')) {
            $stats = $this->SharingGroupBlueprint->execute($sharingGroupBlueprints);
            $message = __(
                'Done, %s sharing group blueprint(s) matched. Sharing group changes: Created: %s. Updated: %s. Failed to create: %s.',
                count($sharingGroupBlueprints),
                $stats['created'],
                $stats['changed'],
                $stats['failed']
            );
            if ($this->IndexFilter->isRest()) {
                if ($stats['changed'] || $stats['created']) {
                    return $this->RestResponse->saveSuccessResponse('sharingGroupBlueprints', 'execute', $id, false, $message);
                } else {
                    return $this->RestResponse->saveFailResponse('sharingGroupBlueprints', 'execute', $id, $message, $this->response->type());
                }
            } else {
                $status = 'success';
                if ($stats['failed']) {
                    $status = 'error';
                    if ($stats['created'] || $stats['changed']) {
                        $status = 'info';
                    }
                }
                $this->Flash->{$status}($message);
                $this->redirect($this->referer());
            }
        } else {
           $this->set('id', empty($id) ? 'all' : $id);
           $this->set('title', __('Execute Sharing Group Blueprint'));
           $this->set('question', __('Are you sure you want to (re)create a sharing group based on the Sharing Group Blueprint?'));
           $this->set('actionName', __('Execute'));
           $this->layout = false;
           $this->render('/genericTemplates/confirm');
        }
    }

    public function detach($id)
    {
        $conditions = [];
        if (empty($id)) {
            throw new MethodNotAllowedException(__('No ID specified.'));
        }
        $conditions['SharingGroupBlueprint.id'] = $id;
        if (!$this->Auth->user('Role')['perm_site_admin']) {
            $conditions['SharingGroupBlueprint.org_id'] = $this->Auth->user('org_id');
        }
        $sharingGroupBlueprint = $this->SharingGroupBlueprint->find('first', ['conditions' => $conditions, 'recursive' => -1]);
        if (empty($sharingGroupBlueprint)) {
            throw new NotFoundException(__('Invalid Sharing Group Blueprint'));
        }
        if ($this->request->is('post')) {
            $sharingGroupBlueprint['SharingGroupBlueprint']['sharing_group_id'] = 0;
            $result = $this->SharingGroupBlueprint->save($sharingGroupBlueprint);
            $message = $result ? __('Sharing group detached.') : __('Could not detach sharing group.');
            if ($this->IndexFilter->isRest()) {
                if ($result) {
                    return $this->RestResponse->saveSuccessResponse('sharingGroupBlueprints', 'detach', $id, false, $message);
                } else {
                    return $this->RestResponse->saveFailResponse('sharingGroupBlueprints', 'detach', $id, $message, $this->response->type());
                }
            } else {
                $this->Flash->{$result ? 'success' : 'error'}($message);
                $this->redirect($this->referer());
            }
        } else {
            $this->set('id', $id);
            $this->set('title', __('Detach Sharing Group Blueprint'));
            $this->set('question', __('Are you sure you want to detach the associated sharing group from this Sharing Group Blueprint? This action is irreversible.'));
            $this->set('actionName', __('Detach'));
            $this->layout = false;
            if($this->theme === "Overmind"){
                $this->render('ajax/sharingGroupBlueprintDetachConfirmationForm');
            } else {
                $this->render('/genericTemplates/confirm');
            }
        }
    }

    public function generateUuidList($id)
    {
        $orgs = $this->__getUuidList($id);
        return $this->RestResponse->viewData($orgs, 'json');
    }

    private function __getUuidList($id)
    {
        $conditions = [];
        if (empty($id)) {
            throw new MethodNotAllowedException(__('No ID specified.'));
        }
        $conditions['SharingGroupBlueprint.id'] = $id;
        if (!$this->Auth->user('Role')['perm_site_admin']) {
            $conditions['SharingGroupBlueprint.org_id'] = $this->Auth->user('org_id');
        }
        $sharingGroupBlueprint = $this->SharingGroupBlueprint->find('first', ['conditions' => $conditions, 'recursive' => -1]);
        if (empty($sharingGroupBlueprint)) {
            throw new NotFoundException(__('Invalid Sharing Group Blueprint'));
        }
        // we create a fake user to restrict the visible sharing groups to the creator of the SharingGroupBlueprint, in case an admin wants to update it
        $fake_user = [
            'Role' => [
                'perm_site_admin' => false
            ],
            'org_id' => $sharingGroupBlueprint['SharingGroupBlueprint']['org_id'],
            'id' => 1
        ];
        $temp = $this->SharingGroupBlueprint->evaluateSharingGroupBlueprint($sharingGroupBlueprint, $fake_user);
        $orgs = $this->SharingGroupBlueprint->SharingGroup->Organisation->find('list', [
            'recursive' => -1,
            'fields' => ['uuid'],
            'conditions' => ['id' => $temp['orgs']]
        ]);
        return array_values($orgs);
    }

    public function encodeSyncRule($id)
    {
        $org_uuids = $this->__getUuidList($id);
        $this->loadModel('Server');
        if ($this->request->is('post')) {
            if (!isset($this->request->data['SharingGroupBlueprint'])) {
                $this->request->data = ['SharingGroupBlueprint' => $this->request->data];
            }
            $server = $this->Server->find('first', [
                'conditions' => ['Server.id' => $this->request->data['SharingGroupBlueprint']['server_id']],
                'recursive' => -1
            ]);
            if (empty($server)) {
                throw new NotFoundException(__('Invalid server.'));
            }
            $server['Server']['pull_rules'] = json_decode($server['Server']['pull_rules'], true);
            $server['Server']['push_rules'] = json_decode($server['Server']['push_rules'], true);
            $rules = [];
            $type_to_update = empty($this->request->data['SharingGroupBlueprint']['type']) ? 'pull' : $this->request->data['SharingGroupBlueprint']['type'];
            $rule_to_update = empty($this->request->data['SharingGroupBlueprint']['rule']) ? 'OR' : $this->request->data['SharingGroupBlueprint']['rule'];
            $rules[$type_to_update][$rule_to_update] = $org_uuids;
            $server['Server'][$type_to_update . '_rules']['orgs'][$rule_to_update] = $rules[$type_to_update][$rule_to_update];
            $server['Server']['pull_rules'] = json_encode($server['Server']['pull_rules']);
            $server['Server']['push_rules'] = json_encode($server['Server']['push_rules']);
            if (!$this->Server->save($server)) {
                throw new InvalidArgumentException(__('Could not update the server - something went wrong.'));
            } else {
                if ($this->_isRest()) {
                    $server = $this->Server->find('first', [
                        'recursive' => -1,
                        'conditions' => ['Server.id' => $this->request->data['SharingGroupBlueprint']['server_id']]
                    ]);
                    return $this->RestResponse->viewData($server, 'json');
                } else {
                    $this->Flash->success(__('Server %s\'s %s rules\' %s branch updated with the blueprint\'s rules.', $server['Server']['id'], $type_to_update, $rule_to_update));
                    $this->redirect('/servers/index');
                }
            }
        }
        $servers = $this->Server->find('all', ['recursive' => -1]);
        if (empty($servers)) {
            throw new NotFoundException(__('No valid servers found.'));
        }
        $server_data = [];
        foreach ($servers as $s) {
            $server_data[$s['Server']['id']] = $s['Server']['name'];
        }
        if ($this->theme === 'Overmind') {
            $this->layout = false;
        }
        $this->set('servers', $server_data);
    }
}
