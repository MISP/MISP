<?php
App::uses('AppController', 'Controller');

class CorrelationRulesController extends AppController
{

    public $components = ['Session', 'RequestHandler'];

    public $paginate = [
        'limit' => 60,
        'order' => []
    ];

    public $uses = [
    ];
    
    public function add()
    {   
        $params = [];
        $this->CRUD->add();
        if ($this->restResponsePayload) {
            return $this->restResponsePayload;
        }
        $this->set('menuData', array('menuList' => 'correlationRules', 'menuItem' => 'add'));
        $dropdownData = [
            'selector_types' => $this->CorrelationRule->valid_types
        ];
        $this->set(compact('dropdownData'));
        if (!$this->_isRest()) {
            $this->layout = false;
        }
        $this->render('add');
    }

    public function edit($id)
    {
        $params = [];
        $this->set('id', $id);
        $this->CRUD->edit($id, $params);
        if ($this->IndexFilter->isRest()) {
            return $this->restResponsePayload;
        }
        $this->set('menuData', array('menuList' => 'correlationRules', 'menuItem' => 'add'));
        $dropdownData = [
            'selector_types' => $this->CorrelationRule->valid_types
        ];
        $this->set(compact('dropdownData'));
        $this->layout = false;
        $this->render('add');
    }

    public function delete($id)
    {
        $this->CRUD->delete($id);
        if ($this->IndexFilter->isRest()) {
            return $this->restResponsePayload;
        }
    }

    public function deleteSelection($id = null)
    {
        if (!$this->request->is(['post', 'put', 'delete'])) {
            $ids = is_numeric($id) ? [$id] : json_decode((string)$id, true);
            $ids = is_array($ids) ? array_filter($ids, 'is_numeric') : [];
            $this->set('rules', empty($ids) ? [] : $this->CorrelationRule->find('all', [
                'recursive' => -1,
                'conditions' => ['CorrelationRule.id' => array_values($ids)],
            ]));
        }
        return $this->CRUD->deleteSelection($id, [
            'modelName' => 'CorrelationRule',
            'restName' => 'CorrelationRules',
            'itemName' => 'correlation rule',
            'view' => 'ajax/correlationRuleDeleteConfirmationForm',
            'checkModifyCallback' => function() {
                return $this->userRole['perm_site_admin'];
            },
            'multiSuccessMessageCallback' => function($count) {
                return __n('%s correlation rule deleted.', '%s correlation rules deleted.', $count, $count);
            }
        ]);
    }

    public function index($filter = null)
    {
        $this->set('menuData', array('menuList' => 'correlationRules', 'menuItem' => 'index'));
        $params = [
            'filters' => ['uuid', 'name', 'selector_type'],
            'quickFilters' => ['name']
        ];
        $dropdownData = [
            'selector_types' => $this->CorrelationRule->valid_types
        ];
        $this->set(compact('dropdownData'));
        $this->CRUD->index($params);
        if ($this->IndexFilter->isRest()) {
            return $this->restResponsePayload;
        }
        $this->set('orgs', $this->__selectedOrgs($this->viewVars['data'] ?? []));
    }

    /**
     * id => Organisation (id, uuid, name) of the organisations the given rules select.
     */
    private function __selectedOrgs(array $rules)
    {
        $ids = [];
        foreach ($rules as $rule) {
            $r = $rule['CorrelationRule'] ?? [];
            if (!in_array($r['selector_type'] ?? '', ['orgc_id', 'org_id'], true) || !is_array($r['selector_list'] ?? null)) {
                continue;
            }
            foreach ($r['selector_list'] as $id) {
                if (is_numeric($id)) {
                    $ids[(int)$id] = true;
                }
            }
        }
        if (empty($ids)) {
            return [];
        }
        $orgs = ClassRegistry::init('Organisation')->find('all', [
            'recursive' => -1,
            'conditions' => ['Organisation.id' => array_keys($ids)],
            'fields' => ['Organisation.id', 'Organisation.uuid', 'Organisation.name'],
        ]);
        return array_column(array_column($orgs, 'Organisation'), null, 'id');
    }

    public function executeRule($id)
    {
        $id = intval($id);
        $this->loadModel('Correlation');
        if ($this->request->is('post')) {
            $correlationRule = $this->CorrelationRule->find('first', [
                'conditions' => ['CorrelationRule.id' => $id],
                'recursive' => -1
            ]);
            if (empty($correlationRule)) {
                throw new NotFoundException(__('Invalid Correlation Rule'));
            }
            $result = $this->Correlation->executeRule($id);
            $messages = [
                'success' => __('Correlation Rule executed successfully'),
                'error' => __('Error executing Correlation Rule')
            ];
            if ($this->_isRest()) {
                if ($result) {
                    return $this->RestResponse->saveSuccessResponse('CorrelationRule', 'executeRule', $id, false, $messages['success']);
                } else {
                    return $this->RestResponse->saveFailResponse('CorrelationRule', 'executeRule', false, $messages['error']);
                }
            } else {
                if ($result) {
                    $this->Flash->success($messages['success']);
                } else {
                    $this->Flash->error($messages['error']);
                }
                $this->redirect(Router::url($this->referer(), true));
            }
        } else {
            $this->set('id', $id);
            $impact = $this->Correlation->getRuleImpact($id);
            $this->set('rule', $this->CorrelationRule->find('first', [
                'recursive' => -1,
                'conditions' => ['CorrelationRule.id' => $id],
            ]));
            $this->set('impact', $impact);
            $this->set('onDemand', $this->Correlation->onDemandEngine());
            $this->set('title', __('Execute correlation rule'));
            $this->set('question', __('Are you sure you want to execute the correlation rule and thereby decorrelate all events that match the rule with one another (currently: %d events)?', [$impact]));
            $this->set('actionName', __('Execute'));
            $this->layout = false;
            if (!$this->_isRest()) {
                $this->render('ajax/executeRuleConfirmationForm');
            } else {
                $this->render('/genericTemplates/confirm');
            }
        }
    }
}
