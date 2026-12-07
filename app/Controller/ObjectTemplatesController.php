<?php
App::uses('AppController', 'Controller');
App::uses('ObjectTemplateRailCards', 'Tools/RailCards');

/**
 * @property ObjectTemplate  $ObjectTemplate
 */
class ObjectTemplatesController extends AppController
{

    public $components = array('RequestHandler', 'Session');
    
    public $paginate = array(
        'limit' => 60,
        'order' => array(
            'ObjectTemplate.id' => 'desc'
        ),
        'contain' => array(
            'Organisation' => array('fields' => array('Organisation.id', 'Organisation.name', 'Organisation.uuid'))
        ),
        'recursive' => -1
    );

    public function beforeFilter()
    {
        parent::beforeFilter();
        if (in_array($this->request->action, ['objectMetaChoice', 'objectChoice', 'possibleObjectTemplates'], true)) {
            $this->Security->doNotGenerateToken = true;
        }
        $this->Security->unlockedActions[] = 'possibleObjectTemplates';
    }

    public function objectMetaChoice($eventId)
    {
        session_abort();

        $metas = $this->ObjectTemplate->find('column', array(
            'conditions' => array('ObjectTemplate.active' => 1),
            'fields' => array('ObjectTemplate.meta-category'),
            'order' => array('ObjectTemplate.meta-category asc'),
            'unique' => true,
        ));

        $items = [[
            'name' => __('All Objects'),
            'value' => $this->baseurl . "/ObjectTemplates/objectChoice/$eventId/0"
        ]];
        foreach ($metas as $meta) {
            $items[] = array(
                'name' => $meta,
                'value' => $this->baseurl . "/ObjectTemplates/objectChoice/$eventId/$meta",
            );
        }

        $this->set('items', $items);
        $this->set('options', array(
            'multiple' => 0,
        ));
        $this->render('/Elements/generic_picker');
    }

    public function objectChoice($event_id, $category=false)
    {
        $user = $this->_closeSession();
        $this->ObjectTemplate->populateIfEmpty($user);
        $conditions = array('ObjectTemplate.active' => 1);
        if ($category !== false && $category !== "0") {
            $conditions['meta-category'] = $category;
        }
        $templates_raw = $this->ObjectTemplate->find('all', array(
            'recursive' => -1,
            'conditions' => $conditions,
            'fields' => array('id', 'meta-category', 'name', 'description'),
            'order' => array('ObjectTemplate.name asc')
        ));

        $items = array();
        foreach($templates_raw as $template) {
            $template = $template['ObjectTemplate'];
            $items[] = array(
                'name' => $template['name'],
                'value' => $template['id'],
                'template' => array(
                    'name' => $template['name'],
                    'infoExtra' => $template['description'],
                    'infoContextual' => $template['meta-category']
                )
            );
        }

        $this->set('items', $items);
        $this->set('options', array(
            'functionName' => 'redirectAddObject',
            'multiple' => 0,
            'auto_open' => true,
            'select_options' => array(
                'additionalData' => array('event_id' => $event_id),
            ),
        ));
        $this->render('/Elements/generic_picker');
    }

    public function view($id)
    {
        // Handle UUID lookup
        if (Validation::uuid($id)) {
            $temp = $this->ObjectTemplate->find('first', [
                'recursive' => -1,
                'conditions' => ['ObjectTemplate.uuid' => $id],
                'fields' => ['ObjectTemplate.id', 'ObjectTemplate.uuid'],
                'order' => ['ObjectTemplate.version desc']
            ]);
            if (empty($temp)) {
                throw new NotFoundException(__('Invalid object template'));
            }
            $id = $temp['ObjectTemplate']['id'];
        } elseif (!is_numeric($id)) {
            throw new NotFoundException(__('Invalid object template id.'));
        }

        $contain = [
            'Organisation' => ['fields' => ['Organisation.id', 'Organisation.name', 'Organisation.uuid']]
        ];
        if ($this->_isRest()) {
            $contain[] = 'ObjectTemplateElement';
        }
        if ($this->_isSiteAdmin()) {
            $contain['User'] = ['fields' => ['User.id', 'User.email']];
        }

        $params = ['contain' => $contain];
        $this->CRUD->view($id, $params);
        if ($this->IndexFilter->isRest()) {
            return $this->restResponsePayload;
        }
        $this->set('id', $id);
        $this->set('template', $this->viewVars['data']);
        if ($this->theme === 'Overmind') {
            $railCards = new ObjectTemplateRailCards();
            $template = $this->viewVars['data'];
            $this->set('railCards', RailCard::byId([
                $railCards->slot('template-usage', $id),
                $railCards->inventory($template),
                $railCards->versions($template),
                $railCards->requiredBy($this->Auth->user(), $template),
            ]));
            $this->set('templateElements', $this->ObjectTemplate->ObjectTemplateElement->find('all', [
                'recursive' => -1,
                'conditions' => ['ObjectTemplateElement.object_template_id' => $id],
                'fields' => [
                    'ObjectTemplateElement.object_relation', 'ObjectTemplateElement.type',
                    'ObjectTemplateElement.multiple', 'ObjectTemplateElement.disable_correlation',
                    'ObjectTemplateElement.description', 'ObjectTemplateElement.ui-priority',
                ],
                'order' => ['ObjectTemplateElement.ui-priority DESC', 'ObjectTemplateElement.object_relation'],
            ]));
        }
    }

    /**
     * One of the template page's lazy rail cards.
     *
     * @param int $id
     * @param string $cardId
     */
    public function railCard($id, $cardId)
    {
        $template = $this->ObjectTemplate->find('first', [
            'recursive' => -1,
            'conditions' => ['ObjectTemplate.id' => (int)$id],
        ]);
        if (empty($template)) {
            throw new NotFoundException(__('Invalid object template'));
        }
        $this->_renderRailCard((new ObjectTemplateRailCards())->lazy($cardId, $this->Auth->user(), $template));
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
        return $this->CRUD->deleteSelection($id, [
            'modelName' => 'ObjectTemplate',
            'restName' => 'ObjectTemplates',
            'itemName' => 'ObjectTemplate',
            'view' => 'ajax/objectTemplateDeleteConfirmationForm',
            'checkModifyCallback' => function() {
                return $this->userRole['perm_site_admin'];
            },
            'multiSuccessMessageCallback' => function($count) {
                return __n('%s object template deleted.', '%s object templates deleted.', $count, $count);
            }
        ]);
    }

    public function index($all = false)
    {
        $conditions = [];
        if ((!$all || !$this->_isSiteAdmin()) && $this->theme !== "Overmind") {
            $conditions['ObjectTemplate.active'] = 1;
            $this->set('all', false);
        } else {
            $this->set('all', true);
        }
        $params = [
            'filters' => ['ObjectTemplate.name', 'ObjectTemplate.uuid', 'ObjectTemplate.description', 'ObjectTemplate.meta-category', 'searchall'],
            'quickFilters' => ['ObjectTemplate.name', 'ObjectTemplate.uuid', 'ObjectTemplate.description', 'ObjectTemplate.meta-category'],
            'quickFilterParameter' => 'searchall',
            'conditions' => $conditions,
            'contain' => [
                'Organisation' => ['fields' => ['Organisation.id', 'Organisation.name', 'Organisation.uuid']]
            ],
            'order' => ['ObjectTemplate.name' => 'ASC']
        ];
        $this->CRUD->index($params);
        if ($this->IndexFilter->isRest()) {
            return $this->restResponsePayload;
        }
        $this->set('list', $this->viewVars['data']);
        $this->set('passedArgs', JsonTool::encodeForScript($this->passedArgs));
        $this->set('passedArgsArray', []);
    }

    public function update($type = false, $force = false)
    {
        if (!empty($this->params['named']['type'])) {
            $type = $this->params['named']['type'];
        }
        if (!empty($this->params['named']['force'])) {
            $force = $this->params['named']['force'];
        }
        if ($this->theme === 'Overmind' && $this->request->is('ajax') && $this->request->is('get')) {
            $this->set('templateName', $type);
            $this->set('force', !empty($force));
            $this->layout = false;
            return $this->render('ajax/update_confirmation');
        }
        if (!$this->request->is('post')) {
            throw new MethodNotAllowedException('This action is only accessible via POST requests.');
        }
        $result = $this->ObjectTemplate->update($this->Auth->user(), $type, $force);
        $this->loadModel('ObjectRelationship');
        $result2 = $this->ObjectRelationship->update();
        $this->Log = ClassRegistry::init('Log');
        $fails = 0;
        $successes = 0;
        if (!empty($result)) {
            if (isset($result['success'])) {
                foreach ($result['success'] as $id => $success) {
                    if (isset($success['old'])) {
                        $change = $success['name'] . ': updated from v' . $success['old'] . ' to v' . $success['new'];
                    } else {
                        $change = $success['name'] . ' v' . $success['new'] . ' installed';
                    }
                    $this->Log->create();
                    $this->Log->saveOrFailSilently(array(
                            'org' => $this->Auth->user('Organisation')['name'],
                            'model' => 'ObjectTemplate',
                            'model_id' => $id,
                            'email' => $this->Auth->user('email'),
                            'action' => 'update',
                            'user_id' => $this->Auth->user('id'),
                            'title' => 'Object template updated',
                            'change' => $change,
                    ));
                    $successes++;
                }
            }
            if (isset($result['fails'])) {
                foreach ($result['fails'] as $id => $fail) {
                    $this->Log->create();
                    $this->Log->saveOrFailSilently(array(
                            'org' => $this->Auth->user('Organisation')['name'],
                            'model' => 'ObjectTemplate',
                            'model_id' => $id,
                            'email' => $this->Auth->user('email'),
                            'action' => 'update',
                            'user_id' => $this->Auth->user('id'),
                            'title' => 'Object template failed to update',
                            'change' => $fail['name'] . ' could not be installed/updated. Error: ' . $fail['fail'],
                    ));
                    $fails++;
                }
            }
        } else {
            $this->Log->create();
            $this->Log->saveOrFailSilently(array(
                    'org' => $this->Auth->user('Organisation')['name'],
                    'model' => 'ObjectTemplate',
                    'model_id' => 0,
                    'email' => $this->Auth->user('email'),
                    'action' => 'update',
                    'user_id' => $this->Auth->user('id'),
                    'title' => 'Object template update (nothing to update)',
                    'change' => 'Executed an update of the Object Template library, but there was nothing to update.',
            ));
        }
        if ($successes == 0 && $fails == 0) {
            $this->Flash->info('All object templates are up to date already.');
        } elseif ($successes == 0) {
            $this->Flash->error('Could not update any of the object templates');
        } else {
            $message = 'Successfully updated ' . $successes . ' object templates.';
            if ($fails != 0) {
                $message .= ' However, could not update ' . $fails . ' object templates.';
            }
            $this->Flash->success($message);
        }
        if ($this->theme === 'Overmind' && $type) {
            $latest = $this->ObjectTemplate->find('first', [
                'recursive' => -1,
                'conditions' => ['ObjectTemplate.name' => $type],
                'fields' => ['ObjectTemplate.id'],
                'order' => ['ObjectTemplate.version DESC', 'ObjectTemplate.id DESC'],
            ]);
            if (!empty($latest)) {
                return $this->redirect(['controller' => 'objectTemplates', 'action' => 'view', $latest['ObjectTemplate']['id']]);
            }
        }
        $this->redirect(array('controller' => 'objectTemplates', 'action' => 'index'));
    }

    public function activate()
    {
        $id = $this->request->data['ObjectTemplate']['data'];
        if (!is_numeric($id)) {
            return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => 'Template not found.')), 'status' => 200, 'type' => 'json'));
        }
        $result = $this->ObjectTemplate->setActive($id);
        if ($result === false) {
            return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => 'Template\'s state could not be toggled.')), 'status' => 200, 'type' => 'json'));
        }
        $message = (($result == 1) ? 'activated' : 'disabled');
        return new CakeResponse(array('body'=> json_encode(array('saved' => true, 'success' => 'Template ' . $message . '.')), 'status' => 200, 'type' => 'json'));
    }

    public function toggleActive($id)
    {
        $this->request->allowMethod(['post']);

        if (!is_numeric($id)) {
            $message = __('Invalid object template.');
            if ($this->_isRest()) {
                return $this->RestResponse->saveFailResponse('ObjectTemplate', 'toggleActive', $id, $message);
            } else {
                $this->Flash->error($message);
                return $this->redirect($this->referer());
            }
        }

        $template = $this->ObjectTemplate->find('first', [
            'recursive' => -1,
            'conditions' => ['ObjectTemplate.id' => $id]
        ]);

        if (empty($template)) {
            $message = __('Object template not found.');
            if ($this->_isRest()) {
                return $this->RestResponse->saveFailResponse('ObjectTemplate', 'toggleActive', $id, $message);
            } else {
                $this->Flash->error($message);
                return $this->redirect($this->referer());
            }
        }

        $result = $this->ObjectTemplate->setActive($id);

        if ($result === false) {
            $message = __('Could not toggle template state.');
            if ($this->_isRest()) {
                return $this->RestResponse->saveFailResponse('ObjectTemplate', 'toggleActive', $id, $message);
            } else {
                $this->Flash->error($message);
                return $this->redirect($this->referer());
            }
        }
        $newState = $result ? 1 : 0;
        $text = $newState ? 'activated' : 'disabled';
        $action = $newState ? 'activate' : 'deactivate';

        $this->Log = ClassRegistry::init('Log');
        $this->Log->create();
        $this->Log->saveOrFailSilently([
            'org' => $this->Auth->user('Organisation')['name'],
            'model' => 'ObjectTemplate',
            'model_id' => $id,
            'email' => $this->Auth->user('email'),
            'action' => $action,
            'user_id' => $this->Auth->user('id'),
            'title' => 'Object template ' . $text,
            'change' => $template['ObjectTemplate']['name'] . ' - ' . $text,
        ]);

        if ($this->_isRest()) {
            return $this->RestResponse->saveSuccessResponse('ObjectTemplate', 'toggleActive', $id, $this->response->type());
        } else {
            $this->Flash->success(__('Template %s.', $text));
            return $this->redirect($this->referer());
        }
    }

    public function getToggleField()
    {
        if (!$this->request->is('ajax')) {
            throw new MethodNotAllowedException('This action is available via AJAX only.');
        }
        $this->layout = false;
        $this->render('ajax/getToggleField');
    }

    public function getRaw($uuidOrName)
    {
        $template = $this->ObjectTemplate->getRawFromDisk($uuidOrName);
        if (empty($template)) {
            throw new NotFoundException(__('Template not found'));
        }
        return $this->RestResponse->viewData($template, $this->response->type());
    }

    public function possibleObjectTemplates()
    {
        session_abort();
        $this->request->allowMethod(['post']);

        if (isset($this->request->data['typesByRow'])) {
            $typesByRow = $this->_jsonDecode($this->request->data['typesByRow']);
            if (!is_array($typesByRow)) {
                throw new BadRequestException(__('Expected attribute types by row.'));
            }
            $attribute = ClassRegistry::init('MispAttribute');
            $typesByRow = array_filter($typesByRow, static function ($type) use ($attribute) {
                return is_string($type) && isset($attribute->typeDefinitions[$type]);
            });
            return $this->RestResponse->viewData($this->ObjectTemplate->suggestFreetextObjects($typesByRow), 'json');
        }

        $attributeTypes = $this->request->data['attributeTypes'];
        $templates = $this->ObjectTemplate->fetchPossibleTemplatesBasedOnTypes($attributeTypes)['templates'];

        $results = [];
        foreach ($templates as $template) {
            $template = $template['ObjectTemplate'];
            if ($template['compatibility'] === true && empty($template['invalidTypes'])) {
                $results[] = [
                    'id' => $template['id'],
                    'name' => $template['name'],
                    'description' => $template['description'],
                    'meta-category' => $template['meta-category'],
                ];
            }
        }

        return $this->RestResponse->viewData($results, 'json');
    }
}
