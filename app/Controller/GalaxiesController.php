<?php
App::uses('AppController', 'Controller');
App::uses('GalaxyRailCards', 'Tools/RailCards');
App::uses('GalaxyCategory', 'Tools');
App::uses('EventMatrixTool', 'Tools/EventOverview');
App::uses('GalaxyMatrixLayout', 'Tools');

/**
 * @property Galaxy $Galaxy
 */
class GalaxiesController extends AppController
{
    public $components = array('Session', 'RequestHandler', 'CRUD');

    public $paginate = array(
            'limit' => 60,
            'maxLimit' => 9999, // LATER we will bump here on a problem once we have more than 9999 events <- no we won't, this is the max a user can view/page.
            'contain' => array(

            ),
            'order' => array(
                'Galaxy.id' => 'DESC'
            ),
    );

    /**
     * What an index's Galaxy picker can narrow to: the galaxies with
     * clusters the reader may see; ?only=<type>,<type> for a field held to
     * some galaxy types.
     */
    public function pickerScopes()
    {
        $this->request->allowMethod(['get']);
        App::uses('IndexPicker', 'Tools');
        return $this->RestResponse->viewData(
            IndexPicker::galaxyScopes($this->Auth->user(), $this->request->query('only')),
            'json'
        );
    }

    public function index()
    {
        $aclConditions = $this->Galaxy->buildConditions($this->Auth->user());
        $params = [
            'filters' => ['name', 'namespace', 'description', 'kill_chain_order', 'uuid', 'enabled', 'default', 'value'],
            'quickFilters' => ['name', 'namespace', 'description', 'kill_chain_order', 'uuid'],
            'quickFilterParameter' => 'value',
            'conditions' => ['AND' => $aclConditions],
            // For Overmind, card index
            'contain' => ['Org', 'Orgc'],
            'order' => ['Galaxy.id' => 'DESC']
        ];
        $this->CRUD->index($params);
        if ($this->IndexFilter->isRest()) {
            return $this->restResponsePayload;
        }
        $this->set('galaxyList', $this->viewVars['data']);
        $this->set('galaxyFacts', $this->Galaxy->indexFacts(
            $this->Auth->user(),
            Hash::extract($this->viewVars['data'], '{n}.Galaxy.id')
        ));
        $this->set('passedArgsArray', $this->passedArgs);
        $filters = $this->IndexFilter->harvestParameters(['value']);
        $this->set('searchall', $filters['value'] ?? '');
        $unknownClustersDetails = $this->_isSiteAdmin() ? $this->Galaxy->getUnknownClustersDetails() : '';
        $this->set('unknownClustersDetails', $unknownClustersDetails);
    }

    public function update()
    {
        if (!$this->request->is('post')) {
            throw new MethodNotAllowedException('This action is only accessible via POST requests.');
        }
        if (!empty($this->params['named']['force'])) {
            $force = 1;
        } else {
            $force = 0;
        }
        $result = $this->Galaxy->update($force);
        $message = __('Galaxies updated.');
        if ($this->_isRest()) {
            return $this->RestResponse->saveSuccessResponse('Galaxy', 'update', false, $this->response->type(), $message);
        } else {
            $this->Flash->success($message);
            $this->redirect(array('controller' => 'galaxies', 'action' => 'index'));
        }
    }

    public function wipe_default()
    {
        if (!$this->request->is('post')) {
            throw new MethodNotAllowedException('This action is only accessible via POST requests.');
        }
        $result = $this->Galaxy->GalaxyCluster->wipe_default();
        $message = __('Default galaxy clusters dropped.');
        if ($this->_isRest()) {
            return $this->RestResponse->saveSuccessResponse('Galaxy', 'wipe_default', false, $this->response->type(), $message);
        } else {
            $this->Flash->success($message);
            $this->redirect(array('controller' => 'galaxies', 'action' => 'index'));
        }
    }

    public function view($id)
    {
        $id = $this->Toolbox->findIdByUuid($this->Galaxy, $id);
        $passedArgsArray = array(
            'context' => isset($this->params['named']['context']) ? $this->params['named']['context'] : 'all'
        );
        if (isset($this->params['named']['searchall']) && strlen($this->params['named']['searchall']) > 0) {
            $passedArgsArray['searchall'] = $this->params['named']['searchall'];
        }
        $this->set('passedArgsArray', $passedArgsArray);
        $galaxy = $this->Galaxy->fetchIfAuthorized($this->Auth->user(), $id, 'view', true, $this->_isRest(), !$this->_isRest());
        if ($this->_isRest()) {
            return $this->RestResponse->viewData($galaxy, $this->response->type());
        } else {
            $this->set('galaxy', $galaxy);
            $this->loadModel('MispAttribute');
            $distributionLevels = $this->MispAttribute->distributionLevels;
            $this->set('distributionLevels', $distributionLevels);
            $this->set('shortDist', $this->MispAttribute->shortDist);
            $clusterCount = $this->Galaxy->GalaxyCluster->find('count', [
                'recursive' => -1,
                'conditions' => [
                    'AND' => [
                        $this->Galaxy->GalaxyCluster->buildConditions($this->Auth->user()),
                        'GalaxyCluster.galaxy_id' => $id,
                        'GalaxyCluster.deleted' => false,
                    ],
                ],
            ]);
            $this->set('clusterCount', $clusterCount);
            $railCards = new GalaxyRailCards();
            $this->set('railCards', RailCard::byId([
                $railCards->slot('galaxy-composition', $id),
                $railCards->slot('galaxy-usage', $id),
            ]));
            $this->set('isMatrixGalaxy', EventMatrixTool::isMatrixGalaxy($galaxy['Galaxy']));
        }
    }

    /**
     * One of the galaxy page's lazy rail cards.
     *
     * @param int $id
     * @param string $cardId
     */
    public function railCard($id, $cardId)
    {
        $user = $this->Auth->user();
        $galaxy = $this->Galaxy->fetchIfAuthorized($user, $id, 'view', true, false, true);
        $this->_renderRailCard((new GalaxyRailCards())->lazy($cardId, $user, $galaxy));
    }

    /**
     * The galaxy's full matrix, one tab (`?tab=`, the busiest by default) at
     * a time, the techniques carried by events the user can see standing out.
     *
     * @param int|string $id Galaxy ID or UUID
     */
    public function viewMatrix($id)
    {
        $user = $this->Auth->user();
        $id = $this->Toolbox->findIdByUuid($this->Galaxy, $id);
        $galaxy = $this->Galaxy->fetchIfAuthorized($user, $id, 'view', true, false, true);
        if (!EventMatrixTool::isMatrixGalaxy($galaxy['Galaxy'])) {
            throw new NotFoundException(__('Invalid galaxy'));
        }
        $skeleton = $this->Galaxy->matrixSkeleton($user, $galaxy['Galaxy']);
        $tagNames = [];
        foreach ($skeleton['tabs'] as $columns) {
            foreach ($columns as $cells) {
                foreach ($cells as $cell) {
                    $tagNames[$cell['tag_name']] = true;
                }
            }
        }
        $tags = empty($tagNames) ? [] : ClassRegistry::init('Tag')->find('list', [
            'conditions' => ['Tag.name' => array_map('strval', array_keys($tagNames))],
            'fields' => ['Tag.id', 'Tag.name'],
        ]);
        $counts = ClassRegistry::init('EventTag')->countForTags(array_keys($tags), $user);
        $eventCounts = [];
        foreach ($counts as $tagId => $count) {
            if ((int)$count > 0 && isset($tags[$tagId])) {
                $eventCounts[$tags[$tagId]] = (int)$count;
            }
        }
        $tab = $this->request->query('tab');
        $matrix = EventMatrixTool::usage($skeleton, $galaxy['Galaxy'], $eventCounts, is_string($tab) ? $tab : null);
        $matrix['origins'] = [];
        if ($this->_isRest()) {
            $matrix['origins'] = (object)$matrix['origins'];
            return $this->RestResponse->viewData($matrix, 'json');
        }
        $this->set('matrix', $matrix);
        $this->layout = false;
    }

    /**
     * The galaxy picker's matrix: one tab of a matrix galaxy (`?tab=`, else
     * the one holding the most of `?picked=`, cluster IDs), every technique a
     * pick target. `?index=1` adds the cluster IDs each tab holds, so the
     * picker counts its picks per tab.
     *
     * @param int|string $id Galaxy ID or UUID
     */
    public function pickerMatrix($id)
    {
        $user = $this->Auth->user();
        $id = $this->Toolbox->findIdByUuid($this->Galaxy, $id);
        $galaxy = $this->Galaxy->fetchIfAuthorized($user, $id, 'view', true, false, true);
        if (!EventMatrixTool::isMatrixGalaxy($galaxy['Galaxy'])) {
            throw new NotFoundException(__('Invalid galaxy'));
        }
        $skeleton = $this->Galaxy->matrixSkeleton($user, $galaxy['Galaxy']);
        $picked = [];
        foreach (explode(',', (string)$this->request->query('picked')) as $clusterId) {
            if (ctype_digit(trim($clusterId))) {
                $picked[(int)$clusterId] = true;
            }
        }
        $hit = [
            'state' => 'event', 'onEvent' => false, 'events' => 0, 'indicators' => 0,
            'loose' => 0, 'foreign' => false, 'origins' => [],
        ];
        $byTag = [];
        $tabIndex = [];
        foreach ($skeleton['tabs'] as $key => $columns) {
            $ids = [];
            foreach ($columns as $cells) {
                foreach ($cells as $cell) {
                    $ids[(int)$cell['id']] = true;
                    if (isset($picked[(int)$cell['id']])) {
                        $byTag[$cell['tag_name']] = $hit;
                    }
                }
            }
            $tabIndex[(string)$key] = array_keys($ids);
        }
        $tab = $this->request->query('tab');
        $matrix = EventMatrixTool::layer($skeleton, $galaxy['Galaxy'], $byTag, is_string($tab) ? $tab : null);
        $matrix['origins'] = [];

        // Up front: every tab of a small set; of a large one, those holding
        // picks, the open one and, for ATT&CK, the Enterprise platforms.
        $keys = array_map('strval', array_column($matrix['tabs'], 'key'));
        $inline = $keys;
        if (count($keys) > 8) {
            $inline = [(string)$matrix['tab']];
            foreach ($matrix['tabs'] as $entry) {
                if ($entry['active'] > 0) {
                    $inline[] = (string)$entry['key'];
                }
            }
            if ($galaxy['Galaxy']['type'] === EventMatrixTool::ATTACK_TYPE) {
                $inline[] = 'attack-enterprise';
                $inline = array_merge($inline, GalaxyMatrixLayout::enterpriseTabs($skeleton['killChain']));
            }
            $inline = array_values(array_intersect($keys, $inline));
        }
        $this->set('matrix', $matrix);
        $this->set('inlineTabs', $inline);
        $this->set('tabIndex', $this->request->query('index') ? $tabIndex : null);
        $this->layout = false;
        $this->render('ajax/picker_matrix');
    }

    public function add()
    {
        $currentUser = $this->Auth->user();
        if (!$currentUser['Role']['perm_site_admin'] && !$currentUser['Role']['perm_galaxy_editor']) {
            throw new MethodNotAllowedException(__('Insufficient privileges'));
        }
        $params = [
            'beforeSave' => function($data) use ($currentUser) {
                $data['Galaxy']['default'] = false;
                if (empty($data['Galaxy']['org_id']) || !$currentUser['Role']['perm_site_admin']) {
                    $data['Galaxy']['org_id'] = $currentUser['org_id'];
                }
                if (empty($data['Galaxy']['orgc_id']) || !$currentUser['Role']['perm_site_admin']) {
                    $data['Galaxy']['orgc_id'] = $currentUser['org_id'];
                }
                if (empty($data['Galaxy']['uuid'])) {
                    $data['Galaxy']['uuid'] = CakeText::uuid();
                }
                return $data;
            } 
        ];
        $this->CRUD->add($params);
        if ($this->restResponsePayload) {
            return $this->restResponsePayload;
        }

        $this->__setDistribution();
        $this->__setCategories();
        $this->set('action', 'add');

        if (!$this->_isRest() && $this->request->is('ajax')) {
            $this->layout = false;
        }
    }

    public function edit($id)
    {
        $galaxy = $this->Galaxy->fetchIfAuthorized($this->Auth->user(), $id, 'edit', true, false);
        if ($galaxy['Galaxy']['default']) {
            throw new MethodNotAllowedException('Default galaxy cluster cannot be edited');
        }
        $this->Galaxy->data = $galaxy;
        $this->Galaxy->data['Galaxy']['kill_chain_order'] = JsonTool::encode($this->Galaxy->data['Galaxy']['kill_chain_order'], true);

        if ($this->request->is('post') || $this->request->is('put')) {
            $authorised = $galaxy['Galaxy'];
            $galaxy = $this->request->data;
            if (!isset($galaxy['Galaxy'])) {
                $galaxy = ['Galaxy' => $galaxy];
            }
            if ($this->__bodyNamesAnotherGalaxy($galaxy, $authorised)) {
                throw new BadRequestException(__('The galaxy UUID in the request does not match the galaxy being edited.'));
            }
            $galaxy['Galaxy']['uuid'] = $authorised['uuid'];
            $galaxy['Galaxy']['id'] = $authorised['id'];
            $errors = $this->Galaxy->editGalaxy($this->Auth->user(), $galaxy);
            if (!empty($errors)) {
                $message = implode(', ', $errors);
                if ($this->_isRest()) {
                    return $this->RestResponse->saveFailResponse('Galaxy', 'edit', $galaxy['Galaxy']['id'], $message, $this->response->type());
                } else {
                    $this->Flash->error($message);
                }
            } else {
                $message = __('Galaxy saved');
                if ($this->request->is('ajax')) {
                    return $this->RestResponse->saveSuccessResponse('Galaxy', 'edit', $galaxy['Galaxy']['id'], $this->response->type());
                } else if ($this->_isRest()) {
                    $saved_cluster = $this->Galaxy->fetchIfAuthorized($this->Auth->user(), $id, 'view', true, true);
                    return $this->RestResponse->viewData($saved_cluster);
                } else {
                    $this->Flash->success($message);
                    $this->redirect(['controller' => 'galaxies', 'action' => 'view', $id]);
                }
            }
        } else {
            $this->request->data = $this->Galaxy->data;
        }

        $this->set('id', $galaxy['Galaxy']['id']);
        $this->set('galaxy', $galaxy);
        $this->set('action', 'edit');
        $this->__setDistribution();
        $this->__setCategories();
        if (!$this->_isRest() && $this->request->is('ajax')) {
            $this->layout = false;
        }
        $this->render('add');
    }

    private function __setDistribution()
    {
        $this->loadModel('MispAttribute');
        $distributionLevels = $this->MispAttribute->distributionLevels;
        unset($distributionLevels[4], $distributionLevels[5]);
        $this->set('distributionLevels', $distributionLevels);
        $this->set('initialDistribution', 0);
    }

    /**
     * What a galaxy's clusters represent, for the two selects the add
     * and edit form carries.
     *
     * Both forms reach locally created galaxies only — `add()` forces
     * `default = false` and `edit()` refuses a default galaxy — which
     * is the half no shipped classification can cover, because a local
     * galaxy's `type` is the UUID it was given.
     *
     * The sub-categories go out as one map rather than one flat list so
     * the form can narrow the second select to the category chosen in the
     * first.
     *
     * @return void
     */
    private function __setCategories()
    {
        $categories = [];
        $subCategories = [];
        $descriptions = [];
        foreach (GalaxyCategory::categories() as $category) {
            $categories[$category] = $category;
            $subCategories[$category] = [];
            foreach (GalaxyCategory::subCategoriesIn($category) as $subCategory) {
                $subCategories[$category][$subCategory] = $subCategory;
            }
            $descriptions[$category] = GalaxyCategory::describe($category);
        }
        $this->set('galaxyCategories', $categories);
        $this->set('galaxySubCategories', $subCategories);
        $this->set('galaxyCategoryDescriptions', $descriptions);
    }

    /**
     * Galaxy::editGalaxy() saves the galaxy named by the body's uuid, not the one authorised.
     * @param array $data Request data as ['Galaxy' => [...]]
     * @param array $galaxy The galaxy the request was authorised for
     * @return bool
     */
    private function __bodyNamesAnotherGalaxy(array $data, array $galaxy)
    {
        if (!isset($data['Galaxy']['uuid'])) {
            return false;
        }
        $uuid = $data['Galaxy']['uuid'];
        return !is_string($uuid) || strtolower($uuid) !== strtolower($galaxy['uuid']);
    }

    public function delete($id)
    {
        if (Validation::uuid($id)) {
            $id = $this->Toolbox->findIdByUuid($this->Galaxy, $id);
        } elseif (!is_numeric($id)) {
            throw new NotFoundException('Invalid galaxy.');
        }

        $this->CRUD->delete($id, [
            'validate' => function () use ($id) {
                $this->Galaxy->fetchIfAuthorized($this->Auth->user(), $id, 'delete', true);
            },
            'redirect' => ['controller' => 'galaxies', 'action' => 'index']
        ]);
        if ($this->IndexFilter->isRest()) {
            return $this->restResponsePayload;
        }
    }

    public function enable($id) {
        return $this->toggle($id, true);
    }

    public function disable($id) {
        return $this->toggle($id, false);
    }

    public function toggleEnable($id)
    {
        return $this->toggle($id);
    }

    public function deleteSelection($id = null)
    {
        return $this->CRUD->deleteSelection($id, [
            'modelName' => 'Galaxy',
            'restName' => 'Galaxies',
            'itemName' => 'galaxy',
            'view' => 'ajax/galaxyDeleteConfirmationForm',
            'checkModifyCallback' => function () {
                return $this->_isSiteAdmin();
            },
            'multiSuccessMessageCallback' => function ($count) {
                return __n('%s galaxy deleted.', '%s galaxies deleted.', $count, $count);
            }
        ]);
    }

    public function massEnable($idList = null)
    {
        return $this->_massToggleState($idList, 1);
    }

    public function massDisable($idList = null)
    {
        return $this->_massToggleState($idList, 0);
    }

    private function _massToggleState($idList = null, $state = null)
    {
        if (!$this->_isSiteAdmin()) {
            throw new MethodNotAllowedException(__('Insufficient privileges'));
        }
        $ids = $this->_massActionIdList($idList, 'Galaxy');

        if (empty($ids)) {
            $message = __('Invalid IDs provided.');
            if ($this->_isRest()) {
                return $this->RestResponse->saveFailResponse('Galaxies', 'massToggle', false, $message, $this->response->type());
            }
            return new CakeResponse([
                'body' => json_encode(['saved' => false, 'errors' => $message]),
                'status' => 200,
                'type' => 'json'
            ]);
        }

        if ($this->request->is('post') || $this->request->is('put')) {
            $successCount = 0;
            foreach ($ids as $id) {
                $galaxy = $this->Galaxy->find('first', [
                    'conditions' => ['Galaxy.id' => $id],
                    'recursive' => -1,
                ]);
                if (empty($galaxy)) {
                    continue;
                }
                $galaxy['Galaxy']['enabled'] = $state;
                if ($this->Galaxy->save($galaxy)) {
                    $successCount++;
                }
            }
            $message = __('%s galaxies successfully %s.', $successCount, $state ? __('enabled') : __('disabled'));
            if ($this->_isRest()) {
                return $this->RestResponse->saveSuccessResponse('Galaxies', 'massToggle', false, $this->response->type(), $message);
            }
            if ($this->request->is('ajax')) {
                return new CakeResponse([
                    'body' => json_encode(['saved' => true, 'success' => $message]),
                    'status' => 200,
                    'type' => 'json'
                ]);
            }
            $this->Flash->success($message);
            return $this->redirect($this->referer(['action' => 'index']));
        }

        $this->layout = false;
        $this->set('actionText', $state ? __('enable') : __('disable'));
        $this->set('idArray', $ids);
        $this->set('state', $state);
        // The confirmation form carries the list back in Galaxy.id - a
        // JSON list in the POST URL is black-holed, see _massActionIdList().
        $this->request->data['Galaxy']['id'] = json_encode($ids);
        $this->set('url', '/galaxies/' . ($state ? 'massEnable' : 'massDisable'));
        $this->render('ajax/galaxyToggleConfirmationForm');
    }

    public function toggle($id, $enabled=null)
    {
        $galaxy = $this->Galaxy->fetchIfAuthorized($this->Auth->user(), $id, 'edit', true);
        if ($this->request->is('post') || $this->request->is('put')) {
            if (is_null($enabled)) {
                $galaxy['Galaxy']['enabled'] = !$galaxy['Galaxy']['enabled'];
            } else {
                $galaxy['Galaxy']['enabled'] = $enabled;
            }
            $result = $this->Galaxy->save($galaxy);
            if ($result) {
                $message = __('Galaxy %s', $galaxy['Galaxy']['enabled'] ? __('enabled') : __('disabled'));
                if ($this->_isRest()) {
                    return $this->RestResponse->saveSuccessResponse('Galaxy', 'toggle', false, $this->response->type(), $message);
                } else {
                    $this->Flash->success($message);
                    $this->redirect($this->referer(array('controller' => 'galaxies', 'action' => 'index')));
                }
            } else {
                $message = __('Could not enable Galaxy.');
                if ($this->_isRest()) {
                    return $this->RestResponse->saveFailResponse('Galaxy', 'toggle', false, $message);
                } else {
                    $this->Flash->error($message);
                    $this->redirect($this->referer());
                }
            }
        } else {
            // GET → render the enable/disable confirmation modal (Overmind).
            $currentlyEnabled = !empty($galaxy['Galaxy']['enabled']);
            $willEnable = is_null($enabled) ? !$currentlyEnabled : $enabled;
            $this->set('actionText', $willEnable ? __('enable') : __('disable'));
            $this->set('idArray', [$id]);
            $this->set('url', '/galaxies/' . $this->request->params['action'] . '/' . $id);
            $this->layout = false;
            $this->render('ajax/galaxyToggleConfirmationForm');
        }
    }

    public function import()
    {
        if ($this->request->is('post') || $this->request->is('put')) {
            $clusters = null;
            if ($this->_isRest()) {
                $clusters = $this->request->data;
            } else {
                $data = $this->request->data['Galaxy'];
                $text = null;
                try {
                    $text = FileAccessTool::getTempUploadedFile($data['submittedjson'], $data['json']);
                } catch (Exception $e) {
                    $this->Flash->error($e->getMessage());
                }
                if ($text !== null) {
                    if (trim($text) === '') {
                        $this->Flash->error(__('Nothing to import - paste a galaxy cluster JSON, or pick a file to upload.'));
                    } else {
                        try {
                            $clusters = JsonTool::decodeArray($text);
                        } catch (Exception $e) {
                            $this->Flash->error(__('Could not import galaxy clusters. The submitted document is not valid JSON.'));
                        }
                    }
                }
            }
            if ($clusters !== null) {
                $saveResult = $this->Galaxy->importGalaxyAndClusters($this->Auth->user(), $clusters);
                $counts = __('%s imported, %s ignored, %s failed.', $saveResult['imported'], $saveResult['ignored'], $saveResult['failed']);
                $errors = $this->__summariseImportErrors($saveResult['errors']);
                if ($saveResult['success']) {
                    $message = trim(__('Galaxy clusters imported. ') . $counts . ($errors === '' ? '' : ' ' . $errors));
                    if ($this->_isRest()) {
                        return $this->RestResponse->saveSuccessResponse('Galaxy', 'import', false, $this->response->type(), $message);
                    } else {
                        $this->Flash->success($message);
                        $this->redirect(array('controller' => 'galaxies', 'action' => 'index'));
                    }
                } else {
                    $message = trim(__('Could not import galaxy clusters. ') . $counts . ($errors === '' ? '' : ' ' . $errors));
                    if ($this->_isRest()) {
                        return $this->RestResponse->saveFailResponse('Galaxy', 'import', false, $message);
                    } else {
                        $this->Flash->error($message);
                        $this->redirect(array('controller' => 'galaxies', 'action' => 'index'));
                    }
                }
            }
        }
        $this->set('action', 'import');
        if (!$this->_isRest() && $this->request->is('ajax')) {
            $this->layout = false;
        }
    }

    /**
     * One line per distinct complaint, with a count when it repeated
     *
     * @param array $errors
     * @return strings
     */
    private function __summariseImportErrors(array $errors)
    {
        $flat = [];
        foreach ($errors as $error) {
            $flat[] = is_array($error) ? implode(' ', Hash::flatten($error)) : (string)$error;
        }
        $summary = [];
        foreach (array_count_values($flat) as $error => $count) {
            $summary[] = $count > 1 ? sprintf('%s (x%s)', $error, $count) : $error;
        }
        if (count($summary) > 5) {
            $rest = count($summary) - 5;
            $summary = array_slice($summary, 0, 5);
            $summary[] = __('and %s more', $rest);
        }
        return implode(', ', $summary);
    }

    // Ingests clusters coming from a sync request
    public function pushCluster()
    {
        if (!$this->Auth->user()['Role']['perm_sync'] || !$this->Auth->user()['Role']['perm_galaxy_editor']) {
            throw new MethodNotAllowedException(__('You do not have the permission to do that.'));
        }
        if (!$this->_isRest()) {
            throw new MethodNotAllowedException(__('This action is only accessible via a REST request.'));
        }
        if ($this->request->is('post')) {
            $clusters = $this->request->data;
            $saveResult = $this->Galaxy->importGalaxyAndClusters($this->Auth->user(), $clusters);
            $messageInfo = __('%s imported, %s ignored, %s failed. %s', $saveResult['imported'], $saveResult['ignored'], $saveResult['failed'], !empty($saveResult['errors']) ? implode(', ', $saveResult['errors']) : '');
            if ($saveResult['success']) {
                $message = __('Galaxy clusters imported. ') . $messageInfo;
                return $this->RestResponse->saveSuccessResponse('Galaxy', 'pushCluster', false, $this->response->type(), $message);
            } else {
                $message = __('Could not import galaxy clusters. ') . $messageInfo;
                return $this->RestResponse->saveFailResponse('Galaxy', 'pushCluster', false, $message);
            }
        }
    }

    public function export($galaxyId)
    {
        $galaxy = $this->Galaxy->fetchIfAuthorized($this->Auth->user(), $galaxyId, 'view', true);
        if ($this->request->is('post') || $this->request->is('put')) {
            $this->request->data = $this->request->data['Galaxy'];
            $clusterType = array();
            if ($this->request->data['default']) {
                $clusterType[] = true;
            }
            if ($this->request->data['custom']) {
                $clusterType[] = false;
            }
            $options = array(
                'conditions' => array(
                    'GalaxyCluster.galaxy_id' => $galaxyId,
                    'GalaxyCluster.distribution' => $this->request->data['distribution'],
                    'GalaxyCluster.default' => $clusterType
                )
            );
            $clusters = $this->Galaxy->GalaxyCluster->fetchGalaxyClusters($this->Auth->user(), $options, $full=true);
            $clusters = $this->Galaxy->GalaxyCluster->unsetFieldsForExport($clusters);
            if ($this->request->data['format'] == 'misp-galaxy') {
                $clusters = $this->Galaxy->convertToMISPGalaxyFormat($galaxy, $clusters);
            }
            $content = json_encode($clusters, JSON_PRETTY_PRINT);
            $this->response->body($content);
            $this->response->type('json');
            if ($this->request->data['download'] == 'download') {
                $this->response->download(sprintf('galaxy_%s_%s.json', $galaxy['Galaxy']['uuid'], time()));
            }
            return $this->response;
        } else {
            $this->set('galaxy', $galaxy);
            $this->loadModel('MispAttribute');
            $distributionLevels = $this->MispAttribute->distributionLevels;
            unset($distributionLevels[5]);
            $distributionLevels[4] = __('All sharing groups');
            $this->set('distributionLevels', $distributionLevels);
            $this->set('action', 'export');
            if (!$this->_isRest() && $this->request->is('ajax')) {
                $this->layout = false;
            }
        }
    }

    public function selectGalaxy($target_id, $target_type='event', $namespace='misp', $noGalaxyMatrix = false)
    {
        $this->_closeSession();
        $mitreAttackGalaxyId = $this->Galaxy->getMitreAttackGalaxyId();
        $local = !empty($this->params['named']['local']) ? $this->params['named']['local'] : '0';
        $eventid = !empty($this->params['named']['eventid']) ? $this->params['named']['eventid'] : '0';

        $conditions = ['enabled' => true];
        if ($namespace !== '0') {
            $conditions['namespace'] = $namespace;
        }
        if (!$local) {
            $conditions['local_only'] = false;
        }
        $conditions['AND'] = $this->Galaxy->buildConditions($this->Auth->user());
        $galaxies = $this->Galaxy->find('all', array(
            'recursive' => -1,
            'fields' => array('MAX(Galaxy.version) as latest_version', 'id', 'kill_chain_order', 'name', 'icon', 'description'),
            'conditions' => $conditions,
            'group' => array('name', 'id', 'kill_chain_order', 'icon', 'description'),
            'order' => array('name asc')
        ));
        $items = array(
            array(
                'name' => __('All clusters'),
                'value' => $this->baseurl . "/galaxies/selectCluster/" . h($target_id) . '/' . h($target_type) . '/0'. '/local:' . h($local) . '/eventid:' . h($eventid)
            )
        );
        foreach ($galaxies as $galaxy) {
            if (!isset($galaxy['Galaxy']['kill_chain_order']) || $noGalaxyMatrix) {
                $items[] = array(
                    'name' => h($galaxy['Galaxy']['name']),
                    'value' => $this->baseurl . "/galaxies/selectCluster/" . h($target_id) . '/' . h($target_type) . '/' . $galaxy['Galaxy']['id'] . '/local:' . h($local) . '/eventid:' . h($eventid),
                    'template' => array(
                        'preIcon' => 'fa-' . $galaxy['Galaxy']['icon'],
                        'name' => $galaxy['Galaxy']['name'],
                        'infoExtra' => $galaxy['Galaxy']['description'],
                    )
                );
            } else { // should use matrix instead
                $param = array(
                    'name' => $galaxy['Galaxy']['name'],
                    'value' => $this->baseurl . "/galaxies/selectCluster/" . h($target_id) . '/' . h($target_type) . '/' . $galaxy['Galaxy']['id'] . '/local:' . h($local) . '/eventid:' . h($eventid),
                    'functionName' => sprintf(
                        "getMatrixPopup('%s', '%s', '%s/local:%s/eventid:%s')",
                        h($target_type),
                        h($target_id),
                        h($galaxy['Galaxy']['id']),
                        h($local),
                        h($eventid)
                    ),
                    'isPill' => true,
                    'isMatrix' => true
                );
                if ($galaxy['Galaxy']['id'] == $mitreAttackGalaxyId) {
                    $param['img'] = $this->baseurl . "/img/mitre-attack-icon.ico";
                }
                $items[] = $param;
            }
        }

        $this->set('items', $items);
        $this->render('/Elements/generic_picker');
    }

    public function selectGalaxyNamespace($target_id, $target_type='event', $noGalaxyMatrix = false)
    {
        $this->_closeSession();
        $namespaces = $this->Galaxy->find('column', array(
            'recursive' => -1,
            'fields' => array('namespace'),
            'conditions' => array(
                'AND' => [
                    'enabled' => 1,
                    $this->Galaxy->buildConditions($this->Auth->user()),
                ]
            ),
            'unique' => true,
            'order' => array('namespace asc')
        ));
        $local = !empty($this->params['named']['local']) ? '1' : '0';
        $eventid = !empty($this->params['named']['eventid']) ? $this->params['named']['eventid'] : '0';
        $noGalaxyMatrix = $noGalaxyMatrix ? '1' : '0';
        $items = [[
            'name' => __('All namespaces'),
            'value' => $this->baseurl . "/galaxies/selectGalaxy/" . h($target_id) . '/' . h($target_type) . '/0' . '/' . h($noGalaxyMatrix) . '/local:' . h($local) . '/eventid:' . h($eventid)
        ]];
        foreach ($namespaces as $namespace) {
            $items[] = array(
                'name' => $namespace,
                'value' => $this->baseurl . "/galaxies/selectGalaxy/" . h($target_id) . '/' . h($target_type) . '/' . h($namespace) . '/' . h($noGalaxyMatrix) . '/local:' . h($local) . '/eventid:' . h($eventid)
            );
        }

        $this->set('items', $items);
        $this->set('options', array( // set chosen (select picker) options
            'multiple' => 0,
        ));
        $this->render('/Elements/generic_picker');
    }

    public function selectCluster($target_id, $target_type = 'event', $selectGalaxy = false)
    {
        $user = $this->_closeSession();
        $conditions = array(
            'OR' => array(
                'GalaxyCluster.published' => true,
                'GalaxyCluster.default' => true,
            ),
            'AND' => array(
                'GalaxyCluster.deleted' => false,
            )
        );
        if ($target_type == 'galaxyClusterRelation') {
            $conditions['OR']['GalaxyCluster.published'] = [true, false];
        }
        if ($selectGalaxy) {
            $conditions['GalaxyCluster.galaxy_id'] = $selectGalaxy;
        }
        $data = array_column($this->Galaxy->GalaxyCluster->fetchGalaxyClusters($user, array(
            'conditions' => $conditions,
            'fields' => array('value', 'description', 'source', 'type', 'id', 'uuid'),
            'order' => array('value asc'),
        )), 'GalaxyCluster');
        $synonyms = $this->Galaxy->GalaxyCluster->GalaxyElement->find('all', array(
            'conditions' => array(
                'GalaxyElement.key' => 'synonyms',
                $conditions
            ),
            'fields' => ['GalaxyElement.galaxy_cluster_id', 'GalaxyElement.value'],
            'contain' => 'GalaxyCluster',
            'recursive' => -1
        ));
        $sortedSynonyms = array();
        foreach ($synonyms as $synonym) {
            $sortedSynonyms[$synonym['GalaxyElement']['galaxy_cluster_id']][] = $synonym['GalaxyElement']['value'];
        }
        $clusters = [];
        foreach ($data as $cluster) {
            if (!empty($sortedSynonyms[$cluster['id']])) {
                $cluster['synonyms_string'] = implode(', ', $sortedSynonyms[$cluster['id']]);
            }
            $clusters[$cluster['type']][$cluster['uuid']] = $cluster;
        }
        ksort($clusters);

        $items = array();
        foreach ($clusters as $cluster_data) {
            foreach ($cluster_data as $cluster) {
                $optionName = $cluster['value'];
                if (isset($cluster['synonyms_string'])) {
                    $optionName .= ' (' . $cluster['synonyms_string'] . ')';
                }
                $itemParam = array(
                    'name' => $optionName,
                    'value' => $cluster['id'],
                    'template' => array(
                        'name' => $cluster['value'],
                        'infoExtra' => $cluster['description'],
                    ),
                    'additionalData' => array(
                        'uuid' => $cluster['uuid']
                    )
                );
                if (isset($cluster['synonyms_string'])) {
                    $itemParam['template']['infoContextual'] =  __('Synonyms: ') . $cluster['synonyms_string'];
                }
                $items[] = $itemParam;
            }
        }
        if ($this->_isRest()) {
            return $this->RestResponse->viewData($items, $this->response->type());
        }
        $mirrorOnEventEnabled = Configure::read("MISP.enable_clusters_mirroring_from_attributes_to_event");
        $mirrorOnEvent = $mirrorOnEventEnabled && $target_type == 'attribute';
        $this->set('target_id', $target_id);
        $this->set('target_type', $target_type);
        $this->set('mirrorOnEvent', $mirrorOnEvent);
        $this->set('items', $items);
        $local = !empty($this->params['named']['local']) ? $this->params['named']['local'] : '0';
        $this->set('options', array( // set chosen (select picker) options
            'functionName' => 'quickSubmitGalaxyForm',
            'multiple' => $target_type == 'galaxyClusterRelation' ? 0 : '-1',
            'select_options' => array(
                'additionalData' => array(
                    'target_id' => $target_id,
                    'target_type' => $target_type,
                    'local' => $local
                )
            ),
        ));
        $this->render('ajax/cluster_choice');
    }

    public function attachCluster($target_id, $target_type = 'event')
    {
        $local = !empty($this->request->params['named']['local']);
        $cluster_id = $this->request->data['Galaxy']['target_id'];
        $user = $this->Auth->user();

        $target = $this->Galaxy->fetchTarget($user, $target_type, $target_id);
        if (empty($target)) {
            throw new NotFoundException(__('Invalid %s.', $target_type));
        }
        if ($target_type === 'event' || $target_type === 'attribute') {
            if (!$this->ACL->canModifyTag($user, $target, $local)) {
                throw new ForbiddenException(__('No permission to attach this cluster to given target.'));
            }
        } else {
            if (!$this->ACL->canModifyTagCollection($user, $target)) {
                throw new ForbiddenException(__('No permission to attach this cluster to given target.'));
            }
        }

        $result = $this->Galaxy->attachCluster($user, $target_type, $target, $cluster_id, $local);
        return new CakeResponse(array('body'=> json_encode(array('saved' => true, 'success' => $result, 'check_publish' => true)), 'status'=>200, 'type' => 'json'));
    }

    public function attachMultipleClusters($target_id, $target_type = 'event')
    {
        $local = !empty($this->request->params['named']['local']);
        $mirrorOnEventEnabled = Configure::read("MISP.enable_clusters_mirroring_from_attributes_to_event");
        $mirrorOnEvent = $mirrorOnEventEnabled && $target_type === 'attribute';

        if ($this->request->is('post')) {
            $user = $this->Auth->user();
            $isBulkEvent = $target_id === 'selected' && $target_type === 'event';
            if ($target_id === 'selected') {
                if ($target_type === 'event') {
                    $target_id_list = $this->_jsonDecode($this->request->data['Galaxy']['event_ids'] ?? '[]');
                } else {
                    $target_id_list = $this->_jsonDecode($this->request->data['Galaxy']['attribute_ids']);
                }
            } else {
                $target_id_list = array($target_id);
            }
            $cluster_ids = $this->request->data['Galaxy']['target_ids'];
            $mirrorOnEventRequested = $mirrorOnEvent && !empty($this->request->data['Galaxy']['mirror_on_event']);
            if (strlen($cluster_ids) > 0) {
                $cluster_ids = $this->_jsonDecode($cluster_ids);
                if (empty($cluster_ids)) {
                    return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => __('No clusters picked.'))), 'status'=>200, 'type' => 'json'));
                }
            } else {
                return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => __('Failed to parse request.'))), 'status'=>200, 'type' => 'json'));
            }
            if ($mirrorOnEventRequested && !empty($target_id_list)) {
                $first_attribute_id = $target_id_list[0]; // We consider that all attributes to be tagged are contained in the same event.
                $this->loadModel('MispAttribute');
                $attribute = $this->MispAttribute->fetchAttributeSimple($user, array('conditions' => array('Attribute.id' => $first_attribute_id)));
                if (!empty($attribute['Attribute']['event_id'])) {
                    $event_id = $attribute['Attribute']['event_id'];
                } else {
                    return new CakeResponse(array('body' => json_encode(array('saved' => false, 'errors' => __('Failed to parse request. Could not fetch attribute'))), 'status' => 200, 'type' => 'json'));
                }
            }
            $result = "";
            if (!is_array($cluster_ids)) { // in case we only want to attach 1
                $cluster_ids = array($cluster_ids);
            }
            if ($isBulkEvent) {
                return $this->__attachClustersToSelectedEvents($user, $target_id_list, $cluster_ids, $local);
            }
            foreach ($cluster_ids as $cluster_id) {
                foreach ($target_id_list as $target_id) {
                    $target = $this->Galaxy->fetchTarget($user, $target_type, $target_id);
                    if (empty($target)) {
                        throw new NotFoundException(__('Invalid %s.', $target_type));
                    }
                    if ($target_type === 'event' || $target_type === 'attribute') {
                        if (!$this->ACL->canModifyTag($user, $target, $local)) {
                            throw new ForbiddenException(__('No permission to attach this cluster to given target.'));
                        }
                    } else {
                        if (!$this->ACL->canModifyTagCollection($user, $target)) {
                            throw new ForbiddenException(__('No permission to attach this cluster to given target.'));
                        }
                    }
                    $result = $this->Galaxy->attachCluster($user, $target_type, $target, $cluster_id, $local);
                    if ($mirrorOnEventRequested) {
                        $result = $result && $this->Galaxy->attachCluster($user, 'event', ['Event' => ['id' => $event_id]], $cluster_id, $local);
                    }
                }
            }
            if ($this->request->is('ajax')) {
                return new CakeResponse(array('body'=> json_encode(array('saved' => true, 'success' => $result, 'check_publish' => true)), 'status'=>200, 'type' => 'json'));
            }

            $this->Flash->info($result);
            $this->redirect($this->referer());
        }

        $this->set('mirrorOnEvent', $mirrorOnEvent);
        $this->set('local', $local);
        $this->set('target_id', $target_id);
        $this->set('target_type', $target_type);
        $this->layout = false;
        $this->autoRender = false;
        $this->render('/Galaxies/ajax/attach_multiple_clusters');
    }

    /**
     * Bulk path for the event index multi-select: skip-and-count semantics and
     * a per-event global→local downgrade instead of the abort-on-first-error
     * behaviour of the attribute branch.
     *
     * @param array $user
     * @param array $eventIdList
     * @param array $clusterIds
     * @param bool $local true = local everywhere; false = global preference,
     *                    downgraded per event when the event is not modifiable
     * @return CakeResponse
     */
    private function __attachClustersToSelectedEvents(array $user, array $eventIdList, array $clusterIds, $local)
    {
        $eventIdList = array_values(array_unique($eventIdList));
        if (empty($eventIdList)) {
            return new CakeResponse(array('body' => json_encode(array('saved' => false, 'errors' => __('Nothing to add.'))), 'status' => 200, 'type' => 'json'));
        }
        if (!$local) {
            // A cluster from a local_only galaxy under a global preference would
            // yield surprising mixed outcomes across the selection — reject the
            // batch up front (mirrors the mass-tag rule).
            foreach ($clusterIds as $clusterId) {
                $cluster = $this->Galaxy->GalaxyCluster->fetchGalaxyClusters($user, array(
                    'first' => true,
                    'conditions' => array('GalaxyCluster.id' => $clusterId),
                    'contain' => array('Galaxy'),
                    'fields' => array('id', 'value', 'Galaxy.local_only'),
                ));
                if (!empty($cluster['GalaxyCluster']['Galaxy']['local_only'])) {
                    $message = __('Cluster "%s" can only be attached in a local scope — use the local action instead.', $cluster['GalaxyCluster']['value']);
                    return new CakeResponse(array('body' => json_encode(array('saved' => false, 'errors' => $message)), 'status' => 200, 'type' => 'json'));
                }
            }
        }
        $attached = 0;
        $downgraded = 0;
        $skipped = 0;
        $failed = 0;
        $eventsTagged = 0;
        $eventsDowngraded = 0;
        foreach ($eventIdList as $eventId) {
            $target = false;
            if (is_numeric($eventId)) {
                $target = $this->Galaxy->fetchTarget($user, 'event', $eventId);
            }
            if (empty($target)) {
                $failed += count($clusterIds);
                continue;
            }
            // The global/local choice is a preference: a global attach is
            // downgraded to local when the user cannot modify the event itself.
            // Decided per event, server-side only — the named `local` param can
            // force local but never grant global.
            $effectiveLocal = $local || !$this->ACL->canModifyEvent($user, $target);
            if (!$this->ACL->canModifyTag($user, $target, $effectiveLocal)) {
                $failed += count($clusterIds);
                continue;
            }
            $savedAny = false;
            foreach ($clusterIds as $clusterId) {
                try {
                    $result = $this->Galaxy->attachCluster($user, 'event', $target, $clusterId, $effectiveLocal);
                } catch (NotFoundException $e) {
                    // unknown or invisible cluster
                    $failed++;
                    continue;
                } catch (MethodNotAllowedException $e) {
                    // local_only safety net — normally rejected up front
                    $failed++;
                    continue;
                }
                if ($result === 'Cluster attached.') {
                    $savedAny = true;
                    if ($effectiveLocal && !$local) {
                        $downgraded++;
                    } else {
                        $attached++;
                    }
                } elseif ($result === 'Cluster already attached.') {
                    $skipped++;
                } else {
                    $failed++;
                }
            }
            if ($savedAny) {
                $eventsTagged++;
                if ($effectiveLocal && !$local) {
                    $eventsDowngraded++;
                }
            }
        }
        $message = __n('Cluster(s) attached to %s event', 'Cluster(s) attached to %s events', $eventsTagged, $eventsTagged);
        $details = [];
        if ($eventsDowngraded) {
            $details[] = __('%s as local — no modify permission', $eventsDowngraded);
        }
        if ($skipped) {
            $details[] = __n('%s duplicate skipped', '%s duplicates skipped', $skipped, $skipped);
        }
        if ($failed) {
            $details[] = __n('%s failed', '%s failed', $failed, $failed);
        }
        if (!empty($details)) {
            $message .= ' (' . implode(', ', $details) . ')';
        }
        $message .= '.';
        $counts = array('attached' => $attached, 'downgraded' => $downgraded, 'skipped' => $skipped, 'failed' => $failed);
        if ($attached + $downgraded > 0) {
            $body = array_merge(array('saved' => true, 'success' => $message, 'check_publish' => true), $counts);
        } else {
            $body = array_merge(array('saved' => false, 'errors' => $message), $counts);
        }
        return new CakeResponse(array('body' => json_encode($body), 'status' => 200, 'type' => 'json'));
    }

    public function viewGraph($id)
    {
        $cluster = $this->Galaxy->GalaxyCluster->find('first', array(
            'conditions' => array('GalaxyCluster.id' => $id),
            'contain' => array('Galaxy'),
            'recursive' => -1
        ));
        if (empty($cluster)) {
            throw new MethodNotAllowedException('Invalid Galaxy.');
        }
        $this->set('cluster', $cluster);
        $this->set('defaultCluster', $cluster['GalaxyCluster']['default']);
        $this->set('scope', 'galaxy');
        $this->set('id', $id);
        $this->set('galaxy_id', $cluster['Galaxy']['id']);
        $this->render('/Events/view_graph');
    }

    public function showGalaxies($id, $scope = 'event')
    {
        if ($scope === 'event') {
            $this->loadModel('Event');
            $object = $this->Event->fetchEvent($this->Auth->user(), array('eventid' => $id, 'metadata' => 1));
            if (empty($object)) {
                throw new NotFoundException('Invalid event.');
            }
            $object = $object[0];
        } elseif ($scope === 'attribute') {
            $this->loadModel('MispAttribute');
            $object = $this->MispAttribute->fetchAttributeSimple($this->Auth->user(), [
                'conditions' => ['Attribute.id' => $id],
                'contain' => [
                    'Event',
                    'Object',
                    'AttributeTag' => [
                        'fields' => ['AttributeTag.id', 'AttributeTag.tag_id', 'AttributeTag.relationship_type', 'AttributeTag.local'],
                        'Tag' => ['fields' => ['Tag.id', 'Tag.name', 'Tag.colour', 'Tag.exportable']],
                    ],
                ],
            ]);
            if (empty($object)) {
                throw new NotFoundException('Invalid attribute.');
            }
            $object = $this->MispAttribute->Event->massageTags($this->Auth->user(), $object, 'Attribute');
        } elseif ($scope === 'tag_collection') {
            $this->loadModel('TagCollection');
            $object = $this->TagCollection->fetchTagCollection($this->Auth->user(), array('conditions' => array('TagCollection.id' => $id)));
            if (empty($object)) {
                throw new NotFoundException('Invalid Tag Collection.');
            }
            $object = $object[0];
        } else {
            throw new NotFoundException("Invalid scope.");
        }

        $this->layout = false;
        $this->set('scope', $scope);
        $this->set('object', $object);
        $this->render('/Events/ajax/ajaxGalaxies');
    }
}
