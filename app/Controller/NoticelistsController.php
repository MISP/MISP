<?php
App::uses('AppController', 'Controller');
App::uses('NoticelistRailCards', 'Tools/RailCards');
App::uses('NoticelistRules', 'Tools');

class NoticelistsController extends AppController
{
    public $components = array('Session', 'RequestHandler');

    public $paginate = array(
        'limit' => 60,
        'maxLimit' => 9999,
        'order' => array(
            'Noticelist.id' => 'DESC'
        ),
    );

    public function index()
    {
        $this->CRUD->index([
            'quickFilters' => ['name', 'expanded_name'],
            'afterFind' => function (array $noticelists) {
                foreach ($noticelists as &$noticelist) {
                    $noticelist['Noticelist']['ref'] = json_decode($noticelist['Noticelist']['ref'], true);
                    $noticelist['Noticelist']['geographical_area'] = json_decode($noticelist['Noticelist']['geographical_area'], true);
                }
                return $noticelists;
            }
        ]);
        if ($this->IndexFilter->isRest()) {
            return $this->restResponsePayload;
        }
        $this->set('noticelistFacts', $this->Noticelist->indexFacts($this->viewVars['data'] ?? []));
        $this->set('menuData', array('menuList' => 'noticelist', 'menuItem' => 'list_noticelists'));
    }

    public function update()
    {
        if (!$this->request->is('post')) {
            throw new MethodNotAllowedException('This action is only accessible via POST requests.');
        }
        $result = $this->Noticelist->update();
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
                        'model' => 'Noticelist',
                        'model_id' => $id,
                        'email' => $this->Auth->user('email'),
                        'action' => 'update',
                        'user_id' => $this->Auth->user('id'),
                        'title' => 'Notice list updated',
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
                        'model' => 'Noticelist',
                        'model_id' => $id,
                        'email' => $this->Auth->user('email'),
                        'action' => 'update',
                        'user_id' => $this->Auth->user('id'),
                        'title' => 'Notice list failed to update',
                        'change' => $fail['name'] . ' could not be installed/updated. Error: ' . $fail['fail'],
                    ));
                    $fails++;
                }
            }
        } else {
            $this->Log->create();
            $this->Log->saveOrFailSilently(array(
                'org' => $this->Auth->user('Organisation')['name'],
                'model' => 'Noticelist',
                'model_id' => 0,
                'email' => $this->Auth->user('email'),
                'action' => 'update',
                'user_id' => $this->Auth->user('id'),
                'title' => 'Noticelist update (nothing to update)',
                'change' => 'Executed an update of the notice lists, but there was nothing to update.',
            ));
        }
        if ($successes == 0 && $fails == 0) {
            $flashType = 'success';
            $message = 'All noticelists are up to date already.';
        } elseif ($successes == 0) {
            $flashType = 'error';
            $message = 'Could not update any of the notice lists';
        } else {
            $flashType = 'success';
            $message = 'Successfully updated ' . $successes . ' noticelists.';
            if ($fails != 0) {
                $message . ' However, could not update ' . $fails . ' notice list.';
            }
        }
        if ($this->_isRest()) {
            return $this->RestResponse->saveSuccessResponse('Noticelist', 'update', false, $this->response->type(), $message);
        } else {
            $this->Flash->{$flashType}($message);
            $this->redirect(array('controller' => 'noticelists', 'action' => 'index'));
        }
    }

    public function toggleEnable($noticelist_id = false)
    {
        if ($this->request->is('post')) {
            $noticelist = $this->Noticelist->find('first', array(
                'conditions' => array('id' => $noticelist_id),
                'recursive' => -1,
                'fields' => array('Noticelist.id', 'Noticelist.enabled')
            ));

            if ($noticelist === null) {
                $message = __('Noticelist not found.');
                if ($this->_isRest()) {
                    return $this->RestResponse->saveFailResponse('Noticelists', 'toggleEnable', $noticelist_id, $message, $this->response->type());
                } else {
                    return new CakeResponse(array('body' => json_encode(array('saved' => false, 'errors' => $message)), 'status' => 200, 'type' => 'json'));
                }
            }

            $enable = (int)!$noticelist['Noticelist']['enabled'];

            $noticelist['Noticelist']['enabled'] = $enable;
            $result = $this->Noticelist->save($noticelist);

            $message = $enable ? __('Noticelist enabled.') : __('Noticelist disabled.');
            if ($this->_isRest()) {
                return $this->RestResponse->saveSuccessResponse('Noticelists', 'toggleEnable', $noticelist_id, $this->response->type(), $message);
            } else {
                return new CakeResponse(array('body' => json_encode(array('saved' => true, 'success' => $message)), 'status' => 200, 'type' => 'json'));
            }
        } else {
            if ($this->_isRest()) {
                return $this->RestResponse->saveFailResponse('Noticelists', 'toggleEnable', false, __('This endpoint expects a POST request.'), $this->response->type());
            } else {
                $this->layout = false;
            }
        }
    }

    public function enableNoticelist($id, $enable = false)
    {
        $this->request->allowMethod(['post']);
        $this->Noticelist->id = $id;
        if (!$this->Noticelist->exists()) {
            throw new NotFoundException(__('Noticelist not found.'));
        }
        // DBMS interoperability: convert boolean false to integer 0 so cakephp doesn't try to insert an empty string into the database
        if ($enable === false) {
            $enable = 0;
        }
        $this->Noticelist->saveField('enabled', $enable);
        $this->Flash->info('Noticelist enabled');
        $this->redirect(array('controller' => 'noticelists', 'action' => 'view', $id));
    }

    public function getToggleField()
    {
        if (!$this->request->is('ajax')) {
            throw new MethodNotAllowedException('This action is available via AJAX only.');
        }
        $this->layout = false;
        $this->render('ajax/getToggleField');
    }

    public function view($id)
    {
        $this->CRUD->view(
            $id,
            [
                'contain' => ['NoticelistEntry'],
                'afterFind' => function (array $noticelist) {
                    $noticelist['Noticelist']['ref'] = json_decode($noticelist['Noticelist']['ref'], true);
                    $noticelist['Noticelist']['geographical_area'] = json_decode($noticelist['Noticelist']['geographical_area'], true);
                    $noticelist['Noticelist']['NoticelistEntry'] = $noticelist['NoticelistEntry'] ? $noticelist['NoticelistEntry'] : [];
                    unset($noticelist['NoticelistEntry']);

                    return $noticelist;
                }
            ]
        );
        if ($this->IndexFilter->isRest()) {
            return $this->restResponsePayload;
        }
        $railCards = new NoticelistRailCards();
        $noticelist = $this->viewVars['data'];
        $this->set('railCards', RailCard::byId([
            $railCards->coverage($noticelist),
            $railCards->tags($noticelist),
        ]));
        $this->set('noticelistRules', $railCards->read($noticelist));
        $this->set('id', $id);
        $this->set('menuData', array('menuList' => 'noticelist', 'menuItem' => 'view_noticelist'));
    }

    /**
     * A noticelist's Notices tab: its rules as an index, in their order, with
     * the Filters panel of NoticelistRuleFilters.
     *
     * @param int $id
     */
    public function notices($id)
    {
        App::uses('CustomPaginationTool', 'Tools');
        App::uses('NoticelistRuleFilters', 'Tools');
        $noticelist = $this->Noticelist->find('first', [
            'recursive' => -1,
            'contain' => ['NoticelistEntry'],
            'conditions' => ['Noticelist.id' => (int)$id],
        ]);
        if (empty($noticelist)) {
            throw new NotFoundException(__('Noticelist not found.'));
        }
        $noticelist['Noticelist']['NoticelistEntry'] = $noticelist['NoticelistEntry'];
        $read = (new NoticelistRailCards())->read($noticelist);
        $near = [];
        foreach ($read['unknown'] as list(, $value, $position, $guess)) {
            $near[$position][$value] = $guess;
        }
        $tagNames = [];
        foreach ($read['rules'] as $rule) {
            foreach ($rule['tags'] as $tag) {
                $tagNames[NoticelistRailCards::tagName($tag)] = true;
            }
        }
        $colours = empty($tagNames) ? [] : ClassRegistry::init('Tag')->find('list', [
            'fields' => ['Tag.name', 'Tag.colour'],
            'conditions' => ['Tag.name' => array_map('strval', array_keys($tagNames))],
        ]);

        $search = trim((string)($this->passedArgs['filter'] ?? ''));
        $rows = [];
        foreach ($read['rules'] as $rule) {
            $values = [];
            foreach ($rule['values'] as $value => $known) {
                $values[] = ['value' => (string)$value, 'known' => $known, 'near' => $near[$rule['position']][$value] ?? null];
            }
            $tags = [];
            foreach ($rule['tags'] as $tag) {
                $name = NoticelistRailCards::tagName($tag);
                $tags[$name] = $colours[$name] ?? null;
            }
            $message = NoticelistRules::message($rule);
            $haystack = implode("\n", array_merge(array_column($values, 'value'), $rule['messages'], array_keys($tags)));
            if ($search !== '' && mb_stripos($haystack, $search) === false) {
                continue;
            }
            $rows[] = [
                'id' => $rule['position'],
                'position' => $rule['position'],
                'fields' => $rule['fields'],
                'checked' => $rule['checked'],
                'values' => $values,
                'value_count' => count($values),
                'message' => $message,
                'messages' => $rule['messages'],
                'tags' => $tags,
                'shown' => $rule['shown'],
            ];
        }

        $panelFilters = NoticelistRuleFilters::fromParams($this->params['named']);
        $panel = NoticelistRuleFilters::apply(
            array_map([NoticelistRuleFilters::class, 'row'], $rows),
            $panelFilters
        );
        if ($panel['ids'] !== null) {
            $rows = array_values(array_intersect_key($rows, array_flip($panel['ids'])));
        }
        $this->set('panelCounts', $panel['counts']);
        $this->set('panelFilters', $panelFilters);
        $this->set('noticelistId', (int)$id);
        $this->set('enabled', !empty($noticelist['Noticelist']['enabled']));

        $customPagination = new CustomPaginationTool();
        $params = $customPagination->applyRulesOnArray($rows, $this->passedArgs, 'Noticelist', 'position');
        $params['options'] = array_filter(['filter' => $search]) + $panelFilters;
        $this->params->params['paging'] = [$this->modelClass => $params];
        $this->set('rules', $rows);
        $this->layout = false;
        $this->render('ajax/notices');
    }

    public function delete($id)
    {
        $this->CRUD->delete($id, [
            'modelFunction' => 'quickDelete',
            'redirect' => ['controller' => 'noticelists', 'action' => 'index']
        ]);
        if ($this->IndexFilter->isRest()) {
            return $this->restResponsePayload;
        }
    }

    public function deleteSelection($id = null)
    {
        return $this->CRUD->deleteSelection($id, [
            'modelName' => 'Noticelist',
            'restName' => 'Noticelists',
            'itemName' => 'noticelist',
            'view' => 'ajax/noticelistDeleteConfirmationForm',
            'checkModifyCallback' => function () {
                return $this->userRole['perm_site_admin'];
            },
            'multiSuccessMessageCallback' => function ($count) {
                return __n('%s noticelist deleted.', '%s noticelists deleted.', $count, $count);
            },
        ]);
    }

    public function preview_entries($id)
    {
        $this->set('menuData', ['menuList' => 'sync', 'menuItem' => 'previewNoticelistEntries']);

        $noticelist = $this->Noticelist->find('first', array('contain' => array('NoticelistEntry'), 'conditions' => array('id' => $id)));
        if (empty($noticelist)) {
            throw new NotFoundException(__('Noticelist not found.'));
        }
        $noticelistEntries = $noticelist['NoticelistEntry'];

        if ($this->_isRest()) {
            return $this->RestResponse->viewData($noticelistEntries, $this->response->type());
        } else {
            App::uses('CustomPaginationTool', 'Tools');
            $customPagination = new CustomPaginationTool();
            $customPagination->truncateAndPaginate($noticelistEntries, $this->params, false, true);
            $this->set('data', $noticelistEntries);
            $this->set('noticelist', $noticelist);
        }
    }

    public function massEnable($idList = null)
    {
        return $this->_massToggleState($idList, 1);
    }

    public function massDisable($idList = null)
    {
        return $this->_massToggleState($idList, 0);
    }

    private function _massToggleState($idList = null, $state = 1)
    {
        $ids = $this->_massActionIdList($idList, 'Noticelist');

        if (empty($ids)) {
            $message = __('Invalid IDs provided.');
            if ($this->_isRest()) {
                return $this->RestResponse->saveFailResponse('Noticelists', 'massToggle', false, $message, $this->response->type());
            }
            return new CakeResponse(['body' => json_encode(['saved' => false, 'errors' => $message]), 'status' => 200, 'type' => 'json']);
        }

        if ($this->request->is('post') || $this->request->is('put')) {
            $successCount = 0;

            foreach ($ids as $id) {
                $this->Noticelist->id = $id;
                if ($this->Noticelist->exists()) {
                    if ($this->Noticelist->saveField('enabled', $state)) {
                        $successCount++;
                    }
                }
            }

            $actionText = $state ? __('enabled') : __('disabled');
            $message = __('%s Noticelists successfully %s.', $successCount, $actionText);

            if ($this->_isRest()) {
                return $this->RestResponse->saveSuccessResponse('Noticelists', 'massToggle', false, $this->response->type(), $message);
            }

            if ($this->request->is('ajax')) {
                return new CakeResponse(['body' => json_encode(['saved' => true, 'success' => $message]), 'status' => 200, 'type' => 'json']);
            }

            $this->Flash->success($message);
            return $this->redirect($this->referer(['action' => 'index']));
        }


        $this->layout = false;
        $this->set('actionText', $state ? __('enable') : __('disable'));
        $this->set('idArray', $ids);
        $this->set('state', $state);
        // The confirmation form carries the list back in Noticelist.id - a
        // JSON list in the POST URL is black-holed, see _massActionIdList().
        $this->request->data['Noticelist']['id'] = json_encode($ids);
        $this->set('url', '/noticelists/' . ($state ? 'massEnable' : 'massDisable'));
        $this->render('ajax/noticelistToggleConfirmationForm');
    }
}
