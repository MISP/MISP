<?php
App::uses('AppController', 'Controller');

/**
 * @property Correlation $Correlation
 */
class CorrelationsController extends AppController
{
    public $components = array('RequestHandler');

    public function top()
    {
        $query = [
            'limit' => 50,
            'page' => 1
        ];
        if (!empty($this->params['named']['limit'])) {
            $query['limit'] = $this->params['named']['limit'];
        }
        if (!empty($this->params['named']['page'])) {
            $query['page'] = $this->params['named']['page'];
        }
        if ($this->_isRest()) {
            $data = $this->Correlation->findTop($query);
            return $this->RestResponse->viewData($data, 'json');
        } else {
            $data = $this->Correlation->findTop($query);
            $age = $this->Correlation->getTopTime();
            $age = time() - $age;
            $unit = 's';
            if ($age >= 60) {
                $age = ceil($age / 60);
                $unit = 'm';
                if ($age >= 60) {
                    $age = ceil($age / 60);
                    $unit = 'h';
                    if ($age >= 24) {
                        $age = ceil($age / 24);
                        $unit = 'd';
                        if ($age >= 365) {
                            $age = ceil($age / 365);
                            $unit = 'y';
                        }
                    }
                }
            }

            $this->__setPagingParams($query['page'], $query['limit'], count($data), 'named');
            $this->set('onDemandEngine', $this->Correlation->onDemandEngine());
            $this->set('age', $age);
            $this->set('age_unit', $unit);
            $this->set('data', $data);
            $this->set('title_for_layout', __('Top correlations index'));
            $this->set('menuData', [
                'menuList' => 'correlationExclusions',
                'menuItem' => 'top'
            ]);
        }
    }

    public function generateTopCorrelations()
    {
        $this->request->allowMethod(['post']);
        $result = $this->Correlation->generateTopCorrelationsRouter();
        if ($this->_isRest()) {
            return $this->RestResponse->viewData($result, 'json');
        } else {
            if ($result === false) {
                $message = __('No correlations found. Nothing to rank.');
            } else if ($result === true) {
                $message = __('Top correlation list regenerated.');
            } else {
                $message = __('Top correlation list generation queued for background processing. Job ID: %s.', $result);
            }
            $this->Flash->success($message);
            $this->redirect(['controller' => 'correlations', 'action' => 'top']);
        }
    }

    public function overCorrelations()
    {
        App::uses('OverCorrelationFilters', 'Tools');
        $OverCorrelatingValue = $this->Correlation->OverCorrelatingValue;
        $limit = $OverCorrelatingValue->getLimit();
        $query = [
            'limit' => 50,
            'page' => 1
        ];
        foreach ($query as $customParam => $foo) {
            if (isset($this->request->params['named'][$customParam])) {
                $query[$customParam] = $this->request->params['named'][$customParam];
            }
        }
        $query['order'] = 'occurrence desc';
        $query['conditions'] = [];
        if (!empty($this->request->params['named']['quickFilter'])) {
            $query['conditions'][] = ['BlockedValue.value LIKE' => '%' . $this->request->params['named']['quickFilter'] . '%'];
        }
        $panelFilters = OverCorrelationFilters::fromParams($this->request->params['named']);
        $predicates = OverCorrelationFilters::predicates($OverCorrelatingValue, $limit);
        $searchConditions = $query['conditions'];
        $query['conditions'] = array_merge(
            $query['conditions'],
            OverCorrelationFilters::conditions($panelFilters, $predicates)
        );
        $data = $OverCorrelatingValue->getOverCorrelations($query);
        $data = $this->Correlation->attachExclusionsToOverCorrelations($data);

        if ($this->_isRest()) {
            return $this->RestResponse->viewData($data, 'json');
        }

        $listed = array_intersect_key($predicates['scope'], array_flip(OverCorrelationFilters::LISTED));
        $counts = $OverCorrelatingValue->countWhere($listed, $searchConditions);
        $scope = $panelFilters['scope'] ?? null;
        if ($scope === 'not_over_correlating') {
            $total = $counts['under_limit'] + $counts['not_counted'];
        } else {
            $total = $scope === null ? array_sum($counts) : $counts[$scope];
        }
        $this->__setPagingParams($query['page'], $query['limit'], count($data), 'named');
        $this->request->params['paging'][$this->modelClass]['count'] = $total;
        $this->request->params['paging'][$this->modelClass]['pageCount'] = (int)ceil($total / max(1, (int)$query['limit']));
        $this->request->params['paging'][$this->modelClass]['nextPage'] = $query['page'] * $query['limit'] < $total;
        $this->set('data', $data);
        $this->set('panelFilters', $panelFilters);
        $this->set('panelCounts', ['scope' => $counts]);
        $this->set('correlationLimit', $limit);
        $this->set('title_for_layout', __('Index of over correlating values'));
        $this->set('menuData', [
            'menuList' => 'correlationExclusions',
            'menuItem' => 'over'
        ]);
    }

    /**
     * Excludes the selected over-correlating values from correlation, one
     * exclusion each. Values already excluded, empty, or that would read as a
     * pattern (a leading or trailing %) are left out.
     *
     * @param string|int|null $ids an id, or a JSON list of them
     */
    public function excludeOverCorrelations($ids = null)
    {
        $posted = $this->request->is(['post', 'put']);
        if ($posted) {
            $ids = $this->request->data['OverCorrelatingValue']['id'] ?? $this->request->data['id'] ?? $ids;
        }
        if (is_string($ids) && !is_numeric($ids)) {
            $ids = json_decode($ids, true);
        }
        $ids = array_values(array_unique(array_filter(array_map('intval', (array)$ids), function ($id) {
            return $id > 0;
        })));
        $values = empty($ids) ? [] : $this->Correlation->attachExclusionsToOverCorrelations(
            $this->Correlation->OverCorrelatingValue->getOverCorrelations([
                'conditions' => ['OverCorrelatingValue.id' => $ids],
                'order' => 'occurrence desc',
            ])
        );
        foreach ($values as &$row) {
            $value = $row['OverCorrelatingValue'];
            $row['OverCorrelatingValue']['skip'] = $value['excluded']
                ? 'excluded'
                : ($value['value'] === '' ? 'empty' : (preg_match('/^%|%$/', $value['value']) ? 'pattern' : null));
        }
        unset($row);

        if (!$posted) {
            $this->request->data['OverCorrelatingValue']['id'] = json_encode($ids);
            $this->set('values', $values);
            $this->layout = false;
            return $this->render('ajax/exclude_over_correlations');
        }

        $this->loadModel('CorrelationExclusion');
        $added = $failed = 0;
        foreach ($values as $row) {
            if ($row['OverCorrelatingValue']['skip'] !== null) {
                continue;
            }
            $this->CorrelationExclusion->create();
            if ($this->CorrelationExclusion->save(['value' => $row['OverCorrelatingValue']['value']])) {
                $added++;
            } else {
                $failed++;
            }
        }
        $message = __n('%s value excluded from correlation.', '%s values excluded from correlation.', $added, $added);
        if ($failed) {
            $message .= ' ' . __n('%s could not be excluded.', '%s could not be excluded.', $failed, $failed);
        }
        if ($this->_isRest()) {
            if ($added || !$failed) {
                return $this->RestResponse->saveSuccessResponse('Correlations', 'excludeOverCorrelations', false, $this->response->type(), $message);
            }
            return $this->RestResponse->saveFailResponse('Correlations', 'excludeOverCorrelations', false, $message, $this->response->type());
        }
        if ($failed) {
            $this->Flash->warning($message);
        } else {
            $this->Flash->success($message);
        }
        $this->redirect(['controller' => 'correlations', 'action' => 'overCorrelations']);
    }

    public function switchEngine(string $engine)
    {
        $this->loadModel('Server');
        if (!isset($this->Correlation->validEngines[$engine])) {
            throw new MethodNotAllowedException(__('Not a valid engine choice. Please make sure you pass one of the following: %s', implode(', ', array_keys($this->Correlation->validEngines))));
        }
        if ($this->request->is('post')) {
            $setting = $this->Server->getSettingData('MISP.correlation_engine');
            $result = $this->Server->serverSettingsEditValue($this->Auth->user(), $setting, $engine);
            if ($result === true) {
                $message = __('Engine switched.');
                if ($this->_isRest()) {
                    return $this->RestResponse->saveSuccessResponse('Correlations', 'switchEngine', false, $this->response->type(), $message);
                } else {
                    $this->Flash->success($message);
                    $this->redirect(['controller' => 'servers', 'action' => 'serverSettings', 'correlations']);
                }
            } else {
                $message = __('Couldn\'t switch to the requested engine.');
                if ($this->_isRest()) {
                    return $this->RestResponse->saveFailResponse('Correlations', 'switchEngine', false, $message, $this->response->type());
                } else {
                    $this->Flash->error($message);
                    $this->redirect(['controller' => 'servers', 'action' => 'serverSettings', 'correlations']);
                }
            }
        } else {
            $this->set('engine', $engine);
            $this->render('ajax/switch_engine_confirmation');
        }
    }

    public function truncate(string $engine)
    {
        if (!isset($this->Correlation->validEngines[$engine])) {
            throw new MethodNotAllowedException(__('Not a valid engine choice. Please make sure you pass one of the following: %s', implode(', ', array_keys($this->Correlation->validEngines))));
        }
        if ($this->request->is('post')) {
            if (!Configure::read('MISP.background_jobs')) {
                $result = $this->Correlation->truncate($this->Auth->user(), $engine);
                $message = $result ? __('Table truncated.') : __('Could not truncate table');
                if ($this->_isRest()) {
                    if ($result) {
                        $this->RestResponse->saveSuccessResponse('Correlations', 'truncate', false, $this->response->type(), $message);
                    } else {
                        $this->RestResponse->saveFailResponse('Correlations', 'truncate', false, $message, $this->response->type());
                    }
                } else {
                    $this->Flash->{$result ? 'success' : 'error'}($message);
                    $this->redirect(['controller' => 'servers', 'action' => 'serverSettings', 'correlations']);
                }
            } else {
                $job = ClassRegistry::init('Job');
                $jobId = $job->createJob(
                    'SYSTEM',
                    Job::WORKER_DEFAULT,
                    'truncate table',
                    $this->Correlation->validEngines[$engine],
                    'Job created.'
                );

                $this->Correlation->Attribute->getBackgroundJobsTool()->enqueue(
                    BackgroundJobsTool::DEFAULT_QUEUE,
                    BackgroundJobsTool::CMD_ADMIN,
                    [
                        'truncateTable',
                        $this->Auth->user('id'),
                        $engine,
                        $jobId
                    ],
                    true,
                    $jobId
                );

                $message = __('Job queued. You can view the progress if you navigate to the active jobs view (Administration -> Jobs).');
                if ($this->_isRest()) {
                    return $this->RestResponse->saveSuccessResponse('Correlations', 'truncate', false, $this->response->type(), $message);
                } else {
                    $this->Flash->success($message);
                    $this->redirect(['controller' => 'servers', 'action' => 'serverSettings', 'correlations']);
                }
            }
        } else {
            $this->set('engine', $engine);
            $this->set('table_name', $this->Correlation->validEngines[$engine]);
            $this->render('ajax/truncate_confirmation');
        }
    }

    public function generateOccurrences()
    {
        $this->request->allowMethod(['post']);
        $this->loadModel('OverCorrelatingValue');
        $this->OverCorrelatingValue->generateOccurrencesRouter();
        if (Configure::read('MISP.background_jobs')) {
            $message = __('Job queued.');
        } else {
            $message = __('Over-correlations counted successfully.');
        }
        if ($this->_isRest()) {
            return $this->RestResponse->saveSuccessResponse('Correlations', 'generateOccurrences', false, $this->response->type(), $message);
        }
        $this->Flash->info($message);
        $this->redirect(['controller' => 'correlations', 'action' => 'overCorrelations']);
    }

    public function eventCorrelations($eventId)
    {
        if (!$this->Auth->user()) {
            throw new ForbiddenException();
        }
        $this->loadModel('Event');
        $event = $this->Event->fetchSimpleEvent($this->Auth->user(), $eventId, ['fields' => ['Event.id']]);
        if (empty($event)) {
            throw new NotFoundException(__('Invalid event.'));
        }
        $eventId = (int)$event['Event']['id'];
        $sgids = $this->Event->SharingGroup->authorizedIds($this->Auth->user());
        $correlations = $this->Correlation->getAttributesRelatedToEvent($this->Auth->user(), $eventId, $sgids);
        $extended = filter_var($this->request->query('extended'), FILTER_VALIDATE_BOOLEAN);
        $includeAttributes = $extended || filter_var($this->request->query('include_attributes'), FILTER_VALIDATE_BOOLEAN);
        $includeOrgNames = $extended || filter_var($this->request->query('include_org_names'), FILTER_VALIDATE_BOOLEAN);
        $includeWarninglistHits = filter_var($this->request->query('include_warninglist_hits'), FILTER_VALIDATE_BOOLEAN);
        $includeParentAttributes = filter_var($this->request->query('include_parent_attributes'), FILTER_VALIDATE_BOOLEAN);
        if ($includeAttributes || $includeOrgNames) {
            $attributeIds = [];
            $orgIds = [];
            foreach ($correlations as $parentId => $relations) {
                foreach ($relations as $rel) {
                    if ($includeAttributes) {
                        $attributeIds[] = $rel['attribute_id'];
                    }
                    if ($includeOrgNames && !empty($rel['org_id'])) {
                        $orgIds[(int)$rel['org_id']] = (int)$rel['org_id'];
                    }
                }
            }
            if ($includeAttributes && !empty($attributeIds)) {
                $this->loadModel('MispAttribute');
                $attributes = $this->MispAttribute->find('all', [
                    'conditions' => ['Attribute.id' => $attributeIds],
                    'contain' => [
                        'AttributeTag' => ['Tag'],
                        'SharingGroup' => ['fields' => ['SharingGroup.name']],
                        'Object' => ['fields' => ['Object.id', 'Object.name', 'Object.uuid']]
                    ]
                ]);
                $attributeDetails = [];
                foreach ($attributes as $attr) {
                    $attributeDetails[$attr['Attribute']['id']] = $attr;
                }
                foreach ($correlations as $parentId => &$relations) {
                    foreach ($relations as &$rel) {
                        if (isset($attributeDetails[$rel['attribute_id']])) {
                            $rel['Attribute'] = $attributeDetails[$rel['attribute_id']]['Attribute'];
                            $rel['Attribute']['AttributeTag'] = $attributeDetails[$rel['attribute_id']]['AttributeTag'];
                            $rel['Attribute']['SharingGroup'] = $attributeDetails[$rel['attribute_id']]['SharingGroup'];
                            if (!empty($attributeDetails[$rel['attribute_id']]['Object'])) {
                                $rel['Attribute']['Object'] = $attributeDetails[$rel['attribute_id']]['Object'];
                            }
                        }
                    }
                }
            }
            if ($includeOrgNames && !empty($orgIds)) {
                $this->loadModel('Organisation');
                $organisations = $this->Organisation->find('list', [
                    'recursive' => -1,
                    'conditions' => ['Organisation.id' => array_values($orgIds)],
                    'fields' => ['Organisation.id', 'Organisation.name']
                ]);
                foreach ($correlations as &$relations) {
                    foreach ($relations as &$rel) {
                        if (!empty($rel['org_id']) && isset($organisations[$rel['org_id']])) {
                            $rel['org_name'] = $organisations[$rel['org_id']];
                        }
                    }
                }
                unset($relations, $rel);
            }
        }
        if (!$includeWarninglistHits && !$includeParentAttributes) {
            return $this->RestResponse->viewData($correlations, 'json');
        }
        // Opt-in envelope - the bare map is kept for every other caller
        $envelope = ['correlations' => $correlations];
        if ($includeWarninglistHits) {
            $envelope['warninglist_hits'] = $this->__warninglistHits(array_keys($correlations));
        }
        if ($includeParentAttributes) {
            $envelope['parent_attributes'] = $this->__parentAttributes(array_keys($correlations));
        }
        return $this->RestResponse->viewData($envelope, 'json');
    }

    /**
     * Type and object template of the event's own correlating attributes,
     * keyed by attribute ID. An attribute the user cannot see is left out.
     *
     * @param array $attributeIds
     * @return array
     */
    private function __parentAttributes(array $attributeIds)
    {
        if (empty($attributeIds)) {
            return [];
        }
        $this->loadModel('MispAttribute');
        $attributes = $this->MispAttribute->fetchAttributesSimple($this->Auth->user(), [
            'conditions' => ['Attribute.id' => $attributeIds],
            'fields' => ['Attribute.id', 'Attribute.type', 'Object.name'],
        ]);
        $details = [];
        foreach ($attributes as $attribute) {
            $details[$attribute['Attribute']['id']] = [
                'type' => $attribute['Attribute']['type'],
                'object' => $attribute['Object']['name'] ?? null,
            ];
        }
        return $details;
    }

    /**
     * Maps attribute IDs onto the names of the enabled warninglists they
     * hit. Attributes without a hit are left out, so an empty result means
     * no correlating attribute of the event is warninglisted.
     *
     * Only to_ids attributes are checked, as everywhere else in MISP.
     *
     * @param array $attributeIds
     * @return array [attribute_id => [warninglist name, ..]]
     */
    private function __warninglistHits(array $attributeIds)
    {
        if (empty($attributeIds)) {
            return [];
        }
        $this->loadModel('MispAttribute');
        $this->loadModel('Warninglist');
        $attributes = $this->MispAttribute->find('all', [
            'recursive' => -1,
            'conditions' => ['Attribute.id' => $attributeIds],
            'fields' => [
                'Attribute.id',
                'Attribute.type',
                'Attribute.value',
                'Attribute.to_ids',
            ],
        ]);
        // attachWarninglistToAttributes() works on flat attributes
        $flat = [];
        foreach ($attributes as $attribute) {
            $flat[] = $attribute['Attribute'];
        }
        $this->Warninglist->attachWarninglistToAttributes($flat);
        $hits = [];
        foreach ($flat as $attribute) {
            if (empty($attribute['warnings'])) {
                continue;
            }
            $names = [];
            foreach ($attribute['warnings'] as $warning) {
                $names[$warning['warninglist_name']] = true;
            }
            $hits[$attribute['id']] = array_keys($names);
        }
        return $hits;
    }
}
