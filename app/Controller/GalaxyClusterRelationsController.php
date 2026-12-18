<?php
App::uses('AppController', 'Controller');

/**
 * @property GalaxyClusterRelation $GalaxyClusterRelation
 */
class GalaxyClusterRelationsController extends AppController
{
    public $components = array('Session', 'RequestHandler');

    public $paginate = array(
            'limit' => 60,
            'maxLimit' => 9999, // LATER we will bump here on a problem once we have more than 9999 events <- no we won't, this is the max a user can view/page.
            'recursive' => -1,
    );

    public function index()
    {
        App::uses('GalaxyClusterRelationFilters', 'Tools');
        $filters = $this->IndexFilter->harvestParameters(array('context', 'searchall', 'type'));
        $user = $this->Auth->user();
        $aclConditions = $this->GalaxyClusterRelation->buildConditions($user);
        $panelFilters = GalaxyClusterRelationFilters::fromParams($filters);
        $facetConditions = GalaxyClusterRelationFilters::conditions($panelFilters);
        $this->set('passedArgsArray', array(
            'context' => $panelFilters['context'] ?? 'all',
            'searchall' => isset($filters['searchall']) ? $filters['searchall'] : '',
            'type' => $panelFilters['type'] ?? '',
        ));
        $searchConditions = array();
        if (empty($filters['searchall'])) {
            $filters['searchall'] = '';
        }
        if (strlen($filters['searchall']) > 0) {
            $searchall = '%' . strtolower($filters['searchall']) . '%';
            $searchConditions = array(
                'OR' => array(
                    'LOWER(GalaxyClusterRelation.referenced_galaxy_cluster_type) LIKE' => $searchall,
                    'LOWER(TargetCluster.value) LIKE' => $searchall,
                    'LOWER(TargetCluster.tag_name) LIKE' => $searchall,
                    'LOWER(SourceCluster.value) LIKE' => $searchall,
                    'LOWER(SourceCluster.tag_name) LIKE' => $searchall,
                ),
            );
        }

        $sourceContain = ['Org', 'Orgc'];
        $targetContain = [];
        if (!$this->_isRest()) {
            $sourceContain[] = 'Galaxy';
            $targetContain[] = 'Galaxy';
        }
        $this->CRUD->index([
            'conditions' => array(
                'AND' => array_merge(array_values($facetConditions), array($searchConditions, $aclConditions))
            ),
            'contain' => array(
                'SharingGroup',
                'SourceCluster' => $sourceContain,
                'TargetCluster' => $this->GalaxyClusterRelation
                    ->targetClusterContain($user, $targetContain),
                'GalaxyClusterRelationTag' => array('Tag'),
            ),
            'limit' => $this->paginate['limit'],
            'maxLimit' => $this->paginate['maxLimit'],
        ]);
        if ($this->_isRest()) {
            return $this->restResponsePayload;
        }

        // Each facet counts beside the other filters, not its own
        $beside = function ($facet) use ($facetConditions, $searchConditions, $aclConditions) {
            $others = $facetConditions;
            unset($others[$facet]);
            return array('AND' => array_merge(array_values($others), array($searchConditions, $aclConditions)));
        };
        $context = array();
        foreach ($this->GalaxyClusterRelation->indexCounts($user, $beside('context'), 'default') as $default => $n) {
            $key = empty($default) ? 'custom' : 'default';
            $context[$key] = ($context[$key] ?? 0) + $n;
        }
        $this->set('panelFilters', $panelFilters);
        $this->set('panelCounts', array(
            'context' => $context,
            'type' => $this->GalaxyClusterRelation->indexCounts($user, $beside('type'), 'referenced_galaxy_cluster_type', 200),
        ));
        $this->loadModel('MispAttribute');
        $distributionLevels = $this->MispAttribute->distributionLevels;
        unset($distributionLevels[5]);
        $this->set('distributionLevels', $distributionLevels);
    }

    public function view($id)
    {
        if ($this->_isRest()) {
            $conditions = array('GalaxyClusterRelation.id' => $id);
            $relation = $this->GalaxyClusterRelation->fetchRelations($this->Auth->user(), array(
                'conditions' => $conditions,
                'contain' => array('SharingGroup', 'TargetCluster', 'GalaxyClusterRelationTag' => array('Tag'))
            ));
            if (empty($relation)) {
                throw new NotFoundException(__('Invalid cluster relation'));
            }
            $relation = $relation[0];
            if (!empty($relation['GalaxyClusterRelationTag'])) {
                foreach ($relation['GalaxyClusterRelationTag'] as $relationTag) {
                    $relation['Tag'][] = $relationTag['Tag'];
                }
            }
            unset($relation['GalaxyClusterRelationTag']);
            return $this->RestResponse->viewData($relation, $this->response->type());
        } else {
            throw new MethodNotAllowedException(__('This method can only be accessed via RestSearch.'));
        }
    }

    /**
     * @param mixed $sourceId ID or UUID of the cluster the relationship starts from, fixing the source
     */
    public function add($sourceId = null)
    {
        $sourceCluster = null;
        if ($sourceId !== null) {
            $sourceCluster = $this->GalaxyClusterRelation->SourceCluster->fetchIfAuthorized($this->Auth->user(), $sourceId, array('edit', 'publish'), true, false);
            $sourceCluster = $sourceCluster['GalaxyCluster'];
            $sourceCluster['Galaxy'] = $this->GalaxyClusterRelation->SourceCluster->Galaxy->find('first', array(
                'recursive' => -1,
                'conditions' => array('Galaxy.id' => $sourceCluster['galaxy_id']),
                'fields' => array('Galaxy.id', 'Galaxy.name', 'Galaxy.icon'),
            ))['Galaxy'] ?? [];
            $this->set('sourceCluster', $sourceCluster);
        }
        $this->loadModel('MispAttribute');
        $distributionLevels = $this->MispAttribute->distributionLevels;
        unset($distributionLevels[5]);
        $initialDistribution = 3;
        $configuredDistribution = Configure::check('MISP.default_attribute_distribution');
        if ($configuredDistribution != null && $configuredDistribution != 'event') {
            $initialDistribution = $configuredDistribution;
        }
        $this->loadModel('SharingGroup');
        $sgs = $this->SharingGroup->fetchAllAuthorised($this->Auth->user(), 'name', 1);

        if ($this->request->is('post')) {
            $errors = array();
            if (empty($this->request->data['GalaxyClusterRelation'])) {
                $this->request->data = array('GalaxyClusterRelation' => $this->request->data);
            }
            if ($sourceCluster !== null) {
                $this->request->data['GalaxyClusterRelation']['galaxy_cluster_uuid'] = $sourceCluster['uuid'];
            }
            $relation = $this->request->data;
            $sourceCluster = $relation['GalaxyClusterRelation']['galaxy_cluster_uuid'] ?? null;
            if (!is_string($sourceCluster) && !is_int($sourceCluster)) {
                throw new BadRequestException(__('Invalid source galaxy cluster.'));
            }
            if ($relation['GalaxyClusterRelation']['distribution'] != 4) {
                $relation['GalaxyClusterRelation']['sharing_group_id'] = null;
            }

            $clusterSource = $this->GalaxyClusterRelation->SourceCluster->fetchIfAuthorized($this->Auth->user(), $sourceCluster, array('edit', 'publish'), $throwErrors=false, $full=false);
            if (isset($clusterSource['authorized']) && !$clusterSource['authorized']) {
                $errors = array($clusterSource['error']);
            }

            // Distribution 4 = sharing group: the user must have access to the SG to scope a
            // relation to it. editRelation() already enforces this via checkIfAuthorised; the
            // add path (saveRelation) did not, letting a galaxy editor assign a relation to a
            // sharing group they cannot access (scope-FK injection).
            if (empty($errors) && $relation['GalaxyClusterRelation']['distribution'] == 4 && !$this->SharingGroup->checkIfAuthorised($this->Auth->user(), $relation['GalaxyClusterRelation']['sharing_group_id'])) {
                $errors[] = __('Galaxy Cluster Relation could not be saved: The user has to have access to the sharing group in order to be able to use it.');
            }

            $relation['GalaxyClusterRelation']['tags'] = $this->__postedTagNames($relation['GalaxyClusterRelation']['tags'] ?? '');

            if (empty($errors)) {
                $errors = $this->GalaxyClusterRelation->saveRelation($this->Auth->user(), $clusterSource['GalaxyCluster'], $relation);
            }

            if (empty($errors)) {
                $message = __('Relationship added.');
                $this->GalaxyClusterRelation->SourceCluster->touchTimestamp($clusterSource['GalaxyCluster']['id']);
                $this->GalaxyClusterRelation->SourceCluster->unpublish($clusterSource['GalaxyCluster']['id']);
            } else {
                $message = __('Relationship could not be added.');
            }
            if ($this->_isRest()) {
                if (empty($errors)) {
                    return $this->RestResponse->saveSuccessResponse('GalaxyClusterRelation', 'add', $this->GalaxyClusterRelation->id, $this->response->type(), $message);
                } else {
                    $message .= sprintf('Reasons: %s', json_encode(array_merge($errors, $this->GalaxyClusterRelation->validationErrors)));
                    return $this->RestResponse->saveFailResponse('GalaxyClusterRelation', 'add', $message, $this->response->type());
                }
            } elseif ($this->request->is('ajax')) {
                $this->autoRender = false;
                if (empty($errors)) {
                    return new CakeResponse(array('body'=> json_encode(array('saved' => true, 'success' => '')),'status' => 200, 'type' => 'json'));
                } else {
                    $message .= sprintf('Reasons: %s', json_encode(array_merge($errors, $this->GalaxyClusterRelation->validationErrors)));
                    return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => $message)),'status' => 200, 'type' => 'json'));
                }
            } else {
                if (empty($errors)) {
                    $this->Flash->success($message);
                    return $this->__redirectAfterSave();
                } else {
                    $message .= __(' Reason: %s', json_encode(array_merge($errors, $this->GalaxyClusterRelation->validationErrors)));
                    $this->Flash->error($message);
                }
            }
        } elseif ($sourceCluster !== null) {
            $this->request->data['GalaxyClusterRelation']['galaxy_cluster_uuid'] = $sourceCluster['uuid'];
        }
        $this->__setTagPicker(isset($relation) ? $relation['GalaxyClusterRelation']['tags'] : []);
        $this->set('existingRelations', $this->GalaxyClusterRelation->getExistingRelationships());
        $this->set('distributionLevels', $distributionLevels);
        $this->set('initialDistribution', $initialDistribution);
        $this->set('sharingGroups', $sgs);
        $this->set('action', 'add');
        if (!$this->_isRest()) {
            $this->layout = false;
        }
    }

    public function edit($id)
    {
        $conditions = array('conditions' => array('GalaxyClusterRelation.id' => $id), 'contain' => array('GalaxyClusterRelationTag' => 'Tag'));
        $existingRelation = $this->GalaxyClusterRelation->fetchRelations($this->Auth->user(), $conditions);
        if (empty($existingRelation)) {
            throw new NotFoundException(__('Invalid cluster relation'));
        }
        $existingRelation = $existingRelation[0];
        $id = $existingRelation['GalaxyClusterRelation']['id'];
        if ($existingRelation['GalaxyClusterRelation']['default']) {
            throw new MethodNotAllowedException(__('Default cluster relation cannot be edited'));
        }

        $existingRelation['GalaxyClusterRelation']['tags'] = Hash::extract($existingRelation['GalaxyClusterRelationTag'], '{n}.Tag.name');
        $existingRelation['GalaxyClusterRelation']['tags'] = implode(', ', $existingRelation['GalaxyClusterRelation']['tags']);

        $this->loadModel('MispAttribute');
        $distributionLevels = $this->MispAttribute->distributionLevels;
        unset($distributionLevels[5]);
        $initialDistribution = 3;
        $configuredDistribution = Configure::check('MISP.default_attribute_distribution');
        if ($configuredDistribution != null && $configuredDistribution != 'event') {
            $initialDistribution = $configuredDistribution;
        }
        $this->loadModel('SharingGroup');
        $sgs = $this->SharingGroup->fetchAllAuthorised($this->Auth->user(), 'name', 1);

        if ($this->request->is('post') || $this->request->is('put')) {
            $errors = array();
            if (empty($this->request->data['GalaxyClusterRelation'])) {
                $this->request->data = array('GalaxyClusterRelation' => $this->request->data);
            }
            $relation = $this->request->data;
            $relation['GalaxyClusterRelation']['id'] = $id;
            // Pin the source cluster to the stored relation's source. Both the authorisation
            // check below and editRelation() derive the saved galaxy_cluster_id from this uuid;
            // reading it from the request body let a user who could merely VIEW a relation
            // re-parent it onto a cluster they own (cross-cluster relation hijack), because edit
            // authorised the body-supplied source cluster, not the relation's actual one.
            // delete() already authorises against the stored source uuid - match it here.
            $relation['GalaxyClusterRelation']['galaxy_cluster_uuid'] = $existingRelation['GalaxyClusterRelation']['galaxy_cluster_uuid'];
            if ($relation['GalaxyClusterRelation']['distribution'] != 4) {
                $relation['GalaxyClusterRelation']['sharing_group_id'] = null;
            }

            $clusterSource = $this->GalaxyClusterRelation->SourceCluster->fetchIfAuthorized($this->Auth->user(), $relation['GalaxyClusterRelation']['galaxy_cluster_uuid'], array('edit', 'publish'), $throwErrors=false, $full=false);
            if (isset($clusterSource['authorized']) && !$clusterSource['authorized']) {
                $errors = array($clusterSource['error']);
            } else {
                // Only present on success; reading it when the auth check failed (now reachable
                // since the source uuid is pinned to the stored, possibly un-owned, cluster)
                // would dereference a missing key.
                $relation['GalaxyClusterRelation']['galaxy_cluster_id'] = $clusterSource['GalaxyCluster']['id'];
            }

            $relation['GalaxyClusterRelation']['tags'] = $this->__postedTagNames($relation['GalaxyClusterRelation']['tags'] ?? '');

            if (empty($errors)) {
                $errors = $this->GalaxyClusterRelation->editRelation($this->Auth->user(), $relation);
            }

            if (empty($errors)) {
                $message = __('Relationship changed.');
                $this->GalaxyClusterRelation->SourceCluster->touchTimestamp($clusterSource['GalaxyCluster']['id']);
                $this->GalaxyClusterRelation->SourceCluster->unpublish($clusterSource['GalaxyCluster']['id']);
            } else {
                $message = __('Relationship could not be changed.');
            }
            if ($this->_isRest()) {
                if (empty($errors)) {
                    return $this->RestResponse->saveSuccessResponse('GalaxyClusterRelation', 'edit', $id, $this->response->type(), $message);
                } else {
                    return $this->RestResponse->saveFailResponse('GalaxyClusterRelation', 'edit', false, $message, $this->response->type());
                }
            } else {
                if (empty($errors)) {
                    $this->Flash->success($message);
                    return $this->__redirectAfterSave();
                } else {
                    $message .= __(' Reason: %s', json_encode(array_merge($errors, $this->GalaxyClusterRelation->validationErrors), true));
                    $this->Flash->error($message);
                }
            }
        }
        $this->request->data = $existingRelation;
        $targetCluster = $this->GalaxyClusterRelation->SourceCluster->fetchIfAuthorized($this->Auth->user(), $existingRelation['GalaxyClusterRelation']['referenced_galaxy_cluster_uuid'], 'view', false, false);
        if (isset($targetCluster['GalaxyCluster'])) {
            $this->set('targetCluster', $targetCluster['GalaxyCluster']);
        }
        $this->__setTagPicker(Hash::extract($existingRelation, 'GalaxyClusterRelationTag.{n}.Tag.name'));
        $this->set('existingRelations', $this->GalaxyClusterRelation->getExistingRelationships());
        $this->set('distributionLevels', $distributionLevels);
        $this->set('initialDistribution', $initialDistribution);
        $this->set('sharingGroups', $sgs);
        $this->set('action', 'edit');
        if (!$this->_isRest()) {
            $this->layout = false;
        }
        $this->render('add');
    }

    /**
     * Tag names from a posted `tags`: a comma separated string, or a list of
     * tag ids (the tag picker) and names.
     *
     * @param mixed $posted
     * @return string[]
     */
    private function __postedTagNames($posted)
    {
        if (!is_array($posted)) {
            return array_values(array_filter(array_map('trim', explode(',', (string)$posted)), 'strlen'));
        }
        $posted = array_filter(array_map('trim', $posted), 'strlen');
        $ids = array_filter($posted, 'ctype_digit');
        $names = array_values(array_diff($posted, $ids));
        if (!empty($ids)) {
            $this->loadModel('Tag');
            $names = array_merge($names, $this->Tag->find('column', [
                'conditions' => ['AND' => [$this->Tag->createConditions($this->Auth->user()), ['Tag.id' => array_values($ids)]]],
                'fields' => ['Tag.name'],
            ]));
        }
        return array_values(array_unique($names));
    }

    /**
     * @param string[] $selectedNames tags shown as already picked
     */
    private function __setTagPicker(array $selectedNames)
    {
        $this->loadModel('Tag');
        $user = $this->Auth->user();
        $selected = [];
        if (!empty($selectedNames)) {
            $rows = $this->Tag->find('all', [
                'conditions' => ['AND' => [$this->Tag->createConditions($user), ['Tag.name' => $selectedNames]]],
                'fields' => ['Tag.id', 'Tag.name', 'Tag.colour'],
                'recursive' => -1,
            ]);
            foreach ($rows as $row) {
                $selected[] = ['id' => (int)$row['Tag']['id'], 'name' => $row['Tag']['name'], 'colour' => $row['Tag']['colour']];
            }
        }
        $this->set('pickerAllTags', $this->Tag->getAllTagsForPicker($user));
        $this->set('pickerCustomTags', $this->Tag->getCustomTagsForPicker($user));
        $this->set('currentTags', $selected);
    }

    /**
     * Back to the cluster page the form was opened from, else the index.
     */
    private function __redirectAfterSave()
    {
        $path = (string)parse_url((string)env('HTTP_REFERER'), PHP_URL_PATH);
        $base = (string)$this->request->base;
        if ($base !== '' && strpos($path, $base . '/') === 0) {
            $path = substr($path, strlen($base));
        }
        if (preg_match('#^/galaxy_?clusters/view/([\w-]+)$#i', $path, $matches)) {
            return $this->redirect(array('controller' => 'galaxy_clusters', 'action' => 'view', $matches[1]));
        }
        return $this->redirect(array('action' => 'index'));
    }

    public function delete($id)
    {
        // Non-POST request: render the BS5 confirmation fragment
        // (injected into #mainModalBody by openModal()) instead of the legacy
        // /genericTemplates/delete confirm.
        if (!$this->_isRest()
            && !$this->request->is('post') && !$this->request->is('delete')
        ) {
            $relations = $this->__deletionList($this->Auth->user(), [$id]);
            if (empty($relations)) {
                throw new NotFoundException(__('Relation not found.'));
            }
            // NB: do NOT seed request->data[...]['id'] here — FormHelper would
            // switch the confirm form to _method=PUT, which CRUD->delete ignores
            // (it only accepts POST/DELETE). The id travels in the URL.
            $this->set('relations', $relations);
            $this->set('url', '/galaxy_cluster_relations/delete/' . (int)$id);
            $this->set('hiddenField', false);
            $this->layout = false;
            return $this->render('ajax/galaxyClusterRelationDeleteConfirmationForm');
        }
        $user = $this->Auth->user();
        $this->CRUD->delete($id, [
            // ACL scoping — mirrors the fetchRelations() the bespoke delete used.
            'conditions' => $this->GalaxyClusterRelation->buildConditions($user),
            'contain' => ['SourceCluster'],
            'beforeDelete' => function (array $relation) use ($user) {
                // Throws if the user may not edit/publish the source cluster.
                $this->GalaxyClusterRelation->SourceCluster->fetchIfAuthorized(
                    $user,
                    $relation['GalaxyClusterRelation']['galaxy_cluster_uuid'],
                    array('edit', 'publish'),
                    $throwErrors = true,
                    $full = false
                );
                return $relation;
            },
            'afterDelete' => function (array $relation) {
                $clusterId = $relation['GalaxyClusterRelation']['galaxy_cluster_id'];
                $this->GalaxyClusterRelation->SourceCluster->touchTimestamp($clusterId);
                $this->GalaxyClusterRelation->SourceCluster->unpublish($clusterId);
            },
        ]);
        if ($this->IndexFilter->isRest()) {
            return $this->restResponsePayload;
        }
    }

    public function deleteSelection($id = null)
    {
        $user = $this->Auth->user();
        if (!$this->request->is(['post', 'put', 'delete'])) {
            $ids = is_numeric($id) ? [$id] : json_decode((string)$id, true);
            $ids = is_array($ids) ? array_values(array_filter($ids, 'is_numeric')) : [];
            $this->set('relations', $this->__deletionList($user, $ids));
            $this->set('url', '/galaxy_cluster_relations/deleteSelection');
        }
        $authorized = [];
        $touched = [];
        $clusters = $this->GalaxyClusterRelation->SourceCluster;
        return $this->CRUD->deleteSelection($id, [
            'restName' => 'GalaxyClusterRelations',
            'itemName' => 'galaxy cluster relationship',
            'view' => 'ajax/galaxyClusterRelationDeleteConfirmationForm',
            'checkModifyCallback' => function ($itemId, array $relation) use ($user, &$authorized) {
                return $this->__mayDelete($user, $relation, $authorized);
            },
            'afterDelete' => function (array $relation) use ($clusters, &$touched) {
                $clusterId = $relation['GalaxyClusterRelation']['galaxy_cluster_id'];
                if (!isset($touched[$clusterId])) {
                    $touched[$clusterId] = true;
                    $clusters->touchTimestamp($clusterId);
                    $clusters->unpublish($clusterId);
                }
            },
            'multiSuccessMessageCallback' => function ($count) {
                return __n('%s relationship deleted.', '%s relationships deleted.', $count, $count);
            },
        ]);
    }

    /**
     * The relationships a delete modal lists, among those the user sees, each
     * flagged _canDelete.
     */
    private function __deletionList(array $user, array $ids)
    {
        if (empty($ids)) {
            return [];
        }
        $relations = $this->GalaxyClusterRelation->find('all', [
            'recursive' => -1,
            'conditions' => ['AND' => [
                ['GalaxyClusterRelation.id' => $ids],
                $this->GalaxyClusterRelation->buildConditions($user),
            ]],
            'contain' => [
                'SourceCluster' => ['Galaxy'],
                'TargetCluster' => $this->GalaxyClusterRelation->targetClusterContain($user, ['Galaxy']),
            ],
            'order' => ['GalaxyClusterRelation.id'],
        ]);
        $authorized = [];
        foreach ($relations as &$relation) {
            $relation['GalaxyClusterRelation']['_canDelete'] = $this->__mayDelete($user, $relation, $authorized);
        }
        unset($relation);
        return $relations;
    }

    /**
     * Whether the user may delete a relationship: whether they may edit and
     * publish its source cluster, as delete() demands.
     *
     * @param array $authorized source cluster uuid => verdict, filled as it goes
     */
    private function __mayDelete(array $user, array $relation, array &$authorized)
    {
        $uuid = $relation['GalaxyClusterRelation']['galaxy_cluster_uuid'];
        if (!isset($authorized[$uuid])) {
            $cluster = $this->GalaxyClusterRelation->SourceCluster->fetchIfAuthorized(
                $user,
                $uuid,
                ['edit', 'publish'],
                false,
                false
            );
            $authorized[$uuid] = !empty($cluster) && !isset($cluster['authorized']);
        }
        return $authorized[$uuid];
    }
}
