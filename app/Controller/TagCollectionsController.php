<?php

App::uses('AppController', 'Controller');
App::uses('GalaxyColour', 'Tools');

/**
 * @property TagCollection $TagCollection
 */
class TagCollectionsController extends AppController
{
    public $components = array(
        'AdminCrud',
        'CRUD',
        'RequestHandler'
    );

    public $paginate = array(
        'limit' => 60,
        'order' => array(
                'TagCollection.name' => 'ASC'
        ),
        'recursive' => -1,
        'contain' => array(
            'TagCollectionTag' => array(
                'Tag'
            ),
            'Organisation' => array(
                'fields' => array(
                    'Organisation.id',
                    'Organisation.name',
                    'Organisation.uuid'
                )
            ),
            'User' => array(
                'fields' => array(
                    'User.email',
                    'User.id'
                )
            )
        )
    );

    public function add()
    {
        $params = [
            'beforeSave' => function (array $tagCollection) {
                $tagCollection['TagCollection']['org_id'] = $this->Auth->user('org_id');
                $tagCollection['TagCollection']['user_id'] = $this->Auth->user('id');
                return $tagCollection;
            }
        ];
        $this->CRUD->add($params);
        if ($this->IndexFilter->isRest()) {
            return $this->restResponsePayload;
        }
        $this->set('action', 'add');
    }

    public function addWithTags()
    {
        if ($this->request->is('post')) {
            // Save the collection and its tag rows in two explicit steps rather than through
            // saveAssociated(): a plain save() never writes belongsTo siblings, so an injected
            // User/Organisation in the payload cannot reach the database, whatever associations
            // TagCollection or TagCollectionTag may grow later.
            $data = ['TagCollection' => (array)($this->request->data['TagCollection'] ?? [])];
            // Create-only action: drop any supplied id so the save always inserts, and pin
            // ownership to the current user.
            unset($data['TagCollection']['id']);
            $data['TagCollection']['org_id'] = $this->Auth->user('org_id');
            $data['TagCollection']['user_id'] = $this->Auth->user('id');

            // Galaxy clusters live in a collection as their `misp-galaxy:` tag, so both
            // pickers end up in the same TagCollectionTag rows.
            $tagIds = array_unique(array_merge(
                array_map('intval', array_filter((array)($data['TagCollection']['tags'] ?? []))),
                $this->__clusterTagIds((array)($data['TagCollection']['galaxies'] ?? []))
            ));

            $this->TagCollection->create();
            if ($this->TagCollection->save($data)) {
                $collectionId = $this->TagCollection->id;
                foreach ($tagIds as $tagId) {
                    $this->TagCollection->TagCollectionTag->create();
                    $this->TagCollection->TagCollectionTag->save([
                        'tag_collection_id' => $collectionId,
                        'tag_id' => $tagId
                    ]);
                }
                if ($this->IndexFilter->isRest()) {
                    return $this->RestResponse->saveSuccessResponse(
                        'TagCollections',
                        'addWithTags',
                        $collectionId,
                        $this->response->type()
                    );
                }
                $this->Flash->success(__('Tag collection saved.'));
                return $this->redirect(['action' => 'index']);
            }
            if ($this->IndexFilter->isRest()) {
                return $this->RestResponse->saveFailResponse(
                    'TagCollections',
                    'addWithTags',
                    false,
                    $this->TagCollection->validationErrors,
                    $this->response->type()
                );
            }
        }
        if ($this->IndexFilter->isRest()) {
            return $this->restResponsePayload;
        }
        if ($this->request->is('ajax')) {
            $this->layout = false;
        }
        $this->set('currentTags', []);
        $this->set('currentClusters', []);
        $this->set('action', 'add');
    }

    /**
     * A collection has no notion of a cluster: a galaxy in a collection is the
     * cluster's `misp-galaxy:` tag. Resolve the picker's cluster ids to those
     * tag ids, capturing the tag when the instance has never seen it - the same
     * translation Galaxy::attachCluster() does for events and attributes.
     *
     * @param array $clusterIds GalaxyCluster ids posted by the galaxy picker
     * @return array tag ids
     */
    private function __clusterTagIds(array $clusterIds)
    {
        $clusterIds = array_unique(array_map('intval', array_filter($clusterIds)));
        if (empty($clusterIds)) {
            return [];
        }
        $user = $this->Auth->user();
        $this->loadModel('GalaxyCluster');
        $clusters = $this->GalaxyCluster->fetchGalaxyClusters($user, [
            'conditions' => ['GalaxyCluster.id' => $clusterIds],
            'contain' => ['Galaxy'],
            'fields' => ['GalaxyCluster.id', 'GalaxyCluster.tag_name',
                'Galaxy.local_only'],
        ]);
        $tagIds = [];
        foreach ($clusters as $cluster) {
            $tagId = $this->TagCollection->TagCollectionTag->Tag->captureTag([
                'name' => $cluster['GalaxyCluster']['tag_name'],
                'colour' => '#0088cc',
                'exportable' => 1,
                'local_only' => $cluster['GalaxyCluster']['Galaxy']['local_only'] ?? 0,
            ], $user, true);
            if (!empty($tagId)) {
                $tagIds[] = (int)$tagId;
            }
        }
        return $tagIds;
    }

    /**
     * The reverse translation, for the galaxy picker's pre-selected badges:
     * the collection's galaxy tag names back to their clusters.
     *
     * @param array $galaxyTagNames `misp-galaxy:` tag names
     * @return array [['id' => int, 'name' => string, 'galaxy' => string, 'hue' => int, 'tag_name' => string], ...]
     */
    private function __clustersForPicker(array $galaxyTagNames)
    {
        if (empty($galaxyTagNames)) {
            return [];
        }
        $this->loadModel('GalaxyCluster');
        $clusters = $this->GalaxyCluster->getClustersByTags(
            array_values($galaxyTagNames), $this->Auth->user(), false, false
        );
        $entries = [];
        foreach ($clusters as $cluster) {
            $galaxyName = $cluster['GalaxyCluster']['Galaxy']['name'] ?? '';
            $entries[] = [
                'id' => (int)$cluster['GalaxyCluster']['id'],
                'name' => $cluster['GalaxyCluster']['value'],
                'galaxy' => $galaxyName,
                'hue' => GalaxyColour::hue($galaxyName),
                'tag_name' => $cluster['GalaxyCluster']['tag_name'],
            ];
        }
        return $entries;
    }

    public function import()
    {
        if ($this->request->is('post')) {
            if (isset($this->request->data['TagCollection']['json'])) {
                $data = $this->_jsonDecode($this->request->data['TagCollection']['json']);
            } else {
                $data = $this->request->data;
            }
            $results = $this->TagCollection->import($data, $this->Auth->user());
            if ($results['successes'] > 0) {
                $flashType = 'success';
                $message = sprintf(
                    __('%s new tag collections added.'),
                    $results['successes']
                );
            } else {
                $flashType = 'info';
                $message = 'No new tag_collections to add.';
            }
            if ($results['fails']) {
                $message .= sprintf(
                    ' %s tag collections could not be added (possibly because they already exist)',
                    $results['fails']
                );
            }
            if ($this->_isRest()) {
                return $this->RestResponse->saveSuccessResponse('TagCollections', 'import', false, $this->response->type(), $message);
            } else {
                $this->Flash->{$flashType}($message);
                $this->redirect(array('action' => 'index'));
            }
        }
        if ($this->request->is('ajax')) {
            $this->layout = false;
        }
    }

    public function view($id)
    {
        $conditions = $this->TagCollection->createConditions($this->Auth->user());
        $conditions['TagCollection.id'] = $id;
        $collection = $this->TagCollection->find('first', array(
            'recursive' => -1,
            'contain' => array('TagCollectionTag' => array('Tag'), 'Organisation' => array('fields' => array('id', 'name', 'uuid')), 'User' => array('fields' => array('User.id', 'User.email'))),
            'conditions' => $conditions,
        ));
        if (empty($collection)) {
            throw new NotFoundException('Invalid Tag Collection');
        }
        $collection = $this->TagCollection->cullBlockedTags($this->Auth->user(), $collection);
        $this->loadModel('Event');
        $collection = $this->Event->massageTags($this->Auth->user(), $collection, 'TagCollection', false, true);
        if (!$this->ACL->canModifyTagCollection($this->Auth->user(), $collection)) {
            unset($collection['User']);
            unset($collection['TagCollection']['user_id']);
        }
        if (!empty($collection['TagCollectionTag'])) {
            foreach ($collection['TagCollectionTag'] as $k => $tct) {
                $collection['TagCollectionTag'][$k]['Tag'] = array(
                    'id' => $tct['Tag']['id'],
                    'name' => $tct['Tag']['name'],
                    'colour' => $tct['Tag']['colour']
                );
            }
        }
        return $this->RestResponse->viewData($collection, $this->response->type());
    }

    public function edit($id)
    {
        $conditions = $this->TagCollection->createConditions($this->Auth->user());
        $conditions['TagCollection.id'] = $id;
        $tagCollection = $this->TagCollection->find('first', [
            'conditions' => $conditions,
            'recursive' => -1
        ]);
        if (empty($tagCollection)) {
            throw new NotFoundException(__('Invalid Tag Collection'));
        }
        if (!$this->ACL->canModifyTagCollection($this->Auth->user(), $tagCollection)) {
            throw new MethodNotAllowedException(__('You don\'t have editing rights on this Tag Collection.'));
        }

        $params = [
            'beforeSave' => function (array $data) use ($tagCollection) {
                $data['TagCollection']['id'] = $tagCollection['TagCollection']['id'];
                $data['TagCollection']['uuid'] = $tagCollection['TagCollection']['uuid'];
                // Ownership must never be reassigned through edit: it is only set on create, and
                // CRUDComponent::edit() copies every supplied field, so pin org_id/user_id back to
                // the stored values to prevent transferring the collection to another org/user.
                $data['TagCollection']['org_id'] = $tagCollection['TagCollection']['org_id'];
                $data['TagCollection']['user_id'] = $tagCollection['TagCollection']['user_id'];
                return $data;
            }
        ];
        $this->CRUD->edit($id, $params);
        if ($this->IndexFilter->isRest()) {
            return $this->restResponsePayload;
        }
        $this->set('action', 'edit');
        $this->render('add');
    }

    public function editWithTags($id)
    {
        $conditions = $this->TagCollection->createConditions($this->Auth->user());
        $conditions['TagCollection.id'] = $id;
        $tagCollection = $this->TagCollection->find('first', [
            'conditions' => $conditions,
            'recursive' => -1,
            'contain' => [
                'TagCollectionTag' => [
                    'Tag' => ['fields' => ['id', 'name', 'colour', 'is_galaxy']]
                ]
            ]
        ]);

        if (empty($tagCollection)) {
            throw new NotFoundException(__('Invalid Tag Collection'));
        }
        if (!$this->ACL->canModifyTagCollection($this->Auth->user(), $tagCollection)) {
            throw new MethodNotAllowedException(__('You don\'t have editing rights on this Tag Collection.'));
        }

        $storedPlainTagIds = [];
        $storedGalaxyTagIds = [];
        $storedGalaxyTagNames = [];
        foreach ($tagCollection['TagCollectionTag'] as $collectionTag) {
            if (empty($collectionTag['Tag'])) {
                continue;
            }
            $tag = $collectionTag['Tag'];
            if (empty($tag['is_galaxy'])) {
                $storedPlainTagIds[] = (int)$tag['id'];
            } else {
                $storedGalaxyTagIds[] = (int)$tag['id'];
                $storedGalaxyTagNames[(int)$tag['id']] = $tag['name'];
            }
        }

        if ($this->request->is(['post', 'put'])) {
            // Two explicit steps (save() then per-row tag saves), same reason as addWithTags:
            // a plain save() cannot write an injected User/Organisation sibling.
            $data = ['TagCollection' => (array)($this->request->data['TagCollection'] ?? [])];

            $data['TagCollection']['id'] = $id;
            $data['TagCollection']['uuid'] = $tagCollection['TagCollection']['uuid'];
            // Ownership must never be reassigned through edit; pin org_id/user_id back to the stored
            // values so a supplied org_id/user_id cannot transfer the collection to another org/user.
            $data['TagCollection']['org_id'] = $tagCollection['TagCollection']['org_id'];
            $data['TagCollection']['user_id'] = $tagCollection['TagCollection']['user_id'];

            // Both pickers always post (empty selections included), so a missing key means a
            // caller that never had that picker - leave what it owns.
            $rewriteTags = isset($data['TagCollection']['tags'])
                || isset($data['TagCollection']['galaxies']);
            $tagIds = [];
            if ($rewriteTags) {
                $plainTagIds = isset($data['TagCollection']['tags'])
                    ? array_map('intval', array_filter((array)$data['TagCollection']['tags']))
                    : $storedPlainTagIds;
                $galaxyTagIds = isset($data['TagCollection']['galaxies'])
                    ? $this->__clusterTagIds((array)$data['TagCollection']['galaxies'])
                    : $storedGalaxyTagIds;
                $tagIds = array_unique(array_merge($plainTagIds, $galaxyTagIds));
            }

            if ($this->TagCollection->save($data)) {
                if ($rewriteTags) {
                    $this->TagCollection->TagCollectionTag->deleteAll(['tag_collection_id' => $id]);
                    foreach ($tagIds as $tagId) {
                        $this->TagCollection->TagCollectionTag->create();
                        $this->TagCollection->TagCollectionTag->save([
                            'tag_collection_id' => $id,
                            'tag_id' => $tagId
                        ]);
                    }
                }
                if ($this->IndexFilter->isRest()) {
                    return $this->RestResponse->saveSuccessResponse(
                        'TagCollections',
                        'editWithTags',
                        $id,
                        $this->response->type()
                    );
                }
                $this->Flash->success(__('Tag collection updated.'));
                return $this->redirect(['action' => 'index']);
            }
            if ($this->IndexFilter->isRest()) {
                return $this->RestResponse->saveFailResponse(
                    'TagCollections',
                    'editWithTags',
                    $id,
                    $this->TagCollection->validationErrors,
                    $this->response->type()
                );
            }
        } else {
            $this->request->data = $tagCollection;

            $this->request->data['TagCollection']['tags'] = $storedPlainTagIds;
            $this->request->data['TagCollection']['galaxies'] = $storedGalaxyTagIds;
        }

        if ($this->request->is('ajax')) {
            $this->layout = false;
        }
        $this->loadModel('Tag');
        $currentTags = [];
        foreach ($tagCollection['TagCollectionTag'] as $collectionTag) {
            if (!empty($collectionTag['Tag']) && empty($collectionTag['Tag']['is_galaxy'])) {
                $currentTags[] = $this->Tag->pickerTagEntry($collectionTag['Tag']);
            }
        }
        $this->set('currentTags', $currentTags);
        $this->set('currentClusters', $this->__clustersForPicker($storedGalaxyTagNames));
        $this->set('action', 'editWithTags');
        $this->render('addWithTags');
    }

    public function delete($id)
    {
        $tagCollection = $this->TagCollection->fetchTagCollection($this->Auth->user(), ['conditions' => ['TagCollection.id' => $id]]);
        if (empty($tagCollection)) {
            throw new NotFoundException(__('Invalid tag collection.'));
        }
        $tagCollection = $tagCollection[0];
        if (!$this->ACL->canModifyTagCollection($this->Auth->user(), $tagCollection)) {
            throw new NotFoundException(__('You are not allowed to delete that.'));
        }

        $this->CRUD->delete($id);
        if ($this->IndexFilter->isRest()) {
            return $this->restResponsePayload;
        }
    }

    public function deleteSelection($id = null)
    {
        return $this->CRUD->deleteSelection($id, [
            'modelName' => 'TagCollection',
            'restName' => 'TagCollections',
            'itemName' => 'tagCollection',
            'view' => 'ajax/tagCollectionDeleteConfirmationForm',
            'checkModifyCallback' => function() {
                return $this->userRole['perm_site_admin'];
            },
            'multiSuccessMessageCallback' => function($count) {
                return __n('%s collection deleted.', '%s collections deleted.', $count, $count);
            }
        ]);
    }

    public function addTag($id = false, $tag_id = false)
    {
        $rearrangeRules = array(
                'request' => false,
                'TagCollection' => false,
                'tag_id' => 'tag',
                'tag_collection_id' => 'tag_collection',
                'id' => 'tag_collection'
        );
        $RearrangeTool = new RequestRearrangeTool();
        $this->request->data = $RearrangeTool->rearrangeArray($this->request->data, $rearrangeRules);
        if ($id === false) {
            if (!isset($this->request->data['tag_collection'])) {
                throw new NotFoundException(__('Invalid tag collection'));
            }
            $id = $this->request->data['tag_collection'];
        }
        if (!$this->request->is('post')) {
            $this->set('object_id', $id);
            $this->set('scope', 'TagCollection');
            $this->set('local', false);
            $this->layout = false;
            $this->autoRender = false;
            $this->render('/Events/add_tag');
        } else {
            if ($tag_id === false) {
                if (!isset($this->request->data['tag'])) {
                    throw new NotFoundException(__('Invalid tag'));
                }
                $tag_id = $this->request->data['tag'];
            }
            $tagConditions = $this->TagCollection->TagCollectionTag->Tag->createConditions($this->Auth->user());
            if (!is_numeric($tag_id)) {
                $tag_ids = json_decode($tag_id, true);
                if (is_array($tag_ids) && !empty($tag_ids)) { // can decode json
                    $tag_lookups = array();
                    foreach ($tag_ids as $temp) {
                        if (!is_string($temp) && !is_int($temp)) {
                            return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => 'Invalid Tag.')), 'status'=>200, 'type' => 'json'));
                        }
                        if (is_numeric($temp)) {
                            $tag_lookups['OR']['Tag.id'][] = $temp;
                        } else {
                            $tag_lookups['OR'][] = array('LOWER(Tag.name) LIKE' => strtolower(trim($temp)));
                        }
                    }
                    $tag_ids = $this->TagCollection->TagCollectionTag->Tag->find('list', array(
                        'conditions' => array(
                            'AND' => array(
                                $tagConditions,
                                $tag_lookups
                            )
                        ),
                        'fields' => array('Tag.id')
                    ));
                    $tag_id_list = array_values($tag_ids);
                    if (empty($tag_id_list)) {
                        return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => 'Invalid Tag(s).')), 'status'=>200, 'type' => 'json'));
                    }
                } else {
                    $tag_lookup = ['OR' => ['LOWER(Tag.name) LIKE' => strtolower(trim($tag_id))]];
                    $tag = $this->TagCollection->TagCollectionTag->Tag->find('first', array('recursive' => -1, 'conditions' => array(
                        'AND' => array(
                            $tagConditions,
                            $tag_lookup
                        )
                    )));
                    if (empty($tag)) {
                        return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => 'Invalid Tag.')), 'status'=>200, 'type' => 'json'));
                    }
                    $tag_id = $tag['Tag']['id'];
                }
            }
            $conditions = $this->TagCollection->createConditions($this->Auth->user());
            $conditions['TagCollection.id'] = $id;
            $tagCollection = $this->TagCollection->find('first', array(
                'recursive' => -1,
                'conditions' => $conditions,
            ));
            if (empty($tagCollection)) {
                return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => 'Invalid tag collection.')), 'status'=>200, 'type' => 'json'));
            }
            if (!$this->ACL->canModifyTagCollection($this->Auth->user(), $tagCollection)) {
                return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => 'Invalid tag collection.')), 'status'=>200, 'type' => 'json'));
            }
            if (!$this->ACL->canModifyTagCollection($this->Auth->user(), $tagCollection) || !$this->userRole['perm_tagger']) {
                return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => 'You don\'t have permission to do that.')), 'status'=>200, 'type' => 'json'));
            }
            $this->autoRender = false;
            $success = false;
            if (empty($tag_id_list)) {
                $tag_id_list = array($tag_id);
            }

            foreach ($tag_id_list as $tag_id) {
                $tagConditions = $this->TagCollection->TagCollectionTag->Tag->createConditions($this->Auth->user());
                $tagConditions['Tag.id'] = $tag_id;
                $tag = $this->TagCollection->TagCollectionTag->Tag->find('first', array(
                    'conditions' => $tagConditions,
                    'recursive' => -1,
                    'fields' => array('Tag.name')
                ));
                if (!$tag) {
                    // Invalid Tag
                    continue;
                }
                $found = $this->TagCollection->TagCollectionTag->find('first', array(
                    'conditions' => array(
                        'tag_collection_id' => $id,
                        'tag_id' => $tag_id
                    ),
                    'recursive' => -1,
                ));
                if (!empty($found)) {
                    // Tag is already attached to this collection
                    continue;
                }
                $this->TagCollection->TagCollectionTag->create();
                if ($this->TagCollection->TagCollectionTag->save(array('tag_collection_id' => $id, 'tag_id' => $tag_id))) {
                    $log = ClassRegistry::init('Log');
                    $log->createLogEntry($this->Auth->user(), 'tag', 'TagCollection', $id, 'Attached tag (' . $tag_id . ') "' . $tag['Tag']['name'] . '" to collection (' . $id . ')', 'Event (' . $id . ') tagged as Tag (' . $tag_id . ')');
                    $success = __('Tag(s) added.');
                } else {
                    $fail = __('Tag(s) could not be added.');
                }
            }
            if ($success) {
                return new CakeResponse(array('body'=> json_encode(array('saved' => true, 'success' => $success)), 'status'=>200, 'type' => 'json'));
            } elseif (empty($fail)) {
                return new CakeResponse(array('body'=> json_encode(array('saved' => true, 'success' => __('All tags are already present, nothing to add.'), 'check_publish' => true)), 'status'=>200, 'type' => 'json'));
            } else {
                return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => $fail)), 'status'=>200, 'type' => 'json'));
            }
        }
    }

    public function removeTag($id = false, $tag_id = false)
    {
        $conditions = $this->TagCollection->createConditions($this->Auth->user());
        $conditions['TagCollection.id'] = $id;

        if (!$this->request->is('post')) {

            $tagCollection = $this->TagCollection->find('first', array(
                'recursive' => -1,
                'conditions' => $conditions,
            ));
            if (!$tagCollection) {
                throw new NotFoundException(__('Invalid tag collection.'));
            }
            if (!$this->ACL->canModifyTagCollection($this->Auth->user(), $tagCollection)) {
                throw new ForbiddenException(__('You dont have a permission to do that'));
            }
            $tagCollectionTag = $this->TagCollection->TagCollectionTag->find('first', [
                'recursive' => -1,
                'conditions' => [
                    'tag_collection_id' => $id,
                    'tag_id' => $tag_id,
                ],
                'contain' => ['Tag'],
            ]);
            if (!$tagCollectionTag) {
                throw new NotFoundException(__('Invalid tag collection tag.'));
            }

            $this->set('id', $id);
            $this->set('tag', $tagCollectionTag);
            $this->set('tag_id', $tag_id);
            $this->set('model', 'tag_collection');
            $this->set('model_name', $tagCollection['TagCollection']['name']);
            $this->layout = false;
            $this->render('/Attributes/ajax/tagRemoveConfirmation');
        } else {
            $rearrangeRules = array(
                'request' => false,
                'TagCollection' => false,
                'tag_id' => 'tag',
                'tag_collection_id' => 'tag_collection',
                'id' => 'tag_collection'
            );
            $RearrangeTool = new RequestRearrangeTool();
            $this->request->data = $RearrangeTool->rearrangeArray($this->request->data, $rearrangeRules);
            if ($id === false) {
                $id = $this->request->data['tag_collection'];
                $conditions['TagCollection.id'] = $id;
            }
            if ($tag_id === false) {
                $tag_id = $this->request->data['tag'];
            }
            $tagCollection = $this->TagCollection->find('first', array(
                'recursive' => -1,
                'conditions' => $conditions,
                'contain' => array(
                    'TagCollectionTag' => array(
                        'Tag'
                    )
                )
            ));
            if (empty($tagCollection)) {
                return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => __('Invalid tag collection.'))), 'status' => 200, 'type' => 'json'));
            }
            if (!$this->ACL->canModifyTagCollection($this->Auth->user(), $tagCollection)) {
                throw new ForbiddenException(__('You dont have a permission to do that'));
            }
            $found = false;
            foreach ($tagCollection['TagCollectionTag'] as $TagCollectionTag) {
                if ((is_numeric($tag_id) && $TagCollectionTag['Tag']['id'] == $tag_id) || $TagCollectionTag['Tag']['name'] === $tag_id) {
                    $found = true;
                    $tag = $TagCollectionTag;
                    $result = $this->TagCollection->TagCollectionTag->delete($TagCollectionTag['id']);
                    break;
                }
            }
            if (!$found) {
                return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => __('Invalid tag or tag not associated with the collection.'))), 'status' => 200, 'type' => 'json'));
            }

            if (!$result) {
                return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => __('Failed to remove tag from the collection.'))), 'status' => 200, 'type' => 'json'));
            }
            $log = ClassRegistry::init('Log');
            $log->createLogEntry($this->Auth->user(), 'tag', 'TagCollection', $id, 'Removed tag (' . $tag['Tag']['id'] . ') "' . $tag['Tag']['name'] . '" from tag collection (' . $id . ')', 'Tag collection (' . $id . ') - untagged Tag (' . $tag_id . ')');
            return new CakeResponse(array('body'=> json_encode(array('saved' => true, 'success' => 'Tag removed.')), 'status' => 200));
        }
    }

    public function index()
    {
        $user = $this->Auth->user();
        $conditions = $this->TagCollection->createConditions($user);

        if ($this->_isRest()) {
            $params = array(
                'recursive' => -1,
                'contain' => array(
                    'TagCollectionTag' => array(
                        'Tag'
                    ),
                    'Organisation' => array(
                        'fields' => array(
                            'Organisation.id',
                            'Organisation.name',
                            'Organisation.uuid'
                        )
                    ),
                    'User' => array(
                        'fields' => array(
                            'User.email',
                            'User.id'
                        )
                    )
                ),
                'conditions' => $conditions,
            );
            $namedParams = array('limit', 'page');
            foreach ($namedParams as $namedParam) {
                if (!empty($this->params['named'][$namedParam])) {
                    $params['limit'] = $this->params['named'][$namedParam];
                }
            }
            $list = $this->TagCollection->find('all', $params);
        } else {
            return $this->__index($user, $conditions);
        }
        $this->loadModel('Event');
        foreach ($list as $k => $tag_collection) {
            $tag_collection = $this->TagCollection->cullBlockedTags($user, $tag_collection);
            $tag_collection = $this->Event->massageTags($user, $tag_collection, 'TagCollection', false, true);
            if (!$this->ACL->canModifyTagCollection($user, $tag_collection)) {
                unset($tag_collection['User']);
                unset($tag_collection['TagCollection']['user_id']);
            }
            if (!empty($tag_collection['TagCollectionTag'])) {
                foreach ($tag_collection['TagCollectionTag'] as $k2 => $tct) {
                    $tag_collection['TagCollectionTag'][$k2]['Tag'] = array(
                        'id' => $tct['Tag']['id'],
                        'name' => $tct['Tag']['name'],
                        'colour' => $tct['Tag']['colour']
                    );
                }
            }
            $list[$k] = $tag_collection;
        }
        if ($this->_isRest()) {
            return $this->RestResponse->viewData($list, $this->response->type());
        }
        $this->set('list', $list);
        $this->set('title_for_layout', __('Tag Collections'));
    }

    /**
     * The index as the UI draws it: what each collection holds in the events
     * index's lanes, and the Filters panel worked out over every collection
     * the reader sees (TagCollectionIndexFilters).
     *
     * @param array $user
     * @param array $conditions what the reader may see
     */
    private function __index(array $user, array $conditions)
    {
        App::uses('TagCollectionIndexFilters', 'Tools');
        App::uses('ValueLabelPriority', 'Tools/ValueIntelligence');
        $term = $this->request->params['named']['quickFilter'] ?? '';
        if ($term !== '') {
            $conditions = ['AND' => [$conditions, ['LOWER(TagCollection.name) LIKE' => '%' . mb_strtolower($term) . '%']]];
        }

        $everything = $this->TagCollection->find('all', [
            'recursive' => -1,
            'conditions' => $conditions,
            'fields' => ['TagCollection.id', 'TagCollection.name', 'TagCollection.org_id', 'TagCollection.user_id', 'TagCollection.all_orgs'],
            'contain' => ['TagCollectionTag' => ['Tag']],
        ]);
        $everything = $this->TagCollection->cullBlockedTags($user, $everything);
        $marking = $this->request->params['named']['marking'] ?? '';
        if (is_string($marking) && $marking !== '') {
            $everything = array_values(array_filter($everything, function ($collection) use ($marking) {
                return TagCollectionIndexFilters::keepsMarking($collection, $marking);
            }));
            $conditions = ['AND' => [$conditions, [
                'TagCollection.id' => array_column(array_column($everything, 'TagCollection'), 'id') ?: [0],
            ]]];
        }
        $profile = ClassRegistry::init('AnalystProfile')->resolveFor($user);
        $cards = $this->TagCollection->indexCards($everything, $user, $profile, ValueLabelPriority::planFor($profile));

        $facets = [];
        $galaxies = [];
        foreach ($everything as $collection) {
            $id = (int)$collection['TagCollection']['id'];
            $facets[$id] = TagCollectionIndexFilters::facetsOf($collection, $cards[$id], $user);
            $galaxies += $cards[$id]['galaxies'];
        }
        $panelFilters = TagCollectionIndexFilters::fromParams($this->params['named']);
        $applied = TagCollectionIndexFilters::apply($facets, $panelFilters);
        if ($applied['ids'] !== null) {
            $conditions = ['AND' => [$conditions, ['TagCollection.id' => $applied['ids'] ?: [0]]]];
        }
        $this->paginate['conditions'] = $conditions;
        if (!$this->_isSiteAdmin()) {
            $this->_refuseSort(function ($field, $alias) {
                return $alias === 'User' || $field === 'user_id';
            });
        }
        $list = $this->paginate();
        foreach ($list as $k => $collection) {
            $collection = $this->TagCollection->cullBlockedTags($user, $collection);
            if (!$this->ACL->canModifyTagCollection($user, $collection)) {
                unset($collection['User']);
                unset($collection['TagCollection']['user_id']);
            }
            $id = (int)$collection['TagCollection']['id'];
            // The lane popover's heading, as an event's info
            $collection['EventCard'] = ($cards[$id] ?? []) + [
                'subject' => ['id' => $id, 'info' => $collection['TagCollection']['name']],
            ];
            $list[$k] = $collection;
        }

        $orgIds = array_map('intval', array_keys($applied['counts']['org'] ?? []));
        $this->set('panelOrgs', empty($orgIds) ? [] : array_column(array_column($this->TagCollection->Organisation->find('all', [
            'recursive' => -1,
            'fields' => ['Organisation.id', 'Organisation.name', 'Organisation.uuid'],
            'conditions' => ['Organisation.id' => $orgIds],
        ]), 'Organisation'), null, 'id'));
        $this->set('panelGalaxies', $galaxies);
        $this->set('panelCounts', $applied['counts']);
        $this->set('panelFilters', $panelFilters);
        $this->set('list', $list);
        $this->set('title_for_layout', __('Tag Collections'));
    }

    public function getRow($id)
    {
        $conditions = $this->TagCollection->createConditions($this->Auth->user());
        $conditions['TagCollection.id'] = $id;
        $item = $this->TagCollection->find('first', array(
            'recursive' => -1,
            'contain' => array('TagCollectionTag' => array('Tag'), 'User', 'Organisation'),
            'conditions' => $conditions
        ));
        if (empty($item)) {
            throw new NotFoundException('Invalid tag collection.');
        }
        if (!$this->ACL->canModifyTagCollection($this->Auth->user(), $item)) {
            unset($item['User']);
            unset($item['TagCollection']['user_id']);
        }
        $this->loadModel('Event');
        $item = $this->Event->massageTags($this->Auth->user(), $item, 'TagCollection', false, true);
        $this->layout = false;
        $this->set('item', $item);
    }
}
