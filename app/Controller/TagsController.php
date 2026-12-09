<?php
App::uses('AppController', 'Controller');
App::uses('ComplexQueryTool', 'Tools');

/**
 * @property Tag $Tag
 */
class TagsController extends AppController
{
    public $components = array('RequestHandler', 'CRUD');

    public $paginate = array(
            'limit' => 50,
            'order' => array(
                    'Tag.name' => 'asc'
            ),
            'contain' => array(
                'FavouriteTag',
                'Organisation' => array(
                    'fields' => array('id', 'name')
                )
            )
    );

    public $helpers = array('TextColour');

    public function beforeFilter()
    {
        parent::beforeFilter();
        $this->Security->unlockedActions[] = 'search';
        $this->_csrfTokenHeaderOnly(['rename']);
    }

    /**
     * Visible, non-galaxy tags for an index filter picker: GET ?q=<term>.
     * Narrowed with &scope=<namespace> (`-` for none) and &predicate=,
     * where an empty term lists the scope; &limit= up to 200. &attach=1 for
     * a picker attaching tags, which offers none of a taxonomy not enabled;
     * &only=<ns>,<ns> for a field held to some namespaces.
     */
    public function pickerSearch()
    {
        $this->request->allowMethod(['get']);
        App::uses('IndexPicker', 'Tools');
        return $this->RestResponse->viewData(
            IndexPicker::tags($this->Auth->user(), $this->request->query('q'), [
                'scope' => $this->request->query('scope'),
                'predicate' => $this->request->query('predicate'),
                'limit' => $this->request->query('limit'),
                'attach' => !empty($this->request->query('attach')),
                'only' => $this->request->query('only'),
            ]),
            'json'
        );
    }

    /**
     * What an index's Tag picker can narrow to: taxonomies, namespaces
     * without one, and the count of tags with no namespace. ?attach=1 for
     * a picker attaching tags: enabled taxonomies only; ?only=<ns>,<ns> for
     * a field held to some namespaces.
     */
    public function pickerScopes()
    {
        $this->request->allowMethod(['get']);
        App::uses('IndexPicker', 'Tools');
        return $this->RestResponse->viewData(
            IndexPicker::tagScopes(
                $this->Auth->user(),
                !empty($this->request->query('attach')),
                $this->request->query('only')
            ),
            'json'
        );
    }

    /**
     * One taxonomy's predicates and entries for the Tag picker:
     * GET ?namespace=<namespace>, &attach=1 for an enabled taxonomy only.
     */
    public function pickerTree()
    {
        $this->request->allowMethod(['get']);
        App::uses('IndexPicker', 'Tools');
        $tree = IndexPicker::taxonomyTree(
            $this->Auth->user(),
            (string)$this->request->query('namespace'),
            !empty($this->request->query('attach'))
        );
        if ($tree === null) {
            throw new NotFoundException(__('Invalid taxonomy.'));
        }
        return $this->RestResponse->viewData($tree, 'json');
    }

    public function queryDescribe()
    {
        if (!$this->_isRest()) {
            throw new MethodNotAllowedException(__('This action is only available via the API.'));
        }
        $tool = new ComplexQueryTool($this->Tag, ComplexQueryTool::limitsFromConfig(), Tag::QUERY_FIELDS);
        return $this->RestResponse->viewData(
            $tool->discovery('tags', '/tags/restSearch', Tag::REST_SEARCH_ORDER_FIELDS, 'Tag'),
            'json'
        );
    }

    public function index()
    {
        $this->loadModel('Taxonomy');

        App::uses('TagIndexFilters', 'Tools');
        $contain = [
            'FavouriteTag',
            'Organisation' => ['fields' => ['id', 'uuid', 'name']]
        ];
        if ($this->_isSiteAdmin()) {
            $contain['User'] = ['fields' => ['id', 'email']];
        }

        $passedArgsArray = $this->IndexFilter->harvestParameters(['favouritesOnly', 'filter', 'searchall', 'name', 'search', 'exclude_statistics']);

        // The Filters panel's facets, as SQL predicates
        $predicates = TagIndexFilters::predicates($this->Tag, [
            'namespaces' => $this->Taxonomy->find('column', ['fields' => ['Taxonomy.namespace']]),
            'favourites' => array_values($this->Tag->FavouriteTag->find('list', [
                'conditions' => ['FavouriteTag.user_id' => $this->Auth->user('id')],
                'fields' => ['FavouriteTag.tag_id'],
            ])),
            // Read off every event, so only offered to who sees them all
            'usage' => $this->_isSiteAdmin(),
        ]);
        $panelFilters = array_intersect_key(TagIndexFilters::fromParams($this->params['named']), $predicates);
        // Truthy keeps the user's favourites, 0 drops them, '' or absent is no filter.
        $favourites = $passedArgsArray['favouritesOnly'] ?? null;
        if (!isset($panelFilters['favouritesOnly']) && ($favourites === '0' || $favourites === 0 || !empty($favourites))) {
            $panelFilters['favouritesOnly'] = $favourites === '0' || $favourites === 0 ? '0' : '1';
        }
        $conditions = TagIndexFilters::conditions($panelFilters, $predicates);

        $params = [
            'filters' => ['name', 'filter', 'search'],
            'quickFilters' => ['Tag.name'],
            'quickFilterParameter' => 'searchall',
            'conditions' => $conditions,
            'contain' => $contain,
            'afterFind' => function (array $tags) use ($passedArgsArray) {
                $tagList = [];
                $taxonomyTags = [];
                $taxonomyNamespaces = $this->Taxonomy->listTaxonomies(['full' => false, 'enabled' => true]);
                $namespaceMap = [];
                foreach ($taxonomyNamespaces as $namespace => $taxonomy) {
                    $namespaceMap[mb_strtolower($namespace)] = $taxonomy;
                }
                $userId = $this->Auth->user('id');

                foreach ($tags as $k => $tag) {
                    $tagList[] = $tag['Tag']['id'];

                    // Check if favourite
                    $favourite = false;
                    if (!empty($tag['FavouriteTag'])) {
                        foreach ($tag['FavouriteTag'] as $ft) {
                            if ($ft['user_id'] == $userId) {
                                $favourite = true;
                                break;
                            }
                        }
                    }
                    $tags[$k]['Tag']['favourite'] = $favourite;
                    unset($tags[$k]['FavouriteTag']);

                    // Attach the taxonomy only if the tag really is one of its entries.
                    $colonPos = strpos($tag['Tag']['name'], ':');
                    $namespace = $colonPos > 0 ? mb_strtolower(substr($tag['Tag']['name'], 0, $colonPos)) : null;
                    if ($namespace !== null && isset($namespaceMap[$namespace])) {
                        $taxonomy = $namespaceMap[$namespace];
                        if (!isset($taxonomyTags[$namespace])) {
                            $taxonomyTags[$namespace] = $this->Taxonomy->getTaxonomyTags($taxonomy['id'], true);
                        }
                        $upperName = strtoupper($tag['Tag']['name']);
                        if (isset($taxonomyTags[$namespace][$upperName])) {
                            $tags[$k]['Tag']['Taxonomy'] = $taxonomy;
                            $tags[$k]['Tag']['Taxonomy']['expanded'] = $taxonomyTags[$namespace][$upperName];
                        }
                    }
                }

                // Add statistics unless excluded
                if (empty($passedArgsArray['exclude_statistics'])) {
                    $attributeCount = $this->Tag->AttributeTag->countForTags($tagList, $this->Auth->user());
                    $eventCount = $this->Tag->EventTag->countForTags($tagList, $this->Auth->user());
                    foreach ($tags as $k => $tag) {
                        $tagId = $tag['Tag']['id'];
                        $tags[$k]['Tag']['count'] = isset($eventCount[$tagId]) ? (int)$eventCount[$tagId] : 0;
                        $tags[$k]['Tag']['attribute_count'] = isset($attributeCount[$tagId]) ? (int)$attributeCount[$tagId] : 0;
                    }
                }

                // For REST, flatten and wrap in 'Tag' key for backwards compatibility
                if ($this->IndexFilter->isRest()) {
                    $flattened = [];
                    foreach ($tags as $tag) {
                        $flattened[] = $tag['Tag'];
                    }
                    return ['Tag' => $flattened];
                }

                return $tags;
            }
        ];

        $this->CRUD->index($params);
        if ($this->IndexFilter->isRest()) {
            return $this->restResponsePayload;
        }

        if (!empty($passedArgsArray['exclude_statistics'])) {
            $this->set('exclude_statistics', true);
        }
        $this->set('passedArgs', JsonTool::encodeForScript($this->passedArgs));
        $this->set('passedArgsArray', $passedArgsArray);
        $this->set('list', $this->viewVars['data']);
        $this->set('favouritesOnly', !empty($passedArgsArray['favouritesOnly']));

        // Each facet's values counted beside the other filters and the search
        $search = $this->CRUD->setFilters(array_intersect_key($passedArgsArray ?: [], ['name' => true]), [], 'searchall');
        $search = $this->CRUD->setQuickFilters($passedArgsArray ?: [], $search, ['Tag.name'], 'searchall');
        $this->set('panelCounts', TagIndexFilters::counts($this->Tag, $search['conditions'] ?? [], $panelFilters, $predicates));
        $this->set('panelFilters', $panelFilters);
        $this->set('tagFacts', $this->Tag->indexCardFacts($this->viewVars['data'], $this->Auth->user()));
    }

    public function add()
    {
        // For REST: return existing tag if it already exists
        if ($this->request->is('post') && $this->IndexFilter->isRest()) {
            $tagName = isset($this->request->data['Tag']['name']) ? $this->request->data['Tag']['name'] : (isset($this->request->data['name']) ? $this->request->data['name'] : null);
            if ($tagName) {
                $existingTag = $this->Tag->find('first', [
                    'conditions' => ['Tag.name' => $tagName],
                    'recursive' => -1
                ]);
                if (!empty($existingTag)) {
                    return $this->RestResponse->viewData($existingTag, $this->response->type());
                }
            }
        }

        $params = [
            'beforeSave' => function (array $data) {
                if (!isset($data['Tag']['colour'])) {
                    $data['Tag']['colour'] = $this->Tag->tagColor($data['Tag']['name']);
                }
                return $data;
            }
        ];

        $this->CRUD->add($params);
        if ($this->restResponsePayload) {
            return $this->restResponsePayload;
        }

        $orgs = $this->Tag->Organisation->find('list', [
            'conditions' => ['local' => 1],
            'fields' => ['id', 'name'],
            'order' => 'name',
        ]);
        $orgs = [0 => 'Unrestricted'] + $orgs;
        $this->set('orgs', $orgs);

        if ($this->_isSiteAdmin()) {
            $users = $this->Tag->User->find('list', [
                'conditions' => ['disabled' => 0],
                'fields' => ['id', 'email'],
                'order' => 'email',
            ]);
            $users = [0 => 'Unrestricted'] + $users;
            $this->set('users', $users);
        }

        if (!$this->_isRest()){
            $this->layout = false;
        }

        $this->set('menuData', ['menuList' => 'tags', 'menuItem' => 'add']);
    }

    public function quickAdd()
    {
        if ((!$this->_isSiteAdmin() && !$this->userRole['perm_tag_editor']) || !$this->request->is('post')) {
            throw new NotFoundException('You don\'t have permission to do that.');
        }
        if (isset($this->request->data['Tag']['request'])) {
            $this->request->data['Tag'] = $this->request->data['Tag']['request'];
        }
        if ($this->Tag->quickAdd($this->request->data['Tag']['name'])) {
            $this->Flash->success('The tag has been saved.');
        } else {
            $this->Flash->error('The tag could not be saved. Please, try again.');
        }
        $this->redirect($this->referer());
    }

    public function edit($id)
    {
        $this->CRUD->edit($id);
        if ($this->restResponsePayload) {
            return $this->restResponsePayload;
        }

        $orgs = $this->Tag->Organisation->find('list', [
            'conditions' => ['local' => 1],
            'fields' => ['id', 'name'],
            'order' => 'name',
        ]);
        $orgs = [0 => 'Unrestricted'] + $orgs;
        $this->set('orgs', $orgs);

        $users = $this->Tag->User->find('list', [
            'conditions' => ['disabled' => 0],
            'fields' => ['id', 'email'],
            'order' => 'email',
        ]);
        if (!$this->_isRest()){
            $this->layout = false;
        }
        $users = [0 => 'Unrestricted'] + $users;
        $this->set('users', $users);
        $this->set('menuData', ['menuList' => 'tags', 'menuItem' => 'edit']);
        $this->render('add');
    }

    /**
     * Renames a tag where it is drawn (a double-click on its chip in the
     * index): POST name=. Only the name changes, and whether it reads as a
     * galaxy cluster's with it (Tag::beforeValidate()).
     */
    public function rename($id)
    {
        $this->request->allowMethod(['post', 'put']);
        $tag = $this->Tag->find('first', [
            'recursive' => -1,
            'conditions' => ['Tag.id' => (int)$id],
        ]);
        if (empty($tag)) {
            throw new NotFoundException(__('Invalid tag.'));
        }
        $posted = $this->request->data['Tag'] ?? $this->request->data;
        $tag['Tag']['name'] = trim((string)($posted['name'] ?? ''));
        if (!$this->Tag->save($tag, true, ['name', 'is_galaxy', 'is_custom_galaxy'])) {
            return $this->RestResponse->saveFailResponse('Tags', 'rename', $id, $this->Tag->validationErrors, 'json');
        }
        return $this->RestResponse->viewData([
            'Tag' => array_intersect_key($tag['Tag'], array_flip(['id', 'name', 'is_galaxy', 'is_custom_galaxy'])),
        ], 'json');
    }

    public function delete($id)
    {
        $this->CRUD->delete($id, [
            'redirect' => ['action' => 'index']
        ]);
        if ($this->IndexFilter->isRest()) {
            return $this->restResponsePayload;
        }
    }

    public function deleteSelection($id = null)
    {
        return $this->CRUD->deleteSelection($id, [
            'modelName' => 'Tag',
            'restName' => 'Tags',
            'itemName' => 'tag',
            'view' => 'ajax/tagDeleteConfirmationForm',
            'checkModifyCallback' => function() {
                return $this->userRole['perm_site_admin'];
            },
            'multiSuccessMessageCallback' => function($count) {
                return __n('%s tag deleted.', '%s tags deleted.', $count, $count);
            }
        ]);
    }


    public function view($id)
    {
        if (!$this->_isRest()) {
            throw new MethodNotAllowedException('This action is only for REST users.');
        }

        $tag = $this->Tag->find('first', array(
            'conditions' => array('id' => $id),
            'recursive' => -1,
            'contain' => ['AttributeTag' => ['fields' => 'attribute_id']],
        ));
        if (empty($tag)) {
            throw new MethodNotAllowedException('Invalid Tag');
        }

        $tag['Tag']['count'] = $this->Tag->EventTag->countForTag($tag['Tag']['id'], $this->Auth->user());

        if (empty($tag['AttributeTag'])) {
            $tag['Tag']['attribute_count'] = 0;
        } else {
            $attributeIDs = array_column($tag['AttributeTag'], 'attribute_id');
            $tag['Tag']['attribute_count'] = count($this->Tag->AttributeTag->Attribute->fetchAttributes($this->Auth->user(), [
                'conditions' => ['Attribute.id' => $attributeIDs],
                'list' => true,
            ]));
        }
        unset($tag['AttributeTag']);

        return $this->RestResponse->viewData($tag['Tag'], $this->response->type());
    }

    public function showAttributeTag($id)
    {
        $user = $this->_closeSession();
        $this->helpers[] = 'TextColour';
        $this->loadModel('MispAttribute');
        $this->loadModel('Taxonomy');

        $attributes = $this->MispAttribute->fetchAttributes($user, [
            'conditions' => ['Attribute.id' => $id],
            'includeAllTags' => true,
            'flatten' => true,
            'contain' => array(
                'Event',
            ),
        ]);
        if (empty($attributes)) {
            throw new NotFoundException(__('Invalid attribute'));
        }
        $attribute = $attributes[0];
        // Remove galaxy tags
        $attribute = $this->Tag->removeGalaxyClusterTags($user, $attribute, 'Attribute');
        $attributeTags = $attribute['AttributeTag'];

        $this->set('event', ['Event' => $attribute['Event']]);
        $this->set('attributeTags', $attributeTags);
        $this->set('attributeId', $id);
        $tagConflicts = $this->Taxonomy->checkIfTagInconsistencies($attributeTags);
        $this->set('tagConflicts', $tagConflicts);
        $this->set('mayModify', $this->__canModifyEvent($attribute, $user));
        $this->layout = false;
        $this->render('/Attributes/ajax/ajaxAttributeTags');
    }


    public function selectTaxonomy($id, $scope = 'event')
    {
        $user = $this->_closeSession();
        $localFlag = !empty($this->params['named']['local']) ? '/local:1' : '';
        $items = array();
        $hasFavourites = $this->Tag->FavouriteTag->hasAny(array('FavouriteTag.user_id' => $user['id']));
        if ($hasFavourites) {
            $items[] = array(
                'name' => __('Favourite Tags'),
                'value' => $this->baseurl . "/tags/selectTag/" . h($id) . "/favourites/" . h($scope) . $localFlag
            );
        }
        if ($scope !== 'tag_collection') {
            $items[] = array(
                'name' => __('Tag Collections'),
                'value' => $this->baseurl . "/tags/selectTag/" . h($id) . "/collections/" . h($scope) . $localFlag
            );
        }
        $items[] = array(
            'name' => __('Custom Tags'),
            'value' => $this->baseurl . "/tags/selectTag/" . h($id) . "/0/" . h($scope) . $localFlag
        );
        $items[] = array(
            'name' => __('All Tags'),
            'value' => $this->baseurl . "/tags/selectTag/" . h($id) . "/all/" . h($scope) . $localFlag
        );

        $this->loadModel('Taxonomy');
        $taxonomies = $this->Taxonomy->find('list', array('conditions' => array('enabled' => true), 'fields' => array('namespace'), 'order' => array('Taxonomy.namespace ASC')));
        foreach ($taxonomies as $taxonomyId => $name) {
            $items[] = array(
                'name' => __('Taxonomy Library') . ":" . h($name),
                'value' => $this->baseurl . "/tags/selectTag/" . h($id) . "/" . h($taxonomyId) . "/" . h($scope) . $localFlag
            );
        }
        $this->set('items', $items);
        $this->set('options', array( // set chosen (select picker) options
            'select_options' => array(
                'multiple' => 0,
            )
        ));
        $this->render('/Elements/generic_picker');
    }

    public function selectTag($id, $taxonomy_id, $scope = 'event', $filterData = '')
    {
        $user = $this->_closeSession();
        $this->loadModel('Taxonomy');
        $expanded = array();
        $this->set('taxonomy_id', $taxonomy_id);
        $local_tag = !empty($this->params['named']['local']);
        if ($taxonomy_id === 'collections') {
            $this->loadModel('TagCollection');
            // This method removes banned and hidden tags
            $tagCollections = $this->TagCollection->fetchTagCollection($this->Auth->user());
            $tags = array();
            $includedTagListString = array();
            $expanded = array();
            foreach ($tagCollections as &$tagCollection) {
                $tags[$tagCollection['TagCollection']['id']] = $tagCollection['TagCollection'];
                $expanded[$tagCollection['TagCollection']['id']] = empty($tagCollection['TagCollection']['description']) ? $tagCollection['TagCollection']['name'] : $tagCollection['TagCollection']['description'];
                if (!empty($tagCollection['TagCollectionTag'])) {
                    $tagList = array();
                    foreach ($tagCollection['TagCollectionTag'] as $tce) {
                        $tagList[] = $tce['Tag']['name'];
                        $tagCollection['TagCollectionTag'] = array_values($tagCollection['TagCollectionTag']);
                    }
                    $tagList = implode(', ', $tagList);
                    $includedTagListString[$tagCollection['TagCollection']['id']] = $tagList;
                    $expanded[$tagCollection['TagCollection']['id']] .= sprintf(' (%s)', $tagList);
                }
            }
        } elseif ($taxonomy_id === '0') { // custom tags
            $temp = $this->Taxonomy->getAllTaxonomyTags(true, $user, true, true, $local_tag);
            $tags = array();
            foreach ($temp as $tag) {
                $tags[$tag['Tag']['id']] = $tag['Tag'];
            }
            unset($temp);
            $expanded = $tags;
        } elseif ($taxonomy_id === 'favourites') {
            $tags = array();
            $conditions = $this->Tag->createConditions($user);
            $conditions['FavouriteTag.user_id'] = $user['id'];
            $conditions['Tag.hide_tag'] = 0;
            if (!$local_tag) {
                $conditions['Tag.local_only'] = 0;
            }
            $favTags = $this->Tag->FavouriteTag->find('all', array(
                'conditions' => $conditions,
                'recursive' => -1,
                'contain' => array('Tag'),
                'order' => array('Tag.name asc')
            ));
            foreach ($favTags as $favTag) {
                $tags[$favTag['FavouriteTag']['tag_id']] = $favTag['Tag'];
                $expanded = $tags;
            }
        } elseif ($taxonomy_id === 'all') { // all tags
            $conditions = $this->Tag->createConditions($user);
            $conditions['Tag.is_galaxy'] = 0;
            $conditions['Tag.hide_tag'] = 0;
            if (!$local_tag) {
                $conditions['Tag.local_only'] = 0;
            }
            $tags = $this->Tag->find('all', array(
                'conditions' => $conditions,
                'recursive' => -1,
                'order' => array('name asc'),
                'fields' => array('Tag.id', 'Tag.name', 'Tag.colour')
            ));
            $tags = array_column(array_column($tags, 'Tag'), null, "id");
            $expanded = $tags;
        } else {
            $taxonomies = $this->Taxonomy->getTaxonomy($taxonomy_id);
            $tags = array();
            if (!empty($taxonomies['entries'])) {
                $isSiteAdmin = $this->_isSiteAdmin();
                foreach ($taxonomies['entries'] as $entry) {
                    if (!empty($entry['existing_tag']['Tag'])) {
                        $tag = $entry['existing_tag']['Tag'];
                        if ($tag['hide_tag']) {
                            continue; // do not include hidden tags
                        }
                        if ($tag['local_only'] && !$local_tag) {
                            continue; // we skip the local tags for global entries
                        }
                        if (!$isSiteAdmin) {
                            // Skip all tags that this user cannot use for tagging, determined by the org restriction on tags
                            if ($tag['org_id'] != '0' && $tag['org_id'] != $user['org_id']) {
                                continue;
                            }
                            if ($tag['user_id'] != '0' && $tag['user_id'] != $user['id']) {
                                continue;
                            }
                        }

                        $tags[$tag['id']] = $tag;
                        $expanded[$tag['id']] = $entry['expanded'];
                    }
                }
            }
        }

        $this->set('scope', $scope);
        $this->set('object_id', $id);

        if ($scope === 'attribute') {
            $onClickForm = 'quickSubmitAttributeTagForm';
        } elseif ($scope === 'tag_collection') {
            $onClickForm = 'quickSubmitTagCollectionTagForm';
        } elseif ($scope === 'event_report') {
            $onClickForm = 'quickSubmitEventReportTagForm';
        } else {
            $onClickForm = 'quickSubmitTagForm';
        }
        $items = array();
        foreach ($tags as $k => $tag) {
            $tagName = $tag['name'];
            $choice_id = (int)$k;
            if ($taxonomy_id === 'collections') {
                $choice_id = 'collection_' . $choice_id;
            }

            $itemParam = array(
                'name' => $tagName,
                'value' => $choice_id,
                'template' => array(
                    'name' => array(
                        'name' => $tagName,
                        'label' => array(
                            'background' => isset($tag['colour']) ? $tag['colour'] : '#ffffff'
                        )
                    ),
                    'infoExtra' => $expanded[$tag['id']]
                ),
                'additionalData' => array(
                    'tag_name' => $tagName
                )
            );
            if ($taxonomy_id === 'collections') {
                $itemParam['template']['infoContextual'] = __('Includes: ') . $includedTagListString[$tag['id']];
            }
            $items[] = $itemParam;
        }
        $this->set('items', $items);
        $this->set('options', array( // set chosen (select picker) options
            'functionName' => $onClickForm,
            'multiple' => -1,
            'select_options' => array(
                'additionalData' => array(
                    'id' => $id,
                    'local' => !empty($this->params['named']['local'])
                ),
            ),
        ));
        $this->set('local', !empty($this->params['named']['local']));
        $this->render('/Elements/generic_picker');
    }

    public function tagStatistics($percentage = false, $keysort = false)
    {
        // Every selected non-aggregate column is in the GROUP BY: PostgreSQL
        // insists, MySQL does not mind.
        $result = $this->Tag->EventTag->find('all', array(
                'recursive' => -1,
                'fields' => array('count(EventTag.id) as count', 'EventTag.tag_id'),
                'contain' => array('Tag' => array('fields' => array('Tag.name'))),
                'group' => array('EventTag.tag_id', 'Tag.id', 'Tag.name')
        ));
        $tags = array();
        $taxonomies = array();
        $totalCount = 0;
        $this->loadModel('Taxonomy');
        $temp = $this->Taxonomy->listTaxonomies(array('enabled' => true));
        foreach ($temp as $t) {
            if ($t['enabled']) {
                $taxonomies[$t['namespace']] = 0;
            }
        }
        foreach ($result as $r) {
            if ($r['Tag']['name'] == null) {
                continue;
            }
            $tags[$r['Tag']['name']] = strval($r[0]['count']);
            $totalCount += $r[0]['count'];
            foreach ($taxonomies as $taxonomy => $count) {
                if (substr(strtolower($r['Tag']['name']), 0, strlen($taxonomy)) === strtolower($taxonomy)) {
                    $taxonomies[$taxonomy] += $r[0]['count'];
                }
            }
        }
        if ($keysort === 'true') {
            ksort($tags, SORT_NATURAL | SORT_FLAG_CASE);
            ksort($taxonomies, SORT_NATURAL | SORT_FLAG_CASE);
        } else {
            arsort($tags);
            arsort($taxonomies);
        }
        if ($percentage === 'true') {
            foreach ($tags as $tag => $count) {
                $tags[$tag] = round(100 * $count / $totalCount, 3) . '%';
            }
            foreach ($taxonomies as $taxonomy => $count) {
                $taxonomies[$taxonomy] = round(100 * $count / $totalCount, 3) . '%';
            }
        }
        $results = array('tags' => $tags, 'taxonomies' => $taxonomies);
        return $this->RestResponse->viewData($results, 'json');
    }

    /**
     * @param string $object_uuid Attribute or Event UUID
     * @param string $type
     * @param string $scope
     * @return array
     * @throws NotFoundException
     * @throws ForbiddenException
     */
    private function __findObjectByUuid($object_uuid, &$type, $scope = 'modify')
    {
        $object = $this->Tag->EventTag->Event->fetchSimpleEvent($this->Auth->user(), $object_uuid);
        if (!empty($object)) {
            $type = 'Event';
        } else {
            $type = 'Attribute';
            $object = $this->Tag->AttributeTag->Attribute->fetchAttributeSimple($this->Auth->user(), [
                'conditions' => array(
                    'Attribute.uuid' => $object_uuid
                ),
            ]);
            if (empty($object)) {
                throw new NotFoundException(__('Invalid Target.'));
            }
        }
        if (
            $scope !== 'view' &&
            !$this->_isSiteAdmin() &&
            $object['Event']['orgc_id'] != $this->Auth->user('org_id')
        ) {
            $message = __('Cannot alter the tags of this data, only the organisation that has created the data (orgc) can modify global tags.');
            if ((int)$this->Auth->user('org_id') === (int)Configure::read('MISP.host_org_id')) {
                $message .= ' ' . __('Please consider using local tags if you are in the host organisation of the instance.');
            }
            throw new ForbiddenException($message);
        }
        // Every caller attaches or removes a tag, local ones included.
        $this->Tag->EventTag->Event->assertNotProtectedFromSyncUser($this->Auth->user(), $object);
        return $object;
    }

    public function attachTagToObject($uuid = false, $tags = false, $local = false)
    {
        if (!$this->request->is('post')) {
            throw new MethodNotAllowedException('This method is only accessible via POST requests.');
        }
        if (empty($uuid)) {
            if (!empty($this->request->data['uuid'])) {
                $uuid = $this->request->data['uuid'];
            } else {
                throw new MethodNotAllowedException('Invalid object uuid');
            }
        }
        if (!Validation::uuid($uuid)) {
            throw new InvalidArgumentException('Invalid UUID');
        }
        if (empty($tags)) {
            if (!empty($this->request->data['tag'])) {
                $tags = $this->request->data['tag'];
            } else {
                throw new MethodNotAllowedException('Invalid tag');
            }
        }
        if (!is_array($tags)) {
            $tags = array($tags);
        }
        $successes = 0;
        $fails = array();
        $existingRelations = array();
        foreach ($tags as $tag) {
            if (is_numeric($tag)) {
                $conditions = array('Tag.id' => $tag);
            } else {
                $conditions = array('Tag.name LIKE' => trim($tag));
            }
            if (empty($local)) {
                if (!empty($this->request->data['local'])) {
                    $local = $this->request->data['local'];
                }
            }
            if (!empty($local) && $this->Auth->user('org_id') != Configure::read('MISP.host_org_id')) {
                $fails[] = __('Local tags can only be added by users of the host organisation.');
                continue;
            }
            $object = $this->__findObjectByUuid($uuid, $objectType, $local ? 'view' : 'modify');
            $existingTag = $this->Tag->find('first', array('conditions' => $conditions, 'recursive' => -1));
            if (empty($existingTag)) {
                if (!is_numeric($tag)) {
                    if (!$this->userRole['perm_tag_editor']) {
                        $fails[] = __('Tag not found and insufficient privileges to create it.');
                        continue;
                    }
                    $createdTagId = $this->Tag->quickAdd($tag);
                    if (!$createdTagId) {
                        $fails[] = __('Unable to create tag. Reason: ' . json_encode($this->Tag->validationErrors));
                        continue;
                    }
                    $existingTag = $this->Tag->find('first', array('recursive' => -1, 'conditions' => array('Tag.id' => $createdTagId)));
                } else {
                    $fails[] = __('Invalid Tag.');
                    continue;
                }
            }
            if (!$this->_isSiteAdmin()) {
                if (!in_array($existingTag['Tag']['org_id'], array(0, $this->Auth->user('org_id')))) {
                    $fails[] = __('Invalid Tag. This tag can only be set by a fixed organisation.');
                    continue;
                }
                if (!in_array($existingTag['Tag']['user_id'], array(0, $this->Auth->user('id')))) {
                    $fails[] = __('Invalid Tag. This tag can only be set by a fixed user.');
                    continue;
                }
            }
            if ($existingTag['Tag']['local_only'] && !$local) {
                $fails[] = __('Invalid Tag. This tag can only be set as a local tag.');
                continue;
            }
            $modelName = $objectType === 'Attribute' ? 'MispAttribute' : $objectType;
            $this->loadModel($modelName);
            $connectorObject = $objectType . 'Tag';
            $conditions = array(
                strtolower($objectType) . '_id' => $object[$objectType]['id'],
                'tag_id' => $existingTag['Tag']['id'],
            );
            $existingAssociation = $this->$modelName->$connectorObject->hasAny($conditions);
            if ($existingAssociation) {
                $message = __('%s already has the requested tag attached, no changes had to be made for tag %s.', $objectType, $existingTag['Tag']['name']);
                $existingRelations[] = $existingTag['Tag']['name'];
                $successes++;
                continue;
            }
            $this->$modelName->$connectorObject->create();
            $data = $conditions;
            $data['local'] = $local ? 1 : 0;
            if ($objectType === 'Attribute') {
                $data['event_id'] = $object['Event']['id'];
            }
            $result = $this->$modelName->$connectorObject->save([$connectorObject => $data]);
            if ($result) {
                if ($local) {
                    $message = 'Local tag ' . $existingTag['Tag']['name'] . '(' . $existingTag['Tag']['id'] . ') successfully attached to ' . $objectType . '(' . $object[$objectType]['id'] . ').';
                } else {
                    if ($objectType === 'Attribute') {
                        $this->MispAttribute->touch($object['Attribute']['id']);
                    } elseif ($objectType === 'Event') {
                        $this->Event->unpublishEvent($object['Event']['id']);
                    }
                    $message = 'Global tag ' . $existingTag['Tag']['name'] . '(' . $existingTag['Tag']['id'] . ') successfully attached to ' . $objectType . '(' . $object[$objectType]['id'] . ').';
                }
                $this->loadModel('Log');
                $this->Log->createLogEntry(
                    $this->Auth->user(),
                    'attachTagToObject',
                    $objectType,
                    $object[$objectType]['id'],
                    $message,
                    null
                );
                $successes++;
            } else {
                $fails[] = __('Failed to attach tag to object.');
            }
        }
        if (!empty($fails)) {
            $failedMessage = __('Failed to attach %s tags. Reasons: %s', count($fails), json_encode($fails,  JSON_FORCE_OBJECT));
        }
        if ($successes > 0) {
            if ($successes > 1) {
                $message = __('Successfully attached %s tags to %s (%s)', $successes, $objectType, $object[$objectType]['id']);
                if (!empty($existingRelations)) {
                    $message .= __('. %s already has the requested tag attached, no changes had to be made for tags %s.', $object[$objectType]['id'], json_encode($existingRelations));
                }
            }
            $message .= !empty($fails) ? PHP_EOL . $failedMessage : '';
            return $this->RestResponse->saveSuccessResponse('Tags', 'attachTagToObject', false, $this->response->type(), $message);
        } else {
            return $this->RestResponse->saveFailResponse('Tags', 'attachTagToObject', false, $failedMessage, $this->response->type());
        }
    }

    public function removeTagFromObject($uuid = false, $tag = false)
    {
        if (!$this->request->is('post')) {
            throw new MethodNotAllowedException('This method is only accessible via POST requests.');
        }
        if (empty($uuid)) {
            if (!empty($this->request->data['uuid'])) {
                $uuid = $this->request->data['uuid'];
            } else {
                throw new MethodNotAllowedException('Invalid object uuid');
            }
        }
        if (!Validation::uuid($uuid)) {
            throw new InvalidArgumentException('Invalid UUID');
        }
        if (empty($tag)) {
            if (!empty($this->request->data['tag'])) {
                $tag = $this->request->data['tag'];
            } else {
                throw new MethodNotAllowedException('Invalid tag');
            }
        }
        if (is_numeric($tag)) {
            $conditions = array('Tag.id' => $tag);
        } else {
            $conditions = array('LOWER(Tag.name) LIKE' => strtolower(trim($tag)));
        }
        $existingTag = $this->Tag->find('first', array('conditions' => $conditions, 'recursive' => -1));
        if (empty($existingTag)) {
            throw new MethodNotAllowedException('Invalid Tag.');
        }
        $object = $this->__findObjectByUuid($uuid, $objectType, 'view');
        $connectorObject = $objectType . 'Tag';
        $modelName = $objectType === 'Attribute' ? 'MispAttribute' : $objectType;
        $this->loadModel($modelName);
        $existingAssociation = $this->$modelName->$connectorObject->find('first', array(
            'conditions' => array(
                strtolower($objectType) . '_id' => $object[$objectType]['id'],
                'tag_id' => $existingTag['Tag']['id']
            )
        ));
        if (empty($existingAssociation)) {
            throw new NotFoundException('Could not remove tag as it is not attached to the target ' . $objectType);
        }
        if (empty($existingAssociation[$objectType . 'Tag']['local'])) {
            $object = $this->__findObjectByUuid($uuid, $objectType);
        } else {
            if (!$this->__canModifyTag($object, true)) {
                throw new ForbiddenException(__('Insufficient privileges to remove local tags from events you do not own.'));
            }
        }
        $local = $existingAssociation[$objectType . 'Tag']['local'];
        $result = $this->$modelName->$connectorObject->delete($existingAssociation[$connectorObject]['id']);
        if ($result) {
            $message = __('%s tag %s (%s) successfully removed from %s(%s).', $local ? __('Local') : __('Global'), $existingTag['Tag']['name'], $existingTag['Tag']['id'], $objectType, $object[$objectType]['id']);
            $this->loadModel('Log');
            $this->Log->createLogEntry(
                $this->Auth->user(),
                'removeTagFromObject',
                $objectType,
                $object[$objectType]['id'],
                $message,
                __(
                    '',
                )
            );
            if (!$local) {
                if ($objectType === 'Attribute') {
                    $this->MispAttribute->touch($object['Attribute']['id']);
                } elseif ($objectType === 'Event') {
                    $this->Event->touch($object['Event']['id']);
                }
            }
            return $this->RestResponse->saveSuccessResponse('Tags', 'removeTagFromObject', false, $this->response->type(), $message);
        } else {
            $message = __('Failed to remove tag from object.');
            return $this->RestResponse->saveFailResponse('Tags', 'removeTagFromObject', false, $message, $this->response->type());
        }
    }

    public function viewGraph($id)
    {
        $user = $this->Auth->user();
        $tag = $this->Tag->find('first', [
            'conditions' => array_merge(
                $this->Tag->createConditions($user),
                ['Tag.id' => $id]
            ),
            'recursive' => -1,
        ]);
        if (empty($tag)) {
            throw new NotFoundException(__('Invalid tag.'));
        }
        $this->loadModel('Taxonomy');
        $taxonomy = $this->Taxonomy->getTaxonomyForTag($tag['Tag']['name']);
        $this->set('tag', $tag['Tag']);
        $this->set('taxonomy', $taxonomy ?: null);
        $this->set('pivotLabels', ClassRegistry::init('AnalystProfile')->pivotLabels($user));
    }

    public function search($tag = false, $strictTagNameOnly = false, $searchIfTagExists = true)
    {
        $user = $this->_closeSession();
        if (isset($this->request->data['Tag'])) {
            $this->request->data = $this->request->data['Tag'];
        }
        if (!empty($this->request->data['tag'])) {
            $tag = $this->request->data['tag'];
        } else if (!empty($this->request->data)) {
            $tag = $this->request->data;
        }
        if (!is_array($tag)) {
            $tag = array($tag);
        }
        $this->loadModel('GalaxyCluster');
        $conditions = array();
        if (!$strictTagNameOnly) {
            $conditionsCluster = [];
            foreach ($tag as $k => $t) {
                $tag[$k] = strtolower($t);
                $conditionsCluster['OR'][] = array('LOWER(GalaxyCluster.value)' => $tag[$k]);
            }
            foreach ($tag as $t) {
                $conditionsCluster['OR'][] = array('AND' => array('GalaxyElement.key' => 'synonyms', 'LOWER(GalaxyElement.value) LIKE' => $t));
            }
            $elements = $this->GalaxyCluster->GalaxyElement->find('all', array(
                'recursive' => -1,
                'conditions' => $conditionsCluster,
                'contain' => array('GalaxyCluster.tag_name')
            ));
            foreach ($elements as $element) {
                $tag[] = strtolower($element['GalaxyCluster']['tag_name']);
            }
            foreach ($tag as $t) {
                $conditions['OR'][] = $this->Tag->nameCondition($t, 'LIKE');
            }
        } else {
            foreach ($tag as $t) {
                if (is_numeric($t)) {
                    $conditions['OR'][] = ['Tag.id' => $t];
                } else {
                    $conditions['OR'][] = array('Tag.name' => $t);
                }
            }
        }
        $tags = $this->Tag->find('all', array(
            'conditions' => $conditions,
            'recursive' => -1
        ));
        if (!$searchIfTagExists) {
            $foundTagNames = Hash::extract($tags, "{n}.Tag.name");
            foreach ($tag as $tagName) {
                if (!in_array($tagName, $foundTagNames, true)) {
                    // Tag not found, insert simulated tag
                    $tags[] = ['Tag' => ['name' => $tagName], 'simulatedTag' => true];
                }
            }
        }
        $this->loadModel('Taxonomy');
        foreach ($tags as $k => $t) {
            $dataFound = false;
            $taxonomy = $this->Taxonomy->getTaxonomyForTag($t['Tag']['name']);
            if (!empty($taxonomy) && !empty($taxonomy['TaxonomyPredicate'][0])) {
                $dataFound = true;
                $tags[$k]['Taxonomy'] = $taxonomy['Taxonomy'];
                $tags[$k]['TaxonomyPredicate'] = $taxonomy['TaxonomyPredicate'][0];
            }
            $cluster = $this->GalaxyCluster->getCluster($t['Tag']['name'], $user);
            if (!empty($cluster)) {
                $dataFound = true;
                $tags[$k]['GalaxyCluster'] = $cluster['GalaxyCluster'];
            }
            if (!$searchIfTagExists && !$dataFound && !empty($t['simulatedTag'])) {
                unset($tags[$k]);
            }
        }
        return $this->RestResponse->viewData($tags, 'application/json');
    }

    public function modifyTagRelationship($scope, $id)
    {
        $validScopes = ['event', 'attribute', 'event_report'];
        if (!in_array($scope, $validScopes, true)) {
            throw new InvalidArgumentException(__('Invalid scope. Valid options: %s', implode(', ', $validScopes)));
        }
        $model_name = Inflector::classify($scope) . 'Tag';
        $tagConnector = $this->Tag->$model_name->find('first', [
            'conditions' => [$model_name . '.id' => $id],
            'recursive' => -1,
            'contain' => ['Tag'],
        ]);
        if (empty($tagConnector)) {
            throw new NotFoundException(__('Tag not found.'));
        }
        if ($scope == 'event_report') {
            $eventReport = $this->Tag->EventReportTag->EventReport->simpleFetchById($this->Auth->user(), $tagConnector[$model_name]['event_report_id'], true);
            $event = ['Event' => $eventReport['Event']];
        } else {
            $event = $this->Tag->EventTag->Event->fetchSimpleEvent($this->Auth->user(), $tagConnector[$model_name]['event_id']);
        }
        if (empty($event)) {
            throw new NotFoundException(__('Event not found.'));
        }
        if (!$this->__canModifyTag($event, $tagConnector[$model_name]['local'])) {
            throw new ForbiddenException(__('You dont have permission to modify this tag.'));
        }
        if ($this->request->is('post')) {
            if (isset($this->request->data['Tag']['relationship_type'])) {
                if (
                    $this->request->data['Tag']['relationship_type'] == 'custom' &&
                    !empty($this->request->data['Tag']['relationship_type_custom'])
                ) {
                    $tagConnector[$model_name]['relationship_type'] = $this->request->data['Tag']['relationship_type_custom'];
                } else {
                    $tagConnector[$model_name]['relationship_type'] = $this->request->data['Tag']['relationship_type'];
                }
            } else {
                $tagConnector[$model_name]['relationship_type'] = '';
            }
            $result = $this->Tag->$model_name->save($tagConnector, true, ['relationship_type']);
            if ($result) {
                $message = __('Relationship updated.');
                if ($this->_isRest() || $this->request->is('ajax')) {
                    return $this->RestResponse->successResponse($id, $message, ["{$scope}_id" => $tagConnector[$model_name]["{$scope}_id"]]);
                } else {
                    $this->Flash->success($message);
                    $this->redirect($this->referer());
                }
            } else {
                $message = __('Relationship could not be updated.');
                if ($this->_isRest() || $this->request->is('ajax')) {
                    return $this->RestResponse->failResponse($id, $this->Tag->$model_name->validationErrors);
                } else {
                    $this->Flash->error($message);
                    $this->redirect($this->referer());
                }
            }

        } else {
            $this->loadModel('ObjectRelationship');
            $relationships = $this->ObjectRelationship->find('all', array(
                'recursive' => -1,
                'fields' => ['name', 'highlighted', 'description'],
                'order' => ['highlighted DESC']
            ));
            $relationships = Hash::extract($relationships, '{n}.ObjectRelationship');
            array_unshift($relationships, [
                'name' => 'custom',
                'value' => 'custom',
                'description' => __('Allow to set a custom relationship'),
                'highlighted' => false,
            ]);
            array_unshift($relationships, [
                'name' => 'Unspecified',
                'value' => '',
                'description' => __('No relationship'),
                'highlighted' => false,
            ]);

            $this->set('title', __('Modify Tag Relationship'));
            $this->set(
                'description',
                __(
                    'Modify the relationship between %s #%s and Tag "%s" (#%s):',
                    $scope,
                    $tagConnector[$model_name][$scope . '_id'],
                    $tagConnector['Tag']['name'],
                    $tagConnector['Tag']['id']
                )
            );
            $this->set('options', $relationships);
            if (!in_array($tagConnector[$model_name]['relationship_type'], array_column($relationships, 'name')) && $tagConnector[$model_name]['relationship_type'] !== '') {
                $this->set('default', 'custom');
                $this->set('default_custom', $tagConnector[$model_name]['relationship_type']);
            } else {
                $this->set('default', $tagConnector[$model_name]['relationship_type']);
                $this->set('default_custom', '');
            }
            $this->set('model', 'Tag');
            $this->set('onsubmit', 'modifyTagRelationship()');
            $this->set('field', 'relationship_type');
            $this->layout = false;
            $this->render('/genericTemplates/select');
        }
    }

    public function fastIndex($includeClusters=false)
    {
        if (!$this->_isRest() && !$this->request->is('ajax')) {
            throw new MethodNotAllowedException('This action is only for REST users.');
        }
        $tags = $this->Tag->getCachedTags($includeClusters);
        $tags = array_column(array_column($tags, 'Tag'), 'name');
        return $this->RestResponse->viewData($tags, $this->response->type());
    }
}
