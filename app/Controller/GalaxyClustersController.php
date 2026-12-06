<?php
App::uses('AppController', 'Controller');
App::uses('GalaxyClusterRailCards', 'Tools/RailCards');
App::uses('GalaxyElementFacets', 'Tools');
App::uses('ClusterMatrixTool', 'Tools');

/**
 * @property GalaxyCluster $GalaxyCluster
 */
class GalaxyClustersController extends AppController
{
    public $components = array('Session', 'RequestHandler');

    public $paginate = array(
        'limit' => 60,
        'maxLimit' => 9999, // LATER we will bump here on a problem once we have more than 9999 events <- no we won't, this is the max a user can view/page.
        'recursive' => -1,
        'order' => array(
            'GalaxyCluster.version' => 'DESC',
            'GalaxyCluster.value' => 'ASC'
        ),
        'contain' => array(
            'Tag' => array(
                'fields' => array('Tag.id'),
                /*
                'EventTag' => array(
                    'fields' => array('EventTag.event_id')
                ),
                'AttributeTag' => array(
                    'fields' => array('AttributeTag.event_id', 'AttributeTag.attribute_id')
                )
                */
            ),
            'GalaxyElement' => array(
                'conditions' => array('GalaxyElement.key' => 'synonyms'),
                'fields' => array('value')
            ),
        )
    );

    public function beforeFilter()
    {
        parent::beforeFilter();
        // The delete and restore confirmations post a hand-built body through
        // fetch(), so there is no field hash for _validatePost() to compare.
        // CSRF is still enforced, through the X-CSRF-Token header.
        $this->_csrfTokenHeaderOnly(['delete', 'deleteSelection', 'restore']);
    }

    public function index($galaxyId)
    {
        $galaxyId = $this->Toolbox->findIdByUuid($this->GalaxyCluster->Galaxy, $galaxyId);
        $filterData = array(
            'request' => $this->request,
            'named_params' => $this->params['named'],
            'paramArray' => ['context', 'searchall'],
            'ordered_url_params' => [],
            'additional_delimiters' => PHP_EOL
        );
        $exception = false;
        $filters = $this->_harvestParameters($filterData, $exception);
        $aclConditions = $this->GalaxyCluster->buildConditions($this->Auth->user());
        if (empty($filters['context'])) {
            $filters['context'] = 'all';
        }
        // Deleted clusters are hidden everywhere except the explicit "deleted" context.
        $contextConditions = array('GalaxyCluster.deleted' => false);

        if ($filters['context'] == 'default') {
            $contextConditions['GalaxyCluster.default'] = true;
        } elseif ($filters['context'] == 'custom') {
            $contextConditions['GalaxyCluster.default'] = false;
        } elseif ($filters['context'] == 'orgc') {
            $contextConditions['GalaxyCluster.orgc_id'] = $this->Auth->user('org_id');
        } elseif ($filters['context'] == 'org') {
            $contextConditions['GalaxyCluster.org_id'] = $this->Auth->user('org_id');
        } elseif ($filters['context'] == 'deleted') {
            $contextConditions['GalaxyCluster.deleted'] = true;
        }

        $this->set('passedArgs', JsonTool::encodeForScript(array('context' => $filters['context'], 'searchall' => isset($filters['searchall']) ? $filters['searchall'] : '')));
        $this->set('context', $filters['context']);
        $searchConditions = array();
        if (empty($filters['searchall'])) {
            $filters['searchall'] = '';
        }
        if (strlen($filters['searchall']) > 0) {
            $searchall = '%' . strtolower($filters['searchall']) . '%';
            $synonym_hits = $this->GalaxyCluster->GalaxyElement->find(
                'list',
                [
                    'recursive' => -1,
                    'conditions' => [
                        'LOWER(GalaxyElement.value) LIKE' => $searchall
                    ],
                    'fields' => [
                        'GalaxyElement.galaxy_cluster_id'
                    ]
                ]
            );
            $searchConditions = array(
                'OR' => array(
                    'LOWER(GalaxyCluster.value) LIKE' => $searchall,
                    'LOWER(GalaxyCluster.description) LIKE' => $searchall,
                    'GalaxyCluster.uuid' => $filters['searchall'],
                    'GalaxyCluster.id' => array_values($synonym_hits),
                ),
            );
        }
        $searchConditions['GalaxyCluster.galaxy_id'] = $galaxyId;

        $posted = is_array($this->request->data) ? ($this->request->data['request'] ?? $this->request->data) : [];
        $metaParams = [];
        foreach ($this->params['named'] as $name => $value) {
            if (strpos($name, GalaxyElementFacets::PARAM_PREFIX) === 0) {
                $metaParams[$name] = is_array($value) ? implode(GalaxyElementFacets::SEPARATOR, $value) : (string)$value;
            }
        }
        foreach (GalaxyElementFacets::filtersFromParams(array_merge($posted, $metaParams)) as $key => $filter) {
            if ($filter['include']) {
                $ids = $this->GalaxyCluster->GalaxyElement->clusterIdsWithValue($galaxyId, $key, $filter['include']);
                $searchConditions['AND'][] = ['GalaxyCluster.id' => $ids ?: [-1]];
            }
            if ($filter['exclude']) {
                $ids = $this->GalaxyCluster->GalaxyElement->clusterIdsWithValue($galaxyId, $key, $filter['exclude']);
                if ($ids) {
                    $searchConditions['AND'][] = ['NOT' => ['GalaxyCluster.id' => $ids]];
                }
            }
        }

        if ($this->_isRest()) {
            $clusters = $this->GalaxyCluster->find(
                'all',
                array(
                    'contain' => [
                        'Galaxy' => [
                            'fields' => ['id', 'uuid', 'name', 'type', 'namespace', 'version', 'description', 'default']
                        ]
                    ],
                    'conditions' => array(
                        'AND' => array($contextConditions, $searchConditions, $aclConditions)
                    ),
                )
            );
            return $this->RestResponse->viewData($clusters, $this->response->type());
        }

        // The Filters panel: each facet's values counted beside the other filters
        $panelFilters = [];
        if ($this->theme === 'Overmind') {
            App::uses('GalaxyClusterIndexFilters', 'Tools');
            $panelFilters = GalaxyClusterIndexFilters::fromParams($this->params['named']);
            $facetRows = $this->GalaxyCluster->indexFilterRows($this->Auth->user(), $galaxyId, [
                'AND' => [$contextConditions, $searchConditions, $aclConditions],
            ]);
            $panel = GalaxyClusterIndexFilters::apply($facetRows['rows'], $panelFilters);
            if ($panel['ids'] !== null) {
                $searchConditions['AND'][] = ['GalaxyCluster.id' => $panel['ids'] ?: [-1]];
            }
            $this->set('panelFacets', [
                'counts' => $panel['counts'],
                'labels' => $facetRows['labels'],
            ]);
        }
        $this->set('panelFilters', $panelFilters);

        // For the Deleted toggle: the whole galaxy, whatever the search says.
        $this->set('deletedCount', $this->GalaxyCluster->find('count', [
            'recursive' => -1,
            'conditions' => [
                'AND' => [
                    $aclConditions,
                    'GalaxyCluster.galaxy_id' => $galaxyId,
                    'GalaxyCluster.deleted' => true,
                ],
            ],
        ]));

        $this->paginate['conditions']['AND'][] = $contextConditions;
        $this->paginate['conditions']['AND'][] = $searchConditions;
        $this->paginate['conditions']['AND'][] = $aclConditions;
        $this->paginate['contain'] = array_merge($this->paginate['contain'], array('Org', 'Orgc', 'SharingGroup', 'GalaxyClusterRelation', 'TargetingClusterRelation', 'Galaxy'));
        $clusters = $this->paginate();

        $this->GalaxyCluster->attachExtendByInfo($this->Auth->user(), $clusters);

        $tagIds = array();
        foreach ($clusters as $k => $cluster) {
            $clusters[$k] = $this->GalaxyCluster->attachExtendFromInfo($this->Auth->user(), $clusters[$k]);
            $clusters[$k]['GalaxyCluster']['relation_counts'] = array(
                'out' => count($clusters[$k]['GalaxyClusterRelation']),
                'in' => count($clusters[$k]['TargetingClusterRelation']),
            );

            if (isset($cluster['Tag']['id'])) {
                $tagIds[] = $cluster['Tag']['id'];
                $clusters[$k]['GalaxyCluster']['tag_id'] = $cluster['Tag']['id'];
            }
            $clusters[$k]['GalaxyCluster']['synonyms'] = array();
            foreach ($cluster['GalaxyElement'] as $element) {
                $clusters[$k]['GalaxyCluster']['synonyms'][] = $element['value'];
            }
            $clusters[$k]['GalaxyCluster']['event_count'] = 0; // real number is assigned later
            $clusters[$k]['GalaxyCluster']['attribute_count'] = 0; // real number is assigned later
        }

        $eventCountsForTags = $this->GalaxyCluster->Tag->EventTag->countForTags($tagIds, $this->Auth->user());
        $this->loadModel('AttributeTag');
        $attributeCountsForTags = $this->AttributeTag->countForTags($tagIds, $this->Auth->user());

        $this->loadModel('Sighting');
        $csvForTags = $this->Sighting->tagsSparkline($tagIds, $this->Auth->user(), '0');
        foreach ($clusters as $k => $cluster) {
            if (isset($cluster['GalaxyCluster']['tag_id'])) {
                if (isset($csvForTags[$cluster['GalaxyCluster']['tag_id']])) {
                    $clusters[$k]['csv'] = $csvForTags[$cluster['GalaxyCluster']['tag_id']];
                }
                if (isset($eventCountsForTags[$cluster['GalaxyCluster']['tag_id']])) {
                    $clusters[$k]['GalaxyCluster']['event_count'] = $eventCountsForTags[$cluster['GalaxyCluster']['tag_id']];
                }
                if (isset($attributeCountsForTags[$cluster['GalaxyCluster']['tag_id']])) {
                    $clusters[$k]['GalaxyCluster']['attribute_count'] = $attributeCountsForTags[$cluster['GalaxyCluster']['tag_id']];
                }
            }
        }
        $customClusterCount = $this->GalaxyCluster->fetchGalaxyClusters($this->Auth->user(), [
            'count' => true,
            'conditions' => [
                'AND' => [$searchConditions, $aclConditions],
                'GalaxyCluster.default' => 0,
            ]
        ]);
        $this->loadModel('Event');
        $distributionLevels = $this->Event->shortDist;
        $this->set('distributionLevels', $distributionLevels);
        if ($this->theme === 'Overmind') {
            $this->set('clusterFacts', $this->GalaxyCluster->indexCardFacts(
                $this->Auth->user(),
                Hash::extract($clusters, '{n}.GalaxyCluster.id')
            ));
        }
        $this->set('list', $clusters);
        $this->set('galaxy_id', $galaxyId);
        $this->set('custom_cluster_count', $customClusterCount);
        $this->set('metaFacets', $this->GalaxyCluster->GalaxyElement->filterFacets($this->Auth->user(), $galaxyId));
        $this->set('metaParams', $metaParams);

        if ($this->request->is('ajax')) {
            $this->layout = false;
        }
        $this->render('ajax/index');
    }

    /**
     * @param  mixed $id ID or UUID of the cluster
     */
    public function view($id)
    {
        $this->GalaxyCluster->includeAnalystData = true;
        $this->GalaxyCluster->includeAnalystDataRecursive = true;
        $cluster = $this->GalaxyCluster->fetchIfAuthorized($this->Auth->user(), $id, 'view', $throwErrors=true, $full=true);
        $tag = $this->GalaxyCluster->Tag->find('first', array(
            'conditions' => $this->GalaxyCluster->Tag->nameCondition($cluster['GalaxyCluster']['tag_name']),
            'fields' => array('id'),
            'recursive' => -1,
            'contain' => array('EventTag.event_id')
        ));
        if (!empty($tag)) {
            $cluster['GalaxyCluster']['tag_count'] = $this->GalaxyCluster->Tag->EventTag->countForTag($tag['Tag']['id'], $this->Auth->user());
            $cluster['GalaxyCluster']['tag_att_count'] = $this->GalaxyCluster->Tag->AttributeTag->countForTag($tag['Tag']['id'], $this->Auth->user());
            $cluster['GalaxyCluster']['tag_id'] = $tag['Tag']['id'];
        }
        if ($this->_isRest()) {
            return $this->RestResponse->viewData($cluster, $this->response->type());
        }

        $clusters = [$cluster];
        $this->GalaxyCluster->attachExtendByInfo($this->Auth->user(), $clusters);
        $cluster = $clusters[0];
        $cluster = $this->GalaxyCluster->attachExtendFromInfo($this->Auth->user(), $cluster);
        if ($this->theme === 'Overmind') {
            $matrix = new ClusterMatrixTool($this->Auth->user(), $cluster['GalaxyCluster']);
            $this->set('matrixReach', $matrix->reachOnLoad());
            $railCards = new GalaxyClusterRailCards();
            $clusterId = $cluster['GalaxyCluster']['id'];
            $this->set('railCards', RailCard::byId([
                $railCards->slot('cluster-activity', $clusterId),
            ]));
            $this->set('elementsJson', $this->GalaxyCluster->GalaxyElement->getExpandedJSONFromElements(
                array_map(function ($element) {
                    return ['GalaxyElement' => $element];
                }, $cluster['GalaxyCluster']['GalaxyElement'] ?? [])
            ));
        }
        $this->set('id', $cluster['GalaxyCluster']['id']);
        $this->set('galaxy', ['Galaxy' => $cluster['GalaxyCluster']['Galaxy']]);
        $this->set('galaxy_id', $cluster['GalaxyCluster']['galaxy_id']);
        $this->set('cluster', $cluster);
        $this->set('defaultCluster', $cluster['GalaxyCluster']['default']);
        if (!empty($cluster['GalaxyCluster']['extended_from'])) {
            $newVersionAvailable = $cluster['GalaxyCluster']['extended_from']['GalaxyCluster']['version'] > $cluster['GalaxyCluster']['extends_version'];
        } else {
            $newVersionAvailable = false;
        }
        $this->set('newVersionAvailable', $newVersionAvailable);
        $this->loadModel('MispAttribute');
        $distributionLevels = $this->MispAttribute->distributionLevels;
        $this->set('distributionLevels', $distributionLevels);
        $this->set('shortDist', $this->MispAttribute->shortDist);
        if (!$cluster['GalaxyCluster']['default'] && !$cluster['GalaxyCluster']['published'] && $cluster['GalaxyCluster']['orgc_id'] == $this->Auth->user()['org_id']) {
            $this->Flash->warning(__('This cluster is not published. Users will not be able to use it'));
        }
        $this->set('title_for_layout', __('Galaxy cluster %s', $cluster['GalaxyCluster']['value']));
    }

    /**
     * Galaxy clusters for an index filter picker, valued by tag name:
     * GET ?q=<term>, or by UUID with &value=uuid. Narrowed with
     * &galaxy=<type> (an empty term then lists it), &kill_chain=<tactic>,
     * &in_use=1, &only=<type>,<type> for a field held to some galaxy types;
     * &limit= up to 200.
     */
    public function pickerSearch()
    {
        $this->request->allowMethod(['get']);
        App::uses('IndexPicker', 'Tools');
        $valueField = $this->request->query('value') === 'uuid' ? 'uuid' : 'tag_name';
        return $this->RestResponse->viewData(
            IndexPicker::clusters($this->Auth->user(), $this->request->query('q'), $valueField, [
                'galaxy' => $this->request->query('galaxy'),
                'kill_chain' => $this->request->query('kill_chain'),
                'in_use' => $this->request->query('in_use') === '1',
                'limit' => $this->request->query('limit'),
                'only' => $this->request->query('only'),
            ]),
            'json'
        );
    }

    /**
     * One of the cluster page's lazy rail cards.
     *
     * @param mixed $id ID or UUID of the cluster
     * @param string $cardId
     */
    public function railCard($id, $cardId)
    {
        $user = $this->Auth->user();
        $cluster = $this->GalaxyCluster->fetchIfAuthorized($user, $id, 'view', true, false);
        $tag = $this->GalaxyCluster->Tag->find('first', [
            'conditions' => $this->GalaxyCluster->Tag->nameCondition($cluster['GalaxyCluster']['tag_name']),
            'fields' => ['id'],
            'recursive' => -1,
        ]);
        $cluster['GalaxyCluster']['tag_id'] = $tag['Tag']['id'] ?? null;
        $this->_renderRailCard((new GalaxyClusterRailCards())->lazy($cardId, $user, $cluster));
    }

    /**
     * @param  mixed $galaxyId ID of the galaxy to which the cluster will be added
     */
    public function add($galaxyId)
    {
        $galaxy = $this->GalaxyCluster->Galaxy->fetchGalaxyById($this->Auth->user(), $galaxyId);
        if (empty($galaxy)) {
            throw new NotFoundException(__('Invalid galaxy'));
        }
        $galaxyId = $galaxy['Galaxy']['id'];
        $this->loadModel('MispAttribute');
        $distributionLevels = $this->MispAttribute->distributionLevels;
        unset($distributionLevels[5]);
        $initialDistribution = 3;
        $configuredDistribution = Configure::check('MISP.default_attribute_distribution');
        if ($configuredDistribution != null && $configuredDistribution != 'event') {
            $initialDistribution = $configuredDistribution;
        }
        $this->loadModel('SharingGroup');

        if (isset($this->params['named']['forkUuid'])) {
            $forkUuid = $this->params['named']['forkUuid'];
            $forkedCluster = $this->GalaxyCluster->fetchGalaxyClusters($this->Auth->user(), array(
                'conditions' => array('GalaxyCluster.uuid' => $forkUuid),
            ), true);
            if (!empty($forkedCluster)) {
                $forkedCluster = $forkedCluster[0];
                $forkedClusterMeta = $forkedCluster['GalaxyCluster'];
                if (empty($this->request->data)) {
                    $this->request->data = $forkedCluster;
                    unset($this->request->data['GalaxyCluster']['id']);
                    unset($this->request->data['GalaxyCluster']['uuid']);
                    foreach ($forkedCluster['GalaxyCluster']['GalaxyElement'] as $k => $element) {
                        unset($forkedCluster['GalaxyCluster']['GalaxyElement'][$k]['id']);
                        unset($forkedCluster['GalaxyCluster']['GalaxyElement'][$k]['galaxy_cluster_id']);
                    }
                    $this->request->data['GalaxyCluster']['extends_uuid'] = $forkedCluster['GalaxyCluster']['uuid'];
                    $this->request->data['GalaxyCluster']['extends_version'] = $forkedCluster['GalaxyCluster']['version'];
                    $this->request->data['GalaxyCluster']['elements'] = json_encode($forkedCluster['GalaxyCluster']['GalaxyElement']);
                    $this->request->data['GalaxyCluster']['elementsDict'] = $forkedCluster['GalaxyCluster']['GalaxyElement'];
                    $this->request->data['GalaxyCluster']['authors'] = json_encode($forkedCluster['GalaxyCluster']['authors']);
                }
                unset($forkedClusterMeta['Galaxy']);
                unset($forkedClusterMeta['Org']);
                unset($forkedClusterMeta['Orgc']);
                $this->set('forkedCluster', $forkedCluster);
                $this->set('forkedClusterMeta', $forkedClusterMeta);
            } else {
                throw new NotFoundException('Forked cluster not found.');
            }
        }
        if ($this->request->is('post') || $this->request->is('put')) {
            $cluster = $this->request->data;
            if (!isset($cluster['GalaxyCluster'])) {
                $cluster = array('GalaxyCluster' => $cluster);
            }
            $cluster['GalaxyCluster']['galaxy_id'] = $galaxyId;
            $cluster['GalaxyCluster']['published'] = false;
            if (
                !empty($cluster['GalaxyCluster']['sharing_group_id']) ||
                (isset($cluster['GalaxyCluster']['distribution']) && $cluster['GalaxyCluster']['distribution'] == 4)
            ) {
                $canSGBeUsed = $this->SharingGroup->checkIfCanBeUsed($this->Auth->user(), $this->_isRest(), $cluster, 'GalaxyCluster');
                if ($canSGBeUsed !== true) {
                    throw new MethodNotAllowedException($canSGBeUsed);
                }
            }
            $errors = array();
            if (empty($cluster['GalaxyCluster']['elements'])) {
                if (empty($cluster['GalaxyCluster']['GalaxyElement'])) {
                    $cluster['GalaxyCluster']['GalaxyElement'] = array();
                }
            } else {
                $decoded = json_decode($cluster['GalaxyCluster']['elements'], true);
                if (is_null($decoded)) {
                    $this->GalaxyCluster->validationErrors['values'][] = __('Invalid JSON');
                    $errors[] = sprintf(__('Invalid JSON'));
                }
                $cluster['GalaxyCluster']['GalaxyElement'] = $decoded;
            }

            if (empty($cluster['GalaxyCluster']['authors'])) {
                $cluster['GalaxyCluster']['authors'] = [];
            } else if (!is_array($cluster['GalaxyCluster']['authors'])) {
                $decoded = json_decode($cluster['GalaxyCluster']['authors'], true);
                if (is_null($decoded)) { // authors might be comma separated
                    $decoded = array_map('trim', explode(',', $cluster['GalaxyCluster']['authors']));
                }
                $cluster['GalaxyCluster']['authors'] = $decoded;
            }

            if (!empty($cluster['GalaxyCluster']['extends_uuid'])) {
                $extendId = $this->Toolbox->findIdByUuid($this->GalaxyCluster, $cluster['GalaxyCluster']['extends_uuid']);
                $forkedCluster = $this->GalaxyCluster->fetchGalaxyClusters(
                    $this->Auth->user(),
                    array('conditions' => array('GalaxyCluster.id' => $extendId))
                );
                if (!empty($forkedCluster)) {
                    $cluster['GalaxyCluster']['extends_uuid'] = $forkedCluster[0]['GalaxyCluster']['uuid'];
                    if (empty($cluster['GalaxyCluster']['extends_version'])) {
                        $cluster['GalaxyCluster']['extends_version'] = $forkedCluster[0]['GalaxyCluster']['version'];
                    }
                } else {
                    $cluster['GalaxyCluster']['extends_uuid'] = null;
                }
            } else {
                $cluster['GalaxyCluster']['extends_uuid'] = null;
            }
            $errors = $this->GalaxyCluster->saveCluster($this->Auth->user(), $cluster);
            if (!empty($errors)) {
                $message = implode(', ', $errors);
                if ($this->_isRest()) {
                    return $this->RestResponse->saveFailResponse('GalaxyCluster', 'add', $this->GalaxyCluster->id, $message, $this->response->type());
                } else {
                    $this->Flash->error($message);
                }
            } else {
                $message = __('Galaxy cluster saved');
                if ($this->request->is('ajax')) {
                    return $this->RestResponse->saveSuccessResponse('GalaxyCluster', 'add', $this->GalaxyCluster->id, $this->response->type());
                } else if ($this->_isRest()) {
                    $saved_cluster = $this->GalaxyCluster->fetchIfAuthorized($this->Auth->user(), $this->GalaxyCluster->id, 'view', $throwErrors=true, $full=true);
                    return $this->RestResponse->viewData($saved_cluster);
                } else {
                    $this->Flash->success($message);
                    $this->redirect(array('controller' => 'galaxy_clusters', 'action' => 'view', $this->GalaxyCluster->id));
                }
            }
        }
        $fieldDesc = array(
            'authors' => __('Valid JSON array or comma separated'),
            'elements' => __('Valid JSON array composed from Object of the form {key: keyname, value: actualValue}'),
            'distribution' => Hash::extract($this->MispAttribute->distributionDescriptions, '{n}.formdesc'),
        );
        $this->set('fieldDesc', $fieldDesc);
        $this->set('galaxy', ['Galaxy' => ['id' => $galaxyId]]);
        $this->set('galaxy_id', $galaxyId);
        $this->set('distributionLevels', $distributionLevels);
        $this->set('initialDistribution', $initialDistribution);
        $sgs = $this->SharingGroup->fetchAllAuthorised($this->Auth->user(), 'name', 1);
        $this->set('sharingGroups', $sgs);
        $this->set('action', 'add');
        if ($this->theme === 'Overmind' && $this->request->is('ajax')) {
            $this->layout = false;
        }
    }

    /**
     * @param  mixed $id ID or UUID of the cluster
     */
    public function edit($id)
    {
        $cluster = $this->GalaxyCluster->fetchIfAuthorized($this->Auth->user(), $id, 'edit', $throwErrors=true, $full=true);
        if ($cluster['GalaxyCluster']['default']) {
            throw new MethodNotAllowedException('Default galaxy cluster cannot be edited');
        }
        $this->GalaxyCluster->data = array('GalaxyCluster' => $cluster['GalaxyCluster'], 'GalaxyElement' => $cluster['GalaxyCluster']['GalaxyElement']);

        $this->loadModel('MispAttribute');
        $distributionLevels = $this->MispAttribute->distributionLevels;
        unset($distributionLevels[5]);
        $initialDistribution = 3;
        $configuredDistribution = Configure::check('MISP.default_attribute_distribution');
        if ($configuredDistribution != null && $configuredDistribution != 'event') {
            $initialDistribution = $configuredDistribution;
        }
        $this->loadModel('SharingGroup');

        if (!empty($cluster['GalaxyCluster']['extends_uuid'])) {
            $forkedCluster = $this->GalaxyCluster->fetchGalaxyClusters($this->Auth->user(), array(
                'conditions' => array('GalaxyCluster.uuid' => $cluster['GalaxyCluster']['extends_uuid']),
            ), false);
        } else {
            $forkedCluster = array();
        }

        if (!empty($forkedCluster)) {
            $forkedCluster = $forkedCluster[0];
            $this->set('forkUuid', $cluster['GalaxyCluster']['extends_uuid']);
            $forkedClusterMeta = $forkedCluster['GalaxyCluster'];
            $this->set('forkedCluster', $forkedCluster);
            $this->set('forkedClusterMeta', $forkedClusterMeta);
        }
        if ($this->request->is('post') || $this->request->is('put')) {
            $cluster = $this->request->data;
            if (!isset($cluster['GalaxyCluster'])) {
                $cluster = array('GalaxyCluster' => $cluster);
            }
            $errors = array();
            $authorised = $this->GalaxyCluster->data['GalaxyCluster'];
            if ($this->__bodyNamesAnotherCluster($cluster, $authorised)) {
                throw new BadRequestException(__('The galaxy cluster UUID in the request does not match the cluster being edited.'));
            }
            $cluster['GalaxyCluster']['uuid'] = $authorised['uuid'];
            $cluster['GalaxyCluster']['id'] = $authorised['id'];

            if (
                !empty($cluster['GalaxyCluster']['sharing_group_id']) ||
                (isset($cluster['GalaxyCluster']['distribution']) && $cluster['GalaxyCluster']['distribution'] == 4)
            ) {
                $canSGBeUsed = $this->SharingGroup->checkIfCanBeUsed($this->Auth->user(), $this->_isRest(), $cluster, 'GalaxyCluster');
                if ($canSGBeUsed !== true) {
                    throw new MethodNotAllowedException($canSGBeUsed);
                }
            }
            if (empty($cluster['GalaxyCluster']['elements'])) {
                if (empty($cluster['GalaxyCluster']['GalaxyElement'])) {
                    $cluster['GalaxyCluster']['GalaxyElement'] = array();
                }
            } else {
                $decoded = json_decode($cluster['GalaxyCluster']['elements'], true);
                if (is_null($decoded)) {
                    $this->GalaxyCluster->validationErrors['values'][] = __('Invalid JSON');
                    $errors[] = sprintf(__('Invalid JSON'));
                }
                $cluster['GalaxyCluster']['GalaxyElement'] = $decoded;
            }

            if (empty($cluster['GalaxyCluster']['authors'])) {
                $cluster['GalaxyCluster']['authors'] = [];
            } else if (is_array($cluster['GalaxyCluster']['authors'])) {
                // This is as intended, move on
            } else {
                $decoded = json_decode($cluster['GalaxyCluster']['authors'], true);
                if (is_null($decoded)) { // authors might be comma separated
                    $decoded = array_map('trim', explode(',', $cluster['GalaxyCluster']['authors']));
                }
                $cluster['GalaxyCluster']['authors'] = $decoded;
            }
            $cluster['GalaxyCluster']['authors'] = json_encode($cluster['GalaxyCluster']['authors']);
            $cluster['GalaxyCluster']['published'] = false;
            if (!empty($errors)) {
                $message = implode(', ', $errors);
                if ($this->_isRest()) {
                    return $this->RestResponse->saveFailResponse('GalaxyCluster', 'edit', $cluster['GalaxyCluster']['id'], $message, $this->response->type());
                } else {
                    $this->Flash->error($message);
                }
            } else {
                $errors = $this->GalaxyCluster->editCluster($this->Auth->user(), $cluster);
                if (!empty($errors)) {
                    $message = implode(', ', $errors);
                    if ($this->_isRest()) {
                        return $this->RestResponse->saveFailResponse('GalaxyCluster', 'edit', $cluster['GalaxyCluster']['id'], $message, $this->response->type());
                    } else {
                        $this->Flash->error($message);
                    }
                } else {
                    $message = __('Galaxy cluster saved');
                    if ($this->request->is('ajax')) {
                        return $this->RestResponse->saveSuccessResponse('GalaxyCluster', 'edit', $cluster['GalaxyCluster']['id'], $this->response->type());
                    } else if ($this->_isRest()) {
                        $saved_cluster = $this->GalaxyCluster->fetchIfAuthorized($this->Auth->user(), $id, 'view', $throwErrors=true, $full=true);
                        return $this->RestResponse->viewData($saved_cluster);
                    } else {
                        $this->Flash->success($message);
                        $this->redirect(array('controller' => 'galaxy_clusters', 'action' => 'view', $this->GalaxyCluster->id));
                    }
                }
            }
        } else {
            $this->GalaxyCluster->data['GalaxyCluster']['elements'] = json_encode($this->GalaxyCluster->data['GalaxyElement']);
            $this->GalaxyCluster->data['GalaxyCluster']['elementsDict'] = $this->GalaxyCluster->data['GalaxyElement'];
            $this->GalaxyCluster->data['GalaxyCluster']['authors'] = !empty($this->GalaxyCluster->data['GalaxyCluster']['authors']) ? json_encode($this->GalaxyCluster->data['GalaxyCluster']['authors']) : '';
            $this->request->data = $this->GalaxyCluster->data;
        }
        $fieldDesc = array(
            'authors' => __('Valid JSON array or comma separated'),
            'elements' => __('Valid JSON array composed from Object of the form {key: keyname, value: actualValue}'),
            'distribution' => Hash::extract($this->MispAttribute->distributionDescriptions, '{n}.formdesc'),
        );
        $this->set('id', $cluster['GalaxyCluster']['id']);
        $this->set('cluster', $cluster);
        $this->set('fieldDesc', $fieldDesc);
        $this->set('distributionLevels', $distributionLevels);
        $this->set('initialDistribution', $initialDistribution);
        $sgs = $this->SharingGroup->fetchAllAuthorised($this->Auth->user(), 'name', 1);
        $this->set('sharingGroups', $sgs);
        $this->set('galaxy_id', $cluster['GalaxyCluster']['galaxy_id']);
        $this->set('clusterId', $id);
        $this->set('defaultCluster', $cluster['GalaxyCluster']['default']);
        $this->set('action', 'edit');
        if ($this->theme === 'Overmind' && $this->request->is('ajax')) {
            $this->layout = false;
        }
        $this->render('add');
    }

    /**
     * @param  mixed $id ID or UUID of the cluster
     */
    /**
     * GalaxyCluster::editCluster() saves the cluster named by the body's uuid, not the one authorised.
     * @param array $data Request data as ['GalaxyCluster' => [...]]
     * @param array $cluster The cluster the request was authorised for
     * @return bool
     */
    private function __bodyNamesAnotherCluster(array $data, array $cluster)
    {
        if (!isset($data['GalaxyCluster']['uuid'])) {
            return false;
        }
        $uuid = $data['GalaxyCluster']['uuid'];
        return !is_string($uuid) || strtolower($uuid) !== strtolower($cluster['uuid']);
    }

    public function publish($id)
    {
        $cluster = $this->GalaxyCluster->fetchIfAuthorized($this->Auth->user(), $id, 'publish', $throwErrors=true, $full=false);
        if ($cluster['GalaxyCluster']['published']) {
            throw new MethodNotAllowedException(__('You can\'t publish a galaxy cluster that is already published'));
        }
        if ($cluster['GalaxyCluster']['default']) {
            throw new MethodNotAllowedException(__('Default galaxy cluster cannot be published'));
        }

        if ($this->request->is('post') || $this->request->is('put')) {
            $success = $this->GalaxyCluster->publishRouter($this->Auth->user(), $cluster, $passAlong=null);
            if (Configure::read('MISP.background_jobs')) {
                $message = __('Publish job queued. Job ID: %s', $success);
                $this->Flash->success($message);
                if ($this->_isRest()) {
                    return $this->RestResponse->viewData(array('message' => $message), $this->response->type());
                }
            } else {
                if (!$success) {
                    $message = __('Could not publish galaxy cluster');
                    if ($this->_isRest()) {
                        return $this->RestResponse->saveFailResponse('GalaxyCluster', 'publish', $cluster['GalaxyCluster']['id'], $message, $this->response->type());
                    } else {
                        $this->Flash->error($message);
                    }
                } else {
                    $message = __('Galaxy cluster published');
                    if ($this->_isRest()) {
                        return $this->RestResponse->saveSuccessResponse('GalaxyCluster', 'publish', $cluster['GalaxyCluster']['id'], $this->response->type());
                    } else {
                        $this->Flash->success($message);
                    }
                }
            }
            $this->redirect(array('controller' => 'galaxy_clusters', 'action' => 'view', $cluster['GalaxyCluster']['id']));
        } else {
            $this->set('cluster', $cluster);
            $this->set('type', 'publish');
            if ($this->theme === 'Overmind' && $this->request->is('ajax')) {
                $this->layout = false;
            }
            $this->render('ajax/publishConfirmationForm');
        }
    }

    /**
     * @param  mixed $id ID or UUID of the cluster
     */
    public function unpublish($id)
    {
        $cluster = $this->GalaxyCluster->fetchIfAuthorized($this->Auth->user(), $id, 'publish', $throwErrors=true, $full=false);
        if (!$cluster['GalaxyCluster']['published']) {
            throw new MethodNotAllowedException(__('You can\'t unpublish a galaxy cluster that is not published'));
        }
        if ($cluster['GalaxyCluster']['default']) {
            throw new MethodNotAllowedException(__('Default galaxy cluster cannot be unpublished'));
        }

        if ($this->request->is('post') || $this->request->is('put')) {
            $success = $this->GalaxyCluster->unpublish($cluster);
            if (!$success) {
                $message = __('Could not unpublish galaxy cluster');
                if ($this->_isRest()) {
                    return $this->RestResponse->saveFailResponse('GalaxyCluster', 'unpublish', $cluster['GalaxyCluster']['id'], $message, $this->response->type());
                } else {
                    $this->Flash->error($message);
                }
            } else {
                $message = __('Galaxy cluster unpublished');
                if ($this->_isRest()) {
                    return $this->RestResponse->saveSuccessResponse('GalaxyCluster', 'unpublish', $cluster['GalaxyCluster']['id'], $this->response->type());
                } else {
                    $this->Flash->success($message);
                }
            }
            $this->redirect(array('controller' => 'galaxy_clusters', 'action' => 'view', $cluster['GalaxyCluster']['id']));
        } else {
            $this->set('cluster', $cluster);
            $this->set('type', 'unpublish');
            $this->render('ajax/publishConfirmationForm');
        }
    }

    public function detach($target_id, $target_type, $tag_id)
    {
        if ($this->request->is('ajax') && $this->request->is('get')) {
            $this->set('url', Router::url());
            return $this->render('/Elements/emptyForm', false);
        }

        $this->request->allowMethod(['post']);

        try {
            $this->GalaxyCluster->Galaxy->detachClusterByTagId($this->Auth->user(), $target_id, $target_type, $tag_id);
        } catch (NotFoundException $e) {
            if (!$this->request->is('ajax')) {
                $this->Flash->error($e->getMessage());
            } else {
                throw $e;
            }
        }

        $message = __('Galaxy successfully detached.');

        if ($this->request->is('ajax')) {
            return $this->RestResponse->viewData(['saved' => true, 'check_publish' => true, 'success' => $message], 'json');
        }

        $this->Flash->success($message);
        $this->redirect($this->referer());
    }

    /**
     * @param  mixed $id ID or UUID of the cluster
     */
    public function deleteSelection($id = null, $hard = false)
    {
        $ids = [];
        if (isset($this->request->data['GalaxyCluster']['ids'])) {
            $raw = $this->request->data['GalaxyCluster']['ids'];
            $ids = is_array($raw) ? $raw : json_decode($raw, true);
        } elseif ($id !== null) {
            $ids = is_numeric($id) ? [$id] : json_decode(htmlspecialchars_decode(urldecode($id)), true);
        }
        $ids = is_array($ids) ? $ids : [];

        if ($this->request->is('post') || $this->request->is('put') || $this->request->is('delete')) {
            if (!empty($this->request->data['hard'])) {
                $hard = true;
            }
            $deleted = [];
            foreach ($ids as $cid) {
                $cluster = $this->GalaxyCluster->fetchIfAuthorized($this->Auth->user(), $cid, 'delete', false, false);
                if (empty($cluster) || (isset($cluster['authorized']) && $cluster['authorized'] === false)) {
                    continue;
                }
                if ($this->GalaxyCluster->deleteCluster($cluster['GalaxyCluster']['id'], $hard)) {
                    $deleted[] = $cluster['GalaxyCluster']['id'];
                }
            }
            $count = count($deleted);
            $message = __n('%s galaxy cluster deleted.', '%s galaxy clusters deleted.', $count, $count);
            if ($this->request->is('ajax') || $this->_isRest()) {
                return new CakeResponse([
                    'body' => json_encode([
                        'saved' => $count > 0,
                        'success' => $message,
                        'errors' => $count > 0 ? '' : __('No galaxy cluster deleted.'),
                        'ids' => $deleted,
                    ]),
                    'status' => 200,
                    'type' => 'json',
                ]);
            }
            if ($count > 0) {
                $this->Flash->success($message);
            } else {
                $this->Flash->error(__('No galaxy cluster deleted.'));
            }
            $this->redirect($this->referer(array('controller' => 'galaxies', 'action' => 'index')));
        } else {
            $ids = array_map('intval', $ids);
            $deletedFlags = empty($ids) ? [] : $this->GalaxyCluster->find('list', [
                'conditions' => ['GalaxyCluster.id' => $ids],
                'fields' => ['GalaxyCluster.id', 'GalaxyCluster.deleted'],
                'recursive' => -1,
            ]);
            $liveIds = [];
            foreach ($deletedFlags as $clusterId => $deleted) {
                if (!$deleted) {
                    $liveIds[] = (int)$clusterId;
                }
            }
            $this->set('idArray', $ids);
            // A selection that is already soft-deleted can only go for good.
            // The `/true` the index toolbar appends is not a choice: the modal
            // offers soft or permanent.
            $this->set('hard', !empty($deletedFlags) && empty($liveIds));
            $this->set('countedIds', $liveIds);
            if ($this->theme === 'Overmind') {
                $this->layout = false;
            }
            $this->render('ajax/galaxy_cluster_delete_confirmation');
        }
    }

    public function delete($id, $hard=false)
    {
        $cluster = $this->GalaxyCluster->fetchIfAuthorized($this->Auth->user(), $id, 'delete', $throwErrors=true, $full=false);
        if ($this->request->is('post')) {
            if (!empty($this->request->data['hard']) || !empty($this->request->data['GalaxyCluster']['hard'])) {
                $hard = true;
            }
            $result = $this->GalaxyCluster->deleteCluster($cluster['GalaxyCluster']['id'], $hard=$hard);
            $galaxyId = $cluster['GalaxyCluster']['galaxy_id'];
            if ($this->request->is('ajax')) {
                if ($result) {
                    $message = __(
                        'Galaxy cluster successfully %s deleted%s.',
                        $hard ? __('hard') : __('soft'),
                        $hard ? __(' and added to the block list') : ''
                    );
                    return new CakeResponse(['body' => json_encode(['saved' => true, 'success' => $message]), 'status' => 200, 'type' => 'json']);
                }
                return new CakeResponse(['body' => json_encode(['saved' => false, 'errors' => __('Galaxy cluster could not be %s deleted.', $hard ? __('hard') : __('soft'))]), 'status' => 200, 'type' => 'json']);
            }
            if ($result) {
                $message = __(
                    'Galaxy cluster successfully %s deleted%s.',
                    $hard ? __('hard') : __('soft'),
                    $hard ? __(' and added to the block list') : ''
                );
                if ($this->_isRest()) {
                    return $this->RestResponse->saveSuccessResponse('GalaxyCluster', 'delete', $cluster['GalaxyCluster']['id'], $this->response->type(), $message);
                } else {
                    $this->Flash->success($message);
                    $this->redirect(array('controller' => 'galaxies', 'action' => 'view', $galaxyId));
                }
            } else {
                $message = __('Galaxy cluster could not be %s deleted.', $hard ? __('hard') : __('soft'));
                if ($this->_isRest()) {
                    return $this->RestResponse->saveFailResponse('GalaxyCluster', 'delete', $cluster['GalaxyCluster']['id'], $message, $this->response->type(), $message);
                } else {
                    $this->Flash->error($message);
                    $this->redirect(array('controller' => 'galaxies', 'action' => 'view', $galaxyId));
                }
            }
        } else {
            if ($this->request->is('ajax')) {
                $isDeleted = !empty($cluster['GalaxyCluster']['deleted']);
                $this->set('id', $cluster['GalaxyCluster']['id']);
                $this->set('cluster', $cluster['GalaxyCluster']);
                $this->set('hard', (bool)$hard || $isDeleted);
                $this->set('countedIds', $isDeleted ? [] : [(int)$cluster['GalaxyCluster']['id']]);
                // Opened from the cluster's own page, which a permanent
                // deletion leaves with nothing to show.
                $this->set('ownPage', ($this->request->params['named']['origin'] ?? '') === 'view');
                if ($this->theme === 'Overmind') {
                    $this->layout = false;
                }
                $this->render('ajax/galaxy_cluster_delete_confirmation');
            } else {
                throw new MethodNotAllowedException(__('This function can only be reached via AJAX.'));
            }
        }
    }

    public function restore($id)
    {
        $cluster = $this->GalaxyCluster->fetchIfAuthorized($this->Auth->user(), $id, 'delete', $throwErrors=true, $full=false);
        if ($this->request->is('post')) {
            $result = $this->GalaxyCluster->restoreCluster($cluster['GalaxyCluster']['id']);
            $galaxyId = $cluster['GalaxyCluster']['galaxy_id'];
            if ($this->request->is('ajax')) {
                if ($result) {
                    return new CakeResponse(['body' => json_encode(['saved' => true, 'success' => __('Galaxy cluster successfully restored.')]), 'status' => 200, 'type' => 'json']);
                }
                return new CakeResponse(['body' => json_encode(['saved' => false, 'errors' => __('Galaxy cluster could not be restored.')]), 'status' => 200, 'type' => 'json']);
            }
            if ($result) {
                $message = __('Galaxy cluster successfully restored.');
                if ($this->_isRest()) {
                    return $this->RestResponse->saveSuccessResponse('GalaxyCluster', 'restore', $cluster['GalaxyCluster']['id'], $this->response->type());
                } else {
                    $this->Flash->success($message);
                    $this->redirect(array('controller' => 'galaxies', 'action' => 'view', $galaxyId));
                }
            } else {
                $message = __('Galaxy cluster could not be %s restored.');
                if ($this->_isRest()) {
                    return $this->RestResponse->saveFailResponse('GalaxyCluster', 'restore', $cluster['GalaxyCluster']['id'], $message, $this->response->type());
                } else {
                    $this->Flash->error($message);
                    $this->redirect(array('controller' => 'galaxies', 'action' => 'view', $galaxyId));
                }
            }
        } else {
            if ($this->request->is('ajax') || $this->theme === 'Overmind') {
                $this->set('id', $cluster['GalaxyCluster']['id']);
                $this->set('cluster', $cluster['GalaxyCluster']);
                $this->set('ownPage', ($this->request->params['named']['origin'] ?? '') === 'view');
                if ($this->theme === 'Overmind') {
                    $this->layout = false;
                }
                $this->render('ajax/galaxy_cluster_restore_confirmation');
            } else {
                throw new MethodNotAllowedException(__('This function can only be reached via POST.'));
            }
        }
    }

    public function export_for_misp_galaxy($id)
    {
        $cluster = $this->GalaxyCluster->fetchIfAuthorized($this->Auth->user(), $id, 'view', $throwErrors=true, $full=true);
        $galaxy = ['Galaxy' => $cluster['GalaxyCluster']['Galaxy']];
        $convertedCluster = $this->GalaxyCluster->Galaxy->convertToMISPGalaxyFormat($galaxy, [$cluster]);
        $convertedCluster = !empty($convertedCluster['values']) ? $convertedCluster['values'][0] : [];
        if ($this->_isRest()) {
            return $this->RestResponse->viewData($convertedCluster, $this->response->type());
        } else {
            $this->set('id', $cluster['GalaxyCluster']['id']);
            $this->set('cluster', $cluster);
            $this->set('galaxy', $galaxy);
            $this->set('galaxy_id', $galaxy['Galaxy']['id']);
            $this->set('convertedCluster', $convertedCluster);
            if ($this->theme === 'Overmind' && $this->request->is('ajax')) {
                $this->layout = false;
            }
            $this->render('cluster_export_misp_galaxy');
        }
    }

    public function viewGalaxyMatrix($id)
    {
        if (!$this->request->is('ajax')) {
            throw new MethodNotAllowedException('This function can only be reached via AJAX.');
        }

        $cluster = $this->GalaxyCluster->fetchGalaxyClusters($this->Auth->user(), array(
            'conditions' => array('GalaxyCluster.id' => $id)
        ), $full=false);
        if (empty($cluster)) {
            throw new MethodNotAllowedException("Invalid Galaxy Cluster.");
        }
        $cluster = $cluster[0];
        $this->loadModel('Event');
        $mitreAttackGalaxyId = $this->GalaxyCluster->Galaxy->getMitreAttackGalaxyId();
        if ($mitreAttackGalaxyId == 0) { // Mitre Att&ck galaxy not found
            return new CakeResponse(array('body' => '', 'status' => 200, 'type' => 'text'));
        }
        $attackPatternTagNames = $this->GalaxyCluster->find('list', array(
            'conditions' => array('galaxy_id' => $mitreAttackGalaxyId),
            'fields' => array('tag_name')
        ));

        $cluster = $cluster['GalaxyCluster'];
        $tag_name = $cluster['tag_name'];

        // fetch all event ids having the requested cluster
        $eventIds = $this->Event->EventTag->find('list', array(
            'contain' => array('Tag'),
            'conditions' => array(
                'Tag.name' => $tag_name
            ),
            'fields' => array('event_id'),
            'recursive' => -1
        ));

        // fetch all attribute ids having the requested cluster
        $attributes = $this->Event->Attribute->AttributeTag->find('all', array(
            'contain' => array('Tag'),
            'conditions' => array(
                'Tag.name' => $tag_name
            ),
            'fields' => array('attribute_id', 'event_id'),
            'recursive' => -1
        ));
        $attributeIds = array();
        $additional_event_ids = array();
        foreach ($attributes as $attribute) {
            $attributeIds[] = $attribute['AttributeTag']['attribute_id'];
            $additional_event_ids[$attribute['AttributeTag']['event_id']] = $attribute['AttributeTag']['event_id'];
        }
        $additional_event_ids = array_keys($additional_event_ids);
        $eventIds = array_merge($eventIds, $additional_event_ids);
        unset($attributes);
        unset($additional_event_ids);

        // fetch all related tags belonging to attack pattern
        $eventTags = $this->Event->EventTag->find('all', array(
            'contain' => array('Tag'),
            'conditions' => array(
                'event_id' => $eventIds,
                'Tag.name' => $attackPatternTagNames
            ),
            'fields' => array('Tag.name, COUNT(DISTINCT event_id) as tag_count'),
            'recursive' => -1,
            'group' => array('Tag.name', 'Tag.id')
        ));

        // fetch all related tags belonging to attack pattern or belonging to an event having this cluster
        $attributeTags = $this->Event->Attribute->AttributeTag->find('all', array(
            'contain' => array('Tag'),
            'conditions' => array(
                'OR' => array(
                    'event_id' => $eventIds,
                    'attribute_id' => $attributeIds
                ),
                'Tag.name' => $attackPatternTagNames
            ),
            'fields' => array('Tag.name, COUNT(DISTINCT event_id) as tag_count'),
            'recursive' => -1,
            'group' => array('Tag.name', 'Tag.id')
        ));

        $scores = array();
        foreach ($attributeTags as $tag) {
            $tagName = $tag['Tag']['name'];
            $scores[$tagName] = intval($tag[0]['tag_count']);
        }
        foreach ($eventTags as $tag) {
            $tagName = $tag['Tag']['name'];
            if (isset($scores[$tagName])) {
                $scores[$tagName] = $scores[$tagName] + intval($tag[0]['tag_count']);
            } else {
                $scores[$tagName] = intval($tag[0]['tag_count']);
            }
        }

        $maxScore = count($scores) > 0 ? max(array_values($scores)) : 0;
        $matrixData = $this->GalaxyCluster->Galaxy->getMatrix($this->Auth->user(), $mitreAttackGalaxyId, $scores);
        $tabs = $matrixData['tabs'];
        $matrixTags = $matrixData['matrixTags'];
        $killChainOrders = $matrixData['killChain'];
        $instanceUUID = $matrixData['instance-uuid'];

        App::uses('ColourGradientTool', 'Tools');
        $gradientTool = new ColourGradientTool();
        $colours = $gradientTool->createGradientFromValues($scores);
        $this->set('target_type', 'attribute');
        $this->set('columnOrders', $killChainOrders);
        $this->set('tabs', $tabs);
        $this->set('scores', $scores);
        $this->set('maxScore', $maxScore);
        if (!empty($colours)) {
            $this->set('colours', $colours['mapping']);
            $this->set('interpolation', $colours['interpolation']);
        }
        $this->set('pickingMode', false);
        $this->set('defaultTabName', 'mitre-enterprise-attack');
        $this->set('removeTrailing', 2);
        $this->render('cluster_matrix');
    }

    /**
     * @param  mixed $id ID or UUID of the cluster
     */
    public function updateCluster($id)
    {
        $cluster = $this->GalaxyCluster->fetchIfAuthorized($this->Auth->user(), $id, 'edit', $throwErrors=true, $full=true);
        if ($cluster['GalaxyCluster']['default']) {
            throw new MethodNotAllowedException(__('Default galaxy cluster cannot be updated'));
        }
        if (empty($cluster['GalaxyCluster']['extends_uuid'])) {
            throw new NotFoundException(__('Galaxy cluster is not a fork'));
        }
        $conditions = array('conditions' => array('GalaxyCluster.uuid' => $cluster['GalaxyCluster']['extends_uuid']));
        $parentCluster = $this->GalaxyCluster->fetchGalaxyClusters($this->Auth->user(), $conditions, true);
        if (empty($parentCluster)) {
            throw new NotFoundException('Invalid parent galaxy cluster');
        }
        $parentCluster = $parentCluster[0];
        $forkVersion = $cluster['GalaxyCluster']['extends_version'];
        $parentVersion = $parentCluster['GalaxyCluster']['version'];
        if ($this->request->is('post') || $this->request->is('put')) {
            $elements = array();
            if (!empty($this->request->data['GalaxyCluster'])) {
                foreach ($this->request->data['GalaxyCluster'] as $k => $jElement) {
                    $element = json_decode($jElement, true);
                    if (!is_null($element) && $element != 0) {
                        $elements[] = array(
                                'key' => $element['key'],
                                'value' => $element['value'],
                            );
                    }
                }
            }
            $cluster['GalaxyCluster']['GalaxyElement'] = $elements;
            $cluster['GalaxyCluster']['extends_version'] = $parentVersion;
            $cluster['GalaxyCluster']['published'] = false;
            $errors = $this->GalaxyCluster->editCluster($this->Auth->user(), $cluster, $fieldList=array('extends_version', 'published'), $deleteOldElements=false);
            if (!empty($errors)) {
                $flashErrorMessage = implode(', ', $errors);
                $this->Flash->error($flashErrorMessage);
            } else {
                $this->Flash->success(__('Cluster updated to the newer version'));
                $this->redirect(array('controller' => 'galaxy_clusters', 'action' => 'view', $id));
            }
        }
        $missingElements = array();
        foreach ($parentCluster['GalaxyCluster']['GalaxyElement'] as $k => $parentElement) {
            $found = false;
            foreach ($cluster['GalaxyCluster']['GalaxyElement'] as $k => $clusterElement) {
                if ($parentElement['key'] == $clusterElement['key'] &&
                    $parentElement['value'] == $clusterElement['value']) {
                    $found = true;
                    break; // element exists in parent
                }
            }
            if (!$found) {
                $missingElements[] = $parentElement;
            }
        }
        $this->set('missingElements', $missingElements);
        $this->set('parentElements', $parentCluster['GalaxyCluster']['GalaxyElement']);
        $this->set('clusterElements', $cluster['GalaxyCluster']['GalaxyElement']);
        $this->set('forkVersion', $forkVersion);
        $this->set('parentVersion', $parentVersion);
        $this->set('newVersionAvailable', $parentVersion > $forkVersion);
        $this->set('id', $cluster['GalaxyCluster']['id']);
        $this->set('galaxy_id', $cluster['GalaxyCluster']['galaxy_id']);
        $this->set('defaultCluster', $cluster['GalaxyCluster']['default']);
        $this->set('cluster', $cluster);
    }

    /**
     * The Matrix tab: the techniques the cluster meets on events (observed)
     * or is linked to by relations (declared), with or without its similar
     * clusters. GET ?layer=observed|declared&similar=0|1&cap=<n>&galaxy=<id>
     * &tab=<key>&off=<relation,...>
     *
     * @param mixed $id ID or UUID of the cluster
     */
    public function viewMatrix($id)
    {
        $this->request->allowMethod(['get']);
        $user = $this->Auth->user();
        $cluster = $this->GalaxyCluster->fetchIfAuthorized($user, $id, 'view', true, false);
        $query = $this->request->query;
        $tool = new ClusterMatrixTool($user, $cluster['GalaxyCluster']);
        $matrix = $tool->view([
            'layer' => $query['layer'] ?? null,
            'similar' => ($query['similar'] ?? '1') !== '0',
            'cap' => $query['cap'] ?? null,
            'galaxy' => $query['galaxy'] ?? null,
            'tab' => isset($query['tab']) && is_string($query['tab']) ? $query['tab'] : null,
            'off' => isset($query['off']) && is_string($query['off']) ? explode(',', $query['off']) : [],
        ]);
        if ($this->_isRest()) {
            return $this->RestResponse->viewData($matrix, 'json');
        }
        $this->set('view', $matrix);
        $this->layout = false;
    }

    /**
     * @param  mixed $id ID or UUID of the cluster
     */
    public function viewRelations($id, $includeInbound=1)
    {
        if (!$this->request->is('ajax')) {
            throw new MethodNotAllowedException('This function can only be reached via AJAX.');
        }
        if ($this->theme === 'Overmind') {
            $this->layout = false;
        }
        $cluster = $this->GalaxyCluster->fetchIfAuthorized($this->Auth->user(), $id, 'view', true, true);
        $existingRelations = $this->GalaxyCluster->GalaxyClusterRelation->getExistingRelationships();
        $cluster = $this->GalaxyCluster->attachClusterToRelations($this->Auth->user(), $cluster, $includeInbound);

        App::uses('ClusterRelationsTreeTool', 'Tools');
        $grapher = new ClusterRelationsTreeTool();
        $grapher->construct($this->Auth->user(), $this->GalaxyCluster);
        $tree = $grapher->getTree($cluster);

        $this->set('existingRelations', $existingRelations);
        $this->set('cluster', $cluster);
        $relations = $cluster['GalaxyCluster']['GalaxyClusterRelation'];
        if ($includeInbound && !empty($cluster['GalaxyCluster']['TargetingClusterRelation'])) {
            foreach ($cluster['GalaxyCluster']['TargetingClusterRelation'] as $targetingCluster) {
                $targetingCluster['isInbound'] = true;
                $relations[] = $targetingCluster;
            }
        }
        $this->set('passedArgs', JsonTool::encodeForScript([]));
        $this->set('relations', $relations);
        $this->set('tree', $tree);
        $this->set('includeInbound', $includeInbound);
        $this->loadModel('MispAttribute');
        $distributionLevels = $this->MispAttribute->distributionLevels;
        unset($distributionLevels[5]);
        $this->set('distributionLevels', $distributionLevels);
        $sgs = $this->GalaxyCluster->SharingGroup->fetchAllAuthorised($this->Auth->user(), 'name', 1);
        $this->set('sharingGroups', $sgs);
    }

    /**
     * @param  mixed $id ID or UUID of the cluster
     * @param  string $direction 'inbound' for the relations other clusters hold towards it
     */
    public function relatedClusters($id, $direction = 'outbound')
    {
        $this->request->allowMethod(['get']);
        $relations = $this->GalaxyCluster->clusterRelations($this->Auth->user(), $id, $direction === 'inbound');
        return $this->RestResponse->viewData(['relations' => $relations], 'json');
    }

    /**
     * The Pivot Explorer's seed for one cluster.
     *
     * @param  mixed $id ID or UUID of the cluster
     */
    public function graph($id)
    {
        $this->request->allowMethod(['get']);
        $seed = $this->GalaxyCluster->graphSeed($this->Auth->user(), $id);
        return $this->RestResponse->viewData($seed, 'json');
    }

    /**
     * @param  mixed $id ID or UUID of the cluster
     */
    public function viewRelationTree($id, $includeInbound=1)
    {
        $cluster = $this->GalaxyCluster->fetchIfAuthorized($this->Auth->user(), $id, 'view', $throwErrors=true, $full=true);
        $cluster = $this->GalaxyCluster->attachClusterToRelations($this->Auth->user(), $cluster, $includeInbound);
        App::uses('ClusterRelationsTreeTool', 'Tools');
        $grapher = new ClusterRelationsTreeTool();
        $grapher->construct($this->Auth->user(), $this->GalaxyCluster);
        $tree = $grapher->getTree($cluster);
        $this->set('tree', $tree);
        $this->set('cluster', $cluster);
        $this->set('includeInbound', $includeInbound);
        $this->set('testtest', 'testtest');
        $this->render('/Elements/GalaxyClusters/view_relation_tree');
    }

    /**
     * Lean read-only search across galaxy clusters scoped to a single
     * Galaxy.type. Built for the event-template user-form's inline
     * cluster picker (PRD §10.4); paginates client-side via the q
     * query parameter rather than offset/limit, and returns at most
     * 50 rows per call so the typeahead stays cheap.
     *
     *   GET /galaxy_clusters/search?galaxy_type=tlp&q=amber
     *
     * Response: array of {value, label, description, uuid} where
     * `value` is the canonical tag_name (what the instantiator
     * stores) and `label` is the human-readable cluster value.
     */
    public function search()
    {
        $galaxyType = isset($this->request->query['galaxy_type'])
            ? trim((string)$this->request->query['galaxy_type'])
            : '';
        if ($galaxyType === '') {
            throw new BadRequestException(
                __('galaxy_type query parameter is required.')
            );
        }
        $q = isset($this->request->query['q'])
            ? trim((string)$this->request->query['q'])
            : '';

        $galaxy = $this->GalaxyCluster->Galaxy->find('first', array(
            'recursive' => -1,
            'conditions' => array('Galaxy.type' => $galaxyType),
            'fields' => array('Galaxy.id', 'Galaxy.type', 'Galaxy.name', 'Galaxy.icon'),
        ));
        if (empty($galaxy)) {
            // Unknown galaxy type — empty result rather than 404 so the
            // typeahead degrades to "no matches" instead of a popup.
            return $this->RestResponse->viewData(array(), 'json');
        }

        $aclConditions = $this->GalaxyCluster->buildConditions($this->Auth->user());
        $conditions = array(
            'GalaxyCluster.galaxy_id' => $galaxy['Galaxy']['id'],
            'GalaxyCluster.deleted' => false,
        );
        if (!empty($aclConditions)) {
            $conditions['AND'][] = $aclConditions;
        }
        if ($q !== '') {
            $like = '%' . strtolower($q) . '%';
            $conditions['AND'][] = array(
                'OR' => array(
                    'LOWER(GalaxyCluster.value) LIKE' => $like,
                    'LOWER(GalaxyCluster.tag_name) LIKE' => $like,
                    'LOWER(GalaxyCluster.description) LIKE' => $like,
                ),
            );
        }

        $rows = $this->GalaxyCluster->find('all', array(
            'recursive' => -1,
            'conditions' => $conditions,
            'fields' => array(
                'GalaxyCluster.id',
                'GalaxyCluster.uuid',
                'GalaxyCluster.value',
                'GalaxyCluster.tag_name',
                'GalaxyCluster.description',
            ),
            'order' => array('GalaxyCluster.value' => 'ASC'),
            'limit' => 50,
        ));

        App::uses('FontAwesomeHelper', 'View/Helper');
        $icon = $galaxy['Galaxy']['icon'];
        $iconClass = empty($icon)
            ? null
            : FontAwesomeHelper::findNamespace($icon) . ' fa-' . $icon;
        $payload = array();
        foreach ($rows as $row) {
            $cluster = $row['GalaxyCluster'];
            $payload[] = array(
                'value' => $cluster['tag_name'],
                'label' => $cluster['value'],
                'description' => isset($cluster['description'])
                    ? (string)$cluster['description']
                    : '',
                'uuid' => $cluster['uuid'],
                'galaxy' => $galaxy['Galaxy']['name'],
                'galaxy_id' => (int)$galaxy['Galaxy']['id'],
                'icon_class' => $iconClass,
            );
        }
        return $this->RestResponse->viewData($payload, 'json');
    }

    public function queryDescribe()
    {
        if (!$this->_isRest()) {
            throw new MethodNotAllowedException(__('This action is only available via the API.'));
        }
        App::uses('ComplexQueryTool', 'Tools');
        $tool = new ComplexQueryTool($this->GalaxyCluster, ComplexQueryTool::limitsFromConfig(), GalaxyCluster::QUERY_FIELDS);
        return $this->RestResponse->viewData(
            $tool->discovery('galaxy_clusters', '/galaxy_clusters/restSearch', GalaxyCluster::REST_SEARCH_ORDER_FIELDS, 'GalaxyCluster'),
            'json'
        );
    }
}
