<?php
App::uses('AppController', 'Controller');
App::uses('GalaxyElementInput', 'Tools');
App::uses('GalaxyClusterRailCards', 'Tools/RailCards');

/**
 * @property GalaxyElement $GalaxyElement
 */
class GalaxyElementsController extends AppController
{
    const MAX_KEY_SUGGESTIONS = 200;

    public $components = array('Session', 'RequestHandler');

    public $paginate = array(
            'limit' => 20,
            'maxLimit' => 9999, // LATER we will bump here on a problem once we have more than 9999 events <- no we won't, this is the max a user can view/page.
            'recursive' => -1,
            'order' => array(
                'GalaxyElement.key' => 'ASC'
            )
    );

    public function beforeFilter()
    {
        parent::beforeFilter();
        // The element editors post a body built in the browser, so there is no
        // field hash to check; CSRF is still enforced through X-CSRF-Token.
        $this->_csrfTokenHeaderOnly(['flattenJson', 'edit']);
    }

    /**
     * Every element of a cluster at once. GET opens the editor (or, over the
     * API, lists them); a POST of {"GalaxyElement": [{"key": …, "value": …}]}
     * replaces the whole set and leaves the cluster unpublished.
     *
     * @param int $clusterId
     */
    public function edit($clusterId)
    {
        $user = $this->Auth->user();
        $cluster = $this->GalaxyElement->GalaxyCluster->fetchIfAuthorized($user, $clusterId, ['edit'], true, false);
        if (!empty($cluster['GalaxyCluster']['default'])) {
            throw new MethodNotAllowedException(__('Default galaxy clusters cannot be edited.'));
        }
        $clusterId = (int)$cluster['GalaxyCluster']['id'];

        if ($this->request->is('post') || $this->request->is('put')) {
            $data = $this->request->data;
            if (is_array($data) && array_key_exists('GalaxyElement', $data)) {
                $posted = $data['GalaxyElement'];
            } elseif (is_array($data) && !empty($data) && array_keys($data) === range(0, count($data) - 1)) {
                $posted = $data;
            } else {
                // An empty body must not read as "clear every element"
                $message = __('Post the elements as {"GalaxyElement": [{"key": …, "value": …}]}.');
                return $this->RestResponse->saveFailResponse('GalaxyElement', 'edit', $clusterId, $message, false);
            }
            list($elements, $errors) = GalaxyElementInput::normalise($posted);
            if (empty($errors)) {
                $errors = $this->_replaceElements($user, $cluster, $elements);
            }
            if (!empty($errors)) {
                return $this->RestResponse->saveFailResponse('GalaxyElement', 'edit', $clusterId, implode(' ', $errors), false);
            }
            $message = __n('%s element saved.', '%s elements saved.', count($elements), count($elements));
            return $this->RestResponse->saveSuccessResponse('GalaxyElement', 'edit', $clusterId, false, $message);
        }

        $elements = $this->GalaxyElement->find('all', [
            'recursive' => -1,
            'conditions' => ['GalaxyElement.galaxy_cluster_id' => $clusterId],
            'fields' => ['GalaxyElement.key', 'GalaxyElement.value'],
            'order' => ['GalaxyElement.id' => 'ASC'],
        ]);
        $elements = array_map(function ($element) {
            return [
                'key' => (string)$element['GalaxyElement']['key'],
                'value' => (string)$element['GalaxyElement']['value'],
            ];
        }, $elements);
        if ($this->_isRest()) {
            return $this->RestResponse->viewData(['GalaxyElement' => $elements], $this->response->type());
        }

        $galaxyId = $cluster['GalaxyCluster']['galaxy_id'];
        $summaries = $this->GalaxyElement->keySummaries($user, $galaxyId);
        uksort($summaries, function ($a, $b) use ($summaries) {
            return [$summaries[$b]['clusters'], (string)$a] <=> [$summaries[$a]['clusters'], (string)$b];
        });
        $keySuggestions = [];
        foreach (array_slice($summaries, 0, self::MAX_KEY_SUGGESTIONS, true) as $key => $summary) {
            $keySuggestions[] = ['key' => (string)$key, 'clusters' => $summary['clusters']];
        }
        $valueSuggestions = [];
        foreach ($this->GalaxyElement->filterFacets($user, $galaxyId, $summaries) as $key => $facet) {
            $valueSuggestions[(string)$key] = $facet['values'];
        }
        $keyLabels = [];
        foreach (array_merge(array_column($elements, 'key'), array_column($keySuggestions, 'key')) as $key) {
            $label = GalaxyClusterRailCards::keyLabel($key);
            if (strcasecmp($label, $key) !== 0) {
                $keyLabels[$key] = $label;
            }
        }

        $galaxy = $this->GalaxyElement->GalaxyCluster->Galaxy->find('first', [
            'recursive' => -1,
            'conditions' => ['Galaxy.id' => $galaxyId],
            'fields' => ['Galaxy.name', 'Galaxy.type'],
        ]);
        $this->set('cluster', $cluster['GalaxyCluster']);
        $this->set('galaxy', $galaxy['Galaxy'] ?? []);
        $this->set('editorData', [
            'elements' => $elements,
            'keySuggestions' => $keySuggestions,
            'valueSuggestions' => $valueSuggestions,
            'keyLabels' => $keyLabels,
        ]);
        if ($this->request->is('ajax')) {
            $this->layout = false;
        }
    }

    /**
     * @param array $user
     * @param array $cluster as fetchIfAuthorized() returns it
     * @param array $elements normalised ['key' =>, 'value' =>] rows
     * @return string[] errors, empty on success
     */
    private function _replaceElements(array $user, array $cluster, array $elements)
    {
        $cluster['GalaxyCluster']['GalaxyElement'] = $elements;
        $cluster['GalaxyCluster']['published'] = false;
        unset($cluster['GalaxyCluster']['GalaxyClusterRelation']);
        $dataSource = $this->GalaxyElement->getDataSource();
        $dataSource->begin();
        try {
            $errors = $this->GalaxyElement->GalaxyCluster->editCluster($user, $cluster, ['version', 'published']);
        } catch (Exception $e) {
            $dataSource->rollback();
            throw $e;
        }
        if (!empty($errors)) {
            $dataSource->rollback();
            $flat = [];
            array_walk_recursive($errors, function ($error) use (&$flat) {
                $flat[] = (string)$error;
            });
            return $flat;
        }
        $dataSource->commit();
        return [];
    }

    public function index($clusterId)
    {
        $user = $this->_closeSession();
        $filters = $this->IndexFilter->harvestParameters(array('context', 'searchall'));
        $aclConditions = $this->GalaxyElement->buildClusterConditions($user, $clusterId);
        if (empty($filters['context'])) {
            $filters['context'] = 'all';
        }
        $searchConditions = array();
        if (empty($filters['searchall'])) {
            $filters['searchall'] = '';
        }
        if (strlen($filters['searchall']) > 0) {
            $searchall = '%' . strtolower($filters['searchall']) . '%';
            $searchConditions = array(
                'OR' => array(
                    'LOWER(GalaxyElement.key) LIKE' => $searchall,
                    'LOWER(GalaxyElement.value) LIKE' => $searchall,
                ),
            );
        }
        $this->paginate['conditions'] = ['AND' => [$aclConditions, $searchConditions]];
        $this->paginate['contain'] = ['GalaxyCluster' => ['fields' => ['id', 'distribution', 'org_id']]];
        $elements = $this->paginate();
        $this->set('elements', $elements);
        $this->set('clusterId', $clusterId);
        $this->set('context', $filters['context']);
        $this->set('passedArgs', JsonTool::encodeForScript([
            'context' => $filters['context'],
            'searchall' => isset($filters['searchall']) ? $filters['searchall'] : ''
        ]));
        $cluster = $this->GalaxyElement->GalaxyCluster->fetchIfAuthorized($user, $clusterId, array('edit', 'delete'), false, false);
        $canModify = !isset($cluster['authorized']) || $cluster['authorized'] === true;
        $this->set('canModify', $canModify);
        if ($filters['context'] === 'JSONView') {
            $expanded = $this->GalaxyElement->getExpandedJSONFromElements($elements);
            $this->set('JSONElements', $expanded);
        }
        $this->layout = false;
        $this->render('ajax/index');
    }

    public function delete($elementId)
    {
        $element = $this->GalaxyElement->find('first', array('conditions' => array('GalaxyElement.id' => $elementId)));
        if (empty($element)) {
            throw new Exception(__('Element not found'));
        }
        $this->set('element', $element);
        $clusterId = $element['GalaxyElement']['galaxy_cluster_id'];
        $cluster = $this->GalaxyElement->GalaxyCluster->fetchIfAuthorized($this->Auth->user(), $clusterId, array('edit'), true, false);
        if ($this->request->is('post')) {
            $deleteResult = $this->GalaxyElement->delete($elementId);
            if ($deleteResult) {
                $this->GalaxyElement->GalaxyCluster->editCluster($this->Auth->user(), $cluster, [], false);
                $message = __('Galaxy element %s deleted', $elementId);
                $this->Flash->success($message);
            } else {
                $message = __('Could not delete galaxy element');
                $this->Flash->error($message);
            }
            $this->redirect($this->referer());
        } else {
            if (!$this->request->is('ajax')) {
                throw new MethodNotAllowedException(__('This function can only be reached via AJAX.'));
            } else {
                $this->layout = false;
                $this->set('elementId', $elementId);
                $this->render('ajax/delete');
            }
        }
    }

    public function deleteSelection($id = null)
    {
        if ($this->request->is('post') || $this->request->is('put') || $this->request->is('delete')) {
            $ids = $this->_resolveElementIds($id);
            if (empty($ids)) {
                throw new NotFoundException(__('Invalid input.'));
            }
            $successes = 0;
            $clustersToBump = [];
            foreach ($ids as $eid) {
                $element = $this->GalaxyElement->find('first', [
                    'conditions' => ['GalaxyElement.id' => $eid],
                    'recursive' => -1,
                ]);
                if (empty($element)) {
                    continue;
                }
                $elementId = (int)$element['GalaxyElement']['id'];
                $clusterId = $element['GalaxyElement']['galaxy_cluster_id'];
                $cluster = $this->GalaxyElement->GalaxyCluster->fetchIfAuthorized($this->Auth->user(), $clusterId, array('edit'), false, false);
                if (empty($cluster) || (isset($cluster['authorized']) && $cluster['authorized'] === false)) {
                    continue;
                }
                // Delete the row that was authorised, never the posted value.
                if ($this->GalaxyElement->delete($elementId)) {
                    $successes++;
                    $clustersToBump[$clusterId] = $cluster;
                }
            }
            // Re-save the affected cluster(s) so caches/tags stay consistent.
            foreach ($clustersToBump as $cluster) {
                $this->GalaxyElement->GalaxyCluster->editCluster($this->Auth->user(), $cluster, [], false);
            }
            $message = __n('%s galaxy element deleted.', '%s galaxy elements deleted.', $successes, $successes);
            if ($this->request->is('ajax') || $this->_isRest()) {
                $saved = $successes > 0;
                return new CakeResponse([
                    'body' => json_encode(['saved' => $saved, 'success' => $message, 'errors' => $saved ? '' : __('No galaxy element deleted.')]),
                    'status' => 200,
                    'type' => 'json',
                ]);
            }
            if ($successes > 0) {
                $this->Flash->success($message);
            } else {
                $this->Flash->error(__('No galaxy element deleted.'));
            }
            $this->redirect($this->referer());
        } else {
            $ids = $this->_resolveElementIds($id);
            $this->request->data['GalaxyElement']['id'] = json_encode($ids);
            $this->set('idArray', $ids);
            $this->layout = false;
            $this->render('ajax/galaxyElementDeleteConfirmationForm');
        }
    }

    private function _resolveElementIds($id)
    {
        if (isset($this->request->data['GalaxyElement']['id'])) {
            $raw = $this->request->data['GalaxyElement']['id'];
        } elseif ($id !== null) {
            $raw = $id;
        } else {
            return [];
        }
        if (!is_array($raw)) {
            $raw = is_numeric($raw) ? [$raw] : json_decode(htmlspecialchars_decode(urldecode($raw)), true);
            if (!is_array($raw)) {
                return [];
            }
        }
        $ids = [];
        foreach ($raw as $entry) {
            $entry = is_int($entry) ? (string)$entry : $entry;
            if (!is_string($entry) || !ctype_digit($entry)) {
                throw new BadRequestException(__('Galaxy element ids must be integers.'));
            }
            $ids[] = (int)$entry;
        }
        return $ids;
    }

    public function flattenJson($clusterId)
    {
        $cluster = $this->GalaxyElement->GalaxyCluster->fetchIfAuthorized($this->Auth->user(), $clusterId, array('edit'), true, false);
        if ($this->request->is('post') || $this->request->is('put')) {
            $json = $this->_jsonDecode($this->request->data['GalaxyElement']['jsonData']);
            $flattened = Hash::flatten($json);
            $newElements = [];
            foreach ($flattened as $k => $v) {
                $newElements[] = ['key' => $k, 'value' => $v];
            }
            $cluster['GalaxyCluster']['GalaxyElement'] = $newElements;
            $errors = $this->GalaxyElement->GalaxyCluster->editCluster($this->Auth->user(), $cluster, [], false);
            if (empty($errors)) {
                return $this->RestResponse->saveSuccessResponse('GalaxyElement', 'flattenJson', $clusterId, false);
            } else {
                $message = implode(', ', $errors);
                return $this->RestResponse->saveFailResponse('GalaxyElement', 'flattenJson', $clusterId, $message, false);
            }
        }
        $this->set('clusterId', $clusterId);
        if ($this->request->is('ajax')) {
            $this->layout = false;
            $this->render('ajax/flattenJson');
        }
    }
}
