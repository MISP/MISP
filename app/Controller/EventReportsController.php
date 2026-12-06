<?php
App::uses('AppController', 'Controller');
App::uses('EventReportRailCards', 'Tools/RailCards');
App::uses('AnalystData', 'Model');
App::uses('ComplexQueryTool', 'Tools');

/**
 * @property EventReport $EventReport
 */
class EventReportsController extends AppController
{
    public $components = array(
        'AdminCrud',
        'RequestHandler'
    );

    public $paginate = array(
        'limit' => 60,
        'order' => array(
            'EventReport.event_id' => 'ASC',
            'EventReport.name' => 'ASC'
        ),
        'recursive' => -1,
        'contain' => array(
            'SharingGroup' => array('fields' => array('id', 'name', 'uuid')),
            'Event' => array(
                'fields' =>  array('Event.id', 'Event.orgc_id', 'Event.org_id', 'Event.info', 'Event.user_id', 'Event.date'),
                'Orgc' => array('fields' => array('Orgc.id', 'Orgc.name', 'Orgc.uuid')),
                'Org' => array('fields' => array('Org.id', 'Org.name', 'Org.uuid'))
            ),
            'EventReportTag' => [
                'Tag'
            ]
        )
    );

    public function beforeFilter()
    {
        parent::beforeFilter();
        // purgeUnusedPictures is only ever reached by the picture management
        // page's hand-built AJAX, which has no rendered form behind it to
        // produce the field hash _validatePost() compares against. It sends
        // the page's CSRF token in the X-CSRF-Token header instead.
        $this->_csrfTokenHeaderOnly(['purgeUnusedPictures']);
    }

    public function add($eventId = false)
    {
        if ($this->request->is('get') && $this->_isRest()) {
            return $this->RestResponse->describe('EventReports', 'add', false, $this->response->type());
        }
        if ($eventId === false) {
            throw new MethodNotAllowedException(__('No event ID set.'));
        }
        $eventId = $this->Toolbox->findIdByUuid($this->EventReport->Event, $eventId);
        $event = $this->__canModifyReport($eventId);
        if ($this->request->is('post') || $this->request->is('put')) {
            if (!isset($this->request->data['EventReport'])) {
                $this->request->data = array('EventReport' => $this->request->data);
            }
            $report = $this->request->data;
            $errors = $this->EventReport->addReport($this->Auth->user(), $report, $eventId);
            $redirectTarget = array('controller' => 'events', 'action' => 'view', $eventId);
            if (!empty($errors)) {
                return $this->__getFailResponseBasedOnContext($errors, null, 'add', $this->EventReport->id, $redirectTarget);
            } else {
                $successMessage = __('Report saved.');
                $report = $this->EventReport->simpleFetchById($this->Auth->user(), $this->EventReport->id);
                return $this->__getSuccessResponseBasedOnContext($successMessage, $report, 'add', false, $redirectTarget);
            }
        }
        if ($this->theme === 'Overmind') {
            $this->layout = false;
        }
        $this->set('event_id', $eventId);
        $this->set('action', 'add');
        $this->__injectDistributionLevelToViewContext();
        $this->__injectSharingGroupsDataToViewContext();
    }


    public function view($reportId, $ajax=false)
    {
        $this->EventReport->includeAnalystData = true;
        $this->EventReport->includeAnalystDataRecursive = true;
        $report = $this->EventReport->simpleFetchById($this->Auth->user(), $reportId);
        if ($this->_isRest()) {
            return $this->RestResponse->viewData($report, $this->response->type());
        }
        if ($this->theme === 'Overmind' && !$ajax) {
            $user = $this->Auth->user();
            $railCards = new EventReportRailCards();
            $this->set('railCards', RailCard::byId([
                $railCards->mentions($user, $report),
                $railCards->siblings($user, $report),
            ]));
        }
        $this->set('ajax', $ajax);
        $this->set('id', $reportId);
        $this->set('report', $report);
        $this->set('parentEvent', $this->EventReport->Event->fetchSimpleEvent(
            $this->Auth->user(),
            $report['EventReport']['event_id'],
            [
                'fields' => ['Event.id', 'Event.distribution', 'Event.sharing_group_id', 'Event.published', 'Event.threat_level_id'],
                'contain' => ['SharingGroup' => ['fields' => ['id', 'name', 'uuid']]],
            ]
        ));
        $this->set('title_for_layout', __('Event report %s', $report['EventReport']['name']));
        $this->__injectTemplateVariables($this->Auth->user());
        $this->__injectDistributionLevelToViewContext();
        $this->__injectPermissionsToViewContext($this->Auth->user(), $report);
    }

    public function getProxyMISPElements($reportId)
    {
        if (!$this->_isRest()) {
            throw new MethodNotAllowedException(__('This function can only be reached via the API.'));
        }
        $user = $this->_closeSession();
        $report = $this->EventReport->simpleFetchById($user, $reportId);
        $proxyMISPElements = $this->EventReport->getProxyMISPElements($user, $report['EventReport']['event_id']);
        return $this->RestResponse->viewData($proxyMISPElements, $this->response->type());
    }

    public function viewSummary($reportId)
    {
        $report = $this->EventReport->simpleFetchById($this->Auth->user(), $reportId);
        $this->set('id', $reportId);
        $this->set('report', $report);
        $this->__injectDistributionLevelToViewContext();
        $this->__injectPermissionsToViewContext($this->Auth->user(), $report);
        $this->__injectTemplateVariables($this->Auth->user());
    }

    /**
     * Renders the report as read-only rendered markdown (viewer mode only, no editor toolbar).
     * Designed to be embedded in an iframe for previewing reports.
     */
    public function viewRendered($reportId)
    {
        $report = $this->EventReport->simpleFetchById($this->Auth->user(), $reportId);
        $this->set('id', $reportId);
        $this->set('report', $report);
        $this->set('canEdit', false);
        $this->__injectDistributionLevelToViewContext();
        $this->__injectTemplateVariables();
        $this->layout = 'report_iframe';
    }

    public function edit($id)
    {
        $savedReport = $this->EventReport->fetchIfAuthorized($this->Auth->user(), $id, 'edit', $throwErrors=true, $full=true);
        if ($this->request->is('post') || $this->request->is('put')) {
            $newReport = $this->request->data;
            $newReport = $this->__applyDataFromSavedReport($newReport, $savedReport);
            $errors = $this->EventReport->editReport($this->Auth->user(), $newReport, $savedReport['EventReport']['event_id']);
            $redirectTarget = array('controller' => 'eventReports', 'action' => 'view', $id);
            if (!empty($errors)) {
                return $this->__getFailResponseBasedOnContext($errors, null, 'edit', $id, $redirectTarget);
            } else {
                $successMessage = __('Report saved.');
                $report = $this->EventReport->simpleFetchById($this->Auth->user(), $this->EventReport->id);
                return $this->__getSuccessResponseBasedOnContext($successMessage, $report, 'edit', $id, $redirectTarget);
            }
        } else {
            $this->request->data = $savedReport;
        }
        if ($this->theme === 'Overmind') {
            $this->layout = false;
        }

        $this->set('id', $savedReport['EventReport']['id']);
        $this->set('event_id', $savedReport['EventReport']['event_id']);
        $this->set('action', 'edit');
        $this->__injectDistributionLevelToViewContext();
        $this->__injectSharingGroupsDataToViewContext();
        $this->render('add');
    }

    public function delete($id, $hard=false)
    {
        $report = $this->EventReport->fetchIfAuthorized($this->Auth->user(), $id, 'delete', $throwErrors=true, $full=false);
        if ($this->request->is('post')) {
            if (!empty($this->request->data['hard'])) {
                $hard = true;
            }
            $errors = $this->EventReport->deleteReport($this->Auth->user(), $report, $hard);
            $redirectTarget = $this->referer();
            if (empty($errors)) {
                $successMessage = __('Event Report %s %s deleted', $id, $hard ? __('hard') : __('soft'));
                return $this->__getSuccessResponseBasedOnContext($successMessage, null, 'delete', $id, $redirectTarget);
            } else {
                $errorMessage = __('Event Report %s could not be %s deleted.%sReasons: %s', $id, $hard ? __('hard') : __('soft'), PHP_EOL, json_encode($errors));
                return $this->__getFailResponseBasedOnContext($errorMessage, array(), 'edit', $id, $redirectTarget);
            }
        } else {
            if (!$this->request->is('ajax')) {
                throw new MethodNotAllowedException(__('This function can only be reached via AJAX.'));
            } else {
                $this->layout = false;
                $this->set('report', $report);
                $this->render('ajax/delete');
            }
        }
    }

    public function deleteSelection($id = null)
    {
        $redirect = $this->referer(['action' => 'index'], true);
        if (preg_match('#/event_?reports/view/([^/?\#]+)#i', $redirect, $match)) {
            $viewed = $this->EventReport->simpleFetchById(
                $this->Auth->user(), $match[1], false
            );
            $redirect = empty($viewed)
                ? ['action' => 'index']
                : ['controller' => 'events', 'action' => 'view', $viewed['EventReport']['event_id']];
        }
        return $this->CRUD->deleteSelection($id, [
            'redirect' => $redirect,
            'modelName' => 'EventReport',
            'restName' => 'EventReports',
            'itemName' => 'EventReport',
            'view' => 'ajax/eventReportDeleteConfirmationForm',
            'checkModifyCallback' => function($itemId) {
                // DPT-1: enforce per-row ownership, mirroring delete().
                // A bare perm_add flag let any contributor batch-delete
                // reports owned by other orgs - deleteSelection resolves
                // rows by id/uuid with no ACL scope of its own.
                $report = $this->EventReport->fetchIfAuthorized(
                    $this->Auth->user(), $itemId, 'delete', false, false
                );
                return !empty($report['EventReport']);
            },
            'multiSuccessMessageCallback' => function($count) {
                return __n('%s event report deleted.', '%s event reports deleted.', $count, $count);
            }
        ]);
    }

    public function restore($id)
    {
        $report = $this->EventReport->fetchIfAuthorized($this->Auth->user(), $id, 'edit', $throwErrors=true, $full=false);
        if ($this->request->is('post')) {
            $errors = $this->EventReport->restoreReport($this->Auth->user(), $id);
            $redirectTarget = $this->referer();
            if (empty($errors)) {
                $successMessage = __('Event Report %s restored', $id);
                return $this->__getSuccessResponseBasedOnContext($successMessage, null, 'restore', $id, $redirectTarget);
            } else {
                $errorMessage = __('Event Report %s could not be %s restored.%sReasons: %s', $id, PHP_EOL, json_encode($errors));
                return $this->__getFailResponseBasedOnContext($errorMessage, array(), 'restore', $id, $redirectTarget);
            }
        } else {
            if (!$this->request->is('ajax')) {
                throw new MethodNotAllowedException(__('This function can only be reached via AJAX.'));
            } else {
                $this->layout = false;
                $this->set('report', $report);
            }
        }
    }

    public function addTag($id = false, $tag_id = false)
    {
        $local = empty($this->request->params['named']['local']) ? 0 : 1;
        if (!$this->request->is('post')) {
            if ($id === false) {
                throw new NotFoundException(__('Invalid report'));
            }
            $report = $this->EventReport->fetchIfAuthorized($this->Auth->user(), $id, 'view', $throwErrors=true, $full=false);
            if (!$this->__canModifyTag($report, $local)) {
                return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => 'You don\'t have permission to do that.')), 'status'=>200, 'type' => 'json'));
            }
            $this->set('local', $local);
            $this->set('object_id', $id);
            $this->set('scope', 'EventReport');
            $this->layout = false;
            $this->autoRender = false;
            $this->render('/Events/add_tag');
        } else {
            $report = $this->EventReport->fetchIfAuthorized($this->Auth->user(), $id, 'view', $throwErrors=true, $full=false);
            if (!$this->__canModifyTag($report, $local)) {
                return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => 'You don\'t have permission to do that.')), 'status'=>200, 'type' => 'json'));
            }
            if ($tag_id === false) {
                if (!isset($this->request->data['EventReport']['tag'])) {
                    throw new NotFoundException(__('Invalid tag'));
                }
                $tag_id = $this->request->data['EventReport']['tag'];
            }
            if (!is_numeric($tag_id)) {
                if (preg_match('/^collection_[0-9]+$/i', $tag_id)) {
                    $tagChoice = explode('_', $tag_id)[1];
                    $this->loadModel('TagCollection');
                    $tagCollection = $this->TagCollection->fetchTagCollection($this->Auth->user(), ['conditions' => ['TagCollection.id' => $tagChoice]]);
                    if (empty($tagCollection)) {
                        return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => 'Invalid Tag Collection.')), 'status'=>200, 'type' => 'json'));
                    }
                    $tag_id_list = array_column($tagCollection[0]['TagCollectionTag'], 'tag_id');
                } else {
                    // try to parse json array
                    $tag_ids = json_decode($tag_id, true);
                    if (is_array($tag_ids) && !empty($tag_ids)) { // can decode json
                        $tag_id_list = [];
                        foreach ($tag_ids as $tag_id) {
                            if (!is_string($tag_id) && !is_int($tag_id)) {
                                return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => 'Invalid Tag.')), 'status'=>200, 'type' => 'json'));
                            }
                            if (preg_match('/^collection_[0-9]+$/i', $tag_id)) {
                                $tagChoice = explode('_', $tag_id)[1];
                                $this->loadModel('TagCollection');
                                $tagCollection = $this->TagCollection->fetchTagCollection($this->Auth->user(), ['conditions' => ['TagCollection.id' => $tagChoice]]);
                                if (empty($tagCollection)) {
                                    return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => 'Invalid Tag Collection.')), 'status'=>200, 'type' => 'json'));
                                }
                                $tag_id_list = array_column($tagCollection[0]['TagCollectionTag'], 'tag_id');
                            } else {
                                $tag_id_list[] = $tag_id;
                            }
                        }
                    } else {
                        $tagId = $this->EventReport->EventReportTag->Tag->lookupTagIdForUser($this->Auth->user(), trim($tag_id));
                        if (empty($tagId)) {
                            return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => 'Invalid Tag.')), 'status'=>200, 'type' => 'json'));
                        }
                        $tag_id = $tagId;
                    }
                }
            }
            if (empty($tag_id_list)) {
                $tag_id_list = [$tag_id];
            }
            $attachable = $this->EventReport->EventReportTag->Tag->attachableTagIdsForUser(
                $this->Auth->user(), array_map('intval', $tag_id_list));
            foreach ($tag_id_list as $listedTagId) {
                if (!isset($attachable[(int)$listedTagId]) || (!$local && $attachable[(int)$listedTagId])) {
                    return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => 'Invalid Tag.')), 'status'=>200, 'type' => 'json'));
                }
            }
            $saveResult = $this->EventReport->attachTags($this->Auth->user(), $report, $tag_id_list, $local);
            $fails = $saveResult['fails'];
            $successes = $saveResult['successes'];
            if ($fails === 0) {
                $message = __n('Tag added.', '%s tags added', $successes, $successes);
                return new CakeResponse(array('body'=> json_encode(array('saved' => true, 'success' => $message, 'check_publish' => true)), 'status' => 200, 'type' => 'json'));
            } else {
                $message = __n('Tag could not be added.', '%s tags could not be added.', $fails, $fails);
                if ($successes > 0) {
                    $message .= __n(' However, %s tag was added.', ' However, %s tags were added.', $successes, $successes);
                }
                return new CakeResponse(array('body' => json_encode(array('saved' => false, 'errors' => $message)), 'status' => 200, 'type' => 'json'));
            }
        }
    }

    public function removeTag($id = false, $tag_id = false, $galaxy = false)
    {
        $report = $this->EventReport->fetchIfAuthorized($this->Auth->user(), $id, 'view', $throwErrors=true, $full=false);
        if (!$this->request->is('post')) {
            $reportTag = $this->EventReport->EventReportTag->find('first', array(
                'conditions' => array(
                    'event_report_id' => $report['EventReport']['id'],
                    'tag_id' => $tag_id,
                ),
                'contain' => ['Tag'],
                'recursive' => -1,
            ));
            if (!$reportTag) {
                throw new NotFoundException(__('Invalid tag.'));
            }
            $this->set('is_local', $reportTag['EventReportTag']['local']);
            $this->set('tag', $reportTag);
            $this->set('id', $report['EventReport']['id']);
            $this->set('tag_id', $tag_id);
            $this->set('model', 'event_report');
            $this->set('model_name', $report['EventReport']['name']);
            $this->render('/Attributes/ajax/tagRemoveConfirmation');
        } else {
            if ($id === false) {
                $id = $this->request->data['event'];
            }
            if ($tag_id === false) {
                $tag_id = $this->request->data['tag'];
            }
            if (empty($tag_id)) {
                return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => 'Invalid ' . ($galaxy ? 'Galaxy' : 'Tag') . '.')), 'status'=>200, 'type' => 'json'));
            }
            if (!is_numeric($tag_id)) {
                $tag = $this->EventReport->EventReportTag->Tag->find('first', array('recursive' => -1, 'conditions' => array('LOWER(Tag.name) LIKE' => strtolower(trim($tag_id)))));
                if (empty($tag)) {
                    return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => 'Invalid ' . ($galaxy ? 'Galaxy' : 'Tag') . '.')), 'status'=>200, 'type' => 'json'));
                }
                $tag_id = $tag['Tag']['id'];
            }
            if (!is_numeric($id)) {
                // DPT-2: pin the detach target to the route-authorised
                // report. Reading the id from the body let it diverge from
                // the report __canModifyTag() authorises against (which uses
                // the route report's event), so a perm_tagger user could
                // strip tags off a report they may not modify (IDOR).
                $id = $report['EventReport']['id'];
            }
            $eventReportTag = $this->EventReport->EventReportTag->find('first', array(
                'conditions' => array(
                    'event_report_id' => $id,
                    'tag_id' => $tag_id
                ),
                'recursive' => -1,
            ));
            if (!$eventReportTag) {
                return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => 'Invalid event-report - ' . ($galaxy ? 'galaxy' : 'tag') . ' combination.')), 'status'=>200, 'type' => 'json'));
            }
            $event = ['Event' => $report['Event']];
            // org should allow to (un)tag too, so that an event that gets pushed can be (un)tagged locally by the owning org
            if (!$this->__canModifyTag($event, $eventReportTag['EventReportTag']['local'])) {
                return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => 'You don\'t have permission to do that.')), 'status'=>200, 'type' => 'json'));
            }
            $tag = $this->EventReport->EventReportTag->Tag->find('first', array(
                'conditions' => array('Tag.id' => $tag_id),
                'recursive' => -1,
                'fields' => array('Tag.name')
            ));
            $detachSuccess = $this->EventReport->detachTag($eventReportTag['EventReportTag']['id'], $id, !empty($eventReportTag['EventReportTag']['local']));
            if ($detachSuccess) {
                $log = ClassRegistry::init('Log');
                $log->createLogEntry($this->Auth->user(), 'tag', 'EventReport', $id, 'Removed tag (' . $tag_id . ') "' . $tag['Tag']['name'] . '" from event-report (' . $id . ')', 'EventReport (' . $id . ') untagged of Tag (' . $tag_id . ')');
                return new CakeResponse(array('body'=> json_encode(array('saved' => true, 'success' => ($galaxy ? 'Galaxy' : 'Tag') . ' removed.', 'check_publish' => empty($eventReportTag['EventReportTag']['local']))), 'status'=>200, 'type' => 'json'));
            } else {
                return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => ($galaxy ? 'Galaxy' : 'Tag') . ' could not be removed.')), 'status'=>200, 'type' => 'json'));
            }
        }
    }

    public function index()
    {
        $filters = $this->IndexFilter->harvestParameters(['event_id', 'value', 'context', 'index_for_event', 'extended_event', 'extending_event']);
        $filters['embedded_view']  = $this->request->is('ajax');
        $compiledConditions = $this->__generateIndexConditions($filters);
        $this->EventReport->includeAnalystData = true;
        if ($this->_isRest()) {
            $reports = $this->EventReport->find('all', [
                'recursive' => -1,
                'conditions' => $compiledConditions,
                'contain' => EventReport::DEFAULT_CONTAIN,
            ]);
            return $this->RestResponse->viewData($reports, $this->response->type());
        } else {
            $this->paginate['conditions']['AND'][] = $compiledConditions;
            $reports = $this->paginate();
            $reports = $this->__moveTagLocality($reports);
            $this->set('reports', $reports);
            $this->__injectIndexVariablesToViewContext($filters);
            if (!empty($filters['index_for_event'])) {
                if (empty($filters['event_id'])) {
                    throw new MethodNotAllowedException("When requesting index for event, event ID must be provided.");
                }
                try {
                    $this->__canModifyReport($filters['event_id']);
                    $canModify = true;
                } catch (Exception $e) {
                    $canModify = false;
                }
                $this->set('canModify', $canModify);
                $this->set('mayModify', $canModify);
                $this->set('extendedEvent', !empty($filters['extended_event']));
                $this->set('extendingEvent', !empty($filters['extending_event']));
                $fetcherModule = $this->EventReport->isFetchURLModuleEnabled($this->Auth->user());
                $this->set('importModuleEnabled', is_array($fetcherModule));
                $this->set('unsafeUrlSettingEnabled', !empty(Configure::read('Security.eventreport_enable_arbitrary_urls')));
                $this->render('ajax/indexForEvent');
            } else {
                $this->set('title_for_layout', __('Event Reports'));
                $this->set('canModify', false);
                if ($this->theme !== 'Overmind') {
                    $this->set('mayModify', false);
                }
            }
        }
    }

    public function queryDescribe()
    {
        if (!$this->_isRest()) {
            throw new MethodNotAllowedException(__('This action is only available via the API.'));
        }
        $tool = new ComplexQueryTool($this->EventReport, ComplexQueryTool::limitsFromConfig(), EventReport::QUERY_FIELDS);
        return $this->RestResponse->viewData(
            $tool->discovery('event_reports', '/event_reports/restSearch', EventReport::REST_SEARCH_ORDER_FIELDS, 'EventReport'),
            'json'
        );
    }

    private function __moveTagLocality(array $reports): array
    {
        foreach ($reports as $i => $report) {
            foreach ($report['EventReportTag'] as $j => $reportTag) {
                $reports[$i]['EventReportTag'][$j]['Tag']['local'] = $reportTag['local'];
            }
        }
        return $reports;
    }

    public function extractAllFromReport($reportId)
    {
        if (!$this->request->is('ajax') && !$this->_isRest()) {
            throw new MethodNotAllowedException(__('This function can only be reached via AJAX.'));
        }
        $reportId = $this->Toolbox->findIdByUuid($this->EventReport, $reportId);
        if ($this->request->is('post')) {
            if (!isset($this->data['EventReport'])) {
                $this->data = ['EventReport' => $this->data];
            }
            $report = $this->EventReport->fetchIfAuthorized($this->Auth->user(), $reportId, 'edit', $throwErrors=true, $full=false);
            $results = $this->EventReport->getComplexTypeToolResultWithReplacements($this->Auth->user(), $report);
            $report['EventReport']['content'] = $results['replacementResult']['contentWithReplacements'];
            $contextResults = $this->EventReport->extractWithReplacements($this->Auth->user(), $report, ['replace' => true]);
            $suggestionResult = $this->EventReport->transformFreeTextIntoSuggestion($contextResults['contentWithReplacements'], $results['complexTypeToolResult']);
            $errors = $this->EventReport->applySuggestions($this->Auth->user(), $report, $suggestionResult['contentWithSuggestions'], $suggestionResult['suggestionsMapping']);
            if (empty($errors)) {
                if (!empty($this->data['EventReport']['tag_event'])) {
                    $this->EventReport->attachTagsAfterReplacements($this->Auth->User(), $contextResults['replacedContext'], $report['EventReport']['event_id']);
                }
                $report = $this->EventReport->simpleFetchById($this->Auth->user(), $reportId);
                $data = [ 'report' => $report ];
                $successMessage = __('Automatic extraction applied to Event Report %s', $reportId);
                return $this->__getSuccessResponseBasedOnContext($successMessage, $data, 'applySuggestions', $reportId);
            } else {
                $errorMessage = __('Automatic extraction could not be applied to Event Report %s.%sReasons: %s', $reportId, PHP_EOL, json_encode($errors));
                return $this->__getFailResponseBasedOnContext($errorMessage, array(), 'applySuggestions', $reportId);
            }
        }
        $this->layout = false;
        $this->set('reportId', $reportId);
        $this->render('ajax/extractAllFromReport');
    }

    public function extractFromReport($reportId)
    {
        if (!$this->request->is('ajax')) {
            throw new MethodNotAllowedException(__('This function can only be reached via AJAX.'));
        } else {
            $report = $this->EventReport->fetchIfAuthorized($this->Auth->user(), $reportId, 'view', $throwErrors=true, $full=false);
            $dataResults = $this->EventReport->getComplexTypeToolResultWithReplacements($this->Auth->user(), $report);
            $report['EventReport']['content'] = $dataResults['replacementResult']['contentWithReplacements'];
            $contextResults = $this->EventReport->extractWithReplacements($this->Auth->user(), $report);
            $typeToCategoryMapping = $this->EventReport->Event->Attribute->typeToCategoryMapping();
            $defaultCategories = array_map(function ($definition) {
                return $definition['default_category'];
            }, $this->EventReport->Event->Attribute->typeDefinitions);
            $data = [
                'complexTypeToolResult' => $dataResults['complexTypeToolResult'],
                'typeToCategoryMapping' => $typeToCategoryMapping,
                'defaultCategories' => $defaultCategories,
                'replacementValues' => $dataResults['replacementResult']['replacedValues'],
                'replacementContext' => $contextResults['replacedContext']
            ];
            return $this->RestResponse->viewData($data, $this->response->type());
        }
    }

    public function replaceSuggestionInReport($reportId)
    {
        if (!$this->request->is('ajax')) {
            throw new MethodNotAllowedException(__('This function can only be reached via AJAX.'));
        } else {
            $report = $this->EventReport->fetchIfAuthorized($this->Auth->user(), $reportId, 'edit', $throwErrors=true, $full=false);
            if ($this->request->is('post')) {
                $errors = [];
                $suggestions = $this->_jsonDecode($this->data['EventReport']['suggestions']);
                if (!empty($suggestions['content']) && !empty($suggestions['mapping'])) {
                    $errors = $this->EventReport->applySuggestions($this->Auth->user(), $report, $suggestions['content'], $suggestions['mapping']);
                } else {
                    $errors[] = __('`content` and `mapping` key cannot be empty');
                }
                if (empty($errors)) {
                    $report = $this->EventReport->simpleFetchById($this->Auth->user(), $reportId);
                    $results = $this->EventReport->getComplexTypeToolResultWithReplacements($this->Auth->user(), $report);
                    $contextResults = $this->EventReport->extractWithReplacements($this->Auth->user(), $report);
                    $data = [
                        'report' => $report,
                        'complexTypeToolResult' => $results['complexTypeToolResult'],
                        'replacementValues' => $results['replacementResult']['replacedValues'],
                        'replacementContext' => $contextResults['replacedContext']
                    ];
                    $successMessage = __('Suggestions applied to Event Report %s', $reportId);
                    return $this->__getSuccessResponseBasedOnContext($successMessage, $data, 'applySuggestions', $reportId);
                } else {
                    $errorMessage = __('Suggestions could not be applied to Event Report %s.%sReasons: %s', $reportId, PHP_EOL, json_encode($errors));
                    return $this->__getFailResponseBasedOnContext($errorMessage, array(), 'applySuggestions', $reportId);
                }
            }
            $this->layout = false;
            $this->render('ajax/replaceSuggestionInReport');
        }
    }

    public function importReportFromUrl($event_id)
    {
        if (!$this->request->is('ajax') && !$this->_isRest()) {
            throw new MethodNotAllowedException(__('This function can only be reached via AJAX and via the API.'));
        }
        if (empty(Configure::read('Security.eventreport_enable_arbitrary_urls'))) {
            throw new MethodNotAllowedException(__('This function can only be used with the setting `Security.eventreport_enable_arbitrary_urls` turned on.'));
        }

        // throws exception if the user can't modify it
        $this->__canModifyReport($event_id);
        
        $errors = [];
        $fetcherModules = $this->EventReport->getEnabledFetchURLModules($this->Auth->user());
        if ($this->request->is('post')) {
            if (empty($this->data['EventReport'])) {
                $this->data = ['EventReport' => $this->data];
            }
            if (empty($this->data['EventReport']['url'])) {
                throw new MethodNotAllowedException(__('A URL must be provided'));
            }
            $url = $this->data['EventReport']['url'];
            if (!preg_match('/^https?:\/\//i', $url)) {
                throw new InvalidArgumentException('Invalid URL: must start with http:// or https://');
            }
            $format = 'html';

            // Match against the path only. Testing the whole URL let a query
            // string supply the suffix, so `http://host/anything?x=.pdf`
            // selected pdf and picked which host performed the fetch.
            $path = parse_url($url, PHP_URL_PATH);
            $parsed_formats = ['pdf', 'xlsx', 'pptx', 'ods', 'odt', 'docx'];
            foreach ($parsed_formats as $parsed_format) {
                if (!empty($path) && substr($path, -(1 + strlen($parsed_format))) === '.' . $parsed_format) {
                    $format = $parsed_format;
                }
            }
            $content = null;
            if (empty($errors)) {
                try {
                    $content = $this->EventReport->downloadMarkdownFromURL($this->Auth->user(), $event_id, $url, $format);
                } catch (Exception $e) {
                    // A refused target, an oversized document or a failed
                    // fetch all report through the normal error path rather
                    // than surfacing as an unhandled exception.
                    $content = null;
                    $errors[] = $e->getMessage();
                }
                if (!empty($content)) {
                    $report = [
                        'name' => __('Report from - %s (%s)', $url, time()),
                        'distribution' => 5,
                        'content' => $content
                    ];
                    $errors = $this->EventReport->addReport($this->Auth->user(), $report, $event_id);
                } else {
                    $errors[] = __('Could not fetch report from URL. Fetcher module not enabled or could not download the page');
                }
            }
            $redirectTarget = array('controller' => 'events', 'action' => 'view', $event_id);
            if (!empty($errors)) {
                $event_report_id = empty($this->EventReport->id) ? 0 : $this->EventReport->id;
                // null, not array(): __getFailResponseBasedOnContext returns
                // viewData($data) whenever $data is not null, which discarded
                // the message and answered REST callers with a bare [].
                return $this->__getFailResponseBasedOnContext($errors, null, 'addFromURL', $event_report_id, $redirectTarget);
            } else {
                $successMessage = __('Report downloaded and created');
                $report = $this->EventReport->simpleFetchById($this->Auth->user(), $this->EventReport->id);
                return $this->__getSuccessResponseBasedOnContext($successMessage, $report, 'addFromURL', false, $redirectTarget);
            }
        }
        $this->set('importModuleEnabled', !empty($fetcherModules));
        $this->set('event_id', $event_id);
        $this->layout = false;
        $this->render('ajax/importReportFromUrl');
    }

    /**
     * A4 from one report — extract indicators out of this report only (the
     * event-level action sends every report). Same modes as
     * EventsController::aiExtractIndicators(): the browser reviews the
     * module's answer on the import review screen before anything is saved
     * (legacy: a page; Overmind: the modal body for an AJAX caller), REST
     * applies directly (a job id when background jobs are on).
     */
    public function aiExtractIndicators($id)
    {
        $report = $this->EventReport->fetchIfAuthorized($this->Auth->user(), $id, 'edit', true, true);
        if (!$this->ACL->canModifyEvent($this->Auth->user(), $report)) {
            throw new ForbiddenException(__('You do not have permission to modify this event.'));
        }
        if (!Configure::read('Plugin.AI_services_enable')) {
            throw new MethodNotAllowedException(__('The AI services are not enabled on this instance.'));
        }
        if (!empty($report['EventReport']['deleted'])) {
            throw new MethodNotAllowedException(__('The report is deleted.'));
        }
        $reportId = (int)$report['EventReport']['id'];
        $eventId = (int)$report['EventReport']['event_id'];
        $redirectTarget = ['controller' => 'eventReports', 'action' => 'view', $reportId];
        $this->loadModel('Module');
        if (!$this->request->is('post')) {
            if ($this->_isRest()) {
                throw new MethodNotAllowedException(__('This endpoint only accepts POST requests.'));
            }
            $this->set('report', $report);
            $this->set('minConfidence', $this->Module->aiSetting('min_confidence'));
            $this->set('timeout', (int)$this->Module->aiSetting('timeout') ?: 300);
            $this->layout = false;
            return $this->render('ajax/aiExtractIndicatorsConfirmationForm');
        }
        if ($this->_isRest()) {
            try {
                $result = $this->EventReport->aiExtractIndicatorsRouter($this->Auth->user(), $reportId);
            } catch (Exception $e) {
                return $this->RestResponse->saveFailResponse('EventReports', 'aiExtractIndicators', $reportId, $e->getMessage(), $this->response->type());
            }
            if (isset($result['job_id'])) {
                $message = __('AI extraction job #%s queued — refresh the event when it completes.', $result['job_id']);
            } else {
                $message = Event::aiExtractionMessage($result);
            }
            return $this->RestResponse->viewData(
                array_merge(['saved' => true, 'success' => $message, 'message' => $message], $result),
                $this->response->type()
            );
        }
        // Browser: review first; only this report goes to the module.
        $isAjax = $this->request->is('ajax');
        $timeout = (int)$this->Module->aiSetting('timeout') ?: 300;
        @set_time_limit($timeout + 30);
        $Event = $this->EventReport->Event;
        try {
            $resolved = $Event->aiExtractIndicators($this->Auth->user(), $eventId, [$report['EventReport']['uuid']]);
        } catch (Exception $e) {
            if ($isAjax) {
                return $this->RestResponse->saveFailResponse('EventReports', 'aiExtractIndicators', $reportId, $e->getMessage(), 'json');
            }
            $this->Flash->error($e->getMessage());
            return $this->redirect($redirectTarget);
        }
        $counts = Event::aiExtractionCounts($resolved);
        $rejected = $resolved['rejected'];
        unset($resolved['rejected'], $resolved['metadata']);
        if ($counts['attributes'] === 0 && $counts['objects'] === 0 && !$isAjax) {
            $this->Flash->info(Event::aiExtractionMessage($counts));
            return $this->redirect($redirectTarget);
        }
        $distributionData = $Event->Attribute->fetchDistributionData($this->Auth->user());
        $this->set('event', $resolved);
        $this->set('distributions', $distributionData['levels']);
        $this->set('sgs', $distributionData['sgs']);
        $this->set('title', __('Extracted indicators'));
        $this->set('title_for_layout', __('Extracted indicators'));
        $this->set('importComment', 'extracted by ai_connector');
        $this->set('menuItem', 'importResults');
        $this->set('type', 'AI');
        $this->set('model', 'Event');
        $this->set('sourceId', $eventId);
        $this->set('backUrl', $this->baseurl . '/eventReports/aiExtractIndicators/' . $reportId);
        $this->set('aiRejected', $rejected);
        $this->set('emptyMessage', Event::aiExtractionMessage($counts));
        if ($isAjax) {
            $this->layout = false;
        }
        $this->render('/Events/resolved_misp_format');
    }

    /**
     * Summarise an event report with the AI module, in place. GET renders
     * the confirmation; POST queues the job, or runs it at once when
     * background jobs are off. REST answers with the job id.
     *
     * @param int|string $id
     */
    public function aiSummarize($id)
    {
        $report = $this->EventReport->fetchIfAuthorized($this->Auth->user(), $id, 'edit', true, true);
        if (!$this->ACL->canModifyEvent($this->Auth->user(), $report)) {
            throw new ForbiddenException(__('You do not have permission to modify this event.'));
        }
        if (!Configure::read('Plugin.AI_services_enable')) {
            throw new MethodNotAllowedException(__('The AI services are not enabled on this instance.'));
        }
        $reportId = (int)$report['EventReport']['id'];
        $redirectTarget = ['controller' => 'eventReports', 'action' => 'view', $reportId];
        if ($this->request->is('post')) {
            try {
                $result = $this->EventReport->aiSummarizeRouter($this->Auth->user(), $reportId);
            } catch (Exception $e) {
                if ($this->_isRest() || $this->request->is('ajax')) {
                    return $this->RestResponse->saveFailResponse('EventReports', 'aiSummarize', $reportId, $e->getMessage(), $this->response->type());
                }
                $this->Flash->error($e->getMessage());
                return $this->redirect($redirectTarget);
            }
            if (isset($result['job_id'])) {
                $message = __('AI summary job #%s queued — refresh the report when it completes.', $result['job_id']);
            } else {
                $message = __('AI summary written into the report "%s".', $result['name']);
                $message .= Event::aiTagsNote($result);
            }
            if ($this->_isRest() || $this->request->is('ajax')) {
                return $this->RestResponse->viewData(
                    array_merge(['saved' => true, 'success' => $message, 'message' => $message], $result),
                    $this->response->type()
                );
            }
            $this->Flash->success($message);
            return $this->redirect($redirectTarget);
        }
        $this->set('report', $report);
        $this->layout = false;
        $this->render('ajax/aiSummarizeConfirmationForm');
    }

    public function reportFromEvent($eventId)
    {
        $event = $this->__canModifyReport($eventId);
        if ($this->request->is('post') || $this->request->is('put')) {
            $filters = $this->_jsonDecode($this->data['EventReport']['filters']);
            $options['conditions'] = $filters;
            $options['conditions'] = array_filter($filters, function($v) {
                return $v !== '';
            });
            $options['event_id'] = $eventId;
            App::uses('ReportFromEvent', 'EventReport');
            $optionFields = array_keys((new ReportFromEvent())->acceptedOptions);
            foreach ($optionFields as $field) {
                if (isset($this->data['EventReport'][$field])) {
                    $options[$field] = $this->data['EventReport'][$field];
                }
            }
            $markdown = $this->EventReport->getReportFromEvent($this->Auth->user(), $options);
            if (!empty($markdown)) {
                $report = [
                    'name' => __('Event report (%s)', time()),
                    'distribution' => 5,
                    'content' => $markdown
                ];
                $errors = $this->EventReport->addReport($this->Auth->user(), $report, $eventId);
            } else {
                $errors[] = __('Could not generate markdown from the event');
            }
            $redirectTarget = array('controller' => 'events', 'action' => 'view', $eventId);
            if (!empty($errors)) {
                return $this->__getFailResponseBasedOnContext($errors, array(), 'add', $this->EventReport->id, $redirectTarget);
            } else {
                $successMessage = __('Report saved.');
                $report = $this->EventReport->simpleFetchById($this->Auth->user(), $this->EventReport->id);
                return $this->__getSuccessResponseBasedOnContext($successMessage, $report, 'add', false, $redirectTarget);
            }
        }
        $this->set('event_id', $eventId);
        $this->layout = false;
        $this->render('ajax/reportFromEvent');
    }

    public function uploadPicture($reportId)
    {
        if (!$this->request->is('ajax')) {
            throw new MethodNotAllowedException(__('This function can only be reached via AJAX.'));
        } else {
            $report = $this->EventReport->fetchIfAuthorized($this->Auth->user(), $reportId, 'edit', true, false);
            if ($this->request->is('post')) {
                $this->loadModel('MispAttribute');
                $picture = $this->request->data['EventReport']['picture'];
                $saveAsAttachmentConfig = false;
                if ($this->Auth->user()['Role']['perm_site_admin']) {
                    $saveAsAttachment = !empty($this->request->data['EventReport']['save_as_attachment']);
                } else {
                    $saveAsAttachment = true;
                    $saveAsAttachmentConfig = [];
                }
                if ($saveAsAttachment) {
                    $saveAsAttachmentConfig['comment'] = $this->request->data['EventReport']['comment'] ?? __('Imported via Event Report');
                    $saveAsAttachmentConfig['distribution'] = $this->request->data['EventReport']['distribution'] ?? $this->MispAttribute->defaultDistribution();
                }
                $uploadResult = $this->EventReport->uploadPicture($picture, $report, $saveAsAttachmentConfig);
                if ($uploadResult['success']) {
                    $successMessage = __('Successfully uploaded image');
                    return $this->__getSuccessResponseBasedOnContext($successMessage, $uploadResult, 'uploadPicture', $reportId);
                } else {
                    $errorMessage = __('Could not upload image. Reasons: %s', implode(', ', $uploadResult['errors']));
                    return $this->__getFailResponseBasedOnContext($errorMessage, [], 'uploadPicture', $reportId);
                }
            }
            $this->layout = false;
            $this->set('report_id', $reportId);
            $this->__injectDistributionLevelToViewContext();
            $this->render('ajax/uploadPicture');
        }
    }

    /**
     * Serve a picture from the instance's asset folder.
     *
     * These files are instance-wide assets rather than event-scoped
     * content, and are deliberately readable by any authenticated user.
     * Only site admins can store one (see uploadPicture(), which forces
     * every other role down the attachment path), the folder is curated
     * globally from managedImportedPictures(), and a picture may be given
     * an alias and reused across reports of different events.
     *
     * There is therefore no owning report to authorise against: the only
     * reference that exists is the picture's mention in report content,
     * and that is writable by anyone holding perm_add. Imagery that has to
     * follow an event's distribution must be stored as an attachment,
     * which inherits the event's ACL.
     */
    public function viewPicture($filename)
    {
        $this->_closeSession();
        $image = $this->EventReport->getPicture($filename);
        $extension = strtolower(pathinfo($image['filename'], PATHINFO_EXTENSION));
        return $this->RestResponse->sendFile($image['file'], $extension);
    }

    public function managedImportedPictures()
    {
        $importedPictureStats = $this->EventReport->collectImportedPicturesStats();
        $tableData = [];
        foreach ($importedPictureStats['all_files'] as $filename) {
            $referenceCount = !empty($importedPictureStats['file_referenced_count'][$filename]) ? $importedPictureStats['file_referenced_count'][$filename] : 0;
            $alias = $importedPictureStats['picture_aliases'][$filename];
            $tableData[] = [
                'filename' => $filename,
                'reference_count' => $referenceCount,
                'is_referenced' => $referenceCount > 0,
                'alias' => $alias,
            ];
        }
        $this->set('data', $tableData);
    }

    public function purgeUnusedPictures()
    {
        $this->request->allowMethod(['post']);
        if (!$this->_isRest() && !$this->request->is('ajax')) {
            throw new MethodNotAllowedException(__('This action is only available through AJAX or the API.'));
        }
        $this->EventReport->purgeUnusedPictures();
        $message = __('Purged all unused pictures');
        return $this->__getSuccessResponseBasedOnContext($message, null, 'purgeUnusedPictures');
    }

    public function deletePicture($filename)
    {
        if ($this->request->is('post')) {
            $deletionSuccess = $this->EventReport->purgeImage($filename);
            if ($deletionSuccess) {
                $successMessage = __('Success deleting picture');
                return $this->__getSuccessResponseBasedOnContext($successMessage, [], 'deletePicture', $filename, ['controller' => 'eventReports', 'action' => 'managedImportedPictures']);
            } else {
                $errorMessage = __('Error while deleting picture');
                return $this->__getFailResponseBasedOnContext($errorMessage, [], 'deletePicture', $filename, ['controller' => 'eventReports', 'action' => 'managedImportedPictures']);
            }
        }
    }

    public function setFileAlias()
    {
        $this->render('ajax/setFileAlias');
        if ($this->request->is('post')) {
            $errors = $this->EventReport->setFileAlias($this->request->data['EventReport']);
            if (empty($errors)) {
                $successMessage = __('Alias set successfully');
                return $this->__getSuccessResponseBasedOnContext($successMessage, [], 'setFileAlias', $this->request->data['EventReport']['filename']);
            } else {
                $errorMessage = __('Error while setting alias. Reasons: %s', implode(', ', $errors));
                return $this->__getFailResponseBasedOnContext($errorMessage, [], 'setFileAlias', $this->request->data['EventReport']['filename']);
            }
        }
    }

    public function downloadAsPDF($reportId)
    {
        $this->__isDownloadAsPDFModuleAvailable();
        $report = $this->EventReport->simpleFetchById($this->Auth->user(), $reportId);
        $pdfFile = $this->EventReport->convertToPDF($this->Auth->user(), $report);
        $fileExt = 'pdf';
        $name = sprintf('%s_%s', $report['EventReport']['id'], $report['EventReport']['name']);
        $filename = sprintf('%s_%s', $name, date("c"));
        return $this->RestResponse->sendStringAsFile($pdfFile, $fileExt, $filename . '.' . $fileExt);
    }

    private function __isDownloadAsPDFModuleAvailable()
    {
        $moduleName = 'convert_markdown_to_pdf';
        $this->loadModel('Module');
        $module = $this->Module->getEnabledModule($moduleName, 'expansion', $this->Auth->user());
        if (!Configure::read('Plugin.Enrichment_' . $moduleName . '_enabled') || !is_array($module)) {
            throw new MethodNotAllowedException('Module not found or not available.');
        }
        return true;
    }

    private function __generateIndexConditions($filters = [])
    {
        $aclConditions = $this->EventReport->buildACLConditions($this->Auth->user());
        $eventConditions = [];
        if (!empty($filters['event_id'])) {
            $extendingEventIds = [];
            if (!empty($filters['extended_event'])) {
                $extendingEventIds = $this->EventReport->Event->getExtendingEventIdsFromEvent($this->Auth->user(), $filters['event_id']);
            }
            if (!empty($filters['extending_event'])) {
                $extendingEventIds = $this->EventReport->Event->getExtendedEventIdsFromEvent($this->Auth->user(), $filters['event_id']);
            }
            $eventConditions = ['EventReport.event_id' => array_merge([$filters['event_id']], $extendingEventIds)];
        }

        $contextConditions = [];
        if (empty($filters['context'])) {
            $filters['context'] = 'default';
        }
        if ($filters['context'] == 'deleted') {
            $contextConditions['EventReport.deleted'] = true;
        } elseif ($filters['context'] == 'default') {
            $contextConditions['EventReport.deleted'] = false;
        }
        $searchConditions = [];
        if (empty($filters['value'])) {
            $filters['value'] = '';
        } else {
            $searchall = '%' . strtolower($filters['value']) . '%';
            $searchConditions = array(
                'OR' => array(
                    'LOWER(EventReport.name) LIKE' => $searchall,
                    'LOWER(EventReport.content) LIKE' => $searchall,
                    'EventReport.id' => $searchall,
                    'EventReport.uuid' => $searchall
                )
            );
        }
        $compiledConditions = [
            'AND' => [
                $aclConditions,
                $eventConditions,
                $contextConditions,
                $searchConditions,
            ]
        ];
        return $compiledConditions;
    }

    private function __getSuccessResponseBasedOnContext($message, $data = null, $action = '', $id = false, $redirect = array())
    {
        if ($this->_isRest()) {
            if (!is_null($data)) {
                return $this->RestResponse->viewData($data, $this->response->type());
            } else {
                return $this->RestResponse->saveSuccessResponse($this->EventReport->alias, $action, $id, false, $message);
            }
        } elseif ($this->request->is('ajax')) {
            return $this->RestResponse->saveSuccessResponse($this->EventReport->alias, $action, $id, false, $message, $data);
        } else {
            $this->Flash->success($message);
            $this->redirect($redirect);
        }
        return;
    }

    private function __getFailResponseBasedOnContext($message, $data = null, $action = '', $id = false, $redirect = array())
    {
        if (is_array($message)) {
            $message = implode(', ', $message);
        }
        if ($this->_isRest()) {
            if ($data !== null) {
                return $this->RestResponse->viewData($data, $this->response->type());
            } else {
                return $this->RestResponse->saveFailResponse('EventReport', $action, $id, $message);
            }
        } elseif ($this->request->is('ajax')) {
            return $this->RestResponse->saveFailResponse('EventReport', $action, $id, $message, false, $data);
        } else {
            $this->Flash->error($message);
            $this->redirect($this->referer());
        }
    }

    private function __injectIndexVariablesToViewContext($filters)
    {
        if (!empty($filters['context'])) {
            $this->set('context', $filters['context']);
        } else {
            $this->set('context', 'default');
        }
        if (!empty($filters['event_id'])) {
            $this->set('event_id', $filters['event_id']);
        }
        if (isset($filters['embedded_view'])) {
            $this->set('embedded_view', $filters['embedded_view']);
        } else {
            $this->set('embedded_view', false);
        }
        if (!empty($filters['value'])) {
            $this->set('searchall', $filters['value']);
        } else {
            $this->set('searchall', '');
        }
        $this->__injectDistributionLevelToViewContext();
    }

    private function __injectDistributionLevelToViewContext()
    {
        $distributionLevels = $this->EventReport->Event->Attribute->distributionLevels;
        $this->set('distributionLevels', $distributionLevels);
        $this->set('shortDist', $this->EventReport->Event->Attribute->shortDist);
        $this->set('initialDistribution', $this->EventReport->Event->Attribute->defaultDistribution());
    }

    private function __injectSharingGroupsDataToViewContext()
    {
        $sgs = $this->EventReport->Event->SharingGroup->fetchAllAuthorised($this->Auth->user(), 'name', 1);
        $this->set('sharingGroups', $sgs);
    }

    private function __injectPermissionsToViewContext(array $user, array $report)
    {
        $canEdit = $this->ACL->canEditEventReport($user, $report);
        $this->set('canEdit', $canEdit);
        try {
            $isDownloadAsPDFModuleAvailable = $this->__isDownloadAsPDFModuleAvailable();
        } catch (MethodNotAllowedException $e) {
            $isDownloadAsPDFModuleAvailable = false;
        }
        $this->set('isDownloadAsPDFModuleAvailable', $isDownloadAsPDFModuleAvailable);
    }

    private function __injectTemplateVariables()
    {
        $this->loadModel('EventReportTemplateVariable');
        $templateVariables = $this->EventReportTemplateVariable->getAll();
        $this->set('templateVariables', $templateVariables);
    }

    /**
     * @param int $eventId
     * @return array
     * @throws NotFoundException
     * @throws ForbiddenException
     */
    private function __canModifyReport($eventId)
    {
        $event = $this->EventReport->Event->fetchSimpleEvent($this->Auth->user(), $eventId);
        if (empty($event)) {
            throw new NotFoundException(__('Invalid event'));
        }
        if (!$this->__canModifyEvent($event)) {
            throw new ForbiddenException(__('You do not have permission to do that.'));
        }
        return $event;
    }

    private function __applyDataFromSavedReport($newReport, $savedReport)
    {
        if (!isset($newReport['EventReport'])) {
            $newReport = array('EventReport' => $newReport);
        }
        $ignoreFieldList = ['id', 'uuid', 'event_id', 'deleted'];
        foreach (EventReport::CAPTURE_FIELDS as $field) {
            if (!in_array($field, $ignoreFieldList) && isset($newReport['EventReport'][$field])) {
                $savedReport['EventReport'][$field] = $newReport['EventReport'][$field];
            }
        }
        foreach (AnalystData::ANALYST_DATA_TYPES as $type) {
            if (!empty($newReport['EventReport'][$type])) {
                $savedReport['EventReport'][$type] = $newReport['EventReport'][$type];
            }
        }
        return $savedReport;
    }
}
