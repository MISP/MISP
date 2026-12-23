<?php
App::uses('AppController', 'Controller');
App::uses('Review', 'Model');

class ReviewsController extends AppController
{
    public $components = ['RequestHandler'];

    public function beforeFilter()
    {
        parent::beforeFilter();
        $this->_csrfTokenHeaderOnly(['add', 'delete']);
    }

    public function add($type = null, $uuid = null)
    {
        $this->__checkRecord($type, $uuid);
        if (!$this->Review->mark($this->Auth->user(), $uuid)) {
            return $this->RestResponse->saveFailResponse('Reviews', 'add', $uuid, $this->Review->validationErrors, 'json');
        }
        return $this->RestResponse->saveSuccessResponse('Reviews', 'add', $uuid, 'json', __('Marked as reviewed.'));
    }

    public function delete($type = null, $uuid = null)
    {
        $this->__checkRecord($type, $uuid);
        $this->Review->unmark($this->Auth->user(), $uuid);
        return $this->RestResponse->saveSuccessResponse('Reviews', 'delete', $uuid, 'json', __('Marked as pending.'));
    }

    /**
     * A record that is missing and one the user cannot see get the same answer.
     */
    private function __checkRecord($type, $uuid)
    {
        $this->request->allowMethod(['post']);
        if (!Configure::read('MISP.event_evidence_review')) {
            throw new NotFoundException(__('Evidence review unavailable'));
        }
        $visible = [];
        if (in_array($type, Review::TYPES, true) && is_string($uuid) && Validation::uuid($uuid)) {
            $uuid = strtolower($uuid);
            $this->loadModel('AnalystData');
            $visible = $this->AnalystData->existingTargets($this->Auth->user(), [['type' => $type, 'address' => $uuid]]);
        }
        if (empty($visible[$uuid])) {
            throw new NotFoundException(__('Invalid record'));
        }
    }
}
