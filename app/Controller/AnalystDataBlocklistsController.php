<?php
App::uses('AppController', 'Controller');

class AnalystDataBlocklistsController extends AppController
{
    public $components = array('Session', 'RequestHandler', 'BlockList');

    public $paginate = array(
            'limit' => 60,
            'maxLimit' => 9999, // LATER we will bump here on a problem once we have more than 9999 entries <- no we won't, this is the max a user can view/page.
            'order' => array(
                'AnalystDataBlocklist.created' => 'DESC'
            ),
    );

    public function index()
    {
        $passedArgsArray = array();
        $passedArgs = $this->passedArgs;
        $params = array();
        $validParams = array('analyst_data_uuid', 'comment', 'analyst_data_info', 'analyst_data_orgc');
        foreach ($validParams as $validParam) {
            if (!empty($this->params['named'][$validParam])) {
                $params[$validParam] = $this->params['named'][$validParam];
            }
        }
        if (!empty($this->params['named']['searchall'])) {
            $params['AND']['OR'] = array(
                'analyst_data_uuid' => $this->params['named']['searchall'],
                'comment' => $this->params['named']['searchall'],
                'analyst_data_info' => $this->params['named']['searchall'],
                'analyst_data_orgc' => $this->params['named']['searchall']
            );
        }
        $this->set('passedArgs', JsonTool::encodeForScript($passedArgs));
        $this->set('passedArgsArray', $passedArgsArray);
        return $this->BlockList->index($this->_isRest(), $params);
    }

    public function add()
    {
        $this->set('action', 'add');
        $response = $this->BlockList->add($this->_isRest());
        if ($this->_isRest()) {
            return $response;
        }
        if ($this->theme === 'Overmind') {
            $this->layout = false;
            $this->render('add');
        }
    }

    public function edit($id)
    {
        $this->set('action', 'edit');
        $response = $this->BlockList->edit($this->_isRest(), $id);
        if ($this->_isRest()) {
            return $response;
        }
        if ($this->theme === 'Overmind') {
            $this->layout = false;
            $this->render('add');
        }
    }

    public function deleteSelection($id = null)
    {
        return $this->BlockList->deleteSelection($this->_isRest(), $id);
    }

    public function delete($id)
    {
        if (Validation::uuid($id)) {
            $entry = $this->AnalystDataBlocklist->find('first', array(
                'conditions' => array('analyst_data_uuid' => $id)
            ));
            if (empty($entry)) {
                throw new NotFoundException(__('Invalid blocklist entry'));
            }
            $id = $entry['AnalystDataBlocklist']['id'];
        }
        return $this->BlockList->delete($this->_isRest(), $id);
    }
}
