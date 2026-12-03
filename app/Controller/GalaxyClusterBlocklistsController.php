<?php
App::uses('AppController', 'Controller');

class GalaxyClusterBlocklistsController extends AppController
{
    public $components = array('Session', 'RequestHandler', 'BlockList');

    public $paginate = array(
            'limit' => 60,
            'maxLimit' => 9999, // LATER we will bump here on a problem once we have more than 9999 clusters <- no we won't, this is the max a user can view/page.
            'order' => array(
                'GalaxyClusterBlocklist.created' => 'DESC'
            ),
    );

    public function index()
    {
        $passedArgsArray = array();
        $passedArgs = $this->passedArgs;
        $params = array();
        $validParams = array('cluster_uuid', 'comment', 'cluster_info', 'cluster_orgc');
        foreach ($validParams as $validParam) {
            if (!empty($this->params['named'][$validParam])) {
                $params[$validParam] = $this->params['named'][$validParam];
            }
        }
        if (!empty($this->params['named']['searchall'])) {
            $params['AND']['OR'] = array(
                'cluster_uuid' => $this->params['named']['searchall'],
                'comment' => $this->params['named']['searchall'],
                'cluster_info' => $this->params['named']['searchall'],
                'cluster_orgc' => $this->params['named']['searchall']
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
            $entry = $this->GalaxyClusterBlocklist->find('first', array(
                'conditions' => array('cluster_uuid' => $id)
            ));
            if (empty($entry)) {
                throw new NotFoundException(__('Invalid blocklist entry'));
            }
            $id = $entry['GalaxyClusterBlocklist']['id'];
        }
        return $this->BlockList->delete($this->_isRest(), $id);
    }
}
