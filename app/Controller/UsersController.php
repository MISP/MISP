<?php
App::uses('AppController', 'Controller');

/**
 * @property User $User
 */
class UsersController extends AppController
{
    /**
     * Seconds one user must wait between API-access request mails.
     */
    const REQUEST_API_COOLDOWN = 900;

    public $components = array(
        'RequestHandler'
    );

    const SORTABLE_USER_COLUMNS = array(
        'id', 'email', 'org_id', 'role_id', 'autoalert', 'contactalert', 'nids_sid',
        'termsaccepted', 'gpgkey', 'certif_public', 'current_login', 'last_login',
        'last_api_access', 'date_created', 'external_auth_required', 'disabled', 'totp_is_set'
    );

    public $paginate = array(
        'limit' => 60,
        'recursive' => -1,
        'order' => array(
                'Organisation.name' => 'ASC'
        ),
        'contain' => array(
            'Organisation' => array('id', 'uuid', 'name'),
            'Role' => array('id', 'name', 'perm_auth', 'perm_site_admin', 'perm_admin')
        )
    );

    public function beforeFilter()
    {
        // what pages are allowed for non-logged-in users
        $allowedActions = array('login', 'logout', 'getGpgPublicKey', 'logout401', 'otp', 'heartbeat');
        if (!empty(Configure::read('Security.allow_password_forgotten'))) {
            $allowedActions[] = 'forgot';
            $allowedActions[] = 'password_reset';
        }
        if(!empty(Configure::read('Security.email_otp_enabled'))) {
          $allowedActions[] = 'email_otp';
        }
        if (!empty(Configure::read('Security.allow_self_registration'))) {
            $allowedActions[] = 'register';
        }
        $this->Auth->allow($allowedActions);

        $this->Security->unlockedActions[] = 'onboardingSeen';

        parent::beforeFilter();
        // request_API is reached only by requestAPIAccess() in misp.js, hand-built
        // AJAX with no rendered form behind it, so it cannot produce the field
        // hash _validatePost() compares against. It sends the page's CSRF token in
        // the X-CSRF-Token header instead.
        $this->_csrfTokenHeaderOnly(['request_API']);
        // register, forgot and password_reset are the actions a REST client
        // reaches holding no credential at all - PyMISP's register_user() posts
        // JSON with neither an API key nor a session, so the credential-based
        // exemption in AppController never applies to it. Form security guards a
        // session against a request a cross-origin page made the browser send;
        // a request with no session has nothing to guard, and routing one
        // through a victim's browser gains an attacker nothing curl would not.
        // A caller that does hold a session keeps both checks, as everywhere
        // else, and none of the three actions reads that session anyway.
        if (
            $this->_isRest() &&
            empty($this->Auth->user()) &&
            in_array($this->request->params['action'], ['register', 'forgot', 'password_reset'], true)
        ) {
            $this->Security->unlockedActions[] = $this->request->params['action'];
        }
    }

    public function view($id = null)
    {
        if ("me" === $id) {
            $id = $this->Auth->user('id');
        }
        if (!$this->_isSiteAdmin() && $this->Auth->user('id') != $id) {
            throw new NotFoundException(__('Invalid user or not authorised.'));
        }
        $user = $this->User->find('first', array(
            'recursive' => -1,
            'conditions' => array('User.id' => $id),
            'contain' => array(
                'UserSetting',
                'Role',
                'Organisation',
                'Server'
            )
        ));
        if (empty($user)) {
            throw new NotFoundException(__('Invalid user'));
        }
        if (!empty($user['User']['gpgkey'])) {
            $pgpDetails = $this->User->verifySingleGPG($user);
            $user['User']['pgp_status'] = isset($pgpDetails[2]) ? $pgpDetails[2] : 'OK';
            $user['User']['fingerprint'] = !empty($pgpDetails[4]) ? $pgpDetails[4] : 'N/A';
        }
        if ($this->_isRest()) {
            return $this->RestResponse->viewData($this->__massageUserObject($user), $this->response->type());
        } else {
            $this->set('user', $this->__maskExternalAuthKey($user));
            $this->set('admin_view', false);
            $this->set('periodic_notifications', $this->User::PERIODIC_NOTIFICATIONS);
        }
    }

    /**
     * @param array $user
     * @return array
     */
    private function __massageUserObject(array $user)
    {
        $user['UserSetting'] = array_column($user['UserSetting'] ?? [], 'value', 'setting');
        // OIDC stores the user's access/refresh tokens in this setting - never expose it via the API
        unset($user['UserSetting']['oidc']);
        unset($user['User']['server_id']);
        $user['User']['password'] = '*****';
        $user['User']['totp'] = '*****';
        $user = $this->__maskExternalAuthKey($user);
        $temp = [];
        $objectsToInclude = array('User', 'Role', 'UserSetting', 'Organisation', 'Server');
        foreach ($objectsToInclude as $objectToInclude) {
            if (isset($user[$objectToInclude])) {
                $temp[$objectToInclude] = $user[$objectToInclude];
            }
        }
        return $temp;
    }

    /**
     * external_auth_key is usually an SSO name: shown to site admins and to its
     * user in a session, masked for org admins and for the user's own API keys.
     *
     * @param array $user
     * @return bool
     */
    private function __mayReadExternalAuthKey(array $user)
    {
        if ($this->_isSiteAdmin()) {
            return true;
        }
        return isset($user['User']['id']) &&
            (int)$user['User']['id'] === (int)$this->Auth->user('id') &&
            !$this->_authenticatedByKey();
    }

    /**
     * @param array $user
     * @return array
     */
    private function __maskExternalAuthKey(array $user)
    {
        if (!empty($user['User']['external_auth_key']) && !$this->__mayReadExternalAuthKey($user)) {
            $user['User']['external_auth_key'] = '*****';
        }
        return $user;
    }

    /**
     * A masked key posted back, or the form's empty field for a masked key, keeps the stored one.
     *
     * @param array $data
     * @param bool $mayRead
     * @return array
     */
    private function __keepUnchangedExternalAuthKey(array $data, $mayRead)
    {
        $key = $data['User']['external_auth_key'] ?? null;
        if ($key === '*****' || ($key === '' && !$mayRead && !$this->_isRest())) {
            unset($data['User']['external_auth_key']);
        }
        return $data;
    }

    public function request_API()
    {
        $this->request->allowMethod(['post']);
        if (Configure::read('MISP.disable_emailing')) {
            return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => 'API access request failed. E-mailing is currently disabled on this instance.')), 'status'=>200, 'type' => 'json'));
        }
        // One mail per user per cooldown window. The ACL on this action is ['*']
        // while the link that reaches it renders only for users without
        // perm_auth, so without a cooldown any account can mail its org admin as
        // fast as it can issue requests.
        if (!$this->__claimRequestApiCooldown($this->Auth->user('id'))) {
            return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => 'API access requests are rate limited to one every ' . (self::REQUEST_API_COOLDOWN / 60) . ' minutes. Please try again later.')), 'status'=>200, 'type' => 'json'));
        }
        $responsibleAdmin = $this->User->findAdminsResponsibleForUser($this->Auth->user());
        if (isset($responsibleAdmin['email']) && !empty($responsibleAdmin['email'])) {
            $subject = "[MISP " . Configure::read('MISP.org') . "] User requesting API access";
            $body = "A user (" . $this->Auth->user('email') . ") has sent you a request to enable his/her API key access." . PHP_EOL;
            $body .= "You can edit the user's profile at " . Configure::read('MISP.baseurl') . '/admin/users/edit/' . $this->Auth->user('id');
            $user = $this->User->find('first', array('conditions' => array('User.id' => $responsibleAdmin['id'])));
            $result = $this->User->sendEmail($user, $body, false, $subject);
            if ($result) {
                return new CakeResponse(array('body'=> json_encode(array('saved' => true, 'success' => 'API access requested.')), 'status'=>200, 'type' => 'json'));
            }
        }
        return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => 'Something went wrong, please try again later.')), 'status'=>200, 'type' => 'json'));
    }

    /**
     * Claim this user's API-access-request slot for the cooldown window.
     *
     * SET NX EX is atomic, so parallel requests cannot both claim it. Fails open
     * when Redis is unavailable, matching how every other optional Redis-backed
     * control in the request path behaves - the cooldown is a courtesy limit on
     * an authenticated action, not an authorisation decision.
     *
     * @param int $userId
     * @return bool True when the caller may send, false when still in cooldown.
     */
    private function __claimRequestApiCooldown($userId)
    {
        try {
            $redis = RedisTool::init();
        } catch (Exception $e) {
            return true;
        }
        return (bool)$redis->set(
            'misp:request_api_cooldown:' . $userId,
            time(),
            ['nx', 'ex' => self::REQUEST_API_COOLDOWN]
        );
    }

    public function unsubscribe($code, $type = null)
    {
        if ($type === null) {
            $type = 'autoalert';
        } else if (!in_array($type, ['autoalert', 'notification_daily', 'notification_weekly', 'notification_monthly'], true)) {
            throw new NotFoundException("Invalid type $type.");
        }

        $user = $this->Auth->user();

        if (!hash_equals($this->User->unsubscribeCode($user), rtrim($code, '.'))) {
            $this->Flash->error(__('Invalid unsubscribe code.'));
            $this->redirect(['action' => 'view', 'me']);
        }

        if ($user[$type]) {
            $this->User->updateField($user, $type, false);
            $this->Flash->success(__('Successfully unsubscribed from notification.'));
        } else {
            $this->Flash->info(__('Already unsubscribed from notification.'));
        }
        $this->redirect(['action' => 'view', 'me']);
    }

    public function edit()
    {
        $currentUser = $this->User->find('first', array(
            'conditions' => array('User.id' => $this->Auth->user('id')),
            'recursive' => -1
        ));
        if (empty($currentUser)) {
            throw new NotFoundException('Something went wrong. Your user account could not be accessed.');
        }
        $id = $currentUser['User']['id'];
        if ($this->request->is('post') || $this->request->is('put')) {
            if (empty($this->request->data['User'])) {
                $this->request->data = array('User' => $this->request->data);
            }
            if (isset($this->request->data['User']['id'])) {
                unset($this->request->data['User']['id']);
            }
            $abortPost = false;
            if (!empty($this->request->data['User']['email']) && !$this->_isSiteAdmin()) {
                $organisation = $this->User->Organisation->find('first', array(
                    'conditions' => array('Organisation.id' => $this->Auth->user('org_id')),
                    'recursive' => -1
                ));
                if (!empty($organisation['Organisation']['restricted_to_domain'])) {
                    $abortPost = true;
                    foreach ($organisation['Organisation']['restricted_to_domain'] as $restriction) {
                        if (
                            strlen($this->request->data['User']['email']) > strlen($restriction) &&
                            substr($this->request->data['User']['email'], (-1 * strlen($restriction))) === $restriction &&
                            in_array($this->request->data['User']['email'][strlen($this->request->data['User']['email']) - strlen($restriction) -1], array('@', '.'))
                        ) {
                            $abortPost = false;
                        }
                    }
                    if ($abortPost) {
                        $message = __('Invalid e-mail domain. Your user is restricted to creating users for the following domain(s): ') . implode(', ', $organisation['Organisation']['restricted_to_domain']);
                    }
                }
            }
            if (!$abortPost && !$this->_authenticatedByKey()) {
                if (Configure::read('Security.require_password_confirmation')) {
                    if (!empty($this->request->data['User']['current_password'])) {
                        $hashed = $this->User->verifyPassword($this->Auth->user('id'), $this->request->data['User']['current_password']);
                        if (!$hashed) {
                            $abortPost = true;
                            $message = __('Invalid password. Please enter your current password to continue.');
                            $this->Flash->error($message);
                        }
                        unset($this->request->data['User']['current_password']);
                    } else {
                        $abortPost = true;
                        $message = __('Please enter your current password to continue.');
                        $this->Flash->info($message);
                    }
                }
            }
            if (
                !$abortPost &&
                $this->__readOnlyKeyChangesRecovery(
                    $currentUser['User'],
                    (array)$this->request->data['User']
                )
            ) {
                $abortPost = true;
                $message = __('A read-only API key cannot change the e-mail address or the encryption keys of its user.');
            }
            if (!$abortPost) {
                // What fields should be saved (allowed to be saved)
                $fieldList = array('autoalert', 'gpgkey', 'certif_public', 'nids_sid', 'contactalert', 'disabled', 'date_modified', 'notification_daily', 'notification_weekly', 'notification_monthly');
                if ($this->__canChangeLogin()) {
                    $fieldList[] = 'email';
                }
                if ($this->__canChangePassword() && !empty($this->request->data['User']['password'])) {
                    $fieldList[] = 'password';
                    $fieldList[] = 'confirm_password';
                }
                foreach ($this->request->data['User'] as $k => $v) {
                    $currentUser['User'][$k] = $v;
                }
                // Save the data
                if ($this->_isRest()) {
                    if (!empty($this->request->data['User']['password'])) {
                        if ($this->request->data['User']['password'] === '*****') {
                            unset($this->request->data['User']['password']);
                        } else {
                            $currentUser['User']['confirm_password'] = $this->request->data['User']['password'];
                        }
                    }
                }
                if ($this->User->save($currentUser, true, $fieldList)) {
                    if ($this->_isRest()) {
                        $user = $this->User->find('first', array(
                            'conditions' => array('User.id' => $id),
                            'recursive' => -1,
                            'contain' => array(
                                'Organisation',
                                'Role',
                                'UserSetting'
                            )
                        ));
                        return $this->RestResponse->viewData($this->__massageUserObject($user), $this->response->type());
                    } else {
                        $this->Flash->success(__('The profile has been updated'));
                        $this->redirect(array('action' => 'view', $id));
                    }
                } else {
                    $message = __('The profile could not be updated. Please, try again.');
                    $abortPost = true;
                }
            }
            if ($abortPost) {
                $this->request->data['User']['password'] = '';
                $this->request->data['User']['confirm_password'] = '';
                if ($this->_isRest()) {
                    return $this->RestResponse->saveFailResponse('Users', 'edit', $id, $message, $this->response->type());
                } else {
                    $this->Flash->error($message);
                }
            }
        } else {
            $this->User->data = $currentUser;
            $this->User->set('password', '');
            $this->request->data = $this->User->data;
        }
        $this->loadModel('Server');
        $this->set('complexity', !empty(Configure::read('Security.password_policy_complexity')) ? Configure::read('Security.password_policy_complexity') : $this->Server->serverSettings['Security']['password_policy_complexity']['value']);
        $this->set('length', !empty(Configure::read('Security.password_policy_length')) ? Configure::read('Security.password_policy_length') : $this->Server->serverSettings['Security']['password_policy_length']['value']);
        $roles = $this->User->Role->find('list');
        $this->set('roles', $roles);
        $this->set('id', $id);
        $this->set('canChangePassword', $this->__canChangePassword());
        $this->set('canChangeLogin', $this->__canChangeLogin());
        $this->set('canFetchPgpKey', $this->__canFetchPgpKey());
        // Body-only render for the Overmind edit modal (opened via openModal).
        if (!$this->_isRest() && $this->request->is('ajax')) {
            $this->layout = false;
        }
    }

    private function __pw_change($user, $source, &$abortPost, $token = false, $skip_password_confirmation = false)
    {
        if (!isset($this->request->data['User'])) {
            $this->request->data = array('User' => $this->request->data);
        }
        if (Configure::read('Security.require_password_confirmation') && !$skip_password_confirmation) {
            if (!empty($this->request->data['User']['current_password'])) {
                $hashed = $this->User->verifyPassword($this->Auth->user('id'), $this->request->data['User']['current_password']);
                if (!$hashed) {
                    $message = __('Invalid password. Please enter your current password to continue.');
                    if ($this->_isRest()) {
                        return $this->RestResponse->saveFailResponse('Users', $source, false, $message, $this->response->type());
                    }
                    $abortPost = true;
                    $this->Flash->error($message);
                }
                unset($this->request->data['User']['current_password']);
            } else if (!$this->_authenticatedByKey()) {
                $message = __('Please enter your current password to continue.');
                if ($this->_isRest()) {
                    return $this->RestResponse->saveFailResponse('Users', $source, false, $message, $this->response->type());
                }
                $abortPost = true;
                $this->Flash->info($message);
            }
        }
        $hashed = $this->User->verifyPassword($this->Auth->user('id'), $this->request->data['User']['password']);
        if ($hashed) {
            $message = __('Submitted new password cannot be the same as the current one');
            $abortPost = true;
        }
        if (!$abortPost) {
            // What fields should be saved (allowed to be saved)
            $user['User']['change_pw'] = 0;
            $user['User']['password'] = $this->request->data['User']['password'];
            $user['User']['last_pw_change'] = time();
            if ($this->_isRest()) {
                $user['User']['confirm_password'] = $this->request->data['User']['password'];
            } else {
                $user['User']['confirm_password'] = $this->request->data['User']['confirm_password'];
            }
            $temp = $user['User']['password'];
            // Save the data
            if ($this->User->save($user)) {
                if ($token) {
                    $this->User->purgeForgetToken($token);
                }
                $message = __('Password Changed.');
                // log as System if the reset comes from an unauthed user using password_reset tokens
                $logUser = empty($this->Auth->user()) ? 'SYSTEM' : $this->Auth->user();
                $this->User->extralog($logUser, $source, null, null, $user);
                if ($this->_isRest()) {
                    return $this->RestResponse->saveSuccessResponse('User', $source, false, $this->response->type(), $message);
                }
                $this->Flash->success($message);
                $this->redirect(array('action' => 'view', $user['User']['id']));
            } else {
                $message = __('The password could not be updated. Make sure you meet the minimum password length / complexity requirements.');
                if ($this->_isRest()) {
                    return $this->RestResponse->saveFailResponse('Users', $source, false, $message, $this->response->type());
                }
                $this->Flash->error($message);
            }
        } else {
            if ($this->_isRest()) {
                return $this->RestResponse->saveFailResponse('Users', $source, false, $message, $this->response->type());
            } else {
                $this->Flash->error($message);
            }
        }
    }

    public function change_pw()
    {
        $id = $this->Auth->user('id');
        $user = $this->User->find('first', array(
            'conditions' => array('User.id' => $id),
            'recursive' => -1
        ));
        $this->loadModel('Server');
        $this->set('complexity', !empty(Configure::read('Security.password_policy_complexity')) ? Configure::read('Security.password_policy_complexity') : $this->Server->serverSettings['Security']['password_policy_complexity']['value']);
        $this->set('length', !empty(Configure::read('Security.password_policy_length')) ? Configure::read('Security.password_policy_length') : $this->Server->serverSettings['Security']['password_policy_length']['value']);
        if ($this->request->is('post') || $this->request->is('put')) {
            $abortPost = false;
            return $this->__pw_change($user, 'change_pw', $abortPost);
        }
        if ($this->_isRest()) {
            return $this->RestResponse->describe('Users', 'change_pw', false, $this->response->type());
        }

        $this->User->recursive = 0;
        $this->User->read(null, $id);
        $this->User->set('password', '');
        $this->request->data = $this->User->data;
        $roles = $this->User->Role->find('list');
        $this->set('roles', $roles);
    }

    public function admin_index()
    {
        if ($this->request->is('ajax')) {
            $this->layout = false;
        }
        $this->User->virtualFields['org_ci'] = 'UPPER(Organisation.name)';
        $urlParams = "";
        $passedArgsArray = array();
        $booleanFields = array('autoalert', 'contactalert', 'termsaccepted', 'disabled');
        $textFields = array('role', 'email', 'all');
        // org admins can't see users of other orgs
        if ($this->_isSiteAdmin()) {
            $textFields[] = 'org';
        }
        $this->set('passedArgs', JsonTool::encodeForScript($this->passedArgs));
        // check each of the passed arguments whether they're a filter (could also be a sort for example) and if yes, add it to the pagination conditions
        if (!empty($this->passedArgs['value'])) {
            $this->passedArgs['searchall'] = $this->passedArgs['value'];
        }
        // Unified status dropdown (Overmind filter bar) → existing status filters.
        if (!empty($this->passedArgs['searchstatus'])) {
            $status = $this->passedArgs['searchstatus'];
            if ($status === 'enabled') {
                $this->passedArgs['searchdisabled'] = '0';
            } elseif ($status === 'disabled') {
                $this->passedArgs['searchdisabled'] = '1';
            } elseif ($status === 'inactive') {
                $this->passedArgs['searchinactive'] = '1';
            }
        }
        foreach ($this->passedArgs as $k => $v) {
            if (substr($k, 0, 6) === 'search') {
                if ($v != "") {
                    if ($urlParams != "") {
                        $urlParams .= "/";
                    }
                    $urlParams .= $k . ":" . $v;
                }
                $searchTerm = substr($k, 6);
                if (in_array($searchTerm, $booleanFields, true)) {
                    if ($v != "") {
                        $this->paginate['conditions'][] = array('User.' . $searchTerm => $v);
                    }
                } elseif (in_array($searchTerm, $textFields, true)) {
                    if ($v != "") {
                        if ($searchTerm == "role") {
                            $searchTerm = "role_id";
                        }
                        $pieces = explode('|', $v);
                        $test = array();
                        foreach ($pieces as $piece) {
                            if ($piece[0] === '!') {
                                if ($searchTerm === 'email') {
                                    $this->paginate['conditions']['AND'][] = array('LOWER(User.' . $searchTerm . ') NOT LIKE' => '%' . strtolower(substr($piece, 1)) . '%');
                                } elseif ($searchTerm === 'org') {
                                    $this->paginate['conditions']['AND'][] = array('User.org_id !=' => substr($piece, 1));
                                } elseif ($searchTerm === 'role_id') {
                                    $this->paginate['conditions']['AND'][] = array('User.role_id !=' => substr($piece, 1));
                                } else {
                                    $this->paginate['conditions']['AND'][] = array('User.' . $searchTerm => substr($piece, 1));
                                }
                            } else {
                                if ($searchTerm === 'email') {
                                    $test['OR'][] = array('LOWER(User.' . $searchTerm . ') LIKE' => '%' . strtolower($piece) . '%');
                                } elseif ($searchTerm === 'org') {
                                    $this->paginate['conditions']['OR'][] = array('User.org_id' => $piece);
                                } elseif ($searchTerm === 'all') {
                                    $searchValue = '%' . mb_strtoupper($piece) . '%';
                                    $this->paginate['conditions']['AND'][] = array(
                                        'OR' => array(
                                            'UPPER(User.email) LIKE' => $searchValue,
                                            'UPPER(Organisation.name) LIKE' => $searchValue,
                                            'UPPER(Role.name) LIKE' => $searchValue
                                        ),
                                    );
                                } else {
                                    $test['OR'][] = array('User.' . $searchTerm => $piece);
                                }
                            }
                        }
                        if (!empty($test)) {
                            $this->paginate['conditions']['AND'][] = $test;
                        }
                    }
                } elseif ("inactive" == $searchTerm) {
                    if ($v == "1") {
                        $this->paginate['conditions']['AND'][] = array('User.last_login <' =>  time() - 60*60*24*30);  // older than a month
                        $this->paginate['conditions']['AND'][] = array('User.current_login <' =>  time() - 60*60*24*30);  // older than a month
                        $this->paginate['conditions']['AND'][] = array('User.last_api_access <' =>  time() - 60*60*24*30);  // older than a month
                    }
                }
                $passedArgsArray[$searchTerm] = $v;
            }
        }
        if ($this->_isRest()) {
            $conditions = array();
            if (isset($this->paginate['conditions'])) {
                $conditions = $this->paginate['conditions'];
            }
            if (!$this->_isSiteAdmin()) {
                $conditions['User.org_id'] = $this->Auth->user('org_id');
            }
            $users = $this->User->find('all', array(
                'conditions' => $conditions,
                'recursive' => -1,
                'fields' => array(
                    'id',
                    'org_id',
                    'server_id',
                    'email',
                    'autoalert',
                    'invited_by',
                    'gpgkey',
                    'certif_public',
                    'nids_sid',
                    'termsaccepted',
                    'newsread',
                    'role_id',
                    'change_pw',
                    'contactalert',
                    'disabled',
                    'expiration',
                    'current_login',
                    'last_login',
                    'last_api_access',
                    'force_logout',
                    'date_created',
                    'date_modified',
                    'last_pw_change',
                    'totp'
                ),
                'contain' => array(
                    'Organisation' => array('id', 'name'),
                    'Role' => array('id', 'name', 'perm_auth', 'perm_site_admin', 'perm_admin'),
                    'Server' => ['id', 'name'],
                )
            ));
            foreach ($users as $key => $user) {
                unset($users[$key]['User']['totp']);
            }
            $users = $this->User->attachIsUserMonitored($users);
            return $this->RestResponse->viewData($users, $this->response->type());
        }

        $this->paginate['contain']['Server'] = ['id', 'name'];
        $this->paginate['contain']['Role'] = ['id', 'name', 'perm_site_admin', 'perm_admin', 'perm_sync', 'perm_auth'];
        $this->set('urlparams', $urlParams);
        $this->set('passedArgsArray', $passedArgsArray);
        $this->set('periodic_notifications', $this->User::PERIODIC_NOTIFICATIONS);
        // Option lists for the index filter bar
        $roles = $this->User->Role->find('list', array(
            'recursive' => -1,
            'fields' => array('Role.id', 'Role.name'),
            'order' => array('LOWER(Role.name) ASC')
        ));
        $this->set('roleOptions', array('' => __('Any role')) + $roles);
        if ($this->_isSiteAdmin()) {
            $orgs = $this->User->Organisation->find('list', array(
                'conditions' => array('local' => 1),
                'recursive' => -1,
                'fields' => array('Organisation.id', 'Organisation.name'),
                'order' => array('LOWER(Organisation.name) ASC')
            ));
            $this->set('orgOptions', array('' => __('Any organisation')) + $orgs);
        }
        $this->_refuseSort(function ($field, $alias) {
            if ($alias === 'Organisation') {
                return $field !== 'name';
            }
            return !in_array($alias, array(null, 'User'), true) ||
                !in_array($field, self::SORTABLE_USER_COLUMNS, true);
        });
        if ($this->_isSiteAdmin()) {
            $users = $this->paginate();
            $users = $this->User->attachIsUserMonitored($users);
        } else {
            $this->paginate['conditions']['AND'][] = ['User.org_id' => $this->Auth->user('org_id')];
            $users = $this->paginate();
        }
        $this->set('users', $users);
        $this->set('userKeyCounts', $this->__liveKeyCountsByUser(Hash::extract($users, '{n}.User.id')));
    }

    /**
     * @param array $userIds
     * @return array user id => auth keys that have not expired
     */
    private function __liveKeyCountsByUser(array $userIds)
    {
        if (empty($userIds)) {
            return [];
        }
        $this->loadModel('AuthKey');
        $counts = array_fill_keys(array_map('intval', $userIds), 0);
        $rows = $this->AuthKey->find('all', [
            'recursive' => -1,
            'fields' => ['AuthKey.user_id', 'COUNT(AuthKey.id) AS key_count'],
            'conditions' => [
                'AuthKey.user_id' => $userIds,
                'OR' => ['AuthKey.expiration' => 0, 'AuthKey.expiration >' => time()],
            ],
            'group' => ['AuthKey.user_id'],
        ]);
        foreach ($rows as $row) {
            $counts[(int)$row['AuthKey']['user_id']] = (int)$row[0]['key_count'];
        }
        return $counts;
    }

    public function admin_filterUserIndex()
    {
        $passedArgsArray = array();
        $booleanFields = array('autoalert', 'contactalert', 'termsaccepted', 'disabled', 'inactive');
        $textFields = array('role', 'email');
        $showOrg = 0;
        // org admins can't see users of other orgs
        if ($this->_isSiteAdmin()) {
            $textFields[] = 'org';
            $showOrg = 1;
        }
        $this->set('differentFilters', $booleanFields);
        $this->set('simpleFilters', $textFields);
        $rules = array_merge($booleanFields, $textFields);
        $this->set('showorg', $showOrg);

        $filtering = array();
        foreach ($booleanFields as $b) {
            $filtering[$b] = '';
        }
        foreach ($textFields as $t) {
            $filtering[$t] = array('OR' => array(), 'NOT' => array());
        }

        foreach ($this->passedArgs as $k => $v) {
            if (substr($k, 0, 6) === 'search') {
                $searchTerm = substr($k, 6);
                if (in_array($searchTerm, $booleanFields)) {
                    $filtering[$searchTerm] = $v;
                } elseif (in_array($searchTerm, $textFields)) {
                    $pieces = explode('|', $v);
                    foreach ($pieces as $piece) {
                        if ($piece[0] == '!') {
                            $filtering[$searchTerm]['NOT'][] = substr($piece, 1);
                        } else {
                            $filtering[$searchTerm]['OR'][] = $piece;
                        }
                    }
                }
                $passedArgsArray[$searchTerm] = $v;
            }
        }
        $this->set('filtering', json_encode($filtering));

        $roles = $this->User->Role->find('all', array('recursive' => -1));
        $roleNames = array();
        $roleJSON = array();
        foreach ($roles as $v) {
            $roleNames[$v['Role']['id']] = $v['Role']['name'];
            $roleJSON[] = array('id' => $v['Role']['id'], 'value' => $v['Role']['name']);
        }
        if ($showOrg) {
            $orgs = $this->User->Organisation->find('list', array(
                'conditions' => array('local' => 1),
                'recursive' => -1,
                'fields' => array('id', 'name'),
                'order' => array('LOWER(name) ASC')
            ));
            $this->set('orgs', $orgs);
        }
        $this->set('roles', $roleNames);
        $this->set('roleJSON', json_encode($roleJSON));
        $rules = $this->_arrayToValuesIndexArray($rules);
        $this->set('rules', $rules);
        $this->set('baseurl', Configure::read('MISP.baseurl'));
        $this->layout = false;
    }

    public function admin_view($id = null)
    {
        $user = $this->User->find('first', array(
            'recursive' => -1,
            'conditions' => $this->__adminFetchConditions($id, $edit=False),
            'contain' => [
                'UserSetting',
                'Role',
                'Organisation',
                'Server',
            ]
        ));
        if (empty($user)) {
            throw new NotFoundException(__('Invalid user'));
        }
        if (!empty($user['User']['gpgkey'])) {
            $pgpDetails = $this->User->verifySingleGPG($user);
            $user['User']['pgp_status'] = isset($pgpDetails[2]) ? $pgpDetails[2] : 'OK';
            $user['User']['fingerprint'] = !empty($pgpDetails[4]) ? $pgpDetails[4] : 'N/A';
        }
        $user['User']['orgAdmins'] = $this->User->getOrgAdminsForOrg($user['User']['org_id'], $user['User']['id']);
        if ($this->_isRest()) {
            return $this->RestResponse->viewData($this->__massageUserObject($user), $this->response->type());
        }
        $this->set('user', $this->__maskExternalAuthKey($user));

        if (!empty($user['User']['invited_by'])) {
            $invitedBy = $this->User->find('first', [
                'conditions' => array('User.id' => $user['User']['invited_by']),
                'recursive' => -1,
                'fields' => ['id', 'email'],
            ]);
        } else {
            $invitedBy = null;
        }
        $this->set('id', $id);
        $this->set('invitedBy', $invitedBy);
        $this->set('periodic_notifications', $this->User::PERIODIC_NOTIFICATIONS);
        $this->set('admin_view', true);
        $this->render('view');
    }

    public function admin_add()
    {
        if ($this->request->is('ajax')) {
            // Body-only fragment for the Overmind "Add user" modal.
            $this->layout = false;
        }
        $params = null;
        if (!$this->_isSiteAdmin()) {
            $params = array('conditions' => array('perm_site_admin !=' => 1, 'perm_sync !=' => 1, 'perm_regexp_access !=' => 1, 'restricted_to_site_admin' => 0));
        }
        $this->loadModel('AdminSetting');
        $default_role_id = $this->AdminSetting->getSetting('default_role');
        $roles = $this->User->Role->find('list', $params);
        $syncRoles = $this->User->Role->find('list', array('conditions' => array('perm_sync' => 1), 'recursive' => -1));
        if ($this->request->is('post')) {
            // In case we don't get the data encapsulated in a User object
            if ($this->_isRest()) {
                if (!isset($this->request->data['User'])) {
                    $this->request->data = array('User' => $this->request->data);
                }
                if (isset($this->request->data['User']['id'])) {
                    unset($this->request->data['User']['id']);
                }
                $required_fields = array('role_id', 'email');
                foreach ($required_fields as $field) {
                    $set_field_via_other_means = false;
                    if (empty($this->request->data['User'][$field])) {
                        if ($field === 'role_id') {
                            if (!empty($default_role_id)) {
                                $this->request->data['User'][$field] = $default_role_id;
                                $set_field_via_other_means = true;
                            }
                        }
                        if (!$set_field_via_other_means) {
                            return $this->RestResponse->saveFailResponse('Users', 'admin_add', false, array($field => 'Mandatory field not set.'), $this->response->type());
                        }
                    }
                }
                if (isset($this->request->data['User']['password'])) {
                    $this->request->data['User']['confirm_password'] = $this->request->data['User']['password'];
                }
                $defaults = array(
                    'external_auth_required' => 0,
                    'external_auth_key' => '',
                    'server_id' => 0,
                    'gpgkey' => '',
                    'certif_public' => '',
                    'autoalert' => $this->User->defaultPublishAlert(),
                    'contactalert' => 0,
                    'disabled' => 0,
                    'newsread' => 0,
                    'change_pw' => 1,
                    'termsaccepted' => 0,
                    'org_id' => $this->Auth->user('org_id'),
                );
                foreach ($defaults as $key => $value) {
                    if (!isset($this->request->data['User'][$key])) {
                        $this->request->data['User'][$key] = $value;
                    }
                }
            }
            $this->request->data['User']['date_created'] = time();
            $this->request->data['User']['last_pw_change'] = $this->request->data['User']['date_created'];
            if (!array_key_exists($this->request->data['User']['role_id'], $syncRoles)) {
                $this->request->data['User']['server_id'] = 0;
            }
            $this->User->create();
            // set invited by
            $chosenRole = $this->User->Role->find('first', [
                'conditions' => ['id' => $this->request->data['User']['role_id']],
            ]);
            if (empty($chosenRole)) {
                throw new MethodNotAllowedException('Invalid role');
            }
            $this->request->data['User']['invited_by'] = $this->Auth->user('id');
            if (!$this->_isRest()) {
                if ($chosenRole['Role']['perm_sync']) {
                    $this->request->data['User']['change_pw'] = 0;
                    $this->request->data['User']['termsaccepted'] = 1;
                } else {
                    $this->request->data['User']['change_pw'] = 1;
                    $this->request->data['User']['termsaccepted'] = 0;
                }
            }
            if (!isset($this->request->data['User']['disabled'])) {
                $this->request->data['User']['disabled'] = false;
            }
            if (Configure::read('Plugin.CustomAuth_enable') && Configure::read('Plugin.CustomAuth_required')) {
                $this->request->data['User']['change_pw'] = 0;
            }
            if (Configure::read('MISP.disable_user_password_change')) {
                $this->request->data['User']['change_pw'] = 0;
            }
            $this->request->data['User']['newsread'] = 0;
            if (!$this->_isSiteAdmin()) {
                $this->request->data['User']['org_id'] = $this->Auth->user('org_id');
                if (
                    $chosenRole['Role']['perm_site_admin'] == 1 ||
                    $chosenRole['Role']['perm_regexp_access'] == 1 ||
                    $chosenRole['Role']['perm_sync'] == 1 ||
                    $chosenRole['Role']['restricted_to_site_admin'] == 1
                ) {
                    throw new Exception('You are not authorised to assign that role to a user.');
                }
            }
            $organisation = $this->User->Organisation->find('first', array(
                'conditions' => array('Organisation.id' => $this->request->data['User']['org_id']),
                'recursive' => -1
            ));
            $fail = false;
            if (!$this->_isSiteAdmin()) {
                if (!empty($organisation['Organisation']['restricted_to_domain'])) {
                    $fail = true;
                    foreach ($organisation['Organisation']['restricted_to_domain'] as $restriction) {
                        if (
                            strlen($this->request->data['User']['email']) > strlen($restriction) &&
                            substr($this->request->data['User']['email'], (-1 * strlen($restriction))) === $restriction &&
                            in_array($this->request->data['User']['email'][strlen($this->request->data['User']['email']) - strlen($restriction) -1], array('@', '.'))
                        ) {
                            $fail = false;
                        }
                    }
                    if ($fail) {
                        $this->Flash->error(__('Invalid e-mail domain. Your user is restricted to creating users for the following domain(s): ') . implode(', ', $organisation['Organisation']['restricted_to_domain']));
                    }
                }
            }
            if (!$fail) {
                if (empty($organisation)) {
                    if ($this->_isRest()) {
                        return $this->RestResponse->saveFailResponse('Users', 'admin_add', false, array('Invalid organisation'), $this->response->type());
                    } else {
                        $this->Flash->error(__('The user could not be saved. Invalid organisation.'));
                    }
                } else {
                    $fieldList = array('password', 'email', 'external_auth_required', 'external_auth_key', 'enable_password', 'confirm_password', 'org_id', 'role_id', 'nids_sid', 'server_id', 'gpgkey', 'certif_public', 'autoalert', 'contactalert', 'disabled', 'invited_by', 'change_pw', 'termsaccepted', 'newsread', 'date_created', 'date_modified', 'last_pw_change');
                    if ($this->User->save($this->request->data, true, $fieldList)) {
                        $notification_message = '';
                        if (!empty($this->request->data['User']['notify'])) {
                            $user = $this->User->find('first', array('conditions' => array('User.id' => $this->User->id), 'recursive' => -1));
                            $password = isset($this->request->data['User']['password']) ? $this->request->data['User']['password'] : false;
                            $result = $this->User->initiatePasswordReset($user, true, true, $password);
                            if ($result && empty(Configure::read('MISP.disable_emailing'))) {
                                $notification_message .= ' ' . __('User notified of new credentials.');
                            } else {
                                $notification_message .= ' ' . __('User notification of new credentials could not be sent.');
                            }
                        }
                        if ($this->_isRest()) {
                            $this->loadModel('AuthKey');
                            $newKey = $this->AuthKey->createnewkey($this->User->id);
                        }
                        if ($this->_isRest()) {
                            $user = $this->User->find('first', array(
                                    'conditions' => array('User.id' => $this->User->id),
                                    'recursive' => -1
                            ));
                            $user['User']['password'] = '******';
                            $user['User']['authkey'] = $newKey;
                            $user = $this->__maskExternalAuthKey($user);
                            return $this->RestResponse->viewData($user, $this->response->type());
                        } elseif ($this->request->is('ajax')) {
                            // Overmind add modal: signal success so the JS closes the
                            // modal and navigates, instead of a redirect the fetch would follow.
                            // Queue the flash now — it renders when the JS lands on the index.
                            $this->Flash->success(__('The user has been saved.') . $notification_message);
                            return new CakeResponse(array(
                                'body' => json_encode(array('success' => true, 'message' => __('The user has been saved.') . $notification_message)),
                                'status' => 200,
                                'type' => 'json',
                            ));
                        } else {
                            $this->Flash->success(__('The user has been saved.') . $notification_message);
                            $this->redirect(array('action' => 'index'));
                        }
                    } else {
                        if ($this->_isRest()) {
                            return $this->RestResponse->saveFailResponse('Users', 'admin_add', false, $this->User->validationErrors, $this->response->type());
                        } else {
                            $this->Flash->error(__('The user could not be saved. Please, try again.'));
                        }
                    }
                }
            }
        }
        if ($this->_isRest()) {
            return $this->RestResponse->describe('Users', 'admin_add', false, $this->response->type());
        } else {
            $orgs = $this->User->Organisation->find('list', array(
                    'conditions' => array('local' => 1),
                    'order' => array('lower(name) asc')
            ));
            $this->set('orgs', $orgs);
            // generate auth key for a new user
            $this->loadModel('Server');
            $this->set('complexity', !empty(Configure::read('Security.password_policy_complexity')) ? Configure::read('Security.password_policy_complexity') : $this->Server->serverSettings['Security']['password_policy_complexity']['value']);
            $this->set('length', !empty(Configure::read('Security.password_policy_length')) ? Configure::read('Security.password_policy_length') : $this->Server->serverSettings['Security']['password_policy_length']['value']);
            $conditions = array();
            if (!$this->_isSiteAdmin()) {
                $conditions['Server.org_id LIKE'] = $this->Auth->user('org_id');
            }
            $temp = $this->Server->find('all', array('conditions' => $conditions, 'recursive' => -1, 'fields' => array('id', 'name', 'url')));
            $servers = array(0 => 'Not bound to a server');
            if (!empty($temp)) {
                foreach ($temp as $t) {
                    if (!empty($t['Server']['name'])) {
                        $servers[$t['Server']['id']] = $t['Server']['name'];
                    } else {
                        $servers[$t['Server']['id']] = $t['Server']['url'];
                    }
                }
            }
            $this->set('currentOrg', $this->Auth->user('org_id'));
            // Pre-select an organisation when opened from an org view
            if (!empty($this->passedArgs['organisation']) && $this->_isSiteAdmin() && empty($this->request->data['User']['org_id'])) {
                $this->request->data['User']['org_id'] = $this->passedArgs['organisation'];
            }
            $this->set('isSiteAdmin', $this->_isSiteAdmin());
            $this->set('default_role_id', $default_role_id);
            $this->set('servers', $servers);
            $this->set(compact('roles', 'syncRoles'));
            $this->set('canFetchPgpKey', $this->__canFetchPgpKey());
            // Field validation errors (e.g. duplicate email) shown in the modal.
            $this->set('validationErrors', $this->User->validationErrors);
        }
    }

    public function admin_edit($id = null)
    {
        $this->set('currentOrg', $this->Auth->user('org_id'));
        $this->User->id = $id;
        $params = array();
        $allowedRole = '';

        $userToEdit = $this->User->find('first', array(
            'conditions' => $this->__adminFetchConditions($id),
            'recursive' => -1,
            'fields' => array('User.*', 'Role.perm_site_admin'),
            'contain' => array('Role')
        ));
        if (empty($userToEdit)) {
            throw new NotFoundException(__('Invalid user'));
        }
        $userToEdit['User']['password'] = '';
        if (!$this->_isSiteAdmin()) {
            // Org admins should be able to select the role that is already assigned to an org user when editing them.
            // What happened previously:
            // Org admin edits another org admin of the same org
            // Org admin is not allowed to set privileged access roles (site_admin/sync/regex)
            // MISP automatically chooses the first available option for the user as the selected setting (usually user)
            // Org admin is downgraded to a user
            // Now we make an exception for the already assigned role, both in the form and the actual edit.
            $allowedRole = $userToEdit['User']['role_id'];
            $params = array('conditions' => array(
                    'OR' => array(
                            'AND' => array(
                                'perm_site_admin' => 0, 'perm_sync' => 0, 'perm_regexp_access' => 0, 'restricted_to_site_admin' => 0
                            ),
                            'id' => $allowedRole,
                    )
            ));
        }
        $roles = $this->User->Role->find('list', $params);
        $syncRoles = $this->User->Role->find('list', array('conditions' => array('perm_sync' => 1), 'recursive' => -1));
        $this->set('currentId', $id);
        $mayReadExternalAuthKey = $this->__mayReadExternalAuthKey($userToEdit);
        $this->set('externalAuthKeyMasked', !$mayReadExternalAuthKey && !empty($userToEdit['User']['external_auth_key']));
        if ($this->request->is('post') || $this->request->is('put')) {
            if (!isset($this->request->data['User'])) {
                $this->request->data = array('User' => $this->request->data);
            }
            $abortPost = false;
            $isOvermindAjax = !$this->_isRest() && $this->request->is('ajax');
            $jsonResponse = function (array $payload) {
                return new CakeResponse(array(
                    'body' => json_encode($payload),
                    'status' => 200,
                    'type' => 'json',
                ));
            };
            if (!$this->_authenticatedByKey()) {
                if (Configure::read('Security.require_password_confirmation')) {
                    $currentPasswordError = false;
                    if (!empty($this->request->data['User']['current_password'])) {
                        $hashed = $this->User->verifyPassword($this->Auth->user('id'), $this->request->data['User']['current_password']);
                        if (!$hashed) {
                            $abortPost = true;
                            $currentPasswordError = __('Incorrect password');
                            if (!$isOvermindAjax) {
                                $this->Flash->error('Invalid password. Please enter your current password to continue.');
                            }
                        }
                        unset($this->request->data['User']['current_password']);
                    } else {
                        $abortPost = true;
                        $currentPasswordError = __('Please enter your current password to continue.');
                        if (!$isOvermindAjax) {
                            $this->Flash->info('Please enter your current password to continue.');
                        }
                    }
                    if ($abortPost && $isOvermindAjax) {
                        return $jsonResponse(array(
                            'success' => false,
                            'errors' => array('current_password' => $currentPasswordError),
                        ));
                    }
                    if ($abortPost && $this->_isRest()) {
                        return $this->RestResponse->saveFailResponse('Users', 'admin_edit', $id, array('current_password' => $currentPasswordError), $this->response->type());
                    }
                }
            }
            if (!$this->_isSiteAdmin() && !$abortPost) {
                $organisation = $this->User->Organisation->find('first', array(
                    'conditions' => array('Organisation.id' => $userToEdit['User']['org_id']),
                    'recursive' => -1
                ));
                if (!empty($organisation['Organisation']['restricted_to_domain'])) {
                    $abortPost = true;
                    $email = (string)($this->request->data['User']['email'] ?? $userToEdit['User']['email']);
                    foreach ($organisation['Organisation']['restricted_to_domain'] as $restriction) {
                        if (
                            strlen($email) > strlen($restriction) &&
                            substr($email, (-1 * strlen($restriction))) === $restriction &&
                            in_array($email[strlen($email) - strlen($restriction) -1], array('@', '.'))
                        ) {
                            $abortPost = false;
                        }
                    }
                    if ($abortPost) {
                        $domainError = __('Invalid e-mail domain. Your user is restricted to creating users for the following domain(s): ') . implode(', ', $organisation['Organisation']['restricted_to_domain']);
                        if ($isOvermindAjax) {
                            return $jsonResponse(array(
                                'success' => false,
                                'errors' => array('email' => $domainError),
                            ));
                        }
                        if ($this->_isRest()) {
                            return $this->RestResponse->saveFailResponse('Users', 'admin_edit', $id, array('email' => $domainError), $this->response->type());
                        }
                        $this->Flash->error($domainError);
                    }
                }
            }
            if (!$abortPost) {
                $this->request->data['User']['id'] = $id;
                $this->request->data = $this->__keepUnchangedExternalAuthKey($this->request->data, $mayReadExternalAuthKey);
                if (!isset($this->request->data['User']['email'])) {
                    $this->request->data['User']['email'] = $userToEdit['User']['email'];
                }
                if (isset($this->request->data['User']['role_id']) && !array_key_exists($this->request->data['User']['role_id'], $syncRoles)) {
                    $this->request->data['User']['server_id'] = 0;
                }
                $fields = [];
                $blockedFields = array('id', 'invited_by', 'date_modified', 'totp', 'hotp_counter');
                if (!$this->_isSiteAdmin()) {
                    $blockedFields[] = 'org_id';
                    $blockedFields[] = 'sub';
                }
                if (!$this->__canChangeLogin()) {
                    $blockedFields[] = 'email';
                }
                if (!$this->__canChangePassword()) {
                    $blockedFields[] = 'enable_password';
                    $blockedFields[] = 'change_pw';
                }
                foreach (array_keys($this->request->data['User']) as $field) {
                    if (in_array($field, $blockedFields)) {
                        continue;
                    }
                    if ($field != 'password') {
                        $fields[] = $field;
                    }
                }
                if (
                    (!empty($this->request->data['User']['enable_password']) || $this->_isRest()) &&
                    !empty($this->request->data['User']['password']) &&
                    $this->__canChangePassword()
                ) {
                    $fields[] = 'password';
                    $fields[] = 'last_pw_change';
                    $this->request->data['User']['last_pw_change'] = time();
                    if ($this->_isRest() && !isset($this->request->data['User']['confirm_password'])) {
                        $this->request->data['User']['confirm_password'] = $this->request->data['User']['password'];
                        $fields[] = 'confirm_password';
                    }
                }
                if (!$this->_isRest()) {
                    $fields[] = 'role_id';
                }
                if (!$this->_isSiteAdmin() && isset($this->request->data['User']['role_id'])) {
                    $chosenRole = $this->User->Role->find('first', [
                        'conditions' => ['id' => $this->request->data['User']['role_id']],
                    ]);
                    if (
                        empty($chosenRole) ||
                        (
                            ($chosenRole['Role']['id'] != $allowedRole) &&
                            ($chosenRole['Role']['perm_site_admin'] == 1 ||
                            $chosenRole['Role']['perm_regexp_access'] == 1 ||
                            $chosenRole['Role']['perm_sync'] == 1) ||
                            $chosenRole['Role']['restricted_to_site_admin'] == 1
                        )
                    ) {
                        throw new Exception('You are not authorised to assign that role to a user.');
                    }
                }
                $fields[] = 'date_modified'; // time will be inserted in `beforeSave` action

                $fieldsOldValues = $this->User->find('first', [
                    'recursive' => -1,
                    'conditions' => ['id' => $id],
                ])['User'];

                if ($this->User->save($this->request->data, true, $fields)) {
                    // newValues to array
                    $fieldsNewValues = array();
                    foreach ($fields as $field) {
                        if ($field === 'date_modified') {
                            continue;
                        }
                        if ($field !== 'confirm_password') {
                            $newValue = $this->data['User'][$field];
                            if (is_array($newValue)) {
                                $newValueStr = '';
                                $cP = 0;
                                foreach ($newValue as $newValuePart) {
                                    if ($cP < 2) {
                                        $newValueStr .= '-' . $newValuePart;
                                    } else {
                                        $newValueStr = $newValuePart . $newValueStr;
                                    }
                                    $cP++;
                                }
                                $fieldsNewValues[$field] = $newValueStr;
                            } else {
                                $fieldsNewValues[$field] = $newValue;
                            }
                        } else {
                            $fieldsNewValues[$field] = $this->data['User']['password'];
                        }
                    }
                    // compare
                    $fieldsResult = array();
                    foreach ($fields as $field) {
                        if ($field === 'date_modified') {
                            continue;
                        }
                        if (isset($fieldsOldValues[$field]) && $fieldsOldValues[$field] != $fieldsNewValues[$field]) {
                            if ($field != 'confirm_password' && $field != 'enable_password') {
                                $fieldsResult[$field] = array($fieldsOldValues[$field], $fieldsNewValues[$field]);
                            }
                        }
                    }
                    $user = $this->User->find('first', array(
                        'recursive' => -1,
                        'conditions' => array('User.id' => $this->User->id)
                    ));
                    $this->User->extralog($this->Auth->user(), "edit", "user", $fieldsResult, $user);
                    if ($this->_isRest()) {
                        $user['User']['password'] = '******';
                        if (!empty($user['User']['totp'])) {
                            $user['User']['totp'] = '******';
                        }
                        $user = $this->__maskExternalAuthKey($user);
                        return $this->RestResponse->viewData($user, $this->response->type());
                    } elseif ($isOvermindAjax) {
                        $this->Flash->success(__('The user has been saved'));
                        return $jsonResponse(array('success' => true, 'message' => __('The user has been saved')));
                    } else {
                        $this->Flash->success(__('The user has been saved'));
                        $this->redirect(array('action' => 'view', $this->User->id));
                    }
                } else {
                    if ($this->_isRest()) {
                        return $this->RestResponse->saveFailResponse('Users', 'admin_edit', $id, $this->User->validationErrors, $this->response->type());
                    } elseif ($isOvermindAjax) {
                        return $jsonResponse(array(
                            'success' => false,
                            'message' => __('The user could not be saved. Please, try again.'),
                            'errors' => $this->User->validationErrors,
                        ));
                    } else {
                        $this->Flash->error(__('The user could not be saved. Please, try again.'));
                    }
                }
            }
        } else {
            if ($this->_isRest()) {
                return $this->RestResponse->describe('Users', 'admin_edit', $id, $this->response->type());
            }
            if (!$this->_isSiteAdmin() && $this->Auth->user('org_id') != $userToEdit['User']['org_id']) {
                $this->redirect(array('controller' => 'users', 'action' => 'index', 'admin' => true));
            }
            $this->request->data = $userToEdit;
            if (!$mayReadExternalAuthKey) {
                $this->request->data['User']['external_auth_key'] = '';
            }
            if ($this->request->is('ajax')) {
                // Body-only fragment for the Overmind "Edit user" modal.
                $this->layout = false;
            }
        }
        if ($this->_isSiteAdmin()) {
            $orgs = $this->User->Organisation->find('list', array(
                    'conditions' => array('local' => 1),
                    'order' => array('lower(name) asc')
            ));
        } else {
            $orgs = array();
        }
        $this->loadModel('Server');
        $this->set('complexity', !empty(Configure::read('Security.password_policy_complexity')) ? Configure::read('Security.password_policy_complexity') : $this->Server->serverSettings['Security']['password_policy_complexity']['value']);
        $this->set('length', !empty(Configure::read('Security.password_policy_length')) ? Configure::read('Security.password_policy_length') : $this->Server->serverSettings['Security']['password_policy_length']['value']);
        $conditions = array();
        if (!$this->_isSiteAdmin()) {
            $conditions['Server.org_id LIKE'] = $this->Auth->user('org_id');
        }
        $temp = $this->Server->find('all', array('conditions' => $conditions, 'recursive' => -1, 'fields' => array('id', 'name', 'url')));
        $servers = array(0 => 'Not bound to a server');
        foreach ($temp as $t) {
            if (!empty($t['Server']['name'])) {
                $servers[$t['Server']['id']] = $t['Server']['name'];
            } else {
                $servers[$t['Server']['id']] = $t['Server']['url'];
            }
        }
        $this->set('servers', $servers);
        $this->set('orgs', $orgs);
        $this->set('id', $id);
        $this->set(compact('roles', 'syncRoles'));
        $this->set('canChangeLogin', $this->__canChangeLogin());
        $this->set('canChangePassword', $this->__canChangePassword());
        $this->set('canFetchPgpKey', $this->__canFetchPgpKey());
    }

    public function admin_delete($id = null)
    {
        if ($this->request->is('post') || $this->request->is('delete')) {
            $user = $this->User->find('first', array(
                'conditions' => $this->__adminFetchConditions($id),
                'recursive' => -1,
                'contain' => array('Role')
            ));
            if (empty($user)) {
                throw new NotFoundException(__('Invalid user'));
            }
            if ($this->User->delete($id)) {
                $fieldsDescrStr = 'User (' . $id . '): ' . $user['User']['email'];
                $this->User->extralog($this->Auth->user(), "delete", $fieldsDescrStr, '');
                if ($this->_isRest()) {
                    return $this->RestResponse->saveSuccessResponse('User', 'admin_delete', $id, $this->response->type(), 'User deleted.');
                } else {
                    $this->Flash->success(__('User deleted'));
                    $this->redirect(array('action' => 'index'));
                }
            }
            $this->Flash->error(__('User was not deleted'));
            $this->redirect(array('action' => 'index'));
        } else {
            if ($this->request->is('ajax') && !$this->_isRest()) {
                $user = $this->User->find('first', array(
                    'conditions' => $this->__adminFetchConditions($id),
                    'recursive' => -1,
                    'fields' => array('User.id', 'User.email'),
                ));
                if (empty($user)) {
                    throw new NotFoundException(__('Invalid user'));
                }
                $this->layout = false;
                $this->set('targetUser', $user);
                return $this->render('/Users/ajax/user_delete_confirmation');
            }
            $this->set(
                'question',
                __('Are you sure you want to delete the user? It is highly recommended to never delete users but to disable them instead.')
            );
            $this->set('title', __('Delete user'));
            $this->set('actionName', 'Delete');
            $this->render('/genericTemplates/confirm');
        }
    }

    public function admin_massToggleField($fieldName, $enabled)
    {
        if (!in_array($fieldName, ['disabled', 'autoalert'], true)) {
            throw new MethodNotAllowedException(__('The field `%s` cannot be toggled', $fieldName));
        }
        if ($this->request->is(['post', 'put'])) {
            $jsonIds = $this->request->data['User']['user_ids'];
            $ids = $this->_jsonDecode($jsonIds);
            $users = $this->User->find('all', [
                'conditions' => $this->__adminFetchConditions($ids),
                'recursive' => -1,
                'fields' => ['id', $fieldName],
                'contain' => array('Role')
            ]);
            if (empty($users)) {
                throw new NotFoundException(__('Invalid users'));
            }
            $count = 0;
            foreach ($users as $user) {
                if ($user['User'][$fieldName] != $enabled) {
                    $this->User->updateField($user['User'], $fieldName, $enabled);
                    $count++;
                }
            }
            if ($count > 0) {
                $message = __('%s users got their field `%s` %s', $count, $fieldName, $enabled ? __('enabled') : __('disabled'));
            } else {
                $message = __('All users have already their field `%s` %s', $fieldName, $enabled ? __('enabled') : __('disabled'));
            }
            if ($this->_isRest()) {
                return $this->RestResponse->saveSuccessResponse('User', 'admin_massToggleField', 'selected', $this->response->type(), $message);
            } else {
                if ($count > 0) {
                    $this->Flash->success($message);
                } else {
                    $this->Flash->info($message);
                }
                $this->redirect('/admin/users/index');
            }
        }
    }

    public function login()
    {
        // A header-authenticated user still reaches _postlogin() below
        if (Configure::read('Plugin.CustomAuth_enable') && Configure::read('Plugin.CustomAuth_required') && !$this->Auth->user()) {
            $authName = Configure::read('Plugin.CustomAuth_name') ?: __('External authentication');
            throw new ForbiddenException(__('%s is the only way to log in to this instance. Contact your MISP support for additional information at: %s', $authName, Configure::read('MISP.contact')));
        }
        $oldHash = false;
        $email = $this->request->data['User']['email'] ?? null;
        $isFormSubmission = !$this->request->is('get') && $email !== null;
        if ($isFormSubmission) {
            $this->Bruteforce = ClassRegistry::init('Bruteforce');
            if (!$this->Bruteforce->acceptsUsername($email)) {
                throw new BadRequestException(__('Invalid username or password, try again'));
            }
            if (!empty($email) && $this->Bruteforce->isBlocklisted($email)) {
                $expire = Configure::check('SecureAuth.expire') ? Configure::read('SecureAuth.expire') : 300;
                throw new ForbiddenException('You have reached the maximum number of login attempts. Please wait ' . $expire . ' seconds and try again.');
            }
            // bcrypt throws on a NUL byte, and Cake hashes only for unknown accounts
            $password = $this->request->data['User']['password'] ?? null;
            if (is_string($password) && strpos($password, "\0") !== false) {
                $this->request->data['User']['password'] = '';
            }
            $unauth_user = $this->User->find('first', [
                'conditions' => ['User.email' => $email],
                'fields' => ['User.email', 'User.password', 'User.totp', 'User.hotp_counter', 'User.disabled'],
                'recursive' => -1,
            ]);
            // The collation also matches accent and width variants, each counted
            // apart by the lockout: those fail as an unknown account would.
            if (
                $unauth_user &&
                isset($this->Auth->authenticate['Form']) &&
                $this->Bruteforce->usernameKey($email) !==
                $this->Bruteforce->usernameKey($unauth_user['User']['email'])
            ) {
                $this->Auth->authenticate['Form']['scope'] = ['User.id' => 0];
                $this->Auth->constructAuthenticate();
            }
            if ($unauth_user) {
                // Check the length of the user's authkey match old format. This can be removed in future.
                $userPass = $unauth_user['User']['password'];
                if (!empty($userPass) && strlen($userPass) === 40) {
                    $oldHash = true;
                    unset($this->Auth->authenticate['Form']['passwordHasher']); // use default password hasher
                    $this->Auth->constructAuthenticate();
                }
                // user has TOTP token, check creds and redirect to TOTP validation
                if (!Configure::read('Security.otp_disabled')) {
                    if (!empty($unauth_user['User']['totp']) && !$unauth_user['User']['disabled'] && class_exists('\OTPHP\TOTP')) {
                        $user = $this->Auth->identify($this->request, $this->response);
                        if ($user && !$user['disabled']) {
                            $this->Session->write('otp_user', $user);
                            return $this->redirect('otp');
                        }
                    }
                }
            }
        }
        // if instance requires email OTP
        if (!$this->request->is(['get']) && Configure::read('Security.email_otp_enabled')) {
            $user = $this->Auth->identify($this->request, $this->response);
            if ($user && !$user['disabled']) {
              $this->Session->write('email_otp_user', $user);
              return $this->redirect('email_otp');
            }
        }
        $formLoginEnabled = isset($this->Auth->authenticate['Form']);
        $this->set('formLoginEnabled', $formLoginEnabled);

        // The Apache login identifies the user from the environment on any request, GET included
        $identified = null;
        if (isset($this->Auth->authenticate['Apache'])) {
            $identified = $this->Auth->identify($this->request, $this->response);
            if ($identified && $this->_pluginLoginRequiresOtp($identified)) {
                return;
            }
        }
        if ($this->Auth->login($identified ?: null)) {
            if ($oldHash) {
                // Convert old style password hash to blowfish
                $passwordToSave = $this->request->data['User']['password'];
                // Password is converted to hashed form automatically
                $this->User->save(['id' => $this->Auth->user('id'), 'password' => $passwordToSave], false, ['password']);
            }
            // login was successful, do everything that is needed such as logging and more:
            $this->_postlogin();
        } else {
            // don't display authError before first login attempt
            if (str_replace("//", "/", $this->webroot . $this->Session->read('Auth.redirect')) == $this->webroot && $this->Session->read('Message.auth.0.message') == $this->Auth->authError) {
                $this->Session->delete('Message.auth');
            }
            // Login was failed, do everything that is needed such as blocklisting, logging and more
            // Also don't display "invalid user" before first login attempt
            if ($isFormSubmission) {
                $this->Flash->error(__('Invalid username or password, try again'));
                $this->Bruteforce->insert($email);
            }

            $this->User->init();
        }
    }

    private function _postlogin()
    {
        $authUser = $this->Auth->user();

        if (empty($authUser['disabled'])) {
            $this->User->extralog($authUser, "login");
        }

        $this->User->Behaviors->disable('SysLogLogable.SysLogLogable');
        $user = $this->User->find('first', array(
            'conditions' => array(
                'User.id' => $authUser['id'],
            ),
            'fields' => ['User.id', 'User.current_login', 'User.last_login'],
            'recursive' => -1
        ));
        // update login timestamp and welcome user
        if (empty($authUser['disabled'])) {
            $updatedUser = $this->User->updateLoginTimes($user['User']);
            if ($updatedUser) {
                $user['User'] = $updatedUser['User'];
            }
        }
        $this->User->Behaviors->enable('SysLogLogable.SysLogLogable');

        // Show the last login timestamp (which was updated by updateLoginTimes)
        $lastUserLogin = $user['User']['last_login'];
        if ($lastUserLogin) {
            $readableDatetime = (new DateTime())->setTimestamp($lastUserLogin)->format('D, d M y H:i:s O'); // RFC822
            $this->Flash->info(__('Welcome! Last login was on %s', $readableDatetime));
        } else {
            // Brand new account: arm the onboarding tour
            $this->User->UserSetting->setSettingInternal(
                $authUser['id'], 'onboarding_pending', true
            );
        }

        // Mirror the marker into the session so that rendering a page costs a
        // session lookup rather than a query.
        $onboardingPending = $this->User->UserSetting->getValueForUser(
            $authUser['id'], 'onboarding_pending'
        );
        if (!empty($onboardingPending)) {
            $this->Session->write('Overmind.onboarding_pending', true);
        }

        if (Configure::read('Security.alert_on_suspicious_logins')) {
            try {
                // there are reasons to believe there is evil happening, suspicious. Inform user and (org)admins.
                $suspiciousnessReason = $this->User->UserLoginProfile->_isSuspicious();
                if ($suspiciousnessReason) {
                    // raise an alert (the SIEM component should ensure (org)admins are informed)
                    $this->loadModel('Log');
                    $this->Log->createLogEntry($authUser, 'auth_alert', 'User', $authUser['id'], 'Suspicious login.', $suspiciousnessReason);
                    // Line below commented out to NOT inform user/org admin of the suspicious login.
                    // The reason is that we want to prevent other user actions cause trouble.
                    // However this also means we're sitting on data that could be used to detect new evil logins.
                    // As we're generating alerts, the sysadmin should be keeping an eye on these
                    // $this->User->UserLoginProfile->email_suspicious($user, $suspiciousness_reason);
                }
                // verify UserLoginProfile trust status and perform informative actions
                if (!$this->User->UserLoginProfile->_isTrusted()) {
                    // send email to inform the user
                    $this->User->UserLoginProfile->emailNewLogin($authUser);
                }
            } catch (Exception $e) {
                // At first login after code update and before DB schema update we might end up with problems.
                // Just catch it cleanly here to prevent problems.
                $this->log($e->getMessage(), LOG_WARNING);
            }
        }

        // no state changes are ever done via GET requests, so it is safe to return to the original page:
        $this->redirect($this->Auth->redirectUrl());
    }

    public function routeafterlogin()
    {
        // Events list
        $url = $this->Session->consume('pre_login_requested_url') ?? '';

        // Decode before validating and redirect what comes back: '/%2f%2fevil'
        // must not become '//evil' after the check has run.
        App::uses('InternalRedirectValidator', 'Tools');
        $url = InternalRedirectValidator::sanitize(rawurldecode($url));
        
        if (!empty(Configure::read('MISP.forceHTTPSforPreLoginRequestedURL')) && !empty($url)) {
            if (substr($url, 0, 7) === "http://") {
                $url = sprintf('https://%s', substr($url, 7));
            }
        }
        if (empty($url)) {
            // The stored homepage is the same kind of value as the session URL
            // above and gets the same check - a leading '/' alone let
            // '//attacker.example' through to the Location header verbatim.
            $url = $this->User->UserSetting->getHomepagePath($this->Auth->user('id'));
            if ($url === '') {
                $url = array('controller' => 'events', 'action' => 'index');
            }
        }
        $this->redirect($url);
    }

    public function logout()
    {
        if ($this->Session->check('Auth.User')) {
            $this->User->extralog($this->Auth->user(), "logout");
        }
        if (!Configure::read('Plugin.CustomAuth_custom_logout')) {
            $this->Flash->info(__('Good-Bye'));
        }
        $user = $this->User->find('first', array(
            'conditions' => array(
                'User.id' => $this->Auth->user('id')
            ),
            'recursive' => -1
        ));
        unset($user['User']['password']);
        $user['User']['action'] = 'logout';
        $this->User->save($user['User'], true, array('id'));
        $this->Session->write('otp_secret', null);
        if ($this->Auth->user('id')) {
            $this->User->revokeSession($this->Session->id());
        }
        $this->redirect($this->Auth->logout());
    }

    public function resetauthkey($id = null, $alert = false)
    {
        if (!$this->request->is('post') && !$this->request->is('put')) {
            throw new MethodNotAllowedException(__('This functionality is only accessible via POST requests.'));
        }
        if ($id === 'me') {
            $id = $this->Auth->user('id');
            // Reset just current auth key
            $keyId = isset($this->Auth->user()['authkey_id']) ? $this->Auth->user()['authkey_id'] : null;
        } else {
            $keyId = null;
        }
        $newkey = $this->User->resetauthkey($this->Auth->user(), $id, $alert, $keyId);
        if ($newkey === false) {
            throw new MethodNotAllowedException(__('Invalid user.'));
        }
        if (!$this->_isRest()) {
            $this->Flash->success(__('New authkey generated.'));
            $this->redirect($this->referer());
        } else {
            return $this->RestResponse->saveSuccessResponse('User', 'resetauthkey', $id, $this->response->type(), 'Authkey updated: ' . $newkey);
        }
    }

    public function resetAllSyncAuthKeys()
    {
        if (!$this->request->is('post')) {
            throw new MethodNotAllowedException(__('This functionality is only accessible via POST requests.'));
        }
        $results = $this->User->resetAllSyncAuthKeysRouter($this->Auth->user());
        if ($results === true) {
            $message = __('Job initiated.');
        } else {
            $message = __('%s authkeys reset, %s could not be reset.', $results['success'], $results['fails']);
        }
        if (!$this->_isRest()) {
            $this->Flash->info($message);
            $this->redirect($this->referer());
        } else {
            return $this->RestResponse->saveSuccessResponse('User', 'resetAllSyncAuthKeys', false, $this->response->type(), $message);
        }
    }

    public function histogram($selected = null)
    {
        $user = $this->_closeSession();
        if ($selected == '[]') {
            $selected = null;
        }
        $selectedTypes = array();
        if ($selected) {
            $selectedTypes = $this->_jsonDecode($selected);
        }
        if (!$this->_isSiteAdmin() && !empty(Configure::read('Security.hide_organisation_index_from_users'))) {
            $org_ids = array($user['org_id']);
        } else {
            $org_ids = $this->User->Event->find('column', array(
                'fields' => array('Event.orgc_id'),
                'unique' => true,
            ));
        }
        $orgs_temp = $this->User->Organisation->find('list', array(
            'fields' => array('Organisation.id', 'Organisation.name'),
            'conditions' => array('Organisation.id' => $org_ids)
        ));
        $orgs = array(0 => 'All organisations') + $orgs_temp;
        $conditions = array('Attribute.deleted' => 0);
        if ($selected) {
            $conditions['Attribute.type'] = $selectedTypes;
        }
        $allTypes = $this->User->Event->Attribute->find('all', array(
            'recursive' => -1,
            'fields' => array('Attribute.type', 'COUNT(*) as num_types'),
            'group' => array('Attribute.type'),
            'conditions' => $conditions,
            'order' => false
        ));
        $counts = array(0 => Hash::combine($allTypes, '{n}.Attribute.type', '{n}.0.num_types'));
        if (!empty($orgs_temp)) {
            $conditions['Event.orgc_id'] = array_keys($orgs_temp);
            $orgTypes = $this->User->Event->Attribute->find('all', array(
                'recursive' => -1,
                'fields' => array('Event.orgc_id', 'Attribute.type', 'COUNT(*) as num_types'),
                'group' => array('Event.orgc_id', 'Attribute.type'),
                'joins' => array(
                    array(
                        'table' => 'events',
                        'alias' => 'Event',
                        'type' => 'INNER',
                        'conditions' => array(
                            'Attribute.event_id = Event.id'
                        )
                    )
                ),
                'conditions' => $conditions,
                'order' => false
            ));
            foreach ($orgTypes as $row) {
                $counts[$row['Event']['orgc_id']][$row['Attribute']['type']] = $row[0]['num_types'];
            }
        }
        $data = array();
        $max = 1;
        foreach ($orgs as $org_id => $org_name) {
            $temp = $counts[$org_id] ?? array();
            $total = 0;
            foreach ($temp as $v) {
                $v = (int) $v;
                if ($v > $max) {
                    $max = $v;
                }
                $total += $v;
            }
            $data[$org_id] = [
                'data' => $temp,
                'org_name' => $org_name,
                'total' => $total,
            ];
        }
        uasort($data, function ($a, $b) {
            return $b['total'] - $a['total'];
        });
        $data = array_values($data);

        if ($this->_isRest()) {
            return $this->RestResponse->viewData($data, $this->response->type());
        }

        $this->set('data', $data);
        $this->set('max', $max);
        $this->set('selectedTypes', $selectedTypes);

        // Nice graphical histogram
        $sigTypes = array_keys($this->User->Event->Attribute->typeDefinitions);
        App::uses('ColourPaletteTool', 'Tools');
        $paletteTool = new ColourPaletteTool();
        $colours = $paletteTool->createColourPalette(count($sigTypes));
        $typeDb = array();
        foreach ($sigTypes as $k => $type) {
            $typeDb[$type] = $colours[$k];
        }

        $this->set('typeDb', $typeDb);
        $this->set('sigTypes', $sigTypes);
        $this->layout = false;
    }

    public function terms()
    {
        if ($this->request->is('post') || $this->request->is('put')) {
            $this->User->updateField($this->Auth->user(), 'termsaccepted', true);
            $this->Flash->success(__('You accepted the Terms and Conditions.'));
            $this->redirect(array('action' => 'routeafterlogin'));
        }

        $termsFile = Configure::read('MISP.terms_file');
        if (empty($termsFile)) {
            throw new NotFoundException(__("MISP Terms and Conditions are not defined"));
        }

        $termsDownload = (bool)Configure::read('MISP.terms_download');
        if (!$termsDownload) {
            $termsFilePath = APP . 'files' . DS . 'terms' . DS .  basename($termsFile);
            try {
                $termsContent = FileAccessTool::readFromFile($termsFilePath);
            } catch (Exception $e) {
                $termsContent = false;
            }
            $this->set("termsContent", $termsContent);
        }

        $this->set("termsDownload", $termsDownload);
        $this->set('termsaccepted', $this->Auth->user('termsaccepted'));
    }

    public function downloadTerms()
    {
        $termsFile = Configure::read('MISP.terms_file');
        if (empty($termsFile)) {
            throw new NotFoundException(__("MISP Terms and Conditions are not defined"));
        }

        $termsFilePath = APP . 'files' . DS . 'terms' . DS . basename($termsFile);
        $this->response->file($termsFilePath, ['download' => true, 'name' => $termsFile]);
        return $this->response;
    }

    public function admin_quickEmail($user_id)
    {
        $user = $this->User->find('first', array(
            'conditions' => $this->__adminFetchConditions($user_id, $edit=False),
            'recursive' => -1,
            'contain' => array('Role')
        ));
        $error = false;
        if (empty($user)) {
            $error = 'Invalid user.';
        }
        if (!$error && $user['User']['disabled']) {
            $error = 'Cannot send an e-mail to this user as the account is disabled.';
        }
        $encryption = false;
        if (!$error && !empty($user['User']['gpgkey'])) {
            $encryption = 'PGP';
        } elseif (!$error && !empty($user['User']['certif_public'])) {
            $encryption = 'SMIME';
        }
        $this->set('encryption', $encryption);
        if ($this->request->is('ajax')) {
            // Body-only fragment for the Overmind "Send email" modal.
            $this->layout = false;
        }
        if (!$error && !$encryption && (Configure::read('GnuPG.onlyencrypted') || Configure::read('GnuPG.bodyonlyencrypted'))) {
            $error = 'No encryption key found for the user and the instance posture blocks non encrypted e-mails from being sent.';
        }
        if ($error) {
            if ($this->_isRest()) {
                return $this->RestResponse->saveFailResponse('Users', 'admin_quickEmail', false, $error, $this->response->type());
            } else {
                $this->Flash->error($error);
                $this->redirect('/admin/users/view/' . $user_id);
            }
        }
        if ($this->request->is('post')) {
            if (!isset($this->request->data['User'])) {
                $this->request->data = array('User' => $this->request->data);
            }
            if (empty($this->request->data['User']['subject']) || empty($this->request->data['User']['body'])) {
                $message = 'Both the subject and the body have to be set.';
                if ($this->_isRest()) {
                    throw new MethodNotAllowedException($message);
                } else {
                    $this->Flash->error($message);
                    $this->redirect('/admin/users/quickEmail/' . $user_id);
                }
            }
            $result = $this->User->sendEmail($user, $this->request->data['User']['body'], false, $this->request->data['User']['subject']);
            if ($this->_isRest()) {
                if ($result) {
                    return $this->RestResponse->saveSuccessResponse('User', 'admin_quickEmail', $id, $this->response->type(), 'User deleted.');
                } else {
                    return $this->RestResponse->saveFailResponse('Users', 'admin_quickEmail', false, $this->User->validationErrors, $this->response->type());
                }
            } else {
                if ($result) {
                    $this->Flash->success('Email sent.');
                } else {
                    $this->Flash->error('Could not send e-mail.');
                }
                $this->redirect('/admin/users/view/' . $user_id);
            }
        } elseif ($this->_isRest()) {
            return $this->RestResponse->describe('Users', 'admin_quickEmail', false, $this->response->type());
        }
        $this->set('encryption', $encryption);
        $this->set('user', $user);
    }

    public function admin_email($isPreview=false)
    {
        $temp = $this->User->find('all', array(
            'recursive' => -1,
            'fields' => array('id', 'email', 'Organisation.name'),
            'order' => array('email ASC'),
            'conditions' => $this->__emailRecipientScope(),
            'contain' => array('Organisation'),
        ));
        $emails = array();
        $orgName = array();
        // save all the emails of the users and set it for the dropdown list in the form
        foreach ($temp as $user) {
            $emails[$user['User']['id']] = $user['User']['email'];
            $orgName[$user['Organisation']['id']] = $user['Organisation']['name'];
        }

        if ($this->request->is('ajax') && !$this->_isRest()) {
            $this->layout = false;
        }

        $isPostOrPut = $this->request->is('post') || $this->request->is('put');

        // harvest parameters
        if ($isPostOrPut) {
            $posted = $this->request->data['User'];
            $recipient = $posted['recipient'] ?? null;
            $recipientEmailList = $posted['recipientEmailList'] ?? null;
            $orgNameList = $posted['orgNameList'] ?? null;
        } else {
            $recipient = isset($this->params['named']['recipient']) ? $this->params['named']['recipient'] : null;
            $recipientEmailList = isset($this->params['named']['recipientEmailList']) ? $this->params['named']['recipientEmailList'] : null;
            $orgNameList = isset($this->params['named']['orgNameList']) ? $this->params['named']['orgNameList'] : null;
        }
        $conditions = $this->__emailRecipientConditions(
            $recipient,
            $recipientEmailList,
            $orgNameList
        );

        // Allow to mimic real form post
        if ($isPreview) {
            $users = $this->User->find('list', array('recursive' => -1, 'order' => array('email ASC'), 'conditions' => $conditions, 'fields' => array('email')));
            $this->set('emails', $users);
            $this->set('emailsCount', count($users));
            $this->render('ajax/emailConfirmTemplate');
        } else {
            $users = $this->User->find('all', array('recursive' => -1, 'order' => array('email ASC'), 'conditions' => $conditions));
            // User has filled in his contact form, send out the email.
            if ($isPostOrPut) {
                $action = $this->request->data['User']['action'] ?? null;
                $replacePassword = (is_int($action) || is_string($action)) &&
                    in_array((string)$action, array('1', '2'), true);
                $this->request->data['User']['message'] = $this->__replaceEmailVariables($this->request->data['User']['message']);
                $failures = '';
                foreach ($users as $user) {
                    $password = $this->User->generateRandomPassword();
                    $body = str_replace('$password', $password, $this->request->data['User']['message']);
                    $body = str_replace('$username', $user['User']['email'], $body);
                    $result = $this->User->sendEmail($user, $body, false, $this->request->data['User']['subject']);
                    // if sending successful and action was a password change, update the user's password.
                    if ($result && $replacePassword) {
                        $this->User->id = $user['User']['id'];
                        $this->User->saveField('password', $password);
                        $this->User->saveField('change_pw', '1');
                    }
                    if (!$result) {
                        if ($failures != '') {
                            $failures .= ', ';
                        }
                        $failures .= $user['User']['email'];
                    }
                }
                if ($failures != '') {
                    $this->Flash->success(__('E-mails sent, but failed to deliver the messages to the following recipients: ' . $failures));
                } else {
                    $this->Flash->success(__('E-mails sent.'));
                }
                if (!$this->_isRest()) {
                    $this->redirect('/admin/users/index');
                }
            }

            $this->set('users', $temp);
            $this->set('recipientEmail', $emails);
            $this->set('orgName', $orgName);
            $this->set('org', Configure::read('MISP.org'));
            $textsToFetch = array('newUserText', 'passwordResetText');
            $this->loadModel('Server');
            foreach ($textsToFetch as $text) {
                $value = Configure::read('MISP.' . $text);
                if (!$value) {
                    $value = $this->Server->serverSettings['MISP'][$text]['value'];
                }
                $this->set($text, $value);
            }
        }
    }

    public function initiatePasswordReset($id, $firstTime = false)
    {
        $user = $this->User->find('first', array(
            'conditions' => $this->__adminFetchConditions($id),
            'recursive' => -1,
            'contain' => array('Role')
        ));
        if (empty($user)) {
            throw new NotFoundException(__('Invalid user'));
        }
        if ($this->request->is('post')) {
            if (isset($this->request->data['User']['firstTime'])) {
                $firstTime = $this->request->data['User']['firstTime'];
            }
            if (!$this->_isRest()) {
                // Redirect back with a flash message instead of the raw JSON
                $success = $this->User->initiatePasswordReset($user, $firstTime, true);
                if ($success) {
                    $this->Flash->success(__('New credentials have been generated and sent to the user.'));
                } else {
                    $this->Flash->error(__('There was an error notifying the user. Their credentials were not altered.'));
                }
                $this->redirect($this->referer());
            }
            return new CakeResponse($this->User->initiatePasswordReset($user, $firstTime));
        } else {
            $error = false;
            $encryption = false;
            if (!empty($user['User']['gpgkey'])) {
                $encryption = 'PGP';
            } elseif (!$error && !empty($user['User']['certif_public'])) {
                $encryption = 'SMIME';
            }
            $this->set('encryption', $encryption);
            if (!$encryption && (Configure::read('GnuPG.onlyencrypted') || Configure::read('GnuPG.bodyonlyencrypted'))) {
                $error = 'No encryption key found for the user and the instance posture blocks non encrypted e-mails from being sent.';
            }
            $this->set('error', $error);
            $this->layout = false;
            $this->set('user', $user);
            $this->set('firstTime', $firstTime);
            $this->render('ajax/passwordResetConfirmationForm');
        }
    }

    public function otp()
    {
        $user = $this->Session->read('otp_user');
        if (empty($user)) {
            $this->redirect('login');
        }
        if ($this->request->is('post') && isset($this->request->data['User']['otp'])) {
            $this->Bruteforce = ClassRegistry::init('Bruteforce');
            // Per account, not per address: only a password holder reaches this step.
            if (!$this->Bruteforce->claimOtpAttempt($user['id'])) {
                $expire = Configure::check('SecureAuth.expire') ? Configure::read('SecureAuth.expire') : 300;
                throw new ForbiddenException('You have reached the maximum number of login attempts. Please wait ' . $expire . ' seconds and try again.');
            }
            $secret = $user['totp'];
            $totp = $this->__createTotp($secret);
            $now = time();
            if ($totp->verify(trim($this->request->data['User']['otp']), $now) && $this->__claimTotpStep($user['id'], $totp, $now)) {
                // OTP is correct, we login the user with CakePHP
                $this->Bruteforce->clearOtpAttempts($user['id']);
                $this->Session->delete('otp_user');
                $this->Auth->login($user);
                $this->_postlogin();
            } elseif (isset($user['hotp_counter']) && $this->__consumeHotp($user['id'], trim($this->request->data['User']['otp']))) {
                $this->Bruteforce->clearOtpAttempts($user['id']);
                $this->Session->delete('otp_user');
                $this->Auth->login($user);
                $this->_postlogin();
            } else {
                $this->Flash->error(__("The OTP is incorrect or has expired"));
                $fieldsDescrStr = 'User (' . $user['id'] . '): ' . $user['email']. ' wrong OTP token';
                $this->User->extralog($user, "login_fail", $fieldsDescrStr, '');
                $this->request->data['User']['otp'] = '';
            }
        }
        // GET Request or wrong OTP, just show the form
        $this->set('totp', $user['totp']? true : false);
        $this->set('hotp_counter', $user['hotp_counter']);
        $this->set('otpEmail', $user['email']);
    }

    /**
     * A TOTP code is valid for its whole period; remember the period it was spent
     * in so the same code cannot log in a second time.
     */
    private function __claimTotpStep($userId, \OTPHP\TOTP $totp, $timestamp)
    {
        $step = intdiv($timestamp - $totp->getEpoch(), $totp->getPeriod());
        $key = 'misp:otp:totp_used:' . $userId . ':' . $step;
        return (bool)RedisTool::init()->set($key, 1, ['nx', 'ex' => 3 * $totp->getPeriod()]);
    }

    /**
     * @param string|null $secret null generates a new secret
     * @return \OTPHP\TOTP
     */
    private function __createTotp($secret = null)
    {
        // Instances that have not re-run composer may still be on otphp 10,
        // which has neither createFromSecret() nor a clock parameter.
        if (
            !method_exists('\OTPHP\TOTP', 'createFromSecret') ||
            !interface_exists('\Psr\Clock\ClockInterface')
        ) {
            return \OTPHP\TOTP::create($secret);
        }
        App::uses('SystemClock', 'Tools');
        $clock = new SystemClock();
        if ($secret === null) {
            return \OTPHP\TOTP::generate($clock);
        }
        return \OTPHP\TOTP::createFromSecret($secret, $clock);
    }

    /**
     * Verify a paper token against the stored counter, not the one cached in the
     * session at password time, and burn it under a lock so it works only once.
     */
    private function __consumeHotp($userId, $otp)
    {
        $redis = RedisTool::init();
        $lock = 'misp:otp:hotp_lock:' . $userId;
        if (!$redis->set($lock, 1, ['nx', 'ex' => 10])) {
            return false;
        }
        try {
            $stored = $this->User->find('first', [
                'conditions' => ['User.id' => $userId],
                'fields' => ['User.totp', 'User.hotp_counter'],
                'recursive' => -1,
            ]);
            if (empty($stored['User']['totp']) || !isset($stored['User']['hotp_counter'])) {
                return false;
            }
            $counter = (int)$stored['User']['hotp_counter'];
            $hotp = \OTPHP\HOTP::create($stored['User']['totp']);
            if (!$hotp->verify($otp, $counter)) {
                return false;
            }
            $this->User->id = $userId;
            $this->User->saveField('hotp_counter', $counter + 1);
            return true;
        } finally {
            $redis->del($lock);
        }
    }

    public function hotp()
    {
        if ($this->_isRest()) {
            throw new MethodNotAllowedException(__('Paper tokens are only shown in the web interface.'));
        }
        if (!class_exists('\OTPHP\HOTP')) {
            $this->Flash->error(__("The required PHP libraries to support OTP are not installed. Please contact your administrator to address this."));
            $this->redirect($this->referer());
        }

        $user = $this->User->find('first', array(
            'recursive' => -1,
            'conditions' => array('User.id' => $this->Auth->user('id')),
            'fields' => array(
                'totp', 'email', 'id', 'hotp_counter'
            )
        ));
        $hotp = null;
        if (!empty($user['User']['totp'])) {
            try {
                $hotp = \OTPHP\HOTP::create($user['User']['totp'], $user['User']['hotp_counter']);
            } catch (Exception $e) {
                $hotp = null;
            }
        }
        if ($hotp === null) {
            $this->Flash->error(__('Two-factor authentication is not set up for your account.'));
            $this->redirect(['action' => 'view', 'me']);
        }
        $hotp_codes = [];
        for ($i=$user['User']['hotp_counter']; $i < $user['User']['hotp_counter']+50 ; $i++) {
            $hotp_codes[$i] = $hotp->at($i);
        }
        $this->set('hotp_codes', $hotp_codes);
    }

    public function totp_new()
    {
        if (Configure::read('LinOTPAuth.enabled')) {
            $this->Flash->error(__("LinOTP is enabled for this instance. Built-in TOTP should not be used."));
            $this->redirect($this->referer());
        }
        if (!class_exists('\OTPHP\TOTP') || !class_exists('\BaconQrCode\Writer')) {
            $this->Flash->error(__("The required PHP libraries to support TOTP are not installed. Please contact your administrator to address this."));
            $this->redirect($this->referer());
        }

        // only allow the users themselves to generate a TOTP secret.
        // If TOTP is enforced they will be invited to generate it at first login
        $user = $this->User->find('first', array(
            'recursive' => -1,
            'conditions' => array('User.id' => $this->Auth->user('id')),
            'fields' => array(
                'totp', 'email', 'id'
            )
        ));
        if (empty($user)) {
            throw new NotFoundException(__('Invalid user'));
        }
        // do not allow this page to be accessed if the current already has a TOTP. Just redirect to the users details page with a Flash->error()
        if ($user['User']['totp']) {
            $this->Flash->error(__("Your account already has a TOTP. Please contact your organisational administrator to change or delete it."));
            $this->redirect($this->referer());
        }

        if ($this->request->is('get')) {
            $totp = $this->__createTotp();
            $secret = $totp->getSecret();
            $this->Session->write('otp_secret', $secret);  // Store in session, we want to create a new secret each time the totp_new() function is queried via a GET (this will not impede incorrect confirmation attempt)
        } else {
            $secret = $this->Session->read('otp_secret');  // Reload secret from session.
            if ($secret) {
                $totp = $this->__createTotp($secret);
            } else {
                $totp = $this->__createTotp();
                $secret = $totp->getSecret();
                $this->Session->write('otp_secret', $secret); // Store in session, we want to keep reusing the same QR code until the user correctly enters the generated key on their authenticator
            }
        }
        if ($this->request->is('post') && isset($this->request->data['User']['otp'])) {
            if ($totp->verify(trim($this->request->data['User']['otp']))) {
                // we know the user can generate TOTP tokens, save the new TOTP to the database
                $this->User->id = $user['User']['id'];
                $this->User->saveField('totp', $secret);
                $this->User->saveField('hotp_counter', 0);
                $this->_refreshAuth();
                $this->Flash->info(__('The OTP is correct and now active for your account.'));
                $fieldsDescrStr = 'User (' . $user['User']['id'] . '): ' . $user['User']['email']. ' TOTP token created';
                $this->User->extralog($this->Auth->user(), "update", $fieldsDescrStr, '');
                // redirect to a page that gives the next 50 HOTP
                $this->redirect(array('controller' => 'users', 'action'=> 'hotp'));
            } else {
                $this->Flash->error(__("The OTP is incorrect or has expired."));
            }
        } else {
            // GET Request, just show the form
        }
        // generate QR code with the secret
        $renderer = new \BaconQrCode\Renderer\ImageRenderer(
            new \BaconQrCode\Renderer\RendererStyle\RendererStyle(200),
            new \BaconQrCode\Renderer\Image\SvgImageBackEnd()
        );
        $writer = new \BaconQrCode\Writer($renderer);
        $totp->setLabel($user['User']['email']);
        if (Configure::read('Security.otp_issuer')) {
            $totp->setIssuer(Configure::read('Security.otp_issuer'));
        } else {
            $totp->setIssuer(Configure::read('MISP.org') . ' MISP');
        }
        $qrcode = $writer->writeString($totp->getProvisioningUri());
        $qrcode = preg_replace('/^.+\n/', '', $qrcode); // ignore first <?xml version line

        $this->set('qrcode', $qrcode);
        $this->set('secret', $secret);
        // Body-only render for the Overmind modal (opened via openModal).
        if (!$this->_isRest() && $this->request->is('ajax')) {
            $this->layout = false;
        }
    }

    public function totp_delete($id)
    {
        if ($this->request->is(['post', 'delete'])) {
            $user = $this->User->find('first', array(
                'conditions' => $this->__adminFetchConditions($id),
                'recursive' => -1,
                'contain' => array('Role')
            ));
            if (empty($user)) {
                throw new NotFoundException(__('Invalid user'));
            }
            $this->User->id = $id;
            if ($this->User->saveField('totp', null)) {
                $fieldsDescrStr = 'User (' . $id . '): ' . $user['User']['email'] . ' TOTP deleted';
                $this->User->extralog($this->Auth->user(), "update", $fieldsDescrStr, '');
                if ($this->_isRest()) {
                    return $this->RestResponse->saveSuccessResponse('User', 'totp_delete', $id, $this->response->type(), 'User TOTP deleted.');
                } else {
                    $this->Flash->success(__('User TOTP deleted'));
                    $this->redirect('/admin/users/index');
                }
            }
            $this->Flash->error(__('User TOTP was not deleted'));
            $this->redirect('/admin/users/index');
        } else {
            $this->set(
                'question',
                __('Are you sure you want to delete the TOTP of the user?')
            );
            $this->set('title', __('Delete user TOTP'));
            $this->set('actionName', 'Delete');
            $this->render('/genericTemplates/confirm');
        }
    }

    public function email_otp()
    {
        $user = $this->Session->read('email_otp_user');
        if (empty($user)) {
            $this->redirect('login');
        }
        $this->Bruteforce = ClassRegistry::init('Bruteforce');
        // Guards both branches on purpose: a blocked source must neither submit
        // another guess nor have a fresh OTP generated and mailed on its behalf.
        if ($this->Bruteforce->isBlocklisted($user['email'])) {
            $expire = Configure::check('SecureAuth.expire') ? Configure::read('SecureAuth.expire') : 300;
            throw new ForbiddenException('You have reached the maximum number of login attempts. Please wait ' . $expire . ' seconds and try again.');
        }
        $redis = RedisTool::init();
        $user_id = $user['id'];

        if ($this->request->is('post') && isset($this->request->data['User']['otp'])) {
            // Per account as in otp(): many source addresses must not share out guesses at one code
            if (!$this->Bruteforce->claimOtpAttempt($user_id)) {
                $redis->del('misp:otp:' . $user_id);
                $expire = Configure::check('SecureAuth.expire') ? Configure::read('SecureAuth.expire') : 300;
                throw new ForbiddenException('You have reached the maximum number of login attempts. Please wait ' . $expire . ' seconds and try again.');
            }
            $submitted_otp = $this->request->data['User']['otp'];
            $stored_otp = $redis->get('misp:otp:' . $user_id);
            if (
                !empty($stored_otp) && is_string($submitted_otp) && hash_equals((string)$stored_otp, trim($submitted_otp)) &&
                // only the request whose delete removed the code may use it
                $redis->del('misp:otp:' . $user_id) === 1
            ) {
                $this->Bruteforce->clearOtpAttempts($user_id);
                $this->Session->delete('email_otp_user');
                // We login the user with CakePHP
                $this->Auth->login($user);
                $this->_postlogin();
            } else {
                $this->Flash->error(__("The OTP is incorrect or has expired"));
                $fieldsDescrStr = 'User (' . $user['id'] . '): ' . $user['email']. ' wrong email OTP token';
                $this->User->extralog($user, "login_fail", $fieldsDescrStr, '');
                $this->Bruteforce->insert($user['email']);
                if ($this->Bruteforce->isBlocklisted($user['email'])) {
                    // The OTP is keyed on the user rather than on the pending login,
                    // so every parallel session of that user shares this one value.
                    // Burn it as soon as the attempt budget is spent, otherwise the
                    // sessions can outrun the counter against a still valid code.
                    $redis->del('misp:otp:' . $user_id);
                }
                $this->request->data['User']['otp'] = '';
            }
        } else {
            // GET Request

            // We check for exceptions
            $exception_list = Configure::read('Security.email_otp_exceptions');
            if (!empty($exception_list)) {
                $exceptions = explode(",", $exception_list);
                foreach ($exceptions as $exception) {
                    if ($user['email'] === trim($exception)) {
                        // We login the user with CakePHP
                        $this->Auth->login($user);
                        $this->_postlogin();
                    }
                }
            }
            $this->loadModel('Server');

            // Generating the OTP
            $digits = Configure::read('Security.email_otp_length') ?: $this->Server->serverSettings['Security']['email_otp_length']['value'];
            $otp = "";
            for ($i = 0; $i < $digits; $i++) {
                $otp .= random_int(0, 9);
            }
            // We use Redis to cache the OTP
            $redis->set('misp:otp:' . $user_id, $otp);
            $validity = Configure::read('Security.email_otp_validity') ?: $this->Server->serverSettings['Security']['email_otp_validity']['value'];
            $redis->expire('misp:otp:' . $user_id, (int)$validity * 60);

            // Email construction
            $body = Configure::read('Security.email_otp_text') ?: $this->Server->serverSettings['Security']['email_otp_text']['value'];
            $body = $this->__replaceEmailVariables($body);
            $body = str_replace('$validity', $validity, $body);
            $body = str_replace('$otp', $otp, $body);
            $body = str_replace('$ip', $this->_remoteIp(), $body);
            $body = str_replace('$username', $user['email'], $body);

            // Fetch user that contains also PGP or S/MIME keys for e-mail encryption
            $userForSendMail = $this->User->getUserById($user_id);
            $body = str_replace('\n', PHP_EOL, $body);
            $result = $this->User->sendEmail($userForSendMail, $body, false, "[" . Configure::read('MISP.org') . " MISP] Email OTP");

            if ($result) {
                $this->Flash->success(__("An email containing a OTP has been sent."));
            } else {
                $this->Flash->error(__("The email couldn't be sent, please reach out to your administrator."));
            }
        }
        $this->set('otpEmail', $user['email']);
    }

    // shows some statistics about the instance
    public function statistics($page = 'data')
    {
        $user = $this->_closeSession(true); // loading this page can take long time, so we can close session

        if (!$this->_isRest()) {
            $pages = [
                'data' => __('Usage data'),
                'orgs' => __('Organisations'),
                'users' => __('User and Organisation statistics'),
                'tags' => __('Tags'),
                'attributehistogram' => __('Attribute histogram'),
                'sightings' => __('Sightings toplists'),
                'galaxyMatrix' => __('Galaxy Matrix')
            ];
            if (!$this->_isSiteAdmin() && !empty(Configure::read('Security.hide_organisation_index_from_users'))) {
                unset($pages['orgs']);
            }

            $this->set('page', $page);
            $this->set('pages', $pages);

            // Overmind: the page is a frame whose tabs fetch each page as a fragment
            if (!$this->request->is('ajax')) {
                if (!isset($pages[$page])) {
                    throw new NotFoundException(__('Invalid page'));
                }
                return $this->render('statistics');
            }
            $this->layout = false;
        }

        if ($page === 'data') {
            $result = $this->__statisticsData($user, $this->params['named']);
        } elseif ($page === 'orgs') {
            if (!$this->_isSiteAdmin() && !empty(Configure::read('Security.hide_organisation_index_from_users'))) {
                throw new MethodNotAllowedException('This feature is currently disabled.');
            }
            $result = $this->__statisticsOrgs($this->params['named']);
        } elseif ($page === 'users') {
            $result = $this->__statisticsUsers($this->params['named']);
        } elseif ($page === 'tags') {
            $result = $this->__statisticsTags($this->params['named']);
        } elseif ($page === 'attributehistogram') {
            if ($this->_isRest()) {
                return $this->histogram($selected = null);
            } else {
                $this->render('statistics_histogram');
            }
        } elseif ($page === 'sightings') {
            $result = $this->__statisticsSightings($user, $this->params['named']);
        } elseif ($page === 'galaxyMatrix') {
            $result = $this->__statisticsGalaxyMatrix($user, $this->params['named']);
        } elseif ($page === 'activity') {
            return $this->__statisticsActivity($user);
        } else {
            throw new NotFoundException("Invalid page");
        }

        if ($this->_isRest()) {
            return $result;
        }
    }

    private function __statisticsData(array $user, $params = array())
    {
        // set all of the data up for the heatmaps
        $params = array(
            'fields' => array('id', 'name'),
            'recursive' => -1,
            'order' => ['name'],
        );
        $hideOrgs = !$user['Role']['perm_site_admin'] && !empty(Configure::read('Security.hide_organisation_index_from_users'));
        if ($hideOrgs) {
            $params['conditions'] = array('Organisation.id' => $user['org_id']);
        }
        $orgs = $this->User->Organisation->find('list', $params);

        $local_orgs_params = $params;
        $local_orgs_params['conditions']['Organisation.local'] = 1;
        $local_orgs_count = $this->User->Organisation->find('count', $local_orgs_params);

        $this->loadModel('Log');
        $year = date('Y');
        $month = date('n');
        $month = $month - 5;
        if ($month < 1) {
            $year--;
            $month = 12 + $month;
        }
        // Some additional statistics
        $this_month = strtotime('first day of this month 00:00:00');
        $this_month_date = date('Y-m-d H:i:s', $this_month);
        $stats['event_count'] = $this->User->Event->find('count', array('recursive' => -1));
        $stats['event_count_month'] = $this->User->Event->find('count', array('conditions' => array('Event.timestamp >' => $this_month), 'recursive' => -1));

        $stats['attribute_count'] = $this->User->Event->Attribute->find('count', array('conditions' => array('Attribute.deleted' => 0), 'recursive' => -1));
        $stats['attribute_count_month'] = $this->User->Event->Attribute->find('count', array('conditions' => array('Attribute.timestamp >' => $this_month, 'Attribute.deleted' => 0), 'recursive' => -1));
        $stats['attributes_per_event'] = $stats['event_count'] != 0 ? round($stats['attribute_count'] / $stats['event_count']) : 0;

        $stats['object_count'] = $this->User->Event->Object->find('count', array('conditions' => array('Object.deleted' => 0), 'recursive' => -1));
        $stats['object_count_month'] = $this->User->Event->Object->find('count', array('conditions' => array('Object.timestamp >' => $this_month, 'Object.deleted' => 0), 'recursive' => -1));
        $stats['objects_per_event'] = $stats['event_count'] != 0 ? round($stats['object_count'] / $stats['event_count']) : 0;

        $this->loadModel('Note');
        $this->loadModel('Opinion');
        $this->loadModel('Relationship');
        $stats['analyst_data_count'] = $this->Note->find('count', array('recursive' => -1)) +
            $this->Opinion->find('count', array('recursive' => -1)) +
            $this->Relationship->find('count', array('recursive' => -1));
        $stats['analyst_data_count_month'] = $this->Note->find('count', array('conditions' => array('Note.modified >' => $this_month_date), 'recursive' => -1)) +
            $this->Opinion->find('count', array('conditions' => array('Opinion.modified >' => $this_month_date), 'recursive' => -1)) +
            $this->Relationship->find('count', array('conditions' => array('Relationship.modified >' => $this_month_date), 'recursive' => -1));

        $stats['eventreport_count'] = $this->User->Event->EventReport->find('count', array('conditions' => array('EventReport.deleted' => 0), 'recursive' => -1));
        $stats['eventreport_count_month'] = $this->User->Event->EventReport->find('count', array('conditions' => array('EventReport.timestamp >' => $this_month, 'EventReport.deleted' => 0), 'recursive' => -1));

        $stats['correlation_count'] = $this->User->Event->Attribute->Correlation->find('count', array('recursive' => -1));

        $stats['proposal_count'] = $this->User->Event->ShadowAttribute->find('count', array('recursive' => -1, 'conditions' => array('deleted' => 0)));

        $stats['user_count'] = $this->User->find('count', array('recursive' => -1));
        $stats['user_count_pgp'] = $this->User->find('count', array('recursive' => -1, 'conditions' => array('User.gpgkey !=' => '')));
        $stats['org_count'] = count($orgs);
        $stats['local_org_count'] = $local_orgs_count;
        $stats['contributing_org_count'] = $this->User->Event->find('count', array('recursive' => -1, 'group' => array('Event.orgc_id')));
        $stats['average_user_per_org'] = $stats['local_org_count'] != 0 ?  round($stats['user_count'] / $stats['local_org_count'], 1) : 0;

        foreach ($stats as &$value) {
            $value = strval($value);
        }
        if ($this->_isRest()) {

            $data = array(
                'stats' => $stats
            );
            return $this->RestResponse->viewData($data, $this->response->type());
        }

        $this->set('stats', $stats);
        $this->set('orgs', $orgs);
        $this->set('showActivity', !$hideOrgs);
        $this->set('start', strtotime(date('Y-m-d H:i:s') . ' -5 months'));
        $this->set('end', strtotime(date('Y-m-d H:i:s')));
        $this->set('startDateCal', $year . ', ' . $month . ', 01');
        $range = '[5, 10, 50, 100]';
        $this->set('range', $range);
        $this->set('activityUrl', $this->baseurl . (Configure::read('MISP.log_new_audit') ? '/audit_logs' : '/logs') . '/returnDates');
        $this->set('userStatistics', $this->__userStatistics());
        $this->render('statistics_data');
    }

    /**
     * Log entries per day, all organisations together, over the last 18 weeks
     */
    private function __statisticsActivity(array $user)
    {
        if (!$user['Role']['perm_site_admin'] && !empty(Configure::read('Security.hide_organisation_index_from_users'))) {
            throw new MethodNotAllowedException(__('This feature is currently disabled.'));
        }
        $model = Configure::read('MISP.log_new_audit') ? 'AuditLog' : 'Log';
        $this->loadModel($model);
        App::uses('LogActivityTool', 'Tools');
        $from = date('Y-m-d', strtotime('monday this week -17 weeks'));
        $to = date('Y-m-d');
        $data = [
            'from' => $from,
            'to' => $to,
            'days' => (object)LogActivityTool::dailyCounts($this->{$model}, $from, $to),
        ];
        return $this->RestResponse->viewData($data, 'json');
    }

    private function __statisticsSightings(array $user, $params = array())
    {
        $this->loadModel('Sighting');
        $conditions = ['Sighting.org_id' => $user['org_id']];
        if (isset($params['timestamp'])) {
            $conditions['Sighting.date_sighting >'] = $params['timestamp'];
        }
        $counts = $this->Sighting->find('all', array(
            'recursive' => -1,
            'callbacks' => false,
            'conditions' => $conditions,
            'fields' => ['Sighting.source', 'Sighting.type', 'COUNT(*) AS sightings'],
            'group' => ['Sighting.source', 'Sighting.type'],
        ));
        $types = array('sighting', 'false-positive', 'expiration');
        $data = array();
        $toplist = array();
        foreach ($counts as $row) {
            $source = $row['Sighting']['source'] == '' ? 'Undefined' : $row['Sighting']['source'];
            $type = $types[$row['Sighting']['type']];
            $count = (int)$row[0]['sightings'];
            $data[$source][$type] = ($data[$source][$type] ?? 0) + $count;
            $toplist[$source] = ($toplist[$source] ?? 0) + $count;
        }
        arsort($toplist);
        if ($this->_isRest()) {
            return $this->RestResponse->viewData(array('toplist' => $toplist), $this->response->type());
        } else {
            $this->set('toplist', $toplist);
            $this->set('data', $data);
            $this->render('statistics_sightings');
        }
    }

    private function __statisticsOrgs($params = array())
    {
        $conditions = array();
        if (!isset($params['scope']) || $params['scope'] == 'local') {
            $params['scope'] = 'local';
            $conditions['Organisation.local'] = 1;
        } elseif ($params['scope'] == 'external') {
            $conditions['Organisation.local'] = 0;
        }
        $orgs = $this->User->Organisation->find('all', array(
            'recursive' => -1,
            'conditions' => $conditions,
            'fields' => array('id', 'name', 'uuid', 'description', 'local', 'contacts', 'type', 'sector', 'nationality'),
        ));
        $orgs = array_column(array_column($orgs, 'Organisation'), null, 'id');
        $users = $this->User->find('all', array(
            'group' => 'User.org_id',
            'conditions' => array('User.org_id' => array_keys($orgs)),
            'recursive' => -1,
            'fields' => array('org_id', 'COUNT(*) AS user_count')
        ));
        foreach ($users as $user) {
            $orgs[$user['User']['org_id']]['userCount'] = $user[0]['user_count'];
        }
        unset($users);
        $events = $this->User->Event->find('all', array(
            'group' => 'Event.orgc_id',
            'conditions' => array('Event.orgc_id' => array_keys($orgs)),
            'recursive' => -1,
            'fields' => array(
                'Event.orgc_id',
                'COUNT(*) AS event_count',
                'SUM(Event.attribute_count) AS attribute_count',
            ),
        ));
        foreach ($events as $event) {
            $orgs[$event['Event']['orgc_id']]['eventCount'] = $event[0]['event_count'];
            $orgs[$event['Event']['orgc_id']]['attributeCount'] = $event[0]['attribute_count'];
            $orgs[$event['Event']['orgc_id']]['orgActivity'] = $this->User->getOrgActivity($event['Event']['orgc_id'], array('event_timestamp' => '365d'));
        }
        unset($events);
        $orgs = Set::combine($orgs, '{n}.name', '{n}');
        // f*** php
        uksort($orgs, 'strcasecmp');
        // Flag orgs that have a logo. Logos live under files/img/orgs (moved out of
        // webroot long ago) and are named by id, name or uuid, so mirror the lookup
        // getOrgLogo() serves from. realpath() + the prefix check reject a value that
        // escapes the directory - e.g. an org name of '../../../../AI-marketing' - so
        // reviving this flag does not reintroduce the org-name path traversal.
        $logoPath = APP . 'files' . DS . 'img' . DS . 'orgs' . DS;
        $logoBase = realpath($logoPath);
        foreach ($orgs as $k => $value) {
            foreach (['id', 'name', 'uuid'] as $field) {
                if (empty($value[$field])) {
                    continue;
                }
                foreach (['png', 'svg'] as $extension) {
                    $candidate = realpath($logoPath . $value[$field] . '.' . $extension);
                    if ($candidate !== false && $logoBase !== false && str_starts_with($candidate, $logoBase . DS)) {
                        $orgs[$k]['logo'] = true;
                        break 2;
                    }
                }
            }
        }
        if ($this->_isRest()) {
            return $this->RestResponse->viewData($orgs, $this->response->type());
        } else {
            $this->set('scope', $params['scope']);
            $this->set('orgs', $orgs);
            $this->render('statistics_orgs');
        }
    }

    private function __statisticsUsers($params = array())
    {
        $statistics = $this->__userStatistics();
        if ($this->_isRest()) {
            return $this->RestResponse->viewData($statistics, $this->response->type());
        } else {
            $this->set('statistics', $statistics);
            $this->render('statistics_users');
        }
    }

    /**
     * @return array users, local and remote organisations: created in total, this month and this year
     */
    private function __userStatistics()
    {
        $this->loadModel('Organisation');
        $this_month = strtotime(date('Y/m') . '/01');
        $this_year = strtotime(date('Y') . '/01/01');
        $ranges = array(
            'total' => null,
            'month' => $this_month,
            'year' => $this_year
        );
        $scopes = array(
            'user' => array(
                'conditions' => array(),
                'model' => 'User',
                'date_created' => 'timestamp'
            ),
            'org_local' => array(
                'conditions' => array('Organisation.local' => 1),
                'model' => 'Organisation',
                'date_created' => 'datetime'
            ),
            'org_external' => array(
                'conditions' => array('Organisation.local' => 0),
                'model' => 'Organisation',
                'date_created' => 'datetime'
            )
        );
        $statistics = array();
        foreach ($scopes as $scope => $scope_data) {
            foreach ($ranges as $range => $condition) {
                $params = array(
                    'recursive' => -1
                );
                $filter = array();
                if (!empty($condition)) {
                    if ($scope_data['date_created'] === 'datetime') {
                        $condition = date('Y-m-d H:i:s', $condition);
                    }
                    $filter = array($scope_data['model'] . '.date_created >=' => $condition);
                }
                $params['conditions'] = array_merge($scopes[$scope]['conditions'], $filter);
                $statistics[$scope]['data'][$range] = $this->{$scope_data['model']}->find('count', $params);
            }
        }
        return $statistics;
    }

    public function tagStatisticsGraph()
    {
        $this->_closeSession();
        $this->loadModel('EventTag');
        $tags = $this->EventTag->getSortedTagList();
        $this->loadModel('Taxonomy');
        $taxonomies = $this->Taxonomy->find('list', array(
            'conditions' => array('enabled' => true),
            'fields' => array('Taxonomy.namespace')
        ));
        $flatData = array();
        $tagIds = $this->EventTag->Tag->find('list', array('fields' => array('Tag.name', 'Tag.id')));
        $this->set('tagIds', $tagIds);
        foreach ($tags as $key => $value) {
            $name = explode(':', $value['name']);
            $tags[$key]['taxonomy'] = 'custom';
            if (count($name) > 1) {
                if (in_array($name[0], $taxonomies)) {
                    $tags[$key]['taxonomy'] = $name[0];
                }
            }
            $flatData[$tags[$key]['taxonomy']][$value['name']] = array('name' => $value['name'], 'size' => $value['eventCount']);
        }
        $treemap = array(
                'name' => 'tags',
                'children' => array()
        );

        foreach ($flatData as $key => $value) {
            $newElement = array(
                'name' => $key,
                'children' => array()
            );
            foreach ($value as $tag) {
                $newElement['children'][] = array('name' => $tag['name'], 'size' => $tag['size']);
            }
            $treemap['children'][] = $newElement;
        }
        $taxonomies = array_merge(array('custom'), $taxonomies);
        if ($this->_isRest()) {
            $data = array(
                'flatData' => $flatData,
                'treemap' => $treemap
            );
            return $this->RestResponse->viewData($data, $this->response->type());
        } else {
            $this->set('taxonomies', $taxonomies);
            $this->set('flatData', $flatData);
            $this->set('treemap', $treemap);
            $this->set('tags', $tags);
            $this->layout = false;
            $this->render('ajax/tag_statistics_graph');
        }
    }

    private function __statisticsTags($params = array())
    {
        if ($this->_isRest()) {
            return $this->tagStatisticsGraph();
        } else {
            $this->render('statistics_tags');
        }
    }

    private function __statisticsGalaxyMatrix(array $user, $params = array())
    {
        $this->loadModel('Galaxy');
        $mitre_galaxy_id = $this->Galaxy->getMitreAttackGalaxyId();
        $galaxy_id = $params['galaxy_id'] ?? $mitre_galaxy_id;

        $organisations = $this->User->Organisation->find('list', array(
            'conditions' => $this->User->Organisation->createConditions($user),
            'recursive' => -1,
            'fields' => ['id', 'name'],
        ));
        $organisations = [0 => __('All')] + $organisations;
        $this->set('organisations', $organisations);

        if (isset($params['organisation']) && $params['organisation'] != 0) {
            if (isset($organisations[$params['organisation']])) {
                $this->set('picked_organisation_id', $params['organisation']);
            } else {
                throw new NotFoundException(__("Invalid organisation"));
            }
        } else {
            $this->set('picked_organisation_id', -1);
        }

        if (!$this->_isRest()) {
            return $this->__statisticsGalaxyMatrixUsage($user, $galaxy_id, $params);
        }

        $rest_response_empty = true;
        $ignore_score = false;
        if (
            isset($params['dateFrom'])
            || isset($params['dateTo'])
            || isset($params['organisation']) && $params['organisation'] != 0
        ) { // use restSearch
            $ignore_score = true;
            $filters = array();
            if (isset($params['dateFrom'])) {
                $filters['from'] = $params['dateFrom'];
                $this->set('dateFrom', $params['dateFrom']);
            }
            if (isset($params['dateTo'])) {
                $filters['to'] = $params['dateTo'];
                $this->set('dateTo', $params['dateTo']);
            }
            if (isset($params['organisation'])) {
                $filters['org'] = $params['organisation'];
            }
            $elementCounter = 0;
            $renderView = '';
            $final = $this->User->Event->restSearch($user, 'attack', $filters, false, false, $elementCounter, $renderView);
            $final = JsonTool::decode($final);
            if (!empty($final)) {
                $rest_response_empty = false;
                foreach ($final as $key => $data) {
                    $this->set($key, $data);
                }
            }
        }

        // No need for restSearch or result is empty
        if ($rest_response_empty) {
            $matrixData = $this->Galaxy->getMatrix($user, $galaxy_id);
            $tabs = $matrixData['tabs'];
            $matrixTags = $matrixData['matrixTags'];
            $killChainOrders = $matrixData['killChain'];
            $instanceUUID = $matrixData['instance-uuid'];
            if ($ignore_score) {
                $scores_uniform = array('scores' => array(), 'maxScore' => 0);
            } else {
                $scores_uniform = $this->User->Event->EventTag->getTagScoresUniform(0, $matrixTags);
            }
            $scores = $scores_uniform['scores'];
            $maxScore = $scores_uniform['maxScore'];
            // FIXME: temporary fix: add the score of deprecated mitre galaxies to the new one (for the stats)
            if ($matrixData['galaxy']['id'] == $mitre_galaxy_id) {
                $mergedScore = array();
                foreach ($scores as $tag => $v) {
                    $predicateValue = explode(':', $tag, 2)[1];
                    $predicateValue = explode('=', $predicateValue, 2);
                    $predicate = $predicateValue[0];
                    $clusterValue = $predicateValue[1];
                    $mappedTag = '';
                    $mappingWithoutExternalId = array();
                    if ($predicate == 'mitre-attack-pattern') {
                        $mappedTag = $tag;
                        $name = explode(" ", $tag);
                        $name = implode(" ", array_slice($name, 0, -2)); // remove " - external_id"
                        $mappingWithoutExternalId[$name] = $tag;
                    } else {
                        $name = explode(" ", $clusterValue);
                        $name = implode(" ", array_slice($name, 0, -2)); // remove " - external_id"
                        if (isset($mappingWithoutExternalId[$name])) {
                            $mappedTag = $mappingWithoutExternalId[$name];
                        } else {
                            $adjustedTagName = $this->Galaxy->GalaxyCluster->find('list', array(
                                'group' => array('GalaxyCluster.id', 'GalaxyCluster.tag_name'),
                                'conditions' => array('GalaxyCluster.tag_name LIKE' => 'misp-galaxy:mitre-attack-pattern=' . $name . '% T%'),
                                'fields' => array('GalaxyCluster.tag_name')
                            ));
                            if (!empty($adjustedTagName)) {
                                $adjustedTagName = array_values($adjustedTagName)[0];
                                $mappingWithoutExternalId[$name] = $adjustedTagName;
                                $mappedTag = $mappingWithoutExternalId[$name];
                            }
                        }
                    }
                    if (isset($mergedScore[$mappedTag])) {
                        $mergedScore[$mappedTag] += $v;
                    } else {
                        $mergedScore[$mappedTag] = $v;
                    }
                }
                $scores = $mergedScore;
                $maxScore = !empty($mergedScore) ? max(array_values($mergedScore)) : 0;
            }
            // end FIXME

            $this->Galaxy->sortMatrixByScore($tabs, $scores);
            if ($this->_isRest()) {
                $json = array('matrix' => $tabs, 'scores' => $scores, 'instance-uuid' => $instanceUUID);
                return $this->RestResponse->viewData($json, $this->response->type());
            }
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
            if ($matrixData['galaxy']['id'] == $mitre_galaxy_id) {
                $this->set('defaultTabName', "attack-enterprise");
                $this->set('removeTrailing', 2);
            }

            $this->set('galaxyName', $matrixData['galaxy']['name']);
            $this->set('galaxyId', $matrixData['galaxy']['id']);
            $matrixGalaxies = $this->Galaxy->getAllowedMatrixGalaxies($this->Auth->user());
            $this->set('matrixGalaxies', $matrixGalaxies);
        }
        $this->render('statistics_galaxymatrix');
    }

    /**
     * The statistics matrix on Overmind's matrix, with the classic counts:
     * events carrying each technique on the event or on an attribute, every
     * event without filters, the user's matching events with them.
     */
    private function __statisticsGalaxyMatrixUsage(array $user, $galaxyId, array $params)
    {
        App::uses('EventMatrixTool', 'Tools/EventOverview');
        $galaxy = $this->Galaxy->fetchIfAuthorized($user, $galaxyId, 'view', true, false, true);
        if (!EventMatrixTool::isMatrixGalaxy($galaxy['Galaxy'])) {
            throw new NotFoundException(__('Invalid galaxy'));
        }
        $organisation = (int)($params['organisation'] ?? 0);
        $dates = [];
        foreach (['dateFrom' => 'from', 'dateTo' => 'to'] as $param => $filter) {
            $dates[$param] = (string)($params[$param] ?? '');
            if ($dates[$param] !== '' && !preg_match('/^\d{4}-\d{2}-\d{2}$/', $dates[$param])) {
                throw new BadRequestException(__('Invalid date'));
            }
        }

        $skeleton = $this->Galaxy->matrixSkeleton($user, $galaxy['Galaxy']);
        $tagNames = [];
        foreach ($skeleton['tabs'] as $columns) {
            foreach ($columns as $cells) {
                foreach ($cells as $cell) {
                    $tagNames[mb_strtolower($cell['tag_name'])] = $cell['tag_name'];
                }
            }
        }
        $tagIds = empty($tagNames) ? [] : ClassRegistry::init('Tag')->find('column', [
            'conditions' => ['LOWER(Tag.name)' => array_keys($tagNames)],
            'fields' => ['Tag.id'],
        ]);
        $eventConditions = array_filter([
            'Event.orgc_id' => $organisation,
            'Event.date >=' => $dates['dateFrom'],
            'Event.date <=' => $dates['dateTo'],
        ]);
        // Unfiltered, the classic statistics count every event on the instance
        $counts = $this->User->Event->EventTag->countEventsCarrying($tagIds, empty($eventConditions) ? null : $user, $eventConditions);
        $scores = [];
        foreach ($counts as $name => $events) {
            if (isset($tagNames[$name])) {
                $scores[$tagNames[$name]] = $events;
            }
        }
        $tab = $this->request->query('tab');
        $matrix = EventMatrixTool::usage($skeleton, $galaxy['Galaxy'], $scores, is_string($tab) ? $tab : null);
        $matrix['origins'] = [];

        $matrixUrl = $this->baseurl . '/users/statistics/galaxyMatrix/galaxy_id:' . (int)$galaxy['Galaxy']['id'];
        foreach (array_filter(['organisation' => $organisation] + $dates) as $name => $value) {
            $matrixUrl .= '/' . $name . ':' . rawurlencode($value);
        }
        $this->set('matrix', $matrix);
        $this->set('matrixGalaxies', $this->Galaxy->getAllowedMatrixGalaxies($user));
        $this->set('pickedOrganisation', $organisation);
        $this->set('dateFrom', $dates['dateFrom']);
        $this->set('dateTo', $dates['dateTo']);
        $this->set('matrixUrl', $matrixUrl);
        $this->render('statistics_galaxymatrix');
    }

    public function verifyGPG($full = false)
    {
        $user_results = $this->User->verifyGPG($full);
        $this->set('users', $user_results);
    }

    public function verifyCertificate()
    {
        $user_results = $this->User->verifyCertificate();
        $this->set('users', $user_results);
    }

    public function searchGpgKey($email = false)
    {
        $this->_closeSession();
        if (!$this->__canFetchPgpKey()) {
            throw new ForbiddenException(__('Key fetching is disabled.'));
        }
        if (!$email) {
            throw new NotFoundException('No email provided.');
        }
        $keys = $this->User->searchGpgKey($email);
        if (empty($keys)) {
            throw new NotFoundException('No keys found for given email at keyserver.');
        }
        $this->set('keys', $keys);
        $this->layout = false;
        $this->render('ajax/fetchpgpkey');
    }

    public function fetchGpgKey($fingerprint = null)
    {
        if (!$this->__canFetchPgpKey()) {
            throw new ForbiddenException(__('Key fetching is disabled.'));
        }
        if (!$fingerprint) {
            throw new NotFoundException('No fingerprint provided.');
        }
        $key = $this->User->fetchGpgKey($fingerprint);
        if (!$key) {
            throw new NotFoundException('No key with given fingerprint found.');
        }
        return new CakeResponse(['body' => $key]);
    }

    public function getGpgPublicKey()
    {
        if (!Configure::read("MISP.download_gpg_from_homedir")) {
            throw new MethodNotAllowedException("Downloading GPG public key from homedir is not allowed.");
        }

        $key = $this->User->getGpgPublicKey();
        if (!$key) {
            throw new NotFoundException("Public key not found.");
        }

        list($fingerprint, $publicKey) = $key;
        $response = new CakeResponse(array(
            'body' => $publicKey,
            'type' => 'text/plain',
        ));
        // The /gpg.asc route supplies the historic filename, otherwise use the fingerprint
        $response->download($this->request->param('filename') ?: $fingerprint . '.asc');
        return $response;
    }

    public function getSmimeCertificate()
    {
        $path = Configure::read('SMIME.cert_public_sign');
        if (!Configure::read('SMIME.enabled') || empty($path) || !is_file($path) || !is_readable($path)) {
            throw new NotFoundException(__('S/MIME certificate not found.'));
        }
        // The file may hold the private key too: never serve it as is
        $certificate = openssl_x509_read(file_get_contents($path));
        if (!$certificate || !openssl_x509_export($certificate, $pem)) {
            throw new NotFoundException(__('S/MIME certificate not found.'));
        }
        $response = new CakeResponse(array(
            'body' => $pem,
            'type' => 'application/x-pem-file',
        ));
        $response->download('public_certificate.pem');
        return $response;
    }

    public function checkIfLoggedIn()
    {
        return new CakeResponse(array('body'=> 'OK','status' => 200));
    }

    /**
     * Clear the one-shot onboarding marker.
     *
     * Called by the tour the moment it is displayed rather than when it is
     * finished: a user who skips it straight away has still been offered it,
     * and should not be interrupted again on their next login.
     */
    public function onboardingSeen()
    {
        if (!$this->request->is('post')) {
            throw new MethodNotAllowedException(__('Expecting POST request.'));
        }
        $this->User->UserSetting->setSettingInternal(
            $this->Auth->user('id'), 'onboarding_pending', false
        );
        $this->Session->delete('Overmind.onboarding_pending');
        return $this->RestResponse->saveSuccessResponse(
            'Users', 'onboardingSeen', false, 'json',
            __('Onboarding tour marked as seen.')
        );
    }

    /**
     * Step catalogue for the Overmind onboarding tour.
     *
     * Served on demand rather than embedded in every page: the catalogue is
     * only needed once a tour actually starts. Steps are filtered against
     * the requesting user's ACL so the tour never points at an action they
     * are not allowed to perform.
     */
    public function onboarding()
    {
        App::uses('OnboardingTour', 'Tools');
        $user = $this->Auth->user();
        $acl = $this->ACL;
        $canAccess = function ($controller, $action) use ($acl, $user) {
            try {
                return $acl->canUserAccess($user, $controller, $action);
            } catch (Exception $e) {
                // An action that no longer exists must not break the tour.
                return false;
            }
        };
        return $this->RestResponse->viewData(
            array(
                'sections' => OnboardingTour::sections($canAccess, $user['org_id']),
                'strings' => OnboardingTour::uiStrings(),
            ),
            'json'
        );
    }

    public function admin_monitor($id)
    {
        $user = $this->User->find('first', array(
            'recursive' => -1,
            'conditions' => array('User.id' => $id),
            'fields' => array('User.id')
        ));
        if (empty($user)) {
            throw new NotFoundException(__('Invalid user.'));
        }
        $redis = RedisTool::init();
        $alreadyMonitored = $redis->sismember('misp:monitored_users', $id);
        if ($this->request->is('post')) {
            if (isset($this->request->data['User'])) {
                $this->request->data = $this->request->data['User'];
            }
            if (isset($this->request->data['value'])) {
                $this->request->data = $this->request->data['value'];
            }
            if (empty($this->request->data)) {
                $redis->srem('misp:monitored_users', $id);
            } else {
                $redis->sadd('misp:monitored_users', $id);
            }
            return $this->RestResponse->viewData($alreadyMonitored ? 0 : 1, $this->response->type());
        } else {
            if ($this->_isRest()) {
                return $this->RestResponse->viewData($alreadyMonitored ? 0 : 1, $this->response->type());
            } else {
                $this->set('data', $alreadyMonitored);
                $this->layout = false;
                $this->render('/Elements/genericElements/toggleForm');
            }
        }
    }

    public function register()
    {
        $fieldToValidate = array('email', 'gpgkey');
        if (empty(Configure::read('Security.allow_self_registration'))) {
            throw new MethodNotAllowedException(__('Self registration is not enabled on this instance.'));
        }
        $message = Configure::read('Security.self_registration_message');
        if (empty($message)) {
            $this->loadModel('Server');
            $message = $this->Server->serverSettings['Security']['self_registration_message']['value'];
        }
        $this->set('message', $message);
        if ($this->request->is('post')) {
            if (isset($this->request->data['User'])) {
                $this->request->data = $this->request->data['User'];
            }
            $validKeys = array(
                'email',
                'org_name',
                'org_uuid',
                'message',
                'pgp',
                'custom_perms',
                'perm_sync',
                'perm_publish',
                'perm_admin'
            );
            $fieldError = $this->__registrationFieldError($this->request->data);
            if ($fieldError !== null) {
                throw new BadRequestException($fieldError);
            }
            $flags = array('custom_perms', 'perm_sync', 'perm_publish', 'perm_admin');
            $requestObject = array();
            foreach ($validKeys as $key) {
                if (isset($this->request->data[$key])) {
                    $value = is_string($this->request->data[$key]) ? trim($this->request->data[$key]) : $this->request->data[$key];
                    $requestObject[$key] = in_array($key, $flags, true) ? !empty($value) : (string)$value;
                }
            }
            if (!isset($requestObject['message'])) {
                $requestObject['message'] = '';
            }
            if (empty($requestObject['email'])) {
                throw new BadRequestException(__('We require at least the email field to be filled.'));
            }
            $this->User->set($requestObject);
            unset($this->User->validate['email']['unique']);
            if (!$this->User->validates(array('fieldList' => $fieldToValidate))) {
                $errors = $this->User->validationErrors;
                $message = __('Request could not be created.');
                if ($this->_isRest()) {
                    $message .= __('Errors: %s', json_encode($errors));
                    return $this->RestResponse->saveFailResponse('Users', 'register', false, $message, $this->response->type());
                } else {
                    $this->Flash->error($message);
                    return;
                }
            }
            $this->loadModel('Inbox');
            $this->Inbox->create();
            $data = array(
                'Inbox' => array(
                    'title' => __('User registration for %s.', $requestObject['email']),
                    'type' => 'registration',
                    'comment' => $requestObject['message'],
                    'data' => json_encode($requestObject)
                )
            );
            $result = $this->Inbox->save($data);
            if (empty($result)) {
                $message = __('Request could not be created. Make sure that the email and org name fields are filled.');
                if ($this->_isRest()) {
                    return $this->RestResponse->saveFailResponse('Users', 'register', false, $message, $this->response->type());
                } else {
                    $this->Flash->error($message);
                }
            } else {
                $message = __('Request sent. The administrators of this community have been notified.');
                if ($this->_isRest()) {
                    return $this->RestResponse->saveSuccessResponse('User', 'register', false, $this->response->type(), $message);
                } else {
                    $this->Flash->success($message);
                    $this->redirect('/');
                }
            }
        }
    }

    /**
     * Self-registration is anonymous: every field it stores is bounded first.
     *
     * @param mixed $data
     * @return string|null Why the request is refused
     */
    private function __registrationFieldError($data)
    {
        if (!is_array($data)) {
            return __('Invalid registration request.');
        }
        $limits = array('email' => 255, 'org_name' => 255, 'message' => 10000, 'pgp' => 65536);
        foreach (array('email', 'org_name', 'org_uuid', 'message', 'pgp', 'custom_perms', 'perm_sync', 'perm_publish', 'perm_admin') as $key) {
            if (isset($data[$key]) && !is_scalar($data[$key])) {
                return __('Invalid value for %s.', $key);
            }
        }
        foreach ($limits as $key => $limit) {
            if (!isset($data[$key])) {
                continue;
            }
            $value = trim((string)$data[$key]);
            $length = $key === 'pgp' ? strlen($value) : mb_strlen($value, 'UTF-8');
            if ($length > $limit) {
                return __('The %s field is too long.', $key);
            }
        }
        if (isset($data['org_uuid']) && trim((string)$data['org_uuid']) !== '' && !Validation::uuid(trim((string)$data['org_uuid']))) {
            return __('Invalid organisation UUID.');
        }
        return null;
    }

    public function registrations()
    {
        $this->loadModel('Inbox');
        $params = array(
            'recursive' => -1,
            'conditions' => array(
                'deleted' => 0,
                'type' => 'registration'
            ),
            'order' => array(
                'timestamp desc'
            )
        );
        $passedArgs = $this->passedArgs;
        if (!empty($passedArgs['value'])) {
            $lookup = strtolower($passedArgs['value']);
            $allSearchFields = array('data', 'user_agent', 'ip');
            foreach ($allSearchFields as $field) {
                $params['conditions']['AND']['OR'][] = array('LOWER(Inbox.' . $field . ') LIKE' => '%' . $lookup . '%');
            }
        }
        $this->set('passedArgs', JsonTool::encodeForScript($passedArgs));
        if ($this->_isRest()) {
            $data = $this->Inbox->find('all', array(
                'recursive' => -1,
                'conditions' => $params['conditions']
            ));
            foreach ($data as $k => $v) {
                $data[$k]['Inbox']['data'] = json_decode($data[$k]['Inbox']['data'], true);
            }
            return $this->RestResponse->viewData($data, $this->response->type());
        } else {
            $this->paginate = $params;
            $data = $this->paginate('Inbox');
            foreach ($data as $k => $message) {
                $data[$k]['Inbox']['data'] = json_decode($data[$k]['Inbox']['data'], true);
                $data[$k]['Inbox']['requested_role'] = __('default');
                if (!empty($data[$k]['Inbox']['data']['custom_perms'])) {
                    $data[$k]['Inbox']['requested_role'] = array(
                        'perm_publish' => !empty($data[$k]['Inbox']['data']['perm_publish']) ? __('Yes') : __('No'),
                        'perm_sync' => !empty($data[$k]['Inbox']['data']['perm_sync']) ? __('Yes') : __('No'),
                        'perm_admin' => !empty($data[$k]['Inbox']['data']['perm_admin']) ? __('Yes') : __('No')
                    );
                }
            }
            $this->set('data', $data);
        }
    }

    public function discardRegistrations($id = false)
    {
        if (!$this->request->is('post') && !$this->request->is('delete')) {
            $this->set('id', $id);
            $this->set('type', 'discardRegistrations');
            $this->render('ajax/discardRegistrations');
        } else {
            if (empty($id) && !empty($this->params['named']['id'])) {
                $id = $this->params['named']['id'];
            }
            // Mass discard posts the selection as a JSON array
            if (is_string($id) && isset($id[0]) && $id[0] === '[') {
                $decoded = json_decode($id, true);
                if (is_array($decoded)) {
                    $id = $decoded;
                }
            }
            $this->loadModel('Inbox');
            if (!is_array($id)) {
                $id = array($id);
            }
            foreach ($id as $k => $v) {
                if (Validation::uuid($v)) {
                    $id[$k] = $this->Toolbox->findIdByUuid($this->Inbox, $v);
                }
            }
            $registrations = $this->Inbox->find('all', array(
                'recursive' => -1,
                'conditions' => array(
                    'deleted' => 0,
                    'type' => 'registration',
                    'id' => $id
                )
            ));
            foreach ($registrations as $registration) {
                $this->Inbox->delete($registration['Inbox']['id']);
            }
            $message = sprintf(
                '%s registration(s) discarded.',
                count($registrations)
            );
            if ($this->_isRest()) {
                return $this->RestResponse->saveSuccessResponse('User', 'discardRegistrations', false, $this->response->type(), $message);
            } else {
                $this->Log = ClassRegistry::init('Log');
                $this->Log->create();
                $this->Log->saveOrFailSilently(array(
                    'org' => $this->Auth->user('Organisation')['name'],
                    'model' => 'User',
                    'model_id' => 0,
                    'email' => $this->Auth->user('email'),
                    'action' => 'discardRegistrations',
                    'title' => $message,
                    'change' => ''
                ));
                $this->Flash->success($message);
                $this->redirect(array('controller' => 'users', 'action' => 'registrations'));
            }
        }
    }

    public function acceptRegistrations($id = false)
    {
        if (empty($id) && !empty($this->params['named']['id'])) {
            $id = $this->params['named']['id'];
        }
        // Mass accept posts the selection as a JSON array
        if (is_string($id) && isset($id[0]) && $id[0] === '[') {
            $decoded = json_decode($id, true);
            if (is_array($decoded)) {
                $id = $decoded;
            }
        }
        $this->loadModel('Inbox');
        if (Validation::uuid($id)) {
            $id = $this->Toolbox->findIdByUuid($this->Inbox, $id);
        }
        $registrations = $this->Inbox->find('all', array(
            'recursive' => -1,
            'conditions' => array(
                'deleted' => 0,
                'type' => 'registration',
                'id' => $id
            )
        ));
        $suggestedOrg = null;
        $suggestedRole = null;
        $orgCache = array();
        foreach ($registrations as $k => $v) {
            $registrations[$k]['Inbox']['data'] = json_decode($registrations[$k]['Inbox']['data'], true);
            $roleRequirements = array();
            if ($this->request->is('get')) {
                $suggestedOrg = $this->User->Organisation->checkDesiredOrg($suggestedOrg, $registrations[$k]);
                $suggestedRole = $this->User->Role->checkDesiredRole($suggestedRole, $registrations[$k]);
                $registrations[$k]['suggestedOrg'] = $this->User->Organisation->checkDesiredOrg(null, $registrations[$k]);
                $registrations[$k]['suggestedRole'] = $this->User->Role->checkDesiredRole(null, $registrations[$k]);
            }
        }
        $default_role = $this->User->Role->find('first', array(
            'recursive' => -1,
            'conditions' => array('Role.default_role' => 1),
            'fields' => array('Role.id')
        ));
        if ($this->request->is('get')) {
            if (!is_array($id)) {
                $id = array($id);
            }
            foreach ($id as $k => $v) {
                $id[$k] = 'id[]:' . intval($v);
            }
            $roles_raw = $this->User->Role->find('all', array(
                'recursive' => -1
            ));
            //roles = id => name
            $roles = array();
            $role_perms = array();
            foreach ($roles_raw as $role) {
                $roles[$role['Role']['id']] = $role['Role']['name'];
                $role_perms[$role['Role']['id']] = array(
                    'perm_publish' => $role['Role']['perm_publish'],
                    'perm_sync' => $role['Role']['perm_sync'],
                    'perm_admin' => $role['Role']['perm_admin']
                );
            }
            if (empty($this->request->data['User'])) {
                $this->request->data = array('User' => $this->request->data);
            }
            if (!empty($default_role)) {
                $this->request->data['User']['role_id'] = $default_role['Role']['id'];
            }
            $this->set('roles', $roles);
            $this->set('role_perms', $role_perms);
            $orgConditions = array('OR' => array('local' => 1));
            if (!empty($suggestedOrg)) {
                $orgConditions['OR'][] = array('Organisation.id' => $suggestedOrg[0]);
            }
            $suggestedOrgIds = array();
            foreach ($registrations as $reg) {
                if (!empty($reg['suggestedOrg']) && is_array($reg['suggestedOrg']) && !empty($reg['suggestedOrg'][0])) {
                    $suggestedOrgIds[] = $reg['suggestedOrg'][0];
                }
            }
            if (!empty($suggestedOrgIds)) {
                $orgConditions['OR'][] = array('Organisation.id' => array_unique($suggestedOrgIds));
            }
            $this->set('orgs', $this->User->Organisation->find('list', array(
                'fields' => array('id', 'name'),
                'recursive' => -1,
                'conditions' => $orgConditions
            )));
            $defaultRoleId = !empty($default_role) ? $default_role['Role']['id'] : null;
            foreach ($registrations as $reg) {
                $regId = $reg['Inbox']['id'];
                $this->request->data['User'][$regId] = array(
                    'org_id' => (!empty($reg['suggestedOrg']) && is_array($reg['suggestedOrg']) && !empty($reg['suggestedOrg'][0])) ? $reg['suggestedOrg'][0] : null,
                    'role_id' => $defaultRoleId,
                );
            }
            $this->set('registrations', $registrations);
            $this->set('defaultRoleId', $defaultRoleId);
            $this->set('registration', $registrations[$k]);
            $this->set('suggestedOrg', $suggestedOrg);
            $this->set('suggestedRole', $suggestedRole);
            $id = implode('/', $id);
            $this->set('id', $id);
            $this->layout = false;
        } else {
            $results = array('successes' => 0, 'fails' => 0);
            $userData = isset($this->request->data['User']) ? $this->request->data['User'] : array();
            $defaultRoleId = !empty($default_role) ? $default_role['Role']['id'] : null;
            foreach ($registrations as $registration) {
                $regId = $registration['Inbox']['id'];
                // Overmind sends one org/role per user: data[User][<regId>][...].
                // The legacy form sends a single org_id/role_id for the whole batch.
                if (isset($userData[$regId]) && is_array($userData[$regId])) {
                    $orgId = isset($userData[$regId]['org_id']) ? $userData[$regId]['org_id'] : null;
                    $roleId = isset($userData[$regId]['role_id']) ? $userData[$regId]['role_id'] : null;
                } else {
                    $orgId = isset($userData['org_id']) ? $userData['org_id'] : null;
                    $roleId = isset($userData['role_id']) ? $userData['role_id'] : null;
                }
                if (empty($roleId)) {
                    $roleId = $defaultRoleId;
                }
                if (empty($roleId)) {
                    throw new BadRequestException(__('Role ID not provided and no default role exist on the instance'));
                }
                if (empty($orgId)) {
                    throw new BadRequestException(__('No organisation selected. Supply an Organisation ID'));
                }
                if (Validation::uuid($orgId)) {
                    $orgId = $this->Toolbox->findIdByUuid($this->User->Organisation, $orgId);
                }
                $result = $this->User->registerUser(
                    $this->Auth->user(),
                    $registration['Inbox'],
                    $orgId,
                    $roleId
                );
                $results[($result ? 'successes' : 'fails')] += 1;
            }
            $message = array();
            if (!empty($results['successes'])) {
                $message[] = __('Added %s user(s).', $results['successes']);
            }
            if (!empty($results['fails'])) {
                $message[] = __('Could not add %s user(s), reasons for the failure have been logged.', $results['fails']);
            }
            if (empty($message)) {
                $message[] = __('No new users added - there was nothing to add.');
            }
            $message = implode(' ', $message);
            if ($this->_isRest()) {
                if (empty($results['fails']) && !empty($results['successes'])) {
                    return $this->RestResponse->saveSuccessResponse('User', 'acceptRegistrations', false, $this->response->type(), $message);
                } else {
                    return $this->RestResponse->saveFailResponse('Users', 'acceptRegistrations', false, $message, $this->response->type());
                }
            } else {
                if (empty($results['fails']) && !empty($results['successes'])) {
                    return new CakeResponse(array('body'=> json_encode(array('saved' => true, 'success' => $message)), 'status'=>200, 'type' => 'json'));
                } else {
                    return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => $message)), 'status'=>200, 'type' => 'json'));
                }
            }
        }
    }

    public function notificationSettings()
    {
        $user = $this->Auth->user();

        if ($this->request->is('post') || $this->request->is('put')) {
            $data = $this->request->data;
            // The form posts the tag lists as lists; the setting stores JSON
            foreach (['tags', 'trending_for_tags'] as $key) {
                $value = $data['periodic_settings'][$key] ?? null;
                if (is_array($value)) {
                    $value = array_values(array_filter(array_map('trim', $value), 'strlen'));
                    $data['periodic_settings'][$key] = JsonTool::encode($value);
                }
            }
            $success = $this->User->saveNotificationSettings($user['id'], $data);
            if ($success) {
                $this->_refreshAuth();
                $this->Flash->success(__('Notification settings saved'));
                // Back where the form was opened: the summary it changes, or this page
                return $this->redirect($this->referer(['action' => 'viewPeriodicSummary', 'daily'], true));
            }
            $this->Flash->error(__('Notification settings could not be saved'));
        } else {
            $this->request->data = [
                'User' => $user,
                'periodic_settings' => $this->User->fetchPeriodicSettingForUser($user['id'], true),
            ];
        }

        $this->loadModel('MispAttribute');
        $distributionData = $this->MispAttribute->fetchDistributionData($user);
        unset($distributionData['levels'][5]);
        $this->set('sharingGroups', $distributionData['sgs']);
        $this->set('distributionLevels', $distributionData['levels']);

        // Any creator org is searched; the local ones and those already picked are offered up front
        $picked = array_filter((array)($this->request->data['periodic_settings']['orgc_id'] ?? []), 'is_numeric');
        $conditions = $this->User->Organisation->createConditions($user);
        $conditions[] = empty($picked) ? ['local' => true] : ['OR' => ['local' => true, 'id' => $picked]];
        $orgs = $this->User->Organisation->find('list', [
            'conditions' => $conditions,
            'fields' => ['id', 'name'],
            'order' => 'name',
        ]);
        App::uses('IndexPicker', 'Tools');
        $this->set('canSearchOrgs', IndexPicker::canPickOrgs($user));
        $this->set('orgs', $orgs);
        $this->set('trendNamespaces', $this->__trendNamespaces());
        $this->set('user', $user);
        $this->set('title_for_layout', __('Periodic summary settings'));
    }

    public function viewPeriodicSummary(string $period = 'daily')
    {
        $userId = (int)$this->Auth->user('id');
        $lastdays = $period === 'custom'
            ? max(1, (int)($this->request->params['named']['lastdays'] ?? 7))
            : false;
        try {
            $summary = $this->User->collectPeriodicSummary($userId, $period, $lastdays);
        } catch (InvalidArgumentException $e) {
            throw new NotFoundException(__('Invalid period.'));
        }
        $periodicSettings = $summary['periodicSettings'] ?? $this->User->fetchPeriodicSettingForUser($userId, true);
        $periodDays = $this->User->periodToDays($period, $lastdays);

        $matrix = null;
        if ($summary !== null) {
            App::uses('PeriodicSummaryTool', 'Tools');
            $summary['digest'] = PeriodicSummaryTool::digest($summary['events'], new DateTime($periodDays . ' days ago'));
            $summary['trends'] = PeriodicSummaryTool::trends($summary['trendData']);
            $matrix = $this->__periodicSummaryMatrix($summary['user'], (array)$summary['eventIds'], null);
            // What the view draws needs neither the events nor their attributes any more
            $summary['eventCount'] = count($summary['events']);
            unset($summary['events']);
        }

        $this->set('summary', $summary);
        $this->set('matrix', $matrix);
        $this->set('period', $period);
        $this->set('periodDays', $periodDays);
        $this->set('lastdays', $lastdays);
        $this->set('periodicSettings', $periodicSettings);
        $this->set('settingLabels', $this->__periodicSettingLabels($this->Auth->user(), $periodicSettings));
        $this->set('distributionLevels', $this->User->Event->distributionLevels);
        $this->set('title_for_layout', __('Periodic summary'));
    }

    /**
     * One tab of the periodic summary's ATT&CK matrix, which the matrix
     * fetches when another tab is picked.
     *
     * @param string $period
     */
    public function periodicSummaryMatrix(string $period = 'daily')
    {
        $lastdays = $period === 'custom'
            ? max(1, (int)($this->request->params['named']['lastdays'] ?? 7))
            : false;
        try {
            $scope = $this->User->periodicSummaryScope((int)$this->Auth->user('id'), $period, $lastdays);
        } catch (InvalidArgumentException $e) {
            throw new NotFoundException(__('Invalid period.'));
        }
        $tab = $this->request->query('tab');
        $matrix = $this->__periodicSummaryMatrix($scope['user'], (array)$scope['eventIds'], is_string($tab) ? $tab : null);
        if ($matrix === null) {
            throw new NotFoundException(__('No technique to show.'));
        }
        $this->layout = false;
        $this->set('matrix', $matrix);
        $this->set('matrixUrl', $this->__periodicSummaryUrl('periodicSummaryMatrix', $period, $lastdays));
        $this->render('/Elements/Users/PeriodicSummary/matrix');
    }

    /**
     * The ATT&CK techniques the summary's events carry, on the event or on an
     * attribute, as the galaxy's full matrix. Null without a technique.
     *
     * @param array $user
     * @param array $eventIds
     * @param string|null $tab
     * @return array|null
     */
    private function __periodicSummaryMatrix(array $user, array $eventIds, $tab)
    {
        if (empty($eventIds)) {
            return null;
        }
        App::uses('EventMatrixTool', 'Tools/EventOverview');
        $this->loadModel('Galaxy');
        $galaxy = $this->Galaxy->find('first', [
            'recursive' => -1,
            'conditions' => ['Galaxy.type' => 'mitre-attack-pattern', 'Galaxy.enabled' => true],
            'order' => ['Galaxy.id' => 'ASC'],
        ]);
        if (empty($galaxy) || !EventMatrixTool::isMatrixGalaxy($galaxy['Galaxy'])) {
            return null;
        }
        $skeleton = $this->Galaxy->matrixSkeleton($user, $galaxy['Galaxy']);
        $tagNames = [];
        foreach ($skeleton['tabs'] as $columns) {
            foreach ($columns as $cells) {
                foreach ($cells as $cell) {
                    $tagNames[mb_strtolower($cell['tag_name'])] = $cell['tag_name'];
                }
            }
        }
        $tagIds = empty($tagNames) ? [] : ClassRegistry::init('Tag')->find('column', [
            'conditions' => ['LOWER(Tag.name)' => array_keys($tagNames)],
            'fields' => ['Tag.id'],
        ]);
        $counts = $this->User->Event->EventTag->countEventsCarrying($tagIds, $user, ['Event.id' => $eventIds]);
        $scores = [];
        foreach ($counts as $name => $events) {
            if (isset($tagNames[$name])) {
                $scores[$tagNames[$name]] = $events;
            }
        }
        if (empty($scores)) {
            return null;
        }
        $matrix = EventMatrixTool::usage($skeleton, $galaxy['Galaxy'], $scores, $tab);
        $matrix['origins'] = [];
        return $matrix;
    }

    /**
     * @param string $action
     * @param string $period
     * @param int|false $lastdays
     * @return string
     */
    private function __periodicSummaryUrl($action, $period, $lastdays)
    {
        return $this->baseurl . '/users/' . $action . '/' . rawurlencode($period)
            . ($lastdays === false ? '' : '/lastdays:' . (int)$lastdays);
    }

    /**
     * Names for the ids a periodic summary's settings hold.
     *
     * @param array $user
     * @param array $settings fetchPeriodicSettingForUser(), decoded
     * @return array orgs and sharingGroups, id => name
     */
    private function __periodicSettingLabels(array $user, array $settings)
    {
        $orgIds = array_filter((array)($settings['orgc_id'] ?? []), 'is_numeric');
        $orgs = empty($orgIds) ? [] : $this->User->Organisation->find('list', [
            'conditions' => ['Organisation.id' => $orgIds],
            'fields' => ['id', 'name'],
            'order' => 'name',
        ]);
        $sgIds = array_filter((array)($settings['sharing_group_id'] ?? []), 'is_numeric');
        $sharingGroups = [];
        if (!empty($sgIds)) {
            $authorised = $this->User->Event->SharingGroup->fetchAllAuthorised($user, 'name', false);
            foreach ($sgIds as $sgId) {
                if (isset($authorised[$sgId])) {
                    $sharingGroups[$sgId] = $authorised[$sgId];
                }
            }
        }
        return ['orgs' => $orgs, 'sharingGroups' => $sharingGroups];
    }

    /**
     * The namespaces a summary can chart trends for: the enabled
     * taxonomies', then each enabled galaxy's.
     *
     * @return string[]
     */
    private function __trendNamespaces()
    {
        $this->loadModel('Taxonomy');
        $this->loadModel('Galaxy');
        $taxonomies = $this->Taxonomy->find('column', [
            'conditions' => ['Taxonomy.enabled' => true],
            'fields' => ['Taxonomy.namespace'],
            'order' => ['Taxonomy.namespace' => 'ASC'],
        ]);
        $galaxies = $this->Galaxy->find('column', [
            'conditions' => ['Galaxy.enabled' => true],
            'fields' => ['Galaxy.type'],
            'order' => ['Galaxy.type' => 'ASC'],
        ]);
        $namespaces = array_merge($taxonomies, array_map(function ($type) {
            return 'misp-galaxy:' . $type;
        }, array_unique($galaxies)));
        return array_values(array_unique($namespaces));
    }

    /**
     * Read-only keys keep self-management; only the fields that steer a
     * password reset (the address and the keys it is encrypted with) are refused.
     */
    private function __readOnlyKeyChangesRecovery(array $stored, array $requested)
    {
        if (empty($this->Auth->user('authkey_read_only'))) {
            return false;
        }
        foreach (['email', 'gpgkey', 'certif_public'] as $field) {
            if (!array_key_exists($field, $requested)) {
                continue;
            }
            $value = $requested[$field];
            if (!is_scalar($value) && $value !== null) {
                return true;
            }
            if ((string)$value !== (string)($stored[$field] ?? '')) {
                return true;
            }
        }
        return false;
    }

    private function __canChangePassword()
    {
        return $this->_isSiteAdmin() || $this->ACL->canUserAccess($this->Auth->user(), 'users', 'change_pw');
    }

    private function __canChangeLogin()
    {
        if ($this->_isSiteAdmin()) {
            return true;
        }
        if (Configure::read('MISP.disable_user_login_change')) {
            return false;
        }
        // External backends find accounts by e-mail: a self-chosen address
        // would capture a directory identity on its first login.
        return !User::externalAuthEnabled();
    }

    /**
     * The users the current admin may contact: enabled users, for an org admin
     * only those of their own organisation and never a site admin (an org
     * admin could otherwise reset a site admin's password).
     * @return array
     */
    private function __emailRecipientScope()
    {
        $scope = array('User.disabled' => 0);
        if (!$this->_isSiteAdmin()) {
            $scope['User.org_id'] = $this->Auth->user('org_id');
            $siteAdminRoleIds = $this->User->getSiteAdminRoleIds();
            if (!empty($siteAdminRoleIds)) {
                $scope['NOT'] = array('User.role_id' => $siteAdminRoleIds);
            }
        }
        return $scope;
    }

    /**
     * Recipient query of admin_email() for the requested mode: 0 the listed
     * users, 1 (default) everyone in scope, 2 the listed organisations.
     * @param mixed $recipient
     * @param mixed $emailList User ids
     * @param mixed $orgList Organisation ids
     * @return array
     * @throws NotFoundException
     */
    private function __emailRecipientConditions(
        $recipient,
        $emailList,
        $orgList
    ) {
        if ($recipient === null) {
            $recipient = '1';
        }
        if (!is_int($recipient) && !is_string($recipient)) {
            throw new NotFoundException(__('Invalid recipient.'));
        }
        // The scope stays the first AND term: the mode can only narrow it.
        $conditions = array('AND' => array($this->__emailRecipientScope()));
        switch ((string)$recipient) {
            case '0':
                $userIds = $this->__emailRecipientIds($emailList);
                if ($userIds === false) {
                    throw new NotFoundException(__('Invalid recipient user.'));
                }
                $conditions['AND'][] = array('User.id' => $userIds);
                break;
            case '1':
                break;
            case '2':
                $orgIds = $this->__emailRecipientIds($orgList);
                $ownOrg = array((int)$this->Auth->user('org_id'));
                if (
                    $orgIds === false ||
                    (!$this->_isSiteAdmin() && array_diff($orgIds, $ownOrg))
                ) {
                    throw new NotFoundException(
                        __('Invalid recipient organisation.')
                    );
                }
                $conditions['AND'][] = array('User.org_id' => $orgIds);
                break;
            default:
                throw new NotFoundException(__('Invalid recipient.'));
        }
        return $conditions;
    }

    /**
     * @param mixed $ids An id or a list of ids
     * @return int[]|false False unless every id is an integer or digits
     */
    private function __emailRecipientIds($ids)
    {
        $ids = is_array($ids) ? $ids : array($ids);
        if (empty($ids)) {
            return false;
        }
        foreach ($ids as $id) {
            if (!is_int($id) && !(is_string($id) && ctype_digit($id))) {
                return false;
            }
        }
        return array_values(array_unique(array_map('intval', $ids)));
    }

    /**
     * Replaces $misp, $org and $contact variables in emails
     * @param string $body
     * @return string
     */
    private function __replaceEmailVariables($body)
    {
        $body = str_replace('$misp', Configure::read('MISP.baseurl'), $body);
        $body = str_replace('$org', Configure::read('MISP.org'), $body);
        $body = str_replace('$contact', Configure::read('MISP.contact'), $body);
        return $body;
    }

    /**
     * @return bool
     */
    private function __canFetchPgpKey()
    {
        return !Configure::read('GnuPG.key_fetching_disabled');
    }

    /**
     * @param int|array $id
     * @return array
     * @throws NotFoundException
     */
    private function __adminFetchConditions($id, $edit = true)
    {
        if (empty($id)) {
            throw new NotFoundException(__('Invalid user'));
        }

        $conditions = ['User.id' => $id];
        $user = $this->Auth->user();
        if (!$user['Role']['perm_site_admin']) {
            $conditions['User.org_id'] = $user['org_id']; // org admin
            if ($edit) {
                $conditions['Role.perm_site_admin'] = false;
            }
        }
        return $conditions;
    }

    public function admin_destroy($id = null)
    {
        $params = $this->IndexFilter->harvestParameters(['id', 'email']);
        if (!empty($id)) {
            $params['id'] = $id;
        }
        $conditions = [];
        if (!empty($params['id'])) {
            foreach ((array)$params['id'] as $userId) {
                if (!ctype_digit((string)$userId)) {
                    throw new NotFoundException(__('Invalid user.'));
                }
            }
            $conditions['User.id'] = $params['id'];
        }
        if (!empty($params['email'])) {
            $conditions['User.email LIKE'] = $params['email'];
        }
        if (!empty($conditions)) {
            $userIds = $this->User->find('list', [
                'recursive' => -1,
                'fields' => ['email', 'id'],
                'conditions' => $conditions
            ]);
        } else {
            $userIds = [__('Every user') => 'all'];
        }
        if ($this->request->is('post')) {
            $killBefore = time();
            foreach ($userIds as $userId) {
                $this->User->setSessionDestroyCutoff($userId, $killBefore);
            }
            $message = __(
                'Session destruction cutoff set to the current timestamp for the given selection (%s). Session(s) will be destroyed on the next user interaction.',
                implode(', ', array_keys($userIds))
            );
            if ($this->_isRest()) {
                return $this->RestResponse->successResponse(null, $message);
            }
            $this->Flash->success($message);
            $this->redirect($this->referer());
        }

        if ($this->request->is('ajax') && !$this->_isRest()) {
            $this->layout = false;
            $this->set('targetLabel', implode(', ', array_keys($userIds)));
            $this->set('userId', $id);
            return $this->render('/Users/ajax/user_destroy_confirmation');
        }

        $this->set(
            'question',
            __(
                'Do you really wish to destroy the session for: %s? The session destruction will occur when the users try to interact with MISP the next time.',
                implode(', ', array_keys($userIds))
            )
        );
        $this->set('title', __('Destroy sessions'));
        $this->set('actionName', 'Destroy');
        $this->render('/genericTemplates/confirm');
    }

    public function view_login_history($userId = null)
    {
        if ($userId && $this->_isAdmin()) {   // org and site admins
            $userExists = (bool) $this->User->find('first', [
                'fields' => ['User' . '.' . 'id'],
                'conditions' => $this->__adminFetchConditions($userId),
                'recursive' => -1,
                'contain' => ['Role'],
            ]);
            if (!$userExists) {
                throw new NotFoundException(__('Invalid user'));
            }
        } else {
            $userId = $this->Auth->user('id');
        }

        $this->loadModel('Log');
        $logs = $this->Log->find('all', array(
            'conditions' => array(
                'Log.user_id' => $userId,
                'OR' => array('Log.action' => array('login', 'login_fail', 'auth', 'auth_fail'))
            ),
            'fields' => array('Log.action', 'Log.created', 'Log.ip', 'Log.change', 'Log.id'),
            'order' => array('Log.id DESC'),
            'limit' => 100          // relatively high limit, as we'll be grouping data afterwards.
        ));

        $profiles = [];
        $prevProfile = null;
        $prevCreatedLast = null;
        $prevCreatedFirst = null;
        $prevLogEntry = null;
        $prevActions = array();

        $actionsTranslator = [
            'auth_fail' => 'API:failed',
            'auth' => 'API:login',
            'login' => 'web:login',
            'login_fail' => 'web:failed'
        ];

        $maxRows = 6;  // limit to a few rows, to prevent cluttering the interface.
                        // We didn't filter the data at SQL query too much, nor by age, as we want to show "enough" data, even if old
        $rows = 0;
        // group authentications by type of loginprofile, to make the list shorter
        foreach ($logs as $logEntry) {
            $loginProfile = $this->User->UserLoginProfile->_fromLog($logEntry['Log']);
            if (!$loginProfile) {
                continue; // skip if empty log
            }
            $loginProfile['ip'] = $logEntry['Log']['ip'] ?? null; // transitional workaround
            if ($this->User->UserLoginProfile->_isSimilar($loginProfile, $prevProfile)) {
                // continue find as same type of login
                $prevCreatedFirst = $logEntry['Log']['created'];
                $prevActions[] = $actionsTranslator[$logEntry['Log']['action']];
            } else {
                // add as new entry
                if (null !== $prevProfile) {
                    $actionsString = '';  // count actions
                    foreach (array_count_values($prevActions) as $action => $cnt) {
                        $actionsString .=  $action . ' (' . $cnt . "x) ";
                    }
                    $profiles[] = [
                        'status' => $this->User->UserLoginProfile->_getTrustStatus($prevProfile, $userId),
                        'platform' => $prevProfile['ua_platform'],
                        'browser' => $prevProfile['ua_browser'],
                        'region' => $prevProfile['geoip'],
                        'ip' =>  $prevProfile['ip'],
                        'accept_lang' => $prevProfile['accept_lang'],
                        'last_seen' => $prevCreatedLast,
                        'first_seen' => $prevCreatedFirst,
                        'actions' => $actionsString,
                        'actions_button' => ('unknown' == $this->User->UserLoginProfile->_getTrustStatus($prevProfile, $userId)) ? true : false,
                        'id' => $prevLogEntry
                    ];
                }
                // build new entry
                $prevProfile = $loginProfile;
                $prevCreatedFirst = $prevCreatedLast = $logEntry['Log']['created'];
                $prevActions[] = $actionsTranslator[$logEntry['Log']['action']];
                $prevLogEntry = $logEntry['Log']['id'];
                $rows++;
                if ($rows === $maxRows) {
                    break;
                }
            }
        }
        // add last entry
        if (null !== $prevProfile) {
            $actionsString = '';  // count actions
            foreach (array_count_values($prevActions) as $action => $cnt) {
                $actionsString .= $action . ' (' . $cnt . "x) ";
            }
            $profiles[] = array(
                'status' => $this->User->UserLoginProfile->_getTrustStatus($prevProfile, $userId),
                'platform' => $prevProfile['ua_platform'],
                'browser' => $prevProfile['ua_browser'],
                'region' => $prevProfile['geoip'],
                'ip' => $prevProfile['ip'],
                'accept_lang' => $prevProfile['accept_lang'],
                'last_seen' => $prevCreatedLast,
                'first_seen' => $prevCreatedFirst,
                'actions' => $actionsString,
                'actions_button' => ('unknown' == $this->User->UserLoginProfile->_getTrustStatus($prevProfile, $userId)) ? true : false,
                'id' => $prevLogEntry
            );
        }
        $this->set('data', $profiles);
        $this->set('user_id', $userId);
    }

    public function logout401()
    {
        # You should read the documentation in docs/CONFIG.ApacheSecureAuth.md
        # before using this endpoint. It is not useful without webserver config
        # changes.
        # To use this, set Plugin.CustomAuth_custom_logout to /users/logout401
        $this->response->statusCode(401);
    }

    public function forgot()
    {
        if (!empty($this->Auth->user()) && !$this->_isRest()) {
            $this->Flash->info(__('You are already logged in, no need to ask for a password reset. Log out first.'));
            $this->redirect('/');
        }
        if ($this->request->is('post')) {
            if (empty($this->request->data['User'])) {
                $this->request->data = ['User' => $this->request->data];
            }
            if (empty($this->request->data['User']['email'])) {
                throw new MethodNotAllowedException(__('No email provided, cannot generate password reset message.'));
            }
            $email = $this->request->data['User']['email'];
            // Bound and format-check the address before anything is written. The
            // log entry below and the job forgotRouter() queues are both derived
            // from this string and both persist it, so unvalidated it is an
            // unauthenticated write of arbitrary length into two tables. The
            // format rule is the one that governs account creation - register()
            // applies the same validator - and the byte cap sits well above the
            // 255 character users.email column, so neither test can refuse an
            // address that could name a real user.
            //
            // Both tests read only the submitted string, never the database, so
            // the response stays uniform for every well formed address whether or
            // not it belongs to an account. That is deliberate: resolving the user
            // first would make the reply time depend on the answer.
            if (
                !is_string($email) ||
                strlen($email) > 1024 ||
                !$this->User->validateEmail(['email' => $email])
            ) {
                throw new BadRequestException(__('Invalid email address supplied, cannot generate password reset message.'));
            }
            $this->loadModel('Log');
            $this->Log->createLogEntry('SYSTEM', 'forgot', 'User', 0, 'Password reset requested for: ' . $email);
            $this->User->forgotRouter($email, $this->User->_remoteIp());
            $message = __('Password reset request submitted. If a valid user is found, you should receive an e-mail with a temporary reset link momentarily. Please be advised that this link is only valid for 10 minutes.');
            if ($this->_isRest()) {
                return $this->RestResponse->saveSuccessResponse('User', 'forgot', false, $this->response->type(), $message);
            }
            $this->Flash->info($message);
            $this->redirect('/');
        }
    }

    public function password_reset($token)
    {
        $this->loadModel('Server');
        $this->set('complexity', !empty(Configure::read('Security.password_policy_complexity')) ? Configure::read('Security.password_policy_complexity') : $this->Server->serverSettings['Security']['password_policy_complexity']['value']);
        $this->set('length', !empty(Configure::read('Security.password_policy_length')) ? Configure::read('Security.password_policy_length') : $this->Server->serverSettings['Security']['password_policy_length']['value']);
        if (!empty($this->Auth->user()) && !$this->_isRest()) {
            $this->redirect('/');
        }
        $user = $this->User->fetchForgottenPasswordUser($token);
        if (empty($user)) {
            $message = __('Invalid token, or password request token already expired.');
            if ($this->_isRest()) {
                throw new MethodNotAllowedException($message);
            } else {
                $this->Flash->error($message);
                $this->redirect('/');
            }
        }
        if ($this->request->is(['post', 'put'])) {
            $abortPost = false;
            return $this->__pw_change(['User' => $user], 'password_reset', $abortPost, $token, true);
        }
    }

    public function heartbeat()
    {
        $payload = $this->User::HEARTBEAT_MESSAGES[rand(0, count($this->User::HEARTBEAT_MESSAGES)-1)];
        return $this->RestResponse->viewData($payload, 'json');
    }

    public function userIp($user = null)
    {
        if (empty($user)) {
            throw new BadRequestException(__('No user ID or e-mail address given.'));
        }
        return $this->RestResponse->viewData($this->User->userIP($user), 'json');
    }

    public function ipUser($ip = null)
    {
        // An IPv6 address can't be passed in the URL path (Cake reads it as a named parameter)
        $exception = null;
        $params = $this->IndexFilter->harvestParameters(['ip'], $exception, ['fromQuery' => true]);
        $ip = $params['ip'] ?? $ip;
        if (!is_string($ip) || !filter_var($ip, FILTER_VALIDATE_IP)) {
            throw new BadRequestException(__('Invalid IP address.'));
        }
        return $this->RestResponse->viewData($this->User->IPUser($ip), 'json');
    }
}
