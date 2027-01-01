<?php
App::uses('ConnectionManager', 'Model');
App::uses('Mysql', 'Model/Datasource/Database');
App::uses('Postgres', 'Model/Datasource/Database');
App::uses('Controller', 'Controller');
App::uses('File', 'Utility');
App::uses('RequestRearrangeTool', 'Tools');
App::uses('SyncTool', 'Tools');
App::uses('BlowfishConstantPasswordHasher', 'Controller/Component/Auth');
App::uses('BetterCakeEventManager', 'Tools');
App::uses('MispTheme', 'Lib/MispTheme');
App::uses('CakeCacheTool', 'Tools');
App::uses('AttachmentTool', 'Tools');

/**
 * Application Controller
 *
 * Add your application-wide methods in the class below, your controllers
 * will inherit them.
 *
 * @package       app.Controller
 * @link http://book.cakephp.org/2.0/en/controllers.html#the-app-controller
 *
 * @property CRUDComponent $CRUD
 * @property IndexFilterComponent $IndexFilter
 * @property RateLimitComponent $RateLimit
 * @property CompressedRequestHandlerComponent $CompressedRequestHandler
 * @property DeprecationComponent $Deprecation
 * @property RestSearchComponent $RestSearch
 * @property BetterSecurityComponent $Security
 */
class AppController extends Controller
{
    /**
     * @var string
     * @deprecated Use modelClass instead
     */
    public $defaultModel = '';

    public $helpers = array(
        'OrgImg', 'FontAwesome', 'UserName', 'Navbar',
        'Form' => array('className' => 'MispForm'),
    );

    /**
     * Width of the window Security.pre_auth_flood_filter_threshold is counted
     * over, in seconds. Fixed: the setting is the budget, not the window.
     */
    const PRE_AUTH_FLOOD_WINDOW = 900;

    const SECRET_COLUMNS = array(
        'password', 'totp', 'hotp_counter', 'authkey', 'external_auth_key', 'sub'
    );

    private $__queryVersion = '305';
    public $pyMispVersion = '3.0.0';
    public $phpmin = '8.3';
    public $phprec = '8.3';
    public $phptoonew = '9.0';
    private $isApiAuthed = false;

    /** @var redis */
    private $redis = null;

    /** @var benchmark_results */
    private $benchmark_results = null;

    public $baseurl = '';

    public $restResponsePayload = null;

    protected $_legacyParams = array();
    /** @var array */
    public $userRole;

    /** @var User */
    public $User;

    /** @var AuthComponent */
    public $Auth;

    /** @var ACLComponent */
    public $ACL;

    /** @var BenchmarkComponent */
    public $Benchmark;

    /** @var RestResponseComponent */
    public $RestResponse;

    public $start_time;

    public function __construct($request = null, $response = null)
    {
        // Before any model is loaded, so none is built from a stale cache.
        CakeCacheTool::clearIfCodeChanged();
        parent::__construct($request, $response);
        $this->defaultModel = $this->modelClass;
    }

    public $components = array(
        'Session',
        'Auth' => array(
            'authError' => 'Unauthorised access.',
            'authenticate' => array(
                'Form' => array(
                    'passwordHasher' => 'BlowfishConstant',
                    'fields' => array(
                        'username' => 'email'
                    )
                )
            )
        ),
        'Security' => [
            'className' => 'BetterSecurity',
        ],
        'ACL',
        'CompressedRequestHandler',
        'RestResponse',
        'Flash',
        'Toolbox',
        'RateLimit',
        'IndexFilter',
        'Deprecation',
        'RestSearch',
        'CRUD'
    );

    public function beforeFilter()
    {
        if (Configure::read('MISP.system_setting_db')) {
            App::uses('SystemSetting', 'Model');
            SystemSetting::setGlobalSetting();
        }
        // Environment variables are the highest priority source, so they are
        // applied last to override both the config file and the database.
        App::uses('EnvSetting', 'Tools');
        EnvSetting::setGlobalSetting();

        // Set the baseurl for redirects
        $baseurl = empty(Configure::read('MISP.baseurl')) ? null : Configure::read('MISP.baseurl');

        if (!empty($baseurl) && empty(Configure::read('MISP.disable_baseurl_coercion'))) {
            Configure::write('App.fullBaseUrl', $baseurl);
            Router::fullBaseUrl($baseurl);
        }
        $this->_setupBaseurl();
        $this->User = ClassRegistry::init('User');
        if (Configure::read('Plugin.Benchmarking_enable')) {
            App::uses('BenchmarkTool', 'Tools');
            $this->Benchmark = new BenchmarkTool($this->User);
            $this->start_time = $this->Benchmark->startBenchmark();
        }
        $controller = $this->request->params['controller'];
        $action = $this->request->params['action'];
        if ($action === 'heartbeat') {
            return;
        }
        $this->Auth->loginRedirect = $this->baseurl . '/users/routeafterlogin';

        $customLogout = Configure::read('Plugin.CustomAuth_custom_logout');
        $this->Auth->logoutRedirect = $customLogout ?: ($this->baseurl . '/users/login');

        $this->__sessionMassage();

        // If server is running behind reverse proxy, PHP will not recognize that user is accessing site by HTTPS connection.
        // By setting `Security.force_https` to `true`, session cookie will be set as Secure and CSP headers will upgrade insecure requests.
        if (Configure::read('Security.force_https')) {
            $_SERVER['HTTPS'] = 'on';
        }
        $this->__cors();
        if (Configure::read('Security.check_sec_fetch_site_header')) {
            $secFetchSite = $this->request->header('Sec-Fetch-Site');
            if ($secFetchSite !== false && $secFetchSite !== 'same-origin' && $this->request->is(['post', 'put', 'ajax'])) {
                throw new MethodNotAllowedException("POST, PUT and AJAX requests are allowed just from same origin.");
            }
        }
        if (Configure::read('Security.disable_browser_cache')) {
            $this->response->disableCache();
        }
        if (!$this->_isRest()) {
            $this->__contentSecurityPolicy();
            $this->response->header('X-XSS-Protection', '1; mode=block');
        }

        $this->_setupDatabaseConnection();

        try {
            (new AttachmentTool())->syncImagesFromS3();
        } catch (Throwable $e) {
            $this->log('Could not sync logos from S3: ' . $e->getMessage());
        }

        $this->set('debugMode', Configure::read('debug') >= 1 ? 'debugOn' : 'debugOff');
        $isAjax = $this->request->is('ajax');
        $this->set('ajax', $isAjax);
        $this->set('queryVersion', $this->__queryVersion);

        $language = Configure::read('MISP.language');
        if (!empty($language) && $language !== 'eng') {
            Configure::write('Config.language', $language);
        } else {
            Configure::write('Config.language', 'eng');
        }

        if (!empty($this->request->params['named']['disable_background_processing'])) {
            Configure::write('MISP.background_jobs', 0);
        }

        Configure::write('CurrentController', $controller);
        Configure::write('CurrentAction', $action);
        Configure::write('CurrentRequestIsRest', $this->_isRest());
        Configure::write('CurrentRequesterMispVersion', SyncTool::requesterMispVersion($this->request));
        $versionArray = $this->User->checkMISPVersion();
        $this->mispVersion = implode('.', $versionArray);
        $this->Security->blackHoleCallback = 'blackHole';

        // send users away that are using ancient versions of IE
        // Make sure to update this if IE 20 comes out :)
        if (isset($_SERVER['HTTP_USER_AGENT'])) {
            if (preg_match('/(?i)msie [2-8]/', $_SERVER['HTTP_USER_AGENT']) && !strpos($_SERVER['HTTP_USER_AGENT'], 'Opera')) {
                throw new MethodNotAllowedException('You are using an unsecure and outdated version of IE, please download Google Chrome, Mozilla Firefox or update to a newer version of IE. If you are running IE9 or newer and still receive this error message, please make sure that you are not running your browser in compatibility mode. If you still have issues accessing the site, get in touch with your administration team at ' . Configure::read('MISP.contact'));
            }
        }

        // For fresh installation (salt empty) generate a new salt
        if (!Configure::read('Security.salt')) {
            $this->User->Server->serverSettingsSaveValue('Security.salt', $this->User->generateRandomPassword(32));
        }

        // Check if the instance has a UUID, if not assign one.
        if (!Configure::read('MISP.uuid')) {
            $this->User->Server->serverSettingsSaveValue('MISP.uuid', CakeText::uuid());
        }

        /**
         * Authentication related activities
         */

        // Check if Apache provides kerberos authentication data
        $authUserFields = $this->User->describeAuthFields();
        $envvar = Configure::read('ApacheSecureAuth.apacheEnv');
        if ($envvar && isset($_SERVER[$envvar])) {
            $this->Auth->className = 'ApacheSecureAuth';
            $this->Auth->authenticate = array(
                'Apache' => array(
                    // envvar = field returned by Apache if user is authenticated
                    'fields' => array('username' => 'email', 'envvar' => $envvar),
                    'userFields' => $authUserFields,
                )
            );
        } else {
            $this->Auth->authenticate[AuthComponent::ALL]['userFields'] = $authUserFields;
        }

        $userLoggedIn = false;
        if (Configure::read('Plugin.CustomAuth_enable')) {
            $userLoggedIn = $this->__customAuthentication($_SERVER);
        }
        // A request body is a document, never a locator. RequestHandlerComponent
        // decodes an XML body on every write request, and Xml::build() treats a
        // body that is a bare URL as something to go and fetch: its readFile
        // guard reads `$options['readFile'] && http || https`, and && binds
        // tighter than ||, so the https branch is never gated by it. That turns
        // every endpoint accepting an XML content type - including cspReport,
        // which is unauthenticated by design - into a blind SSRF. Decode only
        // what actually looks like a document.
        $this->RequestHandler->addInputType('xml', [function ($body) {
            if (!is_string($body) || strpos($body, '<') === false) {
                return [];
            }
            return $this->RequestHandler->convertXml($body);
        }]);

        if ($this->_isRest()) {
            $jsonDecode = function ($dataToDecode) {
                if (empty($dataToDecode)) {
                    return null;
                }
                return $this->_jsonDecode($dataToDecode);
            };

            //  Throw exception if JSON in request is invalid. Default CakePHP behaviour would just ignore that error.
            $this->RequestHandler->addInputType('json', [$jsonDecode]);
        }

        if (
            !$userLoggedIn &&
            (
                $controller !== 'users' ||
                (
                    ($action !== 'register' || empty(Configure::read('Security.allow_self_registration'))) &&
                    (!in_array($action, ['forgot', 'password_reset']) || empty(Configure::read('Security.allow_password_forgotten')))
                )
            )
        ) {
            // REST authentication
            if ($this->_isRest() || $this->_isAutomation()) {
                // A REST caller holding neither an API key nor a session is
                // unauthenticated whatever __loginByAuthKey() is about to decide,
                // and the failure path below writes an auth_fail entry of its own.
                // Spend the budget here, ahead of that write, rather than in the
                // unauthenticated branch further down that this one never reaches.
                if (!$this->__carriesApiKey() && !$this->Session->read(AuthComponent::$sessionKey)) {
                    $this->__preAuthFloodFilter();
                }
                $loginByAuthKeyResult = $this->__loginByAuthKey();
                if ($loginByAuthKeyResult === false || $this->Auth->user() === null) {
                    if ($this->IndexFilter->isXhr()) {
                        throw new ForbiddenException('Authentication failed.');
                    }

                    // Throttled like its siblings, and keyed on the source
                    // address rather than on anything the caller supplied: this
                    // branch is reached precisely because no key was presented,
                    // and a key derived from attacker input would let a caller
                    // mint an unbounded number of Redis entries.
                    if ($loginByAuthKeyResult === null && $this->_shouldLog('noauthkey:' . $this->User->_remoteIp())) {
                        $this->loadModel('Log');
                        $this->Log->createLogEntry('SYSTEM', 'auth_fail', 'User', 0, "Failed API authentication. No authkey was provided.");
                    }
                    throw new ForbiddenException('Authentication failed. Please make sure you pass the API key of an API enabled user along in the Authorization header.');
                }
            } elseif (!$this->Session->read(AuthComponent::$sessionKey)) {
                $this->_loadAuthenticationPlugins();
            }
        }
        $this->__waiveFormSecurityForApiCaller($action, $userLoggedIn);

        if (!$this->_isRest()) {
            // The sign-in pages always show the instance default theme.
            App::uses('OvermindPages', 'Tools');
            $themeUser = OvermindPages::isAuthPage($this->request->params['controller'], $action)
                ? null : $this->Auth->user();
            $this->set('bootstrapTheme', MispTheme::bootstrapTheme($themeUser));
        }



        $user = $this->Auth->user();
        if ($user) {
            Configure::write('CurrentUserId', $user['id']);
            Configure::write('CurrentUserEmail', $user['email']);
            Configure::write('CurrentUserIP', $this->User->_remoteIp());
            $this->__logAccess($user);

            if (!$this->_isControllerAction(['users' => ['logout']]) && $this->User->awaitsV3Upgrade()) {
                $this->__v3UpgradeRequired($user);
            }

            // Try to run updates
            if ($user['Role']['perm_site_admin'] || (!$this->_isRest() && !$isAjax && $this->_isLive())) {
                $this->User->runUpdates();
            }

            // Put username to response header for webserver or proxy logging
            if (Configure::read('Security.username_in_response_header')) {
                $headerValue = $user['email'];
                if (isset($user['logged_by_authkey']) && $user['logged_by_authkey']) {
                    $headerValue .= isset($user['authkey_id']) ? "/API/{$user['authkey_id']}" :  '/API/default';
                }
                $this->response->header('X-Username', $headerValue);
                $this->RestResponse->setHeader('X-Username', $headerValue);
            }

            if (Configure::read('Security.user_org_uuid_in_response_header')) {
                $userOrgHeaderValue = $user['Organisation']['uuid'];
                $this->response->header('X-UserOrgUUID', $userOrgHeaderValue);
                $this->RestResponse->setHeader('X-UserOrgUUID', $userOrgHeaderValue);
            }

            if (!$this->__verifyUser($user))  {
                $this->_stop(); // just for sure
            }
            $user = $this->Auth->user(); // user info in session could change (see __verifyUser) method, so reload user variable

            if (isset($user['logged_by_authkey']) && $user['logged_by_authkey'] && !($this->_isRest() || $this->_isAutomation())) {
                throw new ForbiddenException("When user is authenticated by authkey, just REST request can be processed.");
            }
            if ($this->Session->read('CustomAuth.otp_skipped') && !($this->_isRest() || $this->_isAutomation())) {
                throw new ForbiddenException("This session was opened without the one-time password, just REST request can be processed.");
            }

            // Put token expiration time to response header that can be processed by automation tool
            if (isset($user['authkey_expiration']) && $user['authkey_expiration']) {
                $expiration = date('c', $user['authkey_expiration']);
                $this->response->header('X-Auth-Key-Expiration', $expiration);
                $this->RestResponse->setHeader('X-Auth-Key-Expiration', $expiration);
            }

            $this->set('default_memory_limit', ini_get('memory_limit'));
            if (isset($user['Role']['memory_limit']) && $user['Role']['memory_limit'] !== '') {
                 ini_set('memory_limit', $user['Role']['memory_limit']);
            }
            $this->set('default_max_execution_time', ini_get('max_execution_time'));
            if (isset($user['Role']['max_execution_time']) && $user['Role']['max_execution_time'] !== '') {
                ini_set('max_execution_time', $user['Role']['max_execution_time']);
            }
            $this->CompressedRequestHandler->decodeRequest($this);

            $this->set('mispVersion', "{$versionArray['major']}.{$versionArray['minor']}.0");
            $this->set('mispVersionFull', $this->mispVersion);
            $this->set('me', $user);
            $role = $user['Role'];
            $this->set('isAdmin', $role['perm_admin'] || $role['perm_site_admin']);
            $this->set('isSiteAdmin', $role['perm_site_admin']);
            $this->set('hostOrgUser', $user['org_id'] == Configure::read('MISP.host_org_id'));
            $this->set('isAclAdd', $role['perm_add']);
            $this->set('isAclPublish', $role['perm_publish']);
            $this->set('isAclDelegate', $role['perm_delegate']);
            $this->set('isAclSync', $role['perm_sync']);
            $this->set('isAclAudit', $role['perm_audit']);
            $this->set('isAclRegexp', $role['perm_regexp_access']);
            $this->set('isAclTagger', $role['perm_tagger']);
            $this->set('isAclGalaxyEditor', !empty($role['perm_galaxy_editor']));
            $this->set('isAclSighting', $role['perm_sighting'] ?? false);
            $this->set('isAclAnalystDataCreator', $role['perm_analyst_data'] ?? false);
            $this->set('aclComponent', $this->ACL);
            $this->loadModel('Bookmark');
            $this->set('bookmarks', $this->Bookmark->getBookmarksForUser($user));
            $this->userRole = $role;
            $this->__accessMonitor($user);

        } else {
            $this->CompressedRequestHandler->rejectEncodedRequest($this);
            $this->__preAuthFloodFilter();
            $preAuthActions = array('login', 'register', 'getGpgPublicKey', 'logout401', 'otp');
            if (!empty(Configure::read('Security.email_otp_enabled'))) {
                $preAuthActions[] = 'email_otp';
            }
            if (!empty(Configure::read('Security.allow_password_forgotten'))) {
                $preAuthActions[] = 'forgot';
                $preAuthActions[] = 'password_reset';
            }
            if (!$this->_isControllerAction(['users' => $preAuthActions, 'servers' => ['cspReport']])) {
                if ($isAjax) {
                    $response = $this->RestResponse->throwException(401, "Unauthorized");
                    $response->send();
                    $this->_stop();
                } else {
                    $this->Session->write('pre_login_requested_url', $this->request->here);
                    $this->_redirectToLogin();
                }
            }
            $this->set('me', false);
        }

        if ($user && $this->_isSiteAdmin()) {
            if (Configure::read('Session.defaults') === 'database') {
                if ($this->User->Server->expiredSessionCount() > 1000) {
                    $this->User->Server->updateDatabase('cleanSessionTable');
                }
            }
            if (Configure::read('site_admin_debug') && Configure::read('debug') < 2) {
                Configure::write('debug', 1);
            }
        }

        $this->ACL->checkAccess($user, Inflector::variable($controller), $action);
        // Every request shape: a limited action stays limited when asked for as HTML
        if ($user) {
            $this->__rateLimitCheck($user);
        }
        if ($this->modelClass !== 'CakeError') {
            $deprecationWarnings = $this->Deprecation->checkDeprecation($controller, $action, $user ? $user['id'] : null);
            if ($deprecationWarnings) {
                $deprecationWarnings = __('WARNING: This functionality is deprecated and will be removed in the near future. ') . $deprecationWarnings;
                if ($this->_isRest()) {
                    $this->response->header('X-Deprecation-Warning', $deprecationWarnings);
                    $this->RestResponse->setHeader('X-Deprecation-Warning', $deprecationWarnings);
                } else {
                    $this->Flash->warning($deprecationWarnings);
                }
            }
        }
        $notificationToasts = $this->User->collectNotificationToastForUser(['User' => $user]);
        if (!empty($notificationToasts)) {
            foreach ($notificationToasts as $notificationToast) {
                $this->Flash->set($notificationToast['message'], $notificationToast);
            }
        }
        if (Configure::read('MISP.enable_automatic_garbage_collection') && mt_rand(1,100) % 100 == 0) {
            $this->loadModel('AdminSetting');
            $this->AdminSetting->garbageCollect();
        }
    }

    public function beforeRender()
    {
        // Notifications and homepage is not necessary for AJAX or REST requests
        if (!$this->_isRest() && isset($this->User) && !$this->request->is('ajax')) {
            $user = $this->Auth->user();
            if (!$user) {
                return;
            }
            $hasNotifications = $this->User->hasNotifications($user);
            $this->set('hasNotifications', $hasNotifications);

            // Onboarding marker, set at the user's first ever login.
            // cleared by UsersController::onboardingSeen(). Sessions are not
            // locked, so a concurrent request can write the session copy
            // back after it was cleared: the stored setting has the last word.
            if ($this->Session->check('Overmind.onboarding_pending')) {
                $pending = $this->User->UserSetting->getValueForUser(
                    $user['id'], 'onboarding_pending'
                );
                if (!empty($pending)) {
                    $this->set('onboardingAutostart', true);
                } else {
                    $this->Session->delete('Overmind.onboarding_pending');
                }
            }

            $homepagePath = $this->User->UserSetting->getHomepagePath($user['id']);
            if ($homepagePath !== '') {
                $this->set('homepage', array('path' => $homepagePath));
            }

            if ($this->__showsAnalystGraphSlot($user)) {
                App::uses('ActiveWorkspaceTool', 'Tools');
                $this->set('intelGraph', ['active' => ActiveWorkspaceTool::forUser($user)]);
            }

            if ($this->__showsSidePanels()) {
                $this->set('sidePanels', [
                    'news' => ['unread' => ClassRegistry::init('News')->unreadCount($user)],
                    'bookmarks' => $this->__bookmarkedPage($homepagePath),
                ]);
            }

            if (PHP_MAJOR_VERSION < 8) {
                $this->Flash->error(__('WARNING: MISP 2.5.x is currently running under PHP 7.x, which is unsupported. Make sure that you upgrade to PHP 8.x as soon as possible.'));
            }
        }
    }

    /**
     * Whether this page's navbar carries the workspace slot: an Overmind
     * page with the Bootstrap 5 chrome, for a user who may add to a
     * collection.
     *
     * @param array $user
     * @return bool
     */
    private function __showsAnalystGraphSlot(array $user)
    {
        App::uses('OvermindPages', 'Tools');
        $controller = $this->request->params['controller'];
        $action = $this->request->params['action'];
        if ($this->layout !== 'dashboard' && !OvermindPages::isMigrated($controller, $action)) {
            return false;
        }
        if (OvermindPages::isAuthPage($controller, $action)) {
            return false;
        }
        return $this->ACL->canUserAccess($user, 'collectionElements', 'addItems');
    }

    /**
     * Whether the page is the user's homepage, and whether it is one of their
     * bookmarks: the navbar's Bookmarks button is lit on either.
     *
     * @param string $homepagePath
     * @return array
     */
    private function __bookmarkedPage($homepagePath)
    {
        $uri = parse_url((string)env('REQUEST_URI')) ?: [];
        $path = $uri['path'] ?? '/';
        $here = $path . (isset($uri['query']) ? '?' . $uri['query'] : '');
        $home = $homepagePath !== '' && $homepagePath === $path;
        $host = (string)$this->request->host();
        $bookmarked = false;
        foreach ($this->viewVars['bookmarks'] ?? [] as $bookmark) {
            $url = parse_url((string)$bookmark['Bookmark']['url']);
            if (empty($url['host'])) {
                continue;
            }
            $urlHost = $url['host'] . (isset($url['port']) ? ':' . $url['port'] : '');
            $urlHere = ($url['path'] ?? '/') . (isset($url['query']) ? '?' . $url['query'] : '');
            if (strcasecmp($urlHost, $host) === 0 && $urlHere === $here) {
                $bookmarked = true;
                break;
            }
        }
        return ['home' => $home, 'lit' => $home || $bookmarked];
    }

    /**
     * Whether this page's navbar carries the side panels (news, bookmarks): an
     * Overmind page with the Bootstrap 5 chrome. The dashboard only sets its
     * layout in the action, after beforeFilter() has asked.
     *
     * @return bool
     */
    private function __showsSidePanels()
    {
        App::uses('OvermindPages', 'Tools');
        $controller = $this->request->params['controller'];
        $action = $this->request->params['action'];
        if (OvermindPages::isAuthPage($controller, $action)) {
            return false;
        }
        return $this->layout === 'dashboard'
            || OvermindPages::normalise($controller) === 'dashboards'
            || OvermindPages::isMigrated($controller, $action);
    }

    /**
     * Mark actions that are only ever reached by hand-built same-origin AJAX.
     *
     * Such a caller has no rendered form behind it, so it cannot produce the
     * field hash `_validatePost()` compares against - that check can only ever
     * fail for it. CSRF protection is kept rather than dropped: the caller sends
     * the page's token in the `X-CSRF-Token` header, which
     * `BetterSecurityComponent::_validateCsrf()` accepts and which a cross-origin
     * page cannot attach without a preflight.
     *
     * This is not `unlockedActions`, which switches both checks off. Call it from
     * beforeFilter(), after parent::beforeFilter().
     *
     * @param array $actions
     * @return void
     */
    protected function _csrfTokenHeaderOnly(array $actions)
    {
        if (in_array($this->request->params['action'], $actions, true)) {
            $this->Security->validatePost = false;
        }
    }

    /**
     * Whether a key authenticated this request, or opened the session it rides
     * (Security.authkey_keep_session). Exemptions meant for API callers (form
     * security, current password confirmation) go on this, never on
     * `_isRest()` or on a header being present: a cross-origin page controls
     * the former, and a key-shaped value proves nothing until it is checked.
     *
     * @return bool
     */
    protected function _authenticatedByKey()
    {
        return !empty($this->Auth->user('logged_by_authkey'));
    }

    /**
     * The key candidates of a request, read the one way __loginByAuthKey() tries
     * them: X-MISP-AUTH wins over Authorization, and a Basic header (a fronting
     * web server's, attached by the browser to cross-site requests as well)
     * presents none, named parameter included.
     *
     * @param bool $withNamedParam
     * @return string[]
     */
    private function __presentedAuthKeys($withNamedParam = true)
    {
        $header = null;
        if (!empty($_SERVER['HTTP_AUTHORIZATION'])) {
            $header = $_SERVER['HTTP_AUTHORIZATION'];
        }
        if (!empty($_SERVER['HTTP_X_MISP_AUTH'])) {
            $header = $_SERVER['HTTP_X_MISP_AUTH'];
        }
        if ($header !== null && (!is_string($header) || strcasecmp(substr($header, 0, 5), 'Basic') === 0)) {
            return [];
        }
        $keys = $header === null ? [] : explode(',', $header);
        if (
            $withNamedParam &&
            Configure::read('Security.allow_unsafe_apikey_named_param') &&
            !empty($this->request->params['named']['apikey']) &&
            is_string($this->request->params['named']['apikey'])
        ) {
            $keys[] = $this->request->params['named']['apikey'];
        }
        return array_map('trim', $keys);
    }

    /**
     * Whether the request presents an API key or rides a session a key opened.
     * Grants nothing by itself: see __waiveFormSecurityForApiCaller().
     *
     * @param bool $withNamedParam
     * @return bool
     */
    private function __carriesApiKey($withNamedParam = true)
    {
        if ($this->_authenticatedByKey()) {
            return true;
        }
        foreach ($this->__presentedAuthKeys($withNamedParam) as $authKey) {
            if (preg_match('/^[a-zA-Z0-9]{40}$/', $authKey)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Form security (SecurityComponent, which checks in startup, after
     * beforeFilter) is waived for an API caller only: one a key has
     * authenticated, or a CustomAuth request that also carries a key-shaped
     * header, which no cross-site page can attach. A URL-borne key or a header
     * the key login ignores grants nothing.
     *
     * @param string $action
     * @param bool $customAuthenticated
     * @return void
     */
    private function __waiveFormSecurityForApiCaller($action, $customAuthenticated)
    {
        if (!$this->_isRest() && !$this->_isAutomation()) {
            return;
        }
        if (!$this->_authenticatedByKey() && !($customAuthenticated && $this->__carriesApiKey(false))) {
            return;
        }
        $this->Security->csrfCheck = false;
        if ($this->_isRest()) {
            $this->Security->unlockedActions = [$action];
            $this->Security->doNotGenerateToken = true;
        }
    }

    /**
     * @return null|bool True if authkey was correct, False if incorrect and Null if not provided
     * @throws Exception
     */
    private function __loginByAuthKey()
    {
        if (Configure::read('Security.authkey_keep_session') && $this->Auth->user()) {
            return true;
        }

        $authentication = $this->__presentedAuthKeys();
        if (!empty($authentication)) {
            $foundMispAuthKey = false;
            $user = false;
            foreach ($authentication as $authKey) {
                $authKey = trim($authKey);
                if (preg_match('/^[a-zA-Z0-9]{40}$/', $authKey)) {
                    $foundMispAuthKey = true;
                    $temp = $this->_checkAuthUser($authKey);
                    if ($temp) {
                        $user = $temp;
                        break;
                    }
                }
            }
            if ($foundMispAuthKey) {
                $start = substr($authKey, 0, 4);
                $end = substr($authKey, -4);
                $authKeyToStore = $start
                    . str_repeat('*', 32)
                    . $end;
                if (!empty(Configure::read('Security.allow_unsafe_cleartext_apikey_logging'))) {
                    $authKeyToStore = $authKey;
                }
                $this->__logApiKeyUse($start . $end);
                if ($user) {
                    // User found in the db, add the user info to the session
                    if (Configure::read('MISP.log_auth')) {
                        $this->loadModel('Log');
                        $change = $this->User->UserLoginProfile->_getUserProfile();
                        $change['http_method'] = $_SERVER['REQUEST_METHOD'];
                        $change['target'] = $this->request->here;
                        $this->Log->createLogEntry(
                            $user,
                            'auth',
                            'User',
                            $user['id'],
                            "Successful authentication using API key ($authKeyToStore)",
                            json_encode($change));
                    }
                    $this->User->updateAPIAccessTime($user);
                    $this->Session->renew();
                    $this->Session->write(AuthComponent::$sessionKey, $user);
                    $this->isApiAuthed = true;
                    return true;
                } else {
                    // User not authenticated correctly
                    // reset the session information
                    if ($this->_shouldLog($authKeyToStore)) {
                        $this->loadModel('Log');
                        $this->Log->createLogEntry('SYSTEM', 'auth_fail', 'User', 0, "Failed authentication using API key ($authKeyToStore)");
                    }
                    $this->Session->destroy();
                }
            } else {
                    // Keyed on the source address for the same reason as above -
                    // the malformed key itself is unbounded caller input.
                    if ($this->_shouldLog('badauthkeylength:' . $this->User->_remoteIp())) {
                        $this->loadModel('Log');
                        $this->Log->createLogEntry('SYSTEM', 'auth_fail', 'User', 0, "Failed authentication using an API key of incorrect length.");
                    }
            }
            return false;
        }
        return null;
    }

    /**
     * Check if:
     *  - user exists in database
     *  - is not disabled
     *  - need to force logout
     *  - accepted terms and conditions
     *  - must change password
     *  - reads latest news
     *
     * @param array $user
     * @return bool
     */
    private function __verifyUser(array $user)
    {
        // Skip these checks for 'checkIfLoggedIn' action to make that call fast
        if ($this->_isControllerAction(['users' => ['checkIfLoggedIn']])) {
            return true;
        }

        // Load last user profile modification from database
        $userFromDb = $this->User->find('first', [
            'conditions' => ['id' => $user['id']],
            'recursive' =>  -1,
            'fields' => ['date_modified'],
        ]);

        // Check if user with given ID exists
        if (!$userFromDb) {
            $message = __('Something went wrong. Your user account that you are authenticated with doesn\'t exist anymore.');
            if ($this->_isRest()) {
                $response = $this->RestResponse->throwException(401, $message);
                $response->send();
                $this->_stop();
            } else {
                $this->Flash->info($message);
                $this->Auth->logout();
                $this->_redirectToLogin();
            }
            return false;
        }

        // Check if session data contain latest changes from db
        if ((int)$user['date_modified'] < (int)$userFromDb['User']['date_modified']) {
            $user = $this->_refreshAuth(); // session data are old, reload from database
        }

        // Check if MISP access is enabled
        if (!$this->_isLive()) {
            if (!$user['Role']['perm_site_admin']) {
                $message = Configure::read('MISP.maintenance_message');
                if (empty($message)) {
                    $message = $this->User->Server->serverSettings['MISP']['maintenance_message']['value'];
                }
                if (strpos($message, '$email') && Configure::read('MISP.email')) {
                    $email = Configure::read('MISP.email');
                    $message = str_replace('$email', $email, $message);
                }
                $this->Flash->info($message);
                $this->Auth->logout();
                $this->_redirectToLogin();
                return false;
            } else {
                $this->Flash->error(__('Warning: MISP is currently disabled for all users. Enable it in Server Settings (Administration -> Server Settings -> MISP tab -> live). An update might also be in progress, you can see the progress in ') , array('params' => array('url' => $this->baseurl . '/servers/updateProgress/', 'urlName' => __('Update Progress')), 'clear' => 1));
            }
        }

        $sessionCreationTime = $this->Session->read('creation_timestamp');
        if (empty($sessionCreationTime)) {
            $sessionCreationTime = $_SERVER['REQUEST_TIME'] ?? time();
            $this->Session->write('creation_timestamp', $sessionCreationTime);
        }

        // kill existing sessions for a user if the admin/instance decides so
        // exclude API authentication as it doesn't make sense
        if (
            !$this->isApiAuthed &&
            $this->User->checkForSessionDestruction($user['id'], $sessionCreationTime, $this->Session->id())
        ) {
            $this->Auth->logout();
            $this->Session->destroy();
            $this->Flash->warning(__('User deauthenticated on administrator request. Please reauthenticate.'));
            $this->_redirectToLogin();
            return false;
        }

        // Force logout doesn't make sense for API key authentication
        if (!$this->isApiAuthed && $user['force_logout']) {
            $this->User->id = $user['id'];
            $this->User->saveField('force_logout', false);
            $this->Auth->logout();
            $this->_redirectToLogin();
            return false;
        }

        if ($user['disabled'] || (isset($user['logged_by_authkey']) && $user['logged_by_authkey']) && !$this->User->checkIfUserIsValid($user)) {
            if ($this->_shouldLog('disabled:' . $user['id'])) {
                $this->Log = ClassRegistry::init('Log');
                $change = $this->User->UserLoginProfile->_getUserProfile();
                $this->Log->createLogEntry($user, 'auth_fail', 'User', $user['id'], 'Login attempt by disabled user.', json_encode($change));
            }

            $this->Auth->logout();
            if ($this->_isRest()) {
                throw new ForbiddenException('Authentication failed. Your user account has been disabled.');
            } else {
                $this->Flash->error(__('Your user account has been disabled.'));
                $this->_redirectToLogin();
            }
            return false;
        }

        // Check if auth key is not expired. Make sense when Security.authkey_keep_session is enabled.
        if (isset($user['authkey_expiration']) && $user['authkey_expiration']) {
            $time = $_SERVER['REQUEST_TIME'] ?? time();
            if ($user['authkey_expiration'] < $time) {
                if ($this->_shouldLog('expired:' . $user['authkey_id'])) {
                    $this->Log = ClassRegistry::init('Log');
                    $change = $this->User->UserLoginProfile->_getUserProfile();
                    $this->Log->createLogEntry($user, 'auth_fail', 'User', $user['id'], "Login attempt by expired auth key {$user['authkey_id']}.", json_encode($change));
                }
                $this->Auth->logout();
                throw new ForbiddenException('Auth key is expired');
            }
        }

        if (!empty($user['allowed_ips'])) {
            App::uses('CidrTool', 'Tools');
            $cidrTool = new CidrTool($user['allowed_ips']);
            $remoteIp = $this->User->_remoteIp();
            if ($remoteIp === null) {
                $this->Auth->logout();
                throw new ForbiddenException('Auth key is limited to IP address, but IP address not found');
            }
            if (!$cidrTool->contains($remoteIp)) {
                if ($this->_shouldLog('not_allowed_ip:' . $user['authkey_id'] . ':' . $remoteIp)) {
                    $this->Log = ClassRegistry::init('Log');
                    $change = $this->User->UserLoginProfile->_getUserProfile();
                    $this->Log->createLogEntry($user, 'auth_fail', 'User', $user['id'], "Login attempt from not allowed IP address {$remoteIp} for auth key {$user['authkey_id']}.", json_encode($change));
                }
                $this->Auth->logout();
                throw new ForbiddenException('It is not possible to use this Auth key from your IP address');
            }
        }

        $isUserRequest = !$this->_isRest() && !$this->request->is('ajax') && !$this->_isAutomation();
        // An unenrolled user on an otp_required instance must not slip past the TOTP setup by
        // asking for a machine-readable format; refuse the request, since neither an XHR nor a
        // .json caller can follow the redirect the browser path takes. An identity that came
        // from an API key is not a browser session and is left alone.
        if (
            !$isUserRequest &&
            empty($user['logged_by_authkey']) &&
            empty($user['totp']) &&
            Configure::read('Security.otp_required') &&
            empty($user['Role']['perm_skip_otp']) &&
            !$this->_isControllerAction(['users' => ['terms', 'change_pw', 'logout', 'login', 'totp_new']])
        ) {
            throw new ForbiddenException(__('You must configure TOTP before continuing.'));
        }
        // Next checks makes sense just for user direct HTTP request, so skip REST and AJAX calls
        if (!$isUserRequest) {
            return true;
        }

        // Check if user must create TOTP secret, force them to be on that page as long as needed.
        if (
            empty($user['totp']) &&
            Configure::read('Security.otp_required') &&
            !$this->_isControllerAction(['users' => ['terms', 'change_pw', 'logout', 'login', 'totp_new']]) &&
            empty($user['Role']['perm_skip_otp'])
        ) {  // TOTP is mandatory for users, prevent login until the user has configured their TOTP
            $this->redirect(array('controller' => 'users', 'action' => 'totp_new', 'admin' => false));
            return false;
        }

        // Check if user accepted terms and conditions
        if (!$user['termsaccepted'] && !empty(Configure::read('MISP.terms_file')) && !$this->_isControllerAction(['users' => ['terms', 'logout', 'login', 'downloadTerms', 'totp_new', 'email_otp']])) {
            //if ($this->_isRest()) throw new MethodNotAllowedException('You have not accepted the terms of use yet, please log in via the web interface and accept them.');
            $this->redirect(array('controller' => 'users', 'action' => 'terms', 'admin' => false));
            return false;
        }

        // Check if user must change password
        if ($user['change_pw'] && !$this->_isControllerAction(['users' => ['terms', 'change_pw', 'logout', 'login', 'totp_new', 'email_otp']])) {
            //if ($this->_isRest()) throw new MethodNotAllowedException('Your user account is expecting a password change, please log in via the web interface and change it before proceeding.');
            $this->redirect(array('controller' => 'users', 'action' => 'change_pw', 'admin' => false));
            return false;
        }

        // Check if user must read news; a page with the news panel shows them there instead
        // routeafterlogin is on its way to the homepage, which has the panel
        $newsExempt = ['news' => ['index'], 'users' => ['terms', 'change_pw', 'login', 'logout', 'totp_new', 'email_otp', 'routeafterlogin']];
        if (!$this->_isControllerAction($newsExempt) && !$this->__showsSidePanels()) {
            $this->loadModel('News');
            $latestNewsCreated = $this->News->latestNewsTimestamp();
            if ($latestNewsCreated && $user['newsread'] < $latestNewsCreated) {
                $this->redirect(array('controller' => 'news', 'action' => 'index', 'admin' => false));
                return false;
            }
        }

        return true;
    }

    /**
     * @param array $actionsToCheck
     * @return bool
     */
    private function _isControllerAction($actionsToCheck = [])
    {
        $controller = Inflector::variable($this->request->params['controller']);
        if (!isset($actionsToCheck[$controller])) {
            return false;
        }
        return in_array($this->request->params['action'], $actionsToCheck[$controller], true);
    }

    private function __logApiKeyUse($apikey)
    {
        $redis = $this->User->setupRedis();
        if (!$redis) {
            return;
        }
        $redis->zIncrBy('misp:authkey_log:' . date("Ymd"), 1, $apikey);
    }

    /**
     * User access monitoring
     * @param array $user
     */
    private function __logAccess(array $user)
    {
        $logUserIps = Configure::read('MISP.log_user_ips');
        if (!$logUserIps)  {
            return;
        }

        $redis = $this->User->setupRedis();
        if (!$redis) {
            return;
        }

        $remoteAddress = $this->User->_remoteIp();

        $pipe = $redis->pipeline();
        // keep for 30 days
        $pipe->setex('misp:ip_user:' . $remoteAddress, 60 * 60 * 24 * 30, $user['id']);
        $pipe->sadd('misp:user_ip:' . $user['id'], $remoteAddress);

        // Log key usage if enabled
        if (isset($user['authkey_id']) && Configure::read('MISP.log_user_ips_authkeys')) {
            // Use request time if defined
            $time = $_SERVER['REQUEST_TIME'] ?? time();
            $hashKey = date("Y-m-d", $time) . ":$remoteAddress";
            $pipe->hIncrBy("misp:authkey_usage:{$user['authkey_id']}", $hashKey, 1);
            // delete after one year of inactivity
            $pipe->expire("misp:authkey_usage:{$user['authkey_id']}", 3600 * 24 * 365);
            $pipe->set("misp:authkey_last_usage:{$user['authkey_id']}", $time);
        }
        $pipe->exec();
    }

    /**
     * @param array $user
     * @throws Exception
     */
    private function __accessMonitor(array $user)
    {
        $userMonitoringEnabled = Configure::read('Security.user_monitoring_enabled');
        if ($userMonitoringEnabled) {
            try {
                $userMonitoringEnabled = RedisTool::init()->sismember('misp:monitored_users', $user['id']);
            } catch (Exception $e) {
                $userMonitoringEnabled = false;
            }
        }

        $shouldBeLogged = $userMonitoringEnabled ||
            Configure::read('MISP.log_paranoid') ||
            (Configure::read('MISP.log_paranoid_api') && isset($user['logged_by_authkey']));

        if ($shouldBeLogged) {
            $includeRequestBody = !empty(Configure::read('MISP.log_paranoid_include_post_body')) || $userMonitoringEnabled;
            /** @var AccessLog $accessLog */
            $accessLog = ClassRegistry::init('AccessLog');
            $accessLog->logRequest($user, $this->User->_remoteIp(), $this->request, $includeRequestBody);
        }

        if (
            empty(Configure::read('MISP.log_skip_access_logs_in_application_logs')) &&
            $shouldBeLogged
        ) {
            $change = 'HTTP method: ' . $_SERVER['REQUEST_METHOD'] . PHP_EOL . 'Target: ' . $this->request->here;
            if (
                (
                    $this->request->is('post') ||
                    $this->request->is('put')
                ) &&
                (
                    !empty(Configure::read('MISP.log_paranoid_include_post_body')) ||
                    $userMonitoringEnabled
                )
            ) {
                $payload = $this->request->input();
                $change .= PHP_EOL . 'Request body: ' . $payload;
            }
            $this->loadModel('Log');
            $this->Log->createLogEntry($user, 'request', 'User', $user['id'], 'Paranoid log entry', $change);
        }
    }

    /**
     * Generate Content-Security-Policy HTTP header
     */
    private function __contentSecurityPolicy()
    {
        $default = [
            'default-src' => "'self' data: 'unsafe-inline' 'unsafe-eval'",
            'style-src' => "'self' 'unsafe-inline'",
            'object-src' => "'none'",
            'frame-ancestors' => "'none'",
            'worker-src' => "blob:",
            'child-src' => "'none'",
            'frame-src' => "'none'",
            'base-uri' => "'self'",
            'img-src' => "'self' data:",
            'font-src' => "'self'",
            'form-action' => "'self'",
            'connect-src' => "'self'",
            'manifest-src' => "'none'",
            'report-uri' => '/servers/cspReport',
        ];
        $this->__allowSameOriginEmbeddingForRenderedReports($default);
        $this->__allowSameOriginFramesForEventView($default);
        if (env('HTTPS')) {
            $default['upgrade-insecure-requests'] = null;
        }
        if (Configure::read('Plugin.Geolocation_enabled')) {
            $geoUrl = Configure::read('Plugin.Geolocation_url');
            if (empty($geoUrl)) {
                $geoUrl = 'https://geo.circl.lu';
            }
            $default['img-src'] .= ' ' . $geoUrl;
        }
        $custom = Configure::read('Security.csp');
        if ($custom === false) {
            return;
        }
        if (is_array($custom)) {
            $default = $custom + $default;
        }
        $header = [];
        foreach ($default as $key => $value) {
            if ($value !== false) {
                if ($value === null) {
                    $header[] = $key;
                } else {
                    $header[] = "$key $value";
                }
            }
        }
        $headerName = Configure::read('Security.csp_enforce') ? 'Content-Security-Policy' : 'Content-Security-Policy-Report-Only';
        $this->response->header($headerName, implode('; ', $header));
    }

    private function __allowSameOriginEmbeddingForRenderedReports(array &$policy)
    {
        if ($this->_isControllerAction(['eventReports' => ['viewRendered']])) {
            $policy['frame-ancestors'] = "'self'";
        }
    }

    private function __allowSameOriginFramesForEventView(array &$policy)
    {
        $eventViews = ['view', 'view1', 'view2'];
        if ($this->_isControllerAction(['events' => $eventViews])) {
            // Beta event view embeds the rendered event report preview in a same-origin iframe.
            $policy['frame-src'] = "'self'";
        }
    }

    /**
     * Stops every request while the database has the 2.x layout: the upgrade
     * is one-way, so it is left to an administrator on the command line.
     */
    private function __v3UpgradeRequired(array $user)
    {
        $isSiteAdmin = !empty($user['Role']['perm_site_admin']);
        if ($isSiteAdmin) {
            $message = __('The database of this MISP instance needs an upgrade that only runs from the command line and can take hours. Back up the database first: the upgrade is one-way.');
        } else {
            $message = __('This MISP instance is being upgraded, which can take some time. It is unavailable until the upgrade is done: please try again later.');
        }
        if ($this->_isRest() || $this->request->is('ajax')) {
            $response = $this->RestResponse->throwException(503, $message);
        } else {
            $this->layout = false;
            $this->set('title_for_layout', $isSiteAdmin ? __('Database upgrade required') : __('Upgrade in progress'));
            $this->set('isSiteAdmin', $isSiteAdmin);
            $this->set('message', $message);
            if ($isSiteAdmin) {
                $this->set('progress', $this->User->v3UpgradeProgress());
                $this->set('isLive', $this->_isLive());
            }
            $response = $this->render('/genericTemplates/v3_upgrade_required');
            $response->statusCode(503);
        }
        $response->header('Retry-After', '3600');
        $response->send();
        $this->_stop();
    }

    private function __cors()
    {
        if (Configure::read('Security.allow_cors')) {
            // Add CORS headers
            $this->response->cors($this->request,
                explode(',', Configure::read('Security.cors_origins')),
                ['*'],
                ['Origin', 'Content-Type', 'Authorization', 'Accept']);

            if ($this->request->is('options')) {
                // Stop here!
                // CORS only needs the headers
                $this->response->send();
                $this->_stop();
            }
        }
    }

    /**
     * Per-source request budget for callers that have not authenticated.
     *
     * Every pre-auth surface MISP exposes does durable work before it knows who
     * is calling: users/forgot writes an audit entry and queues a background
     * job, users/register writes an inbox entry, and a REST request carrying no
     * API key writes an auth_fail entry. None of that can be gated on identity,
     * so an anonymous flood costs storage on every request. This caps it per
     * source address.
     *
     * Both call sites establish that the caller is unauthenticated first: the
     * REST one requires no API key and no session, and the other is the branch
     * beforeFilter() takes when Auth resolved nobody. A session, an automation
     * key and a synchronisation pull are therefore never counted.
     *
     * The key is the source address alone and never the submitted identity,
     * because a budget that varied with the address supplied would answer
     * "does this account exist?".
     *
     * Off by default: the right budget depends on whether the instance sits
     * behind a shared egress address.
     *
     * @return void
     */
    private function __preAuthFloodFilter()
    {
        if (!Configure::read('Security.pre_auth_flood_filter_enable')) {
            return;
        }
        // One charge per request. An uncaught exception hands the request to
        // CakeErrorController, which extends this class and runs beforeFilter a
        // second time - so without this an anonymous REST call would spend two
        // units of a budget the setting describes in requests.
        if (Configure::read('CurrentRequestPreAuthCounted')) {
            return;
        }
        Configure::write('CurrentRequestPreAuthCounted', true);
        $threshold = (int)Configure::read('Security.pre_auth_flood_filter_threshold');
        if ($threshold <= 0) {
            $threshold = 100;
        }
        try {
            $redis = RedisTool::init();
        } catch (Exception $e) {
            return; // Redis unavailable - fail open, as RateLimitComponent::check() does
        }
        $key = 'misp:pre_auth_flood:' . $this->User->_remoteIp();
        $count = $redis->incr($key);
        // The expiry rides the first request of a window and is never extended,
        // so a blocked source is released when that window ends however hard it
        // keeps knocking. The ttl test covers a process dying between the two
        // calls, which would otherwise leave a key with no expiry at all.
        if ($count === 1 || $redis->ttl($key) < 0) {
            $redis->expire($key, self::PRE_AUTH_FLOOD_WINDOW);
        }
        if ($count > $threshold) {
            // Deliberately no log entry per refused request: writing one would
            // reinstate the flood this exists to stop.
            $response = $this->RestResponse->throwException(
                429,
                __('Too many requests from this address before authenticating. Please try again later.'),
                '/' . $this->request->params['controller'] . '/' . $this->request->params['action'],
                false,
                false,
                ['X-Rate-Limit-Reset' => $redis->ttl($key)]
            );
            $response->send();
            $this->_stop();
        }
    }

    private function __rateLimitCheck(array $user)
    {
        $rateLimitCheck = $this->RateLimit->check(
            $user,
            $this->request->params['controller'],
            $this->request->params['action'],
        );

        if ($rateLimitCheck) {
            $headers = [
                'X-Rate-Limit-Limit' => $rateLimitCheck['limit'],
                'X-Rate-Limit-Remaining' => $rateLimitCheck['remaining'],
                'X-Rate-Limit-Reset' => $rateLimitCheck['reset'],
            ];

            if ($rateLimitCheck['exceeded']) {
                $response = $this->RestResponse->throwException(
                    429,
                    __('Rate limit exceeded.'),
                    '/' . $this->request->params['controller'] . '/' . $this->request->params['action'],
                    false,
                    false,
                    $headers
                );
                $response->send();
                $this->_stop();
            } else {
                $this->RestResponse->headers = array_merge($this->RestResponse->headers, $headers);
            }
        }
    }

    public function afterFilter()
    {
        // benchmarking
        if (Configure::read('Plugin.Benchmarking_enable') && isset($this->Benchmark)) {
            $sql_time = null;
            if (get_class($this->User->getDataSource()) === 'MysqlObserverExtended') {
                $sql_time = MysqlObserverExtended::$totalSqlTimeMs;
            }
            $this->Benchmark->stopBenchmark([
                'user' => $this->Auth->user('id'),
                'controller' => $this->request->params['controller'],
                'action' => $this->request->params['action'],
                'start_time' => $this->start_time,
                'sql_time' => $sql_time
            ]);

        }
        if ($this->isApiAuthed && $this->_isRest() && !Configure::read('Security.authkey_keep_session')) {
            $this->Session->destroy();
        }
    }

    public function queryACL($debugType='findMissingFunctionNames', $content = false)
    {
        $validCommands = array('printAllFunctionNames', 'findMissingFunctionNames', 'printRoleAccess');
        if (!in_array($debugType, $validCommands)) {
            throw new MethodNotAllowedException('Invalid function call.');
        }
        return $this->RestResponse->viewData($this->ACL->$debugType($content), 'json');
    }

    /**
     * Setup & validate the database connection configuration
     * @throws Exception if the configured database is not supported.
     */
    protected function _setupDatabaseConnection()
    {
        // check for a supported datasource configuration
        $dataSourceConfig = ConnectionManager::getDataSource('default')->config;
        if (!isset($dataSourceConfig['encoding'])) {
            $db = ConnectionManager::getDataSource('default');
            $db->setConfig(array('encoding' => 'utf8'));
            ConnectionManager::create('default', $db->config);
        }
        // Any MySQL or PostgreSQL driver, including MISP's own subclasses of
        // Cake's two - checked by class rather than by name, so a new subclass
        // cannot be forgotten here the way the first PostgreSQL one was.
        $db = ConnectionManager::getDataSource('default');
        if (!($db instanceof Mysql) && !($db instanceof Postgres)) {
            throw new Exception('Datasource not supported: ' . $dataSourceConfig['datasource']);
        }
    }

    /*
     * Sanitize the configured `MISP.baseurl` and expose it to the view as `baseurl`.
     */
    protected function _setupBaseurl()
    {
        // Let us access $baseurl from all views
        $baseurl = Configure::read('MISP.baseurl');
        if (str_ends_with($baseurl, '/')) {
            // if the baseurl has a trailing slash, remove it. It can lead to issues with the CSRF protection
            $baseurl = rtrim($baseurl, '/');
            $this->loadModel('Server');
            $this->Server->serverSettingsSaveValue('MISP.baseurl', $baseurl);
        }
        if (trim($baseurl) === 'http://') {
            $this->Server->serverSettingsSaveValue('MISP.baseurl', '');
        }
        $this->baseurl = $baseurl;
        $this->set('baseurl', h($baseurl));
    }

    public function blackhole($type=false)
    {
        if ($type === 'csrf') {
            throw new BadRequestException($type);
        }
        throw new BadRequestException('The request has been black-holed');
    }

    protected function _isRest()
    {
        return $this->IndexFilter->isRest();
    }

    protected function _isAutomation()
    {
        return $this->IndexFilter->isApiFunction($this->request->params['controller'], $this->request->params['action']);
    }

    /**
     * Convert an array to the same array but with the values also as index instead of an interface_exists
     */
    protected function _arrayToValuesIndexArray($oldArray)
    {
        $newArray = array();
        foreach ($oldArray as $value) {
            $newArray[$value] = $value;
        }
        return $newArray;
    }

    /**
     * Resolve the ids a mass action (massEnable, massDisable, ...) acts on.
     *
     * The list arrives in one of two places: as a JSON array in the URL
     * (`/warninglists/massEnable/[1,2]`), which is how the multi-select
     * toolbar fetches the confirmation form and how API callers address the
     * action, or in the request body under `<Model>.id` (JSON string or
     * array), which is where the confirmation form carries it back.
     *
     * The form must not post back to the URL form. The rewrite rule hands the
     * path to PHP as `index.php?/<path>`, and PHP reads the `[...]` of the
     * list as array syntax on that query key, so CakeRequest::_processGet()
     * cannot strip it: request->here() grows a phantom query string that the
     * SecurityComponent URL hash was never computed over, and the POST is
     * black-holed.
     *
     * @param string|null $idList JSON id list from the URL, if any
     * @param string $modelName Model the confirmation form is created for
     * @return int[] Numeric ids, empty when nothing usable was passed
     */
    protected function _massActionIdList($idList, $modelName)
    {
        $raw = null;
        if ($idList !== null && $idList !== '') {
            $raw = json_decode(htmlspecialchars_decode(urldecode((string)$idList)), true);
        } elseif (isset($this->request->data[$modelName]['id'])) {
            $raw = $this->request->data[$modelName]['id'];
        } elseif (isset($this->request->data['id'])) {
            $raw = $this->request->data['id'];
        }
        if (is_string($raw)) {
            $raw = ctype_digit($raw) ? [$raw] : json_decode($raw, true);
        }
        if (is_int($raw)) {
            $raw = [$raw];
        }
        if (!is_array($raw)) {
            return [];
        }
        $ids = [];
        foreach ($raw as $id) {
            if (is_int($id) || (is_string($id) && ctype_digit($id))) {
                $ids[] = (int)$id;
            }
        }
        return $ids;
    }

    /**
     * Strict form of _massActionIdList() for a posted JSON id list: anything other
     * than a list of integers or digit strings is refused, not filtered.
     *
     * @param mixed $json
     * @param bool $allowEmpty Accept `[]` or an absent value as an empty list
     * @return int[]
     * @throws BadRequestException
     */
    protected function _jsonIdList($json, $allowEmpty = false)
    {
        if ($allowEmpty && ($json === null || $json === '')) {
            return [];
        }
        $ids = is_string($json) ? json_decode($json, true) : null;
        if (!is_array($ids) || (!$allowEmpty && empty($ids)) || !array_is_list($ids)) {
            throw new BadRequestException(__('Invalid ID list.'));
        }
        foreach ($ids as $id) {
            if (!is_int($id) && !(is_string($id) && ctype_digit($id))) {
                throw new BadRequestException(__('Invalid ID list.'));
            }
        }
        return array_map('intval', $ids);
    }

    // checks if the currently logged user is an administrator (an admin that can manage the users and events of his own organisation)
    protected function _isAdmin()
    {
        if ($this->userRole['perm_site_admin'] || $this->userRole['perm_admin']) {
            return true;
        }
        return false;
    }

    /**
     * The row order gives away what an output hides, so secrets are no sort keys.
     */
    public function paginate($object = null, $scope = array(), $whitelist = array())
    {
        $this->_refuseSort(function ($field) {
            return in_array($field, self::SECRET_COLUMNS, true);
        });
        return parent::paginate($object, $scope, $whitelist);
    }

    /**
     * @param callable $refused Gets the column and its alias (null without one)
     */
    protected function _refuseSort(callable $refused)
    {
        $refuses = function ($sort) use ($refused) {
            // The first two parts, as PaginatorComponent::validateSort() reads it
            $parts = is_string($sort) ? explode('.', $sort) : array();
            $field = $parts[1] ?? $parts[0] ?? null;
            return $field === null || $refused($field, isset($parts[1]) ? $parts[0] : null);
        };
        if (isset($this->request->params['named']['sort']) && $refuses($this->request->params['named']['sort'])) {
            unset($this->request->params['named']['sort'], $this->request->params['named']['direction']);
        }
        if (isset($this->request->query['sort']) && $refuses($this->request->query['sort'])) {
            unset($this->request->query['sort'], $this->request->query['direction']);
        }
    }

    // checks if the currently logged user is a site administrator (an admin that can manage any user or event on the instance and create / edit the roles).
    protected function _isSiteAdmin()
    {
        return $this->userRole['perm_site_admin'];
    }

    private function __captureParam($data, $param, $value)
    {
        if ($this->{$this->modelClass}->checkParam($param)) {
            $data[$param] = $value;
        }
        return $data;
    }

    /**
     * generic function to standardise on the collection of parameters. Accepts posted request objects, url params, named url params
     * @param array $options
     * @param CakeResponse $exception
     * @param array $data
     * @return array|false
     */
    protected function _harvestParameters($options, &$exception = null, $data = [])
    {
        if (!empty($options['paramArray'])) {
            if (!in_array('page', $options['paramArray'])) {
                $options['paramArray'][] = 'page';
            }
            if (!in_array('limit', $options['paramArray'])) {
                $options['paramArray'][] = 'limit';
            }
            if (!in_array('sign', $options['paramArray'])) {
                $options['paramArray'][] = 'sign';
            }
        }
        $request = $options['request'] ?? $this->request;
        if ($request->is('post')) {
            if (empty($request->data)) {
                $exception = $this->RestResponse->throwException(
                    400,
                    __('Either specify the search terms in the url, or POST a json with the filter parameters.'),
                    '/' . $request->params['controller'] . '/' . $request->action
                );
                return false;
            } else {
                if (isset($request->data['request'])) {
                    $temp = $request->data['request'];
                } else {
                    $temp = $request->data;
                }
                if (empty($options['paramArray'])) {
                    $data = $temp;
                } else {
                    foreach ($options['paramArray'] as $param) {
                        if (str_ends_with($param, '*')) {
                            $root = substr($param, 0, strlen($param)-1);
                            foreach ($temp as $existingParamKey => $v) {
                                $leftover = substr($existingParamKey, strlen($param)-1);
                                if (
                                    $root == substr($existingParamKey, 0, strlen($root)) &&
                                    preg_match('/^[\w.\- ]+$/', $leftover) == 1
                                ) {
                                    $data[$existingParamKey] = $temp[$existingParamKey];
                                    break;
                                }
                            }
                        } else if (isset($temp[$param])) {
                            $data[$param] = $temp[$param];
                        }
                    }
                }
            }
        }
        /*
         * If we simply capture ordered URL params with func_get_args(), reassociate them.
         * We can easily detect this by having ordered_url_params passed as a list instead of a dict.
         */
        if (isset($options['ordered_url_params'][0])) {
            $temp = array();
            foreach ($options['ordered_url_params'] as $k => $url_param) {
                if (!empty($options['paramArray'][$k])) {
                    $temp[$options['paramArray'][$k]] = $url_param;
                }
            }
            $options['ordered_url_params'] = $temp;
        }
        if (!empty($options['paramArray'])) {
            foreach ($options['paramArray'] as $p) {
                if (
                    isset($options['ordered_url_params'][$p]) &&
                    (!in_array(strtolower((string)$options['ordered_url_params'][$p]), array('null', '0', false, 'false', null)))
                ) {
                    $data[$p] = $options['ordered_url_params'][$p];
                    $data[$p] = str_replace(';', ':', $data[$p]);
                }
                if (isset($options['named_params'][$p])) {
                    $data[$p] = str_replace(';', ':', $options['named_params'][$p]);
                }
            }
        }
        if (!empty($options['request']->query)) {
            foreach ($options['request']->query as $k => $v) {
                $data[$k] = $v;
            }
        }
        foreach ($data as &$v) {
            if (is_string($v)) {
                $v = trim($v);
                if (strpos($v, '||')) {
                    $v = explode('||', $v);
                }
            }
        }
        unset($v);
        if (!empty($options['additional_delimiters'])) {
            if (!is_array($options['additional_delimiters'])) {
                $options['additional_delimiters'] = array($options['additional_delimiters']);
            }
            foreach ($data as $k => $v) {
                $found = false;
                foreach ($options['additional_delimiters'] as $delim) {
                    if (str_contains($v, $delim)) {
                        $found = true;
                        break;
                    }
                }
                if ($found) {
                    $data[$k] = explode($options['additional_delimiters'][0], str_replace($options['additional_delimiters'], $options['additional_delimiters'][0], $v));
                    foreach ($data[$k] as $k2 => $value) {
                        $data[$k][$k2] = trim($data[$k][$k2]);
                    }
                }
            }
        }
        return $data;
    }

    protected function _checkAuthUser($authkey)
    {
        $user = $this->User->AuthKey->getAuthUserByAuthKey($authkey);

        if (empty($user)) {
            return false;
        }
        if (!$user['Role']['perm_auth']) {
            return false;
        }
        $user['logged_by_authkey'] = true;
        return $user;
    }

    private function _checkExternalAuthUser($authkey)
    {
        $user = $this->User->getAuthUserByExternalAuth($authkey);
        if (empty($user)) {
            return false;
        }
        return $user;
    }

    /**
     * Masked like an API key: the header defaults to Authorization, so it
     * usually carries the caller's MISP API key.
     *
     * @param string $externalKey
     * @return string
     */
    private function __externalKeyForLog($externalKey)
    {
        $externalKey = trim($externalKey);
        if (!empty(Configure::read('Security.allow_unsafe_cleartext_apikey_logging'))) {
            return $externalKey;
        }
        if (strlen($externalKey) < 32) {
            return str_repeat('*', 32);
        }
        return substr($externalKey, 0, 4) . str_repeat('*', 32) . substr($externalKey, -4);
    }

    private function __preAuthException($message)
    {
        $this->set('me', array());
        throw new ForbiddenException($message);
    }

    private function __customAuthentication($server)
    {
        $result = false;
        if (Configure::read('Plugin.CustomAuth_enable')) {
            $header = Configure::read('Plugin.CustomAuth_header') ? Configure::read('Plugin.CustomAuth_header') : 'AUTHORIZATION';
            $authName = Configure::read('Plugin.CustomAuth_name') ? Configure::read('Plugin.CustomAuth_name') : 'External authentication';
            if (
                !Configure::check('Plugin.CustomAuth_use_header_namespace') ||
                (Configure::check('Plugin.CustomAuth_use_header_namespace') && Configure::read('Plugin.CustomAuth_use_header_namespace'))
            ) {
                if (Configure::check('Plugin.CustomAuth_header_namespace')) {
                    $headerNamespace = Configure::read('Plugin.CustomAuth_header_namespace');
                } else {
                    $headerNamespace = 'HTTP_';
                }
            } else {
                $headerNamespace = '';
            }
            if (empty($server[$headerNamespace . $header])) {
                return false;
            }
            if (isset($server[$headerNamespace . $header]) && !empty($server[$headerNamespace . $header])) {
                if (Configure::read('Plugin.CustomAuth_only_allow_source') && Configure::read('Plugin.CustomAuth_only_allow_source') !== $this->User->_remoteIp()) {
                    $this->Log = ClassRegistry::init('Log');
                    $this->Log->createLogEntry(
                        'SYSTEM',
                        'auth_fail',
                        'User',
                        0,
                        'Failed authentication using external key (' . $this->__externalKeyForLog($server[$headerNamespace . $header]) . ') - the user has not arrived from the expected address. Instead the request came from: ' . $this->User->_remoteIp(),
                        null);
                    $this->__preAuthException($authName . ' authentication failed. Contact your MISP support for additional information at: ' . Configure::read('MISP.contact'));
                }
                $user = $this->_checkExternalAuthUser($server[$headerNamespace . $header]);
                if ($user) {
                    // Rotate the session id, but only when this request is a genuinely
                    // new authentication - this helper runs from beforeFilter() on every
                    // request, and renewing unconditionally destroys the old session on
                    // each one, which is what 26ad0ef60 disabled it for in 2023. Compare
                    // the id alone: updateLoginTimes() below mutates the user array.
                    $sessionUser = $this->Session->read(AuthComponent::$sessionKey);
                    $newLogin = empty($sessionUser['id']) || (int)$sessionUser['id'] !== (int)$user['id'];
                    if ($newLogin || $this->Session->read('CustomAuth.otp_skipped')) {
                        // A browser session passes MISP's OTP when one is due; API callers rely on the front end
                        if ($this->__otpActionFor($user) !== null) {
                            if (!$this->_isRest() && !$this->_isAutomation()) {
                                $this->Session->delete('CustomAuth.otp_skipped');
                                $this->Session->delete(AuthComponent::$sessionKey);
                                $this->_pluginLoginRequiresOtp($user);
                                return false;
                            }
                            // The session still owes the OTP to any browser request that reuses it
                            $this->Session->write('CustomAuth.otp_skipped', true);
                        }
                        if ($newLogin) {
                            $this->Session->renew();
                        }
                    }
                    $this->User->updateLoginTimes($user);
                    $this->Session->write(AuthComponent::$sessionKey, $user);
                    if (Configure::read('MISP.log_auth')) {
                        $this->Log = ClassRegistry::init('Log');
                        $change = $this->User->UserLoginProfile->_getUserProfile();
                        $change['http_method'] = $_SERVER['REQUEST_METHOD'];
                        $change['target'] = $this->request->here;
                        $this->Log->createLogEntry(
                            $user,
                            'auth',
                            'User',
                            $user['id'],
                            'Successful authentication using ' . $authName . ' key',
                            json_encode($change));
                    }
                    $result = true;
                } else {
                    // User not authenticated correctly
                    // reset the session information
                    $this->Log = ClassRegistry::init('Log');
                    $change = $this->User->UserLoginProfile->profileForLog();
                    $this->Log->createLogEntry(
                        'SYSTEM',
                        'auth_fail',
                        'User',
                        0,
                        'Failed authentication using external key (' . $this->__externalKeyForLog($server[$headerNamespace . $header]) . ')',
                        json_encode($change));
                    if (Configure::read('Plugin.CustomAuth_required')) {
                        $this->Session->destroy();
                        $this->__preAuthException($authName . ' authentication failed. Contact your MISP support for additional information at: ' . Configure::read('MISP.contact'));
                    }
                }
            }
        }
        return $result;
    }

    private function __sessionMassage()
    {
        if (empty(Configure::read('Session.cookie')) && !empty(Configure::read('MISP.uuid'))) {
            Configure::write('Session.cookie', 'MISP-' . Configure::read('MISP.uuid'));
        }
        if (!empty(Configure::read('Session.cookieTimeout')) || !empty(Configure::read('Session.timeout'))) {
            $session = Configure::read('Session');
            if (!empty($session['cookieTimeout'])) {
                $value = 60 * intval($session['cookieTimeout']);
            } else if (!empty($session['timeout'])) {
                $value = 60 * intval($session['timeout']);
            } else {
                $value = 3600;
            }
            $session['ini']['session.gc_maxlifetime'] = $value;
            Configure::write('Session', $session);
        }
    }

    private function _redirectToLogin()
    {
        $targetRoute = Configure::read('MISP.baseurl') . '/users/login';
        $this->redirect($targetRoute);
    }

    /**
     * @throws Exception
     */
    protected function _loadAuthenticationPlugins()
    {
        // load authentication plugins from Configure::read('Security.auth')
        $auth = Configure::read('Security.auth');
        if (!$auth) {
            return;
        }
        if (!is_array($auth)) {
            throw new Exception("`Security.auth` config value must be array.");
        }
        $this->Auth->authenticate = array_merge($auth, $this->Auth->authenticate);
        // Disable Form authentication
        if (Configure::read('Security.auth_enforced')) {
            unset($this->Auth->authenticate['Form']);
        }
        // Plugins authenticate here, before UsersController::login() can count the attempt
        $loginEmail = $this->__pluginLoginAttemptEmail();
        $Bruteforce = $loginEmail === null ? null : ClassRegistry::init('Bruteforce');
        if ($Bruteforce && $Bruteforce->isBlocklisted($loginEmail)) {
            $expire = Configure::check('SecureAuth.expire') ? Configure::read('SecureAuth.expire') : 300;
            throw new ForbiddenException('You have reached the maximum number of login attempts. Please wait ' . $expire . ' seconds and try again.');
        }
        try {
            $started = $this->Auth->startup($this);
        } catch (Exception $e) {
            if ($Bruteforce) {
                $Bruteforce->insert($loginEmail);
            }
            throw $e;
        }
        if ($started) {
            $user = $this->Auth->user();
            if ($user) {
                // A user authenticated by an authentication plugin (e.g. LDAP) gets
                // logged in here, during beforeFilter, before UsersController::login()
                // runs. If the user has OTP enabled we must enforce the OTP challenge at
                // this point too, otherwise the OTP step shown at /users/otp could be
                // bypassed by simply browsing to another URL with the already
                // authenticated session.
                if ($this->_pluginLoginRequiresOtp($user)) {
                    return;
                }
                $this->User->updateLoginTimes($user);
                // User found in the db, add the user info to the session
                $this->Session->renew();
                $this->Session->write(AuthComponent::$sessionKey, $user);
            }
        }
    }

    /**
     * The username of a login form submission, or null for any other request
     *
     * @return string|null
     */
    private function __pluginLoginAttemptEmail()
    {
        if ($this->request->is('get') || !$this->_isControllerAction(['users' => ['login']])) {
            return null;
        }
        $email = $this->request->data['User']['email'] ?? null;
        return is_string($email) && $email !== '' ? $email : null;
    }

    /**
     * @param array $user
     * @return string|null The OTP action the user must pass before a session is opened for them
     */
    private function __otpActionFor(array $user)
    {
        if (!empty($user['disabled'])) {
            return null;
        }
        if (!Configure::read('Security.otp_disabled') && !empty($user['totp']) && class_exists('\OTPHP\TOTP')) {
            return 'otp';
        }
        if (Configure::read('Security.email_otp_enabled')) {
            return 'email_otp';
        }
        return null;
    }

    /**
     * Enforce the OTP challenge for a user identified by an authentication
     * plugin (e.g. LDAP), the CustomAuth header or the Apache login.
     *
     * @param array $user The user record that was identified
     * @return bool True if the user still needs to pass an OTP challenge (the
     *     caller must not establish the session); false otherwise.
     */
    protected function _pluginLoginRequiresOtp(array $user)
    {
        $otpAction = $this->__otpActionFor($user);
        if ($otpAction === null) {
            return false;
        }
        $this->Session->write($otpAction . '_user', $user);

        // Avoid a redirect loop for session/header based auth plugins that
        // re-authenticate on every request: when we are already on an OTP
        // action just refuse to establish the session and let that action
        // handle the challenge.
        $currentAction = isset($this->request->params['action']) ?
            $this->request->params['action'] : null;
        if (!in_array($currentAction, ['otp', 'email_otp'], true)) {
            $this->redirect(['controller' => 'users', 'action' => $otpAction]);
        }
        return true;
    }

    protected function _legacyAPIRemap($options = array())
    {
        $ordered_url_params = array();
        foreach ($options['paramArray'] as $k => $param) {
            if (isset($options['ordered_url_params'][$k])) {
                $ordered_url_params[$param] = $options['ordered_url_params'][$k];
            } else {
                $ordered_url_params[$param] = false;
            }
        }
        $filterData = array(
            'request' => $options['request'],
            'named_params' => $options['named_params'],
            'paramArray' => $options['paramArray'],
            'ordered_url_params' => $ordered_url_params
        );
        $exception = false;
        $filters = $this->_harvestParameters($filterData, $exception);
        if (!empty($options['injectedParams'])) {
            foreach ($options['injectedParams'] as $injectedParam => $injectedValue) {
                $filters[$injectedParam] = $injectedValue;
            }
        }
        if (!empty($options['alias'])) {
            foreach ($options['alias'] as $from => $to) {
                if (!empty($filters[$from])) {
                    $filters[$to] = $filters[$from];
                }
            }
        }
        $this->_legacyParams = $filters;
        return true;
    }

    public function restSearch()
    {
        $scope = empty($this->scopeOverride) ? $this->modelClass : $this->scopeOverride;
        if ($scope === 'MispObject') {
            $scope = 'Object';
        } else if ($scope === 'MispAttribute') {
            $scope = 'Attribute';
        }
        if (!isset($this->RestSearch->paramArray[$scope])) {
            throw new NotFoundException(__('RestSearch is not implemented (yet) for this scope.'));
        }
        $modelName = $this->_restSearchModelName($scope);
        if (!isset($this->$modelName)) {
            $this->loadModel($modelName);
        }

        $filterData = array(
            'request' => $this->request,
            'named_params' => $this->request->params['named'],
            // offset after what _harvestParameters adds, so ordered URL params keep their positions
            'paramArray' => array_values(array_unique(array_merge($this->RestSearch->paramArray[$scope], ['page', 'limit', 'sign', 'offset']))),
            'ordered_url_params' => func_get_args()
        );
        $exception = false;
        $filters = $this->_harvestParameters($filterData, $exception, $this->_legacyParams);
        if (isset($this->request->params['named']['search_token'])) {
            $temp = $this->MispAttribute->getSearchParamsByToken(['search_token' => $this->request->params['named']['search_token']]);
            foreach ($temp as $k => $temp_data) {
                if ($temp[$k] === 'ALL' || $temp[$k] === '') {
                    unset($temp[$k]);
                    continue;
                }
                if ($k === 'limit') {
                    unset($temp[$k]);
                    continue;
                }
                if (!is_array($temp[$k]) && str_contains($temp_data, PHP_EOL)) {
                    $temp[$k] = explode(PHP_EOL, trim($temp_data));
                    $temp[$k] = array_map(function($element) {
                        return trim($element);
                    }, $temp[$k]);
                }
            }
            $filters = array_merge($filters, $temp);
        }
        if (empty($filters) && $this->request->is('get')) {
            throw new BadRequestException(__('Restsearch queries using GET and no parameters are not allowed. If you have passed parameters via a JSON body, make sure you use POST requests.'));
        }
        if ($filters === false) {
            return $exception;
        }
        $complexQuery = null;
        if (isset($filters['query'])) {
            $role = $this->Auth->user('Role');
            if (empty($role['perm_complex_query']) && empty($role['perm_site_admin'])) {
                throw new ForbiddenException(__('You do not have the permission to use complex queries.'));
            }
            // _harvestParameters lets the query string and URL params override the body
            $body = $this->request->data['request'] ?? $this->request->data;
            if (!$this->request->is('post') || !is_array($body['query'] ?? null) || $filters['query'] !== $body['query']) {
                throw new BadRequestException(__('The query parameter is only accepted as a JSON object in a POST body.'));
            }
            $complexQuery = $filters['query'];
            unset($filters['query']);
        }
        if (empty($filters['returnFormat'])) {
            $acceptHeader = $this->request->header('Accept');

            if (preg_match('#application/([a-zA-Z0-9\-\+]+)#', $acceptHeader, $matches)) {
                $format = strtolower(trim($matches[1]));
            } elseif (preg_match('#text/csv#', $acceptHeader, $matches)) {
                $format = 'csv';
            } else {
                $format = 'json';
            }

            if (isset($this->$modelName->validFormats[$format])) {
                $filters['returnFormat'] = $format;
            }
        }

        unset($filterData);
        $user = $this->_closeSession();

        try {
            $run = $this->_runRestSearch($scope, $filters, $complexQuery, $user, $this->name);
        } catch (ComplexQueryException $e) {
            return $this->RestResponse->throwException(
                400,
                __('Invalid query'),
                $this->request->here,
                false,
                false,
                [],
                ['message' => __n('%s error', '%s errors', count($e->errors), count($e->errors)), 'errors' => $e->errors]
            );
        }
        return $this->_restSearchResponse($scope, $run);
    }

    /**
     * Runs a restSearch as $user, without reading the HTTP request.
     *
     * @param string $scope a key of RestSearchComponent::$paramArray
     * @param array $filters
     * @param array|null $complexQuery
     * @param array $user
     * @param string $limitController the controller name the role's REST
     *   limit is divided for
     * @return array filters (as run), result, count, skipped, renderView,
     *   returnFormat, responseType, overflow, pageLimit (the role's page
     *   size when it replaced a larger or missing limit, else null) and
     *   offset (the offset applied, else null)
     * @throws ComplexQueryException
     * @throws BadRequestException on an invalid offset
     */
    protected function _runRestSearch($scope, array $filters, $complexQuery, array $user, $limitController)
    {
        $modelName = $this->_restSearchModelName($scope);
        if (!isset($this->$modelName)) {
            $this->loadModel($modelName);
        }
        /** @var AppModel $model */
        $model = $this->$modelName;

        if (isset($filters['returnFormat'])) {
            $returnFormat = $filters['returnFormat'];
            if ($returnFormat === 'download') {
                $returnFormat = 'json';
            }
        } else {
            $returnFormat = 'json';
        }
        $run = [
            'filters' => $filters,
            'result' => '',
            'count' => 0,
            'skipped' => 0,
            'renderView' => false,
            'returnFormat' => $returnFormat,
            'responseType' => empty($model->validFormats[$returnFormat][0]) ? 'json' : $model->validFormats[$returnFormat][0],
            'overflow' => false,
            'pageLimit' => null,
            'offset' => null,
        ];
        $roleLimit = $this->User->getUserRestLimit($user, $limitController);
        // The role's size replaces a larger limit, or a missing one (below)
        if ($returnFormat !== 'count' && $roleLimit > 0 && (empty($filters['limit']) || $filters['limit'] > $roleLimit)) {
            $run['pageLimit'] = $roleLimit;
        }
        if (empty($filters['limit']) || ($roleLimit != 0 && $filters['limit'] >= $roleLimit)) {
            $filters['limit'] = $roleLimit;
        }
        $run['offset'] = $this->RestSearch->offset($filters, $scope, $returnFormat);
        $run['filters'] = $filters;

        // halt execution if we were to query for items above the ID. Blocks the endless caching bug
        if ((!empty($filters['page']) || isset($filters['offset'])) && !empty($filters['returnFormat']) && $filters['returnFormat'] === 'cache') {
            if ($this->__cachingOverflow($filters, $modelName, $scope)) {
                $run['overflow'] = true;
                return $run;
            }
        }

        $elementCounter = 0;
        $renderView = false;
        $skippedElementsCounter = 0;
        $run['result'] = $model->restSearch($user, $returnFormat, $filters, false, false, $elementCounter, $renderView, $skippedElementsCounter, $complexQuery);
        $run['count'] = $elementCounter;
        $run['renderView'] = $renderView;
        $run['skipped'] = $skippedElementsCounter;
        return $run;
    }

    /**
     * @param string $scope
     * @param array $run the result of _runRestSearch()
     * @return CakeResponse
     */
    protected function _restSearchResponse($scope, array $run)
    {
        $filters = $run['filters'];
        $returnFormat = $run['returnFormat'];
        $responseType = $run['responseType'];
        $pageHeaders = empty($run['pageLimit']) ? [] : ['X-Result-Page-Limit' => $run['pageLimit']];
        if ($run['offset'] !== null) {
            $pageHeaders['X-Result-Offset'] = $run['offset'];
        }
        if ($run['overflow']) {
            $filename = $this->RestSearch->getFilename($filters, $scope, $responseType);
            return $this->RestResponse->viewData('', $responseType, false, true, $filename, [
                'X-Result-Count' => 0,
                'X-Export-Module-Used' => $returnFormat,
                'X-Response-Format' => $responseType
            ] + $pageHeaders);
        }
        /** @var TmpFileTool $final */
        $final = $run['result'];
        $responseTypeMapping = [
            'json' => 'application/json',
            'html' => 'text/html',
            'text' => 'text/plain',
            'xml' => 'application/xml'
        ];
        if ($run['renderView']) {
            $this->layout = false;
            $final = JsonTool::decode($final->intoString());
            $this->set($final);
            $this->render('/Events/module_views/' . $run['renderView']);
            if (isset($responseTypeMapping[$responseType])) {
                $this->response->type($responseTypeMapping[$responseType]);
            }
            if ($pageHeaders) {
                $this->response->header($pageHeaders);
            }
            return $this->response;
        } else {
            if (!empty($filters['sign'])) {
                $this->RestResponse->signContents = true;
            }
            $filename = $this->RestSearch->getFilename($filters, $scope, $responseType);
            $headers = [
                'X-Result-Count' => $run['count'],
                'X-Export-Module-Used' => $returnFormat,
                'X-Response-Format' => $responseType,
                'X-Skipped-Elements-Count' => $run['skipped'],
                'Content-Disposition' => 'attachment; filename="' . $filename . '"'
            ];
            return $this->RestResponse->viewData($final, $responseType, false, true, $filename, $headers + $pageHeaders);
        }
    }

    /**
     * @param string $scope
     * @return string
     */
    protected function _restSearchModelName($scope)
    {
        if ($scope === 'Object') {
            return 'MispObject';
        } else if ($scope === 'Attribute') {
            return 'MispAttribute';
        }
        return $scope;
    }

    /**
     * Halt execution if we were to query for items above the ID. Blocks the endless caching bug.
     *
     * @param array $filters
     * @param string $modelName
     * @param string $scope
     * @return bool
     */
    private function __cachingOverflow(array $filters, $modelName, $scope)
    {
        $offset = $filters['offset'] ?? (max(1, (int)$filters['page']) - 1) * (empty($filters['limit']) ? 60 : $filters['limit']);
        $max_id = $this->$modelName->query(sprintf('SELECT max(id) as max_id from %s;', Inflector::tableize($scope)));
        return (int)$max_id[0][0]['max_id'] <= $offset;
    }

    /**
     * Returns true if user can modify given event.
     *
     * @param array $event
     * @param array|null $user If empty, currently logged user will be used
     * @return bool
     */
    protected function __canModifyEvent(array $event, $user = null)
    {
        $user = $user ?: $this->Auth->user();
        return $this->ACL->canModifyEvent($user, $event);
    }

    /**
     * Returns true if user can publish the given event.
     *
     * @param array $event
     * @param array|null $user If empty, currently logged user will be used
     * @return bool
     */
    protected function __canPublishEvent(array $event, $user = null)
    {
        $user = $user ?: $this->Auth->user();
        return $this->ACL->canPublishEvent($user, $event);
    }

    /**
     * Returns true if user can add or remove tags for given event.
     *
     * @param array $event
     * @param bool $isTagLocal
     * @return bool
     */
    protected function __canModifyTag(array $event, $isTagLocal = false)
    {
        return $this->ACL->canModifyTag($this->Auth->user(), $event, $isTagLocal);
    }

    /**
     * What a relationship save says it did. Four sentences rather than two
     * interpolated halves: a plural in another language does not divide the
     * same way, so each one is its own translatable string.
     *
     * @param string $relationship The type written, '' for a removal
     * @param int    $count        Rows the request named
     * @param bool   $isGalaxy     Clusters rather than tags
     * @return string
     */
    private function __relationshipSavedMessage($relationship, $count, $isGalaxy)
    {
        if ($relationship === '') {
            return $isGalaxy
                ? __n('Relationship removed from %s cluster.',
                      'Relationship removed from %s clusters.', $count, $count)
                : __n('Relationship removed from %s tag.',
                      'Relationship removed from %s tags.', $count, $count);
        }

        return $isGalaxy
            ? __n('Relationship applied to %s cluster.',
                  'Relationship applied to %s clusters.', $count, $count)
            : __n('Relationship applied to %s tag.',
                  'Relationship applied to %s tags.', $count, $count);
    }

    /**
     * The galaxy clusters behind a set of tag-connector rows, keyed by tag id.
     *
     * A galaxy tag missing from the result is an orphan - this instance holds
     * no cluster for it - which is why the tags card draws it and the galaxies
     * card cannot.
     *
     * @param array $tagRows Connector rows (EventTag/AttributeTag) with Tag
     * @param array $user
     * @return array tag id => GalaxyCluster row, its Galaxy included
     */
    protected function _clustersByTagId(array $tagRows, array $user)
    {
        $galaxyTagNames = [];
        foreach ($tagRows as $row) {
            if (!empty($row['Tag']['is_galaxy'])) {
                $galaxyTagNames[$row['Tag']['id']] = $row['Tag']['name'];
            }
        }
        if (empty($galaxyTagNames)) {
            return [];
        }

        $this->loadModel('GalaxyCluster');
        $clusters = $this->GalaxyCluster->getClustersByTags(
            $galaxyTagNames, $user, true, false
        );
        if (empty($clusters)) {
            return [];
        }

        return array_column(
            array_column($clusters, 'GalaxyCluster'), null, 'tag_id'
        );
    }

    /**
     * The vocabulary a tag-relationship picker offers: the object-relationship
     * table, highlighted first, plus the values already in use on the rows at
     * hand - a relationship typed by hand once (the stock modal's "custom"
     * value) is in no table and must stay pickable.
     *
     * @param array $inUse Relationship types the rows currently carry
     * @return array [['name' => , 'description' => , 'highlighted' => ], ...]
     */
    protected function _tagRelationshipVocabulary(array $inUse = [])
    {
        $this->loadModel('ObjectRelationship');
        $rows = $this->ObjectRelationship->find('all', [
            'recursive' => -1,
            'fields'    => ['name', 'description', 'highlighted'],
            'order'     => ['highlighted DESC', 'name ASC'],
        ]);

        $options = [];
        foreach (Hash::extract($rows, '{n}.ObjectRelationship') as $relationship) {
            $options[$relationship['name']] = [
                'name'        => $relationship['name'],
                'description' => $relationship['description'],
                'highlighted' => !empty($relationship['highlighted']),
            ];
        }
        foreach ($inUse as $relationship) {
            $relationship = (string)$relationship;
            if ($relationship !== '' && !isset($options[$relationship])) {
                $options[$relationship] = [
                    'name'        => $relationship,
                    'description' => __('Already in use here'),
                    'highlighted' => false,
                ];
            }
        }

        return array_values($options);
    }

    /**
     * Write one relationship type onto a selection of tag-connector rows.
     *
     * The relationship modals - an event's tags, an event's clusters,
     * an attribute's tags, an attribute's clusters - differ only in which rows
     * they offer and how the permission is judged. The write itself, and the
     * JSON dialect the modal speaks, is this method.
     * TagsController::modifyTagRelationship() is the single-row counterpart,
     * from a pencil on every chip.
     *
     * @param Model    $connector EventTag or AttributeTag
     * @param array    $rowsById  The rows this request may write, keyed by
     *                            connector id, each a connector row with its
     *                            Tag - anything else is a 404
     * @param callable $mayModify Given one such row, whether the user may
     *                            write it (tagging is granted per locality)
     * @param string   $kind      'tag' (default) or 'galaxy', for the wording
     *                            of the message the modal toasts
     * @return CakeResponse JSON; 200 with the count on success
     */
    protected function _applyTagRelationships(
        Model $connector,
        array $rowsById,
        callable $mayModify,
        $kind = 'tag'
    ) {
        $isGalaxy = $kind === 'galaxy';
        $fail = function ($message, $status) {
            return new CakeResponse([
                'body'   => json_encode(['saved' => false, 'errors' => $message]),
                'status' => $status,
                'type'   => 'json',
            ]);
        };

        $relationship = trim((string)($this->request->data['relationship'] ?? ''));
        $ids = array_values(array_unique(array_filter(array_map(
            'intval',
            (array)($this->request->data['tag_connector_ids'] ?? [])
        ))));

        /* EventTag.relationship_type and AttributeTag.relationship_type are
           both varchar(191). */
        if (mb_strlen($relationship) > 191) {
            return $fail(
                __('A relationship type cannot be longer than %s characters.', 191),
                400
            );
        }
        if (empty($ids)) {
            return $fail(
                $isGalaxy
                    ? __('Select at least one cluster.')
                    : __('Select at least one tag.'),
                400
            );
        }

        $changed = 0;
        foreach ($ids as $connectorId) {
            if (!isset($rowsById[$connectorId])) {
                return $fail(
                    $isGalaxy ? __('Invalid cluster.') : __('Invalid tag.'),
                    404
                );
            }
            $row = $rowsById[$connectorId];
            if (!$mayModify($row)) {
                return $fail(
                    $isGalaxy
                        ? __('You do not have permission to modify the cluster %s.',
                             $row['Tag']['name'] ?? $connectorId)
                        : __('You do not have permission to modify the tag %s.',
                             $row['Tag']['name'] ?? $connectorId),
                    403
                );
            }
            if ((string)($row['relationship_type'] ?? '') === $relationship) {
                continue;
            }
            /* The whole row goes back to save(): both connectors require their
               two foreign keys to be present even when the field list is the
               one column. */
            unset($row['Tag']);
            $row['relationship_type'] = $relationship;
            $saved = $connector->save(
                [$connector->alias => $row], true, ['relationship_type']
            );
            if (!$saved) {
                return $fail(__('The relationship could not be saved.'), 500);
            }
            $changed++;
        }

        return new CakeResponse([
            'body'   => json_encode([
                'saved'   => true,
                'changed' => $changed,
                'success' => $this->__relationshipSavedMessage(
                    $relationship, count($ids), $isGalaxy
                ),
            ]),
            'status' => 200,
            'type'   => 'json',
        ]);
    }

    /**
     * Refresh user data in session, but keep information about authkey.
     * @return array User data in auth format
     */
    protected function _refreshAuth()
    {
        $sessionUser = $this->Auth->user();
        $user = $this->User->getAuthUser($sessionUser['id']);
        if (!$user) {
            throw new RuntimeException("User with ID {$sessionUser['id']} not exists.");
        }
        if (isset($sessionUser['authkey_id'])) {
            // Reload authkey
            $user = $this->User->AuthKey->updateUserData($user, $sessionUser['authkey_id']);
        }
        if (isset($sessionUser['logged_by_authkey'])) {
            $user['logged_by_authkey'] = $sessionUser['logged_by_authkey'];
        }
        $this->Auth->login($user);
        return $user;
    }

    /**
     * @return string|null
     * @deprecated Use User::_remoteIp() instead
     */
    protected function _remoteIp()
    {
        return $this->User->_remoteIp();
    }

    /**
     * @param string $key
     * @return bool Returns true if the same log defined by $key was not stored in last hour
     */
    protected function _shouldLog($key)
    {
        // At most one entry per key per request, whatever the hourly throttle
        // decides. beforeFilter() runs a second time for any request that ends in
        // an exception - CakeErrorController extends this class and
        // ExceptionRenderer::_getController() calls startupProcess() on it - and
        // that is a different instance, so the memo is request scoped rather than
        // a property. Two passes over one request are not two failures, which
        // holds even for an operator who has asked for every individual one.
        $alreadyLogged = Configure::read('CurrentRequestAuthFailKeys') ?: [];
        if (isset($alreadyLogged[$key])) {
            return false;
        }

        $shouldLog = false;
        if (Configure::read('Security.log_each_individual_auth_fail')) {
            $shouldLog = true;
        } else {
            $redis = $this->User->setupRedis();
            if (!$redis) {
                // setupRedis() answers false rather than throwing, and this is a
                // throttle rather than a gate: when it cannot reach the state that
                // tells it what has already been logged, it must degrade to logging
                // everything, not to silence. A Redis outage is precisely when an
                // administrator still wants failed authentications in the audit log.
                $shouldLog = true;
            } elseif (!$redis->exists('misp:auth_fail_throttling:' . $key)) {
                $redis->setex('misp:auth_fail_throttling:' . $key, 3600, 1);
                $shouldLog = true;
            }
        }

        if ($shouldLog) {
            $alreadyLogged[$key] = true;
            Configure::write('CurrentRequestAuthFailKeys', $alreadyLogged);
        }
        return $shouldLog;
    }

    /**
     * @return bool True if MISP instance is live
     */
    protected function _isLive()
    {
        if (!Configure::read('MISP.live')) {
            return false;
        }

        try {
            return RedisTool::init()->get('misp:live') !== '0';
        } catch (Exception $e) {
            return true;
        }
    }

    /**
     * Override default View class
     * @return View
     */
    protected function _getViewObject()
    {
        if ($this->viewClass === 'View') {
            App::uses('AppView', 'View');
            return new AppView($this);
        }
        return parent::_getViewObject();
    }

    public function getEventManager()
    {
        if (empty($this->_eventManager)) {
            $this->_eventManager = new BetterCakeEventManager();
            $this->_eventManager->attach($this->Components);
            $this->_eventManager->attach($this);
        }
        return $this->_eventManager;
    }

    /**
     * Close session without writing changes to them and return current user.
     * @return array
     */
    protected function _closeSession($saveSession = false)
    {
        $user = $this->Auth->user();

        // Hack to store user info in static AuthComponent::$_user variable to avoid starting session again by calling
        // $this->Auth->user()
        AuthComponent::$sessionKey = null;
        $this->Auth->login($user);

        if ($saveSession) {
            @session_write_close();
        } else {
            session_abort();
        }
        return $user;
    }

    /**
     * Decode JSON with proper error handling.
     * @param string $dataToDecode
     * @return mixed
     */
    protected function _jsonDecode($dataToDecode)
    {
        try {
            return JsonTool::decode($dataToDecode);
        } catch (Exception $e) {
            throw new HttpException('Invalid JSON input. Make sure that the JSON input is a correctly formatted JSON string. This request has been blocked to avoid an unfiltered request.', 405, $e);
        }
    }

    /**
     * Mimics what PaginateComponent::paginate() would do, when Model::paginate() is not called
     *
     * @param integer $page
     * @param integer $limit
     * @param integer $current
     * @param string $type
     * @return void
     */
    protected function __setPagingParams(int $page, int $limit, int $current, string $type = 'named')
    {
        $this->request->params['paging'] = [
            $this->modelClass => [
                'page' => $page,
                'limit' => $limit,
                'current' => $current,
                'pageCount' => 0,
                'prevPage' => $page > 1,
                'nextPage' => $current >= $limit,
                'options' => [],
                'paramType' => $type
            ]
        ];
    }

    /**
     * Answer a lazy rail card's fetch with the card alone. The same answer
     * serves every tab the card sits on.
     *
     * @param array $card see RailCard
     * @return void
     * @throws NotFoundException
     */
    protected function _renderRailCard(array $card)
    {
        if ($this->_isRest()) {
            throw new NotFoundException(__('Rail cards are only drawn in the web interface.'));
        }
        $this->layout = false;
        $this->set('card', $card);
        $this->set('tab', null);
        $this->render('/Elements/genericElementsBS5/Rail/card');
    }
}
