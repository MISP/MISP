<?php
App::uses('AppModel', 'Model');
App::uses('JsonTool', 'Tools');
App::uses('EncryptedValue', 'Tools');

class Module extends AppModel
{
    public $useTable = false;

    // private
    const VALID_TYPES = array(
        'Enrichment' => array('hover', 'expansion'),
        'Import' => array('import'),
        'Export' => array('export'),
        'Action' => array('action'),
        'Gathering' => array('gathering'),
        'Cortex' => array('cortex'),
        'AI' => array('ai')
    );

    // Server validators a module-declared setting `test` may name; never executed otherwise.
    const SETTING_TESTS = [
        'testBool', 'testBoolTrue', 'testBoolFalse', 'testForEmpty', 'testForNumeric',
        'testForPositiveInteger', 'testForPortNumber', 'testURL', 'testUuid',
        'testForPath', 'testForWritableDir', 'testLocalOrg', 'testLocalOrgStrict'
    ];

    // private
    const TYPE_TO_FAMILY = array(
        'Import' => 'Import',
        'Export' => 'Export',
        'Action' => 'Action',
        'Gathering' => 'Gathering',
        'hover' => 'Enrichment',
        'expansion' => 'Enrichment',
        'Cortex' => 'Cortex',
        'AI' => 'AI'
    );

    /**
     * The single hard-wired module of the AI family. It is never discovered
     * through /modules for gating: Plugin.AI_services_enable is the switch.
     */
    const AI_MODULE_NAME = 'ai_connector';

    /** The use-cases the AI module accepts (`use_case` of a request). */
    const AI_USE_CASES = ['summarization_on_event', 'summarization_on_eventReport', 'tag_suggest', 'infoextraction', 'ping'];

    /** Use-cases that take no `data`: the request envelope omits the key. */
    const AI_DATALESS_USE_CASES = ['ping'];

    /**
     * The module's installation guide, docs/INSTALL.md of its repository,
     * which the AI settings tab shows: the raw file, and its page on GitHub.
     */
    const AI_GUIDE_URL = 'https://raw.githubusercontent.com/MISP/ai-connector/main/docs/INSTALL.md';
    const AI_GUIDE_PAGE = 'https://github.com/MISP/ai-connector/blob/main/docs/INSTALL.md';

    /**
     * The provenance the module puts on everything it produces: two entries
     * of the ai-computer-assisted taxonomy, verbatim. MISP guarantees the two
     * tag rows exist before any AI write (Tag::captureAiProvenanceTags()), so
     * machine-made content never lands untagged.
     */
    const AI_PROVENANCE_TAXONOMY = 'ai-computer-assisted';
    const AI_PROVENANCE_TAGS = [
        'ai-computer-assisted:assistance-level="ai-generated"',
        'ai-computer-assisted:review-level="unreviewed"',
    ];

    /**
     * The Plugin.AI_* settings sent to the module as `params`, listed by the
     * module's own config names (the setting name without the `AI_` prefix).
     */
    const AI_PARAM_SETTINGS = ['openai_api_base', 'api_key', 'model_id', 'temperature', 'request_timeout', 'suggest_limit', 'suggest_min_score', 'min_confidence'];

    const CONFIG_TYPES = array(
        'IP' => array(
            'validation' => 'validateIPField',
            'field' => 'text',
            'class' => 'input-xxlarge'
        ),
        'String' => array(
            'validation' => 'validateStringField',
            'field' => 'text',
            'class' => 'input-xxlarge'
        ),
        'Integer' => array(
            'validation' => 'validateIntegerField',
            'field' => 'number',
        ),
        'Boolean' => array(
            'validation' => 'validateBooleanField',
            'field' => 'checkbox'
        ),
        'Select' => array(
            'validation' => 'validateSelectField',
            'field' => 'select'
        )
    );

    private $httpSocket = [];

    private $moduleTimeoutDefaults = [];

    /** @var array Last /modules answer (or failure) per module server */
    private $listingByServer = [];

    /**
     * Only account credentials may be overridden; endpoints, module controls
     * and the instance's proxy account stay instance-wide.
     */
    public static function isPersonalCredential($name)
    {
        return self::isPersonalIdentifier($name) || self::isPersonalSecret($name);
    }

    /** Account names: overridable, and readable by the owner and site admins. */
    public static function isPersonalIdentifier($name)
    {
        return self::matchesCredentialName($name, 'username|client_id|api_?id');
    }

    /** Overridable and never shown once saved. */
    public static function isPersonalSecret($name)
    {
        return self::matchesCredentialName(
            $name,
            'api_?key|auth_?key|api_?token|access_token|token|key|client_secret|password|api_?password'
        );
    }

    private static function matchesCredentialName($name, $pattern)
    {
        return is_string($name)
            && preg_match('/(?:^|_)proxy(?:_|$)/i', $name) !== 1
            && preg_match('/(?:^|_)(?:' . $pattern . ')$/iD', $name) === 1;
    }

    /** Resolve configuration for the explicit execution user, including background jobs. */
    public function getModuleConfig(array $module, $moduleFamily, array $user)
    {
        if (empty($module['meta']['config'])) {
            return [];
        }
        $names = [];
        foreach ($module['meta']['config'] as $key => $definition) {
            $names[] = is_string($key) ? $key : (is_array($definition) ? $definition['name'] : $definition);
        }
        $overrides = [];
        if (!empty($user['id']) && $this->moduleConfigSetting('Plugin.Modules_allow_personal_credentials')) {
            $personal = $this->personalModuleApiKeys($user['id'])[$moduleFamily][$module['name']] ?? [];
            foreach ($names as $name) {
                if (self::isPersonalCredential($name) && is_string($personal[$name] ?? null) && $personal[$name] !== '') {
                    $overrides[$name] = $personal[$name];
                }
            }
        }
        $config = [];
        foreach ($names as $name) {
            $config[$name] = $this->moduleConfigSetting('Plugin.' . $moduleFamily . '_' . $module['name'] . '_' . $name);
            // A personal account is never completed with the instance's
            // credentials, e.g. a user's username with the instance password.
            if (!empty($overrides) && self::isPersonalCredential($name)) {
                $config[$name] = $overrides[$name] ?? null;
            }
        }
        return $config;
    }

    protected function moduleConfigSetting($name)
    {
        return Configure::read($name);
    }

    protected function personalModuleApiKeys($userId)
    {
        return ClassRegistry::init('UserSetting')->getModuleApiKeys($userId);
    }

    public function validateIPField($value)
    {
        if (!filter_var($value, FILTER_VALIDATE_IP) === false) {
            return 'Value is not a valid IP.';
        }
        return true;
    }

    public function validateStringField($value)
    {
        if (!empty($value)) {
            return true;
        }
        return 'Field cannot be empty.';
    }

    public function validateIntegerField($value)
    {
        if (is_numeric($value) && is_int(intval($value))) {
            return true;
        }
        return 'Value is not an integer.';
    }

    public function validateBooleanField($value)
    {
        if ($value == true || $value == false) {
            return true;
        }
        return 'Value has to be a boolean.';
    }

    public function validateSelectField($value)
    {
        return true;
    }

    /**
     * @param string $moduleFamily
     * @param bool $throwException
     * @return array[]|string
     * @throws JsonException
     */
    public function getModules($moduleFamily = 'Enrichment', $throwException = false)
    {
        return $this->__listModules($moduleFamily, $throwException, false);
    }

    /**
     * getModules() for callers that do not need a fresh answer, such as workflow modules
     * listing their options: reuses the listing any family already got from the same server.
     *
     * @param string $moduleFamily
     * @return array[]|string
     */
    public function getModulesReusingListing($moduleFamily = 'Enrichment')
    {
        return $this->__listModules($moduleFamily, false, true);
    }

    private function __listModules($moduleFamily, $throwException, $reuseListing)
    {
        try {
            $modules = $this->__fetchModuleListing($moduleFamily, $reuseListing);
            $this->moduleTimeoutDefaults[$moduleFamily] = [];
            if (is_array($modules)) {
                foreach ($modules as $module) {
                    if (isset($module['name']) && is_string($module['name'])) {
                        $this->moduleTimeoutDefaults[$moduleFamily][$module['name']] = $module['meta'] ?? [];
                    }
                }
            }
            return $modules;
        } catch (Exception $e) {
            $this->moduleTimeoutDefaults[$moduleFamily] = [];
            if ($throwException) {
                throw $e;
            }
            return 'Module service not reachable.';
        }
    }

    /**
     * What misp-modules counted per module since it started; older services
     * do not have the endpoint.
     *
     * @param string $moduleFamily
     * @return array|null
     */
    public function getStatistics($moduleFamily = 'Enrichment')
    {
        try {
            $statistics = $this->sendRequest('/statistics', 1, null, $moduleFamily);
        } catch (Exception $e) {
            return null;
        }
        return is_array($statistics) ? $statistics : null;
    }

    /**
     * /modules lists every module type, whatever the family: the family only picks the server.
     *
     * @param string $moduleFamily
     * @param bool $reuseListing
     * @return array
     * @throws Exception
     */
    private function __fetchModuleListing($moduleFamily, $reuseListing)
    {
        $key = $reuseListing ? $this->listingKey($moduleFamily) : false;
        if ($key === false) {
            // Wait just one second to not block loading pages when modules are not reachable
            return $this->sendRequest('/modules', 1, null, $moduleFamily);
        }
        if (!array_key_exists($key, $this->listingByServer)) {
            try {
                $this->listingByServer[$key] = $this->sendRequest('/modules', 1, null, $moduleFamily);
            } catch (Exception $e) {
                $this->listingByServer[$key] = $e;
            }
        }
        if ($this->listingByServer[$key] instanceof Exception) {
            throw $this->listingByServer[$key];
        }
        return $this->listingByServer[$key];
    }

    /**
     * @param string $moduleFamily
     * @return string|false False when the family's service is disabled
     */
    protected function listingKey($moduleFamily)
    {
        $serverUrl = $this->__getModuleServer($moduleFamily);
        if ($serverUrl === false) {
            return false;
        }
        // Cortex sends its own auth header
        return $moduleFamily === 'Cortex' ? 'Cortex ' . $serverUrl : $serverUrl;
    }

    public function getEnabledModules($user, $type = false, $moduleFamily = 'Enrichment')
    {
        $modules = $this->getModules($moduleFamily);
        if (is_array($modules)) {
            foreach ($modules as $k => $module) {
                if (!Configure::read('Plugin.' . $moduleFamily . '_' . $module['name'] . '_enabled') || ($type && !in_array(strtolower($type), $module['meta']['module-type']))) {
                    unset($modules[$k]);
                    continue;
                }
                if (!$this->canUse($user, $moduleFamily, $module)) {
                    unset($modules[$k]);
                }
            }
        } else {
            return 'The modules system reports that it found no suitable modules.';
        }
        if (empty($modules)) {
            return [];
        }
        $output = ['modules' => array_values($modules)];
        foreach ($modules as $temp) {
            if (isset($temp['meta']['module-type']) && in_array('import', $temp['meta']['module-type'])) {
                $output['Import'] = $temp['name'];
            } elseif (isset($temp['meta']['module-type']) && in_array('export', $temp['meta']['module-type'])) {
                $output['Export'] = $temp['name'];
            } elseif (isset($temp['meta']['module-type']) && in_array('action', $temp['meta']['module-type'])) {
                $output['Action'] = $temp['name'];
            } elseif (isset($temp['meta']['module-type']) && in_array('gathering', $temp['meta']['module-type'])) {
                $output['Gathering'][] = $temp['name'];
            } elseif (isset($temp['meta']['module-type']) && in_array('ai', $temp['meta']['module-type'])) {
                $output['AI'] = $temp['name'];
            } else {
                foreach ($temp['mispattributes']['input'] as $input) {
                    if (!isset($temp['meta']['module-type']) || (in_array('expansion', $temp['meta']['module-type']) || in_array('cortex', $temp['meta']['module-type']))) {
                        $output['types'][$input][] = $temp['name'];
                    }
                    if (isset($temp['meta']['module-type']) && in_array('hover', $temp['meta']['module-type'])) {
                        $output['hover_type'][$input][] = $temp['name'];
                    }
                }
            }
        }
        return $output;
    }

    /**
     * @param string $name
     * @param string $type
     * @param array|null $user If provided, enforce the per-organisation module
     *                         restriction (canUse), matching getEnabledModules().
     * @return array|string
     */
    public function getEnabledModule($name, $type, ?array $user = null)
    {
        if (!isset(self::TYPE_TO_FAMILY[$type])) {
            throw new InvalidArgumentException("Invalid type '$type'.");
        }
        $moduleFamily = self::TYPE_TO_FAMILY[$type];
        $modules = $this->getModules($moduleFamily);
        if (!Configure::read('Plugin.' . $moduleFamily . '_' . $name . '_enabled')) {
            return 'The requested module is not enabled.';
        }
        if (is_array($modules)) {
            foreach ($modules as $module) {
                if ($module['name'] == $name) {
                    if ($type && in_array(strtolower($type), $module['meta']['module-type'])) {
                        if ($user !== null && !$this->canUse($user, $moduleFamily, $module)) {
                            return 'The requested module is restricted.';
                        }
                        return $module;
                    } else {
                        return 'The requested module is not available for the requested action.';
                    }
                }
            }
        } else {
            return $modules;
        }
        return 'The modules system reports that it found no suitable modules.';
    }

    /** Execute any enabled gathering module; source conversion stays in misp-modules. */
    public function queryGathering($name, array $parameters, array $user)
    {
        $module = $this->getEnabledModule($name, 'Gathering', $user);
        if (!is_array($module) || ($module['mispattributes']['gathering_version'] ?? null) !== 2) {
            throw new InvalidArgumentException('Gathering module is unavailable, restricted, or uses an unsupported contract.');
        }
        $config = [];
        foreach ($module['meta']['config'] ?? [] as $key => $value) {
            $field = is_string($key) ? $key : (is_array($value) ? $value['name'] : $value);
            $setting = Configure::read('Plugin.Gathering_' . $name . '_' . $field);
            if ($setting instanceof EncryptedValue) {
                $setting = $setting->decrypt();
            }
            if ($setting !== null) {
                $config[$field] = $setting;
            }
        }
        return $this->queryModuleServer([
            'module' => $name,
            'operation' => 'prepare',
            'parameters' => (object)$parameters,
            'config' => (object)$config,
        ], false, 'Gathering', true);
    }

    private function gatheringJobPath($identifier)
    {
        if (!is_string($identifier) || !preg_match('/\A[0-9a-f]{64}\z/D', $identifier)) {
            throw new InvalidArgumentException('Invalid gathering job identifier.');
        }
        return '/gathering/jobs/' . $identifier;
    }

    public function gatheringJobStatus($identifier)
    {
        return $this->sendRequest($this->gatheringJobPath($identifier), 10, null, 'Gathering');
    }

    public function downloadGatheringArchive($identifier, $destination, $size)
    {
        $path = $this->gatheringJobPath($identifier) . '/feed.zip';
        $server = $this->__getModuleServer('Gathering');
        if (!$server) { throw new RuntimeException('Gathering service is disabled.'); }
        $client = $this->initHttpSocket('Gathering', 3600);
        if (!method_exists($client, 'download')) { throw new RuntimeException('Gathering ZIP downloads require the PHP curl extension.'); }
        $client->setFollowRedirects(false);
        $client->setMaxSize($size);
        try {
            $response = $client->download($server . $path, $destination);
            if ((int)$response->code !== 200) { throw new RuntimeException('Gathering archive download failed.'); }
        } finally {
            $client->setMaxSize(null);
            $client->setFollowRedirects(true);
        }
    }

    public function releaseGatheringJob($identifier)
    {
        $path = $this->gatheringJobPath($identifier);
        $server = $this->__getModuleServer('Gathering');
        if (!$server) { return; }
        $response = $this->initHttpSocket('Gathering', 10)->delete($server . $path);
        if (!in_array((int)$response->code, [204, 404], true)) { throw new RuntimeException('Could not release gathering job.'); }
    }

    /**
     * Every module service's URL and port, configured or default, whether or
     * not its family is enabled.
     * @return array[] [['url' => string, 'port' => int], ...]
     */
    public function serviceEndpoints()
    {
        $defaults = ClassRegistry::init('Server')->serverSettings['Plugin'];
        $endpoints = [];
        foreach (array_keys(self::VALID_TYPES) as $moduleFamily) {
            if (!isset($defaults[$moduleFamily . '_services_url'])) {
                continue;
            }
            $url = Configure::read('Plugin.' . $moduleFamily . '_services_url') ?: $defaults[$moduleFamily . '_services_url']['value'];
            $port = Configure::read('Plugin.' . $moduleFamily . '_services_port') ?: ($defaults[$moduleFamily . '_services_port']['value'] ?? null);
            if (!empty($url) && !empty($port)) {
                $endpoints["$url:$port"] = ['url' => $url, 'port' => (int)$port];
            }
        }
        return array_values($endpoints);
    }

    private function __getModuleServer($moduleFamily = 'Enrichment')
    {
        if (!Configure::read('Plugin.' . $moduleFamily . '_services_enable')) {
            return false;
        }

        $url = Configure::read('Plugin.' . $moduleFamily . '_services_url');
        $port = Configure::read('Plugin.' . $moduleFamily . '_services_port');

        if (empty($url) || empty($port)) {
            // Load default values
            $this->Server = ClassRegistry::init('Server');
            if (empty($url)) {
                $url = $this->Server->serverSettings['Plugin'][$moduleFamily . '_services_url']['value'];
            }
            if (empty($port)) {
                $port = $this->Server->serverSettings['Plugin'][$moduleFamily . '_services_port']['value'];
            }
        }

        return "$url:$port";
    }

    private function __prepareAndExecuteTrigger($postData, $triggerData=[]): bool
    {
        $this->Workflow = ClassRegistry::init('Workflow');
        $trigger_id = 'enrichment-before-query';
        $workflowErrors = [];
        $logging = [
            'model' => 'Workflow',
            'action' => 'execute_workflow',
            'id' => 0,
        ];
        if (!$this->Workflow->isTriggerCallable($trigger_id)) {
            return true;
        }
        if (empty($triggerData) && !empty($postData['attribute_uuid'])) {
            $this->User = ClassRegistry::init('User');
            $this->Attribute = ClassRegistry::init('MispAttribute');
            $user = $this->User->getAuthUser(Configure::read('CurrentUserId'), true);
            $options = [
                'conditions' => [
                    'Attribute.uuid' => $postData['attribute_uuid'],
                ],
                'includeAllTags' => true,
                'includeAttributeUuid' => true,
                'flatten' => true,
                'deleted' => [0, 1],
                'withAttachments' => true,
                'contain' => ['Event' => ['fields' => ['distribution', 'sharing_group_id']]],
            ];
            $attributes = $this->Attribute->fetchAttributes($user, $options);
            $triggerData = !empty($attributes) ? $attributes[0] : [];
            $logging['message'] = __('The workflow `%s` prevented attribute `%s` (from event `%s`) to query the module `%s`', $trigger_id, $postData['attribute_uuid'], $triggerData['Attribute']['event_id'], $postData['module']);
        } else if (empty($triggerData) && !empty($postData['event_id'])) {
            $this->Event = ClassRegistry::init('Event');
            $event = $this->Event->quickFetchEvent($postData['event_id']);
            $triggerData = $event;
            $logging['message'] = __('The workflow `%s` prevented event `%s` to query the module `%s`', $trigger_id, $postData['event_id'], $postData['module']);
        } else {
            if (isset($triggerData['Attribute'])) {
                $logging['message'] = __('The workflow `%s` prevented attribute `%s` (from event `%s`) to query the module `%s`',
                    $trigger_id,
                    $triggerData['Attribute']['id'] ?? $triggerData['Attribute'][0]['id'],
                    $triggerData['Attribute']['event_id'] ?? $triggerData['Attribute'][0]['event_id'],
                    $postData['module']
                );
            } else {
                $logging['message'] = __('The workflow `%s` prevented attribute `%s` (from event `%s`) to query the module `%s`', $trigger_id, $triggerData['Event']['Attribute'][0]['id'], $triggerData['Event']['id'], $postData['module']);
            }
        }
        if (empty($triggerData)) {
            return false;
        }
        $success = $this->executeTrigger($trigger_id, $triggerData, $workflowErrors, $logging);
        return !empty($success);
    }

    /**
     * Send request to `/query` module endpoint.
     *
     * @param array $postData
     * @param bool $hover
     * @param string $moduleFamily
     * @param bool $throwException
     * @return array|false
     * @throws JsonException
     */
    public function queryModuleServer(array $postData, $hover = false, $moduleFamily = 'Enrichment', $throwException = false, $triggerData=[], $skipTrigger=false)
    {
        if ($moduleFamily === 'Enrichment' && empty($skipTrigger)) {
            $triggerData['_module'] = $postData['module'];
            $success = $this->__prepareAndExecuteTrigger($postData, $triggerData);
            if (!$success) {
                $trigger_id = 'enrichment-before-query';
                return __('Trigger `%s` blocked enrichment', $trigger_id);
            }
        }
        $timeout = $this->queryTimeout($postData, $hover, $moduleFamily);
        $postData['timeout'] = $timeout;
        try {
            return $this->sendRequest('/query', $timeout, $postData, $moduleFamily);
        } catch (Exception $e) {
            if ($throwException) {
                throw $e;
            }
            $this->logException('Failed to query module ' . $moduleFamily, $e);
            return false;
        }
    }

    /** Read settings separately so timeout resolution can be tested without CakePHP. */
    protected function moduleTimeoutSetting($name)
    {
        return Configure::read($name);
    }

    private static function positiveTimeout($value)
    {
        if (!is_int($value) && !is_string($value)) {
            return null;
        }
        $timeout = filter_var($value, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
        return $timeout === false ? null : $timeout;
    }

    /** Use the same execution budget for the HTTP client and the module server. */
    private function queryTimeout(array $postData, $hover, $moduleFamily)
    {
        if (isset($postData['timeout'])) {
            $timeout = self::positiveTimeout($postData['timeout']);
            if ($timeout === null) {
                throw new InvalidArgumentException('Module timeout must be a positive integer in seconds.');
            }
            return $timeout;
        }

        $name = $postData['module'];
        $setting = $hover ? 'hover_execution_timeout' : 'execution_timeout';
        $timeout = self::positiveTimeout($this->moduleTimeoutSetting('Plugin.' . $moduleFamily . '_' . $name . '_' . $setting));
        if ($timeout !== null) {
            return $timeout;
        }

        if (!isset($this->moduleTimeoutDefaults[$moduleFamily])) {
            $this->getModules($moduleFamily);
        }
        $metadataKey = $hover ? 'hover_timeout' : 'timeout';
        $timeout = self::positiveTimeout($this->moduleTimeoutDefaults[$moduleFamily][$name][$metadataKey] ?? null);
        if ($timeout !== null) {
            return $timeout;
        }

        $familySetting = 'Plugin.' . $moduleFamily . ($hover ? '_hover_timeout' : '_timeout');
        return self::positiveTimeout($this->moduleTimeoutSetting($familySetting)) ?? ($hover ? 5 : 10);
    }

    /**
     * Low-level way how to send request to module.
     *
     * @param string $uri
     * @param int $timeout
     * @param array|null $postData
     * @param string $moduleFamily
     * @return array
     * @throws HttpSocketJsonException
     * @throws Exception
     */
    public function sendRequest($uri, $timeout, $postData = null, $moduleFamily = 'Enrichment')
    {
        $serverUrl = $this->__getModuleServer($moduleFamily);
        if (!$serverUrl) {
            throw new Exception("Module type $moduleFamily is not enabled.");
        }

        $httpSocket = $this->initHttpSocket($moduleFamily, $timeout);

        $request = [];
        if ($moduleFamily === 'Cortex') {
            if (!empty(Configure::read('Plugin.' . $moduleFamily . '_authkey'))) {
                $request['header']['Authorization'] = 'Bearer ' . Configure::read('Plugin.' . $moduleFamily . '_authkey');
            }
        }
        if ($postData) {
            if (!is_array($postData)) {
                throw new InvalidArgumentException("Post data must be array, " . gettype($postData) . " given.");
            }
            $post = JsonTool::encode($postData);
            $request['header']['Content-Type'] = 'application/json';
            $response = $httpSocket->post($serverUrl . $uri, $post, $request);
        } else {
            $response = $httpSocket->get($serverUrl . $uri, false, $request);
        }
        if (!$response->isOk()) {
            $e = new HttpSocketHttpException($response, $serverUrl . $uri);
            throw new Exception("Failed to get response from `$moduleFamily` module", 0, $e);
        }
        return $response->json();
    }

    /**
     * @param string $moduleFamily
     * @return array
     * @throws JsonException
     */
    public function getModuleSettings($moduleFamily = 'Enrichment')
    {
        $modules = $this->getModules($moduleFamily);
        $result = array();
        if (is_array($modules)) {
            foreach ($modules as $module) {
                if (array_intersect(self::VALID_TYPES[$moduleFamily], $module['meta']['module-type'])) {
                    $moduleSettings = [
                        [
                            'name' => 'enabled',
                            'type' => 'boolean',
                            'description' => empty($module['meta']['description']) ? '' : $module['meta']['description']
                        ]
                    ];
                    $timeoutSettings = ['execution_timeout' => 'timeout'];
                    if (in_array('hover', $module['meta']['module-type'], true)) {
                        $timeoutSettings['hover_execution_timeout'] = 'hover_timeout';
                    }
                    foreach ($timeoutSettings as $name => $metadataKey) {
                        $moduleSettings[] = [
                            'name' => $name,
                            'type' => 'numeric',
                            'value' => self::positiveTimeout($module['meta'][$metadataKey] ?? null) ?? 0,
                            'test' => 'testForPositiveInteger',
                            'description' => $metadataKey === 'hover_timeout'
                                ? __('Hover execution timeout in seconds. Set to 0 to use the module default or the family hover timeout.')
                                : __('Module execution timeout in seconds. Set to 0 to use the module default or the family timeout.')
                        ];
                    }
                    if ($moduleFamily !== 'Action') {
                        $moduleSettings[] = [
                            'name' => 'restrict',
                            'type' => 'orgs',
                            'description' => __('Restrict the use of this module to an organisation.')
                        ];
                        if (isset($module['meta']['config'])) {
                            foreach ($module['meta']['config'] as $key => $value) {
                                $name = self::configName($key, $value);
                                if (isset($timeoutSettings[$name])) {
                                    continue;
                                }
                                if (is_array($value)) {
                                    $moduleSettings[] = [
                                        'name' => $name,
                                        'type' => $value['type'] ?? 'string',
                                        'description' => $value['description'] ?? null,
                                        'null' => $value['null'] ?? null,
                                        'test' => in_array($value['test'] ?? null, self::SETTING_TESTS, true) ? $value['test'] : null,
                                        'bigField' => $value['bigField'] ?? false,
                                        'cli_only' => $value['cli_only'] ?? false,
                                        'redacted' => $value['redacted'] ?? false
                                    ];
                                } else if (is_string($key)) {
                                    $moduleSettings[] = [
                                        'name' => $name,
                                        'type' => 'string',
                                        'description' => $value
                                    ];
                                } else {
                                    $moduleSettings[] = array('name' => $name, 'type' => 'string');
                                }
                            }
                        }
                    }
                    $result[$module['name']] = $moduleSettings;
                }
            }
        }
        return $result;
    }

    /**
     * A module's settings, keyed by the names getModuleSettings() defines,
     * as the modules server expects them in a query's `config`.
     *
     * @param array $module
     * @param string $moduleFamily
     * @return array
     */
    public static function moduleConfig(array $module, $moduleFamily = 'Enrichment')
    {
        $config = [];
        foreach ($module['meta']['config'] ?? [] as $key => $value) {
            $name = self::configName($key, $value);
            $config[$name] = Configure::read('Plugin.' . $moduleFamily . '_' . $module['name'] . '_' . $name);
        }
        return $config;
    }

    /**
     * meta.config lists names, maps names to descriptions or definitions, or
     * lists definitions that carry their name.
     */
    private static function configName($key, $value)
    {
        if (is_array($value)) {
            return is_string($key) ? $key : $value['name'];
        }
        return is_string($key) ? $key : $value;
    }

    /**
     * @param array $user
     * @param string $moduleFamily
     * @param array $module
     * @return bool
     */
    public function canUse(array $user, $moduleFamily, array $module)
    {
        if ($user['Role']['perm_site_admin']) {
            return true;
        }

        $config = Configure::read('Plugin.' . $moduleFamily . '_' . $module['name'] . '_restrict');
        if (empty($config)) {
            return true;
        }
        if ($config == $user['org_id']) {
            return true;
        }

        return false;
    }

    /**
     * @param string $moduleFamily
     * @param int $timeout
     * @return HttpSocketExtended|CurlClient
     */
    private function initHttpSocket($moduleFamily, $timeout)
    {
        $unique = "$moduleFamily:$timeout";

        if (isset($this->httpSocket[$unique])) {
            return $this->httpSocket[$unique];
        }

        $httpSocketSetting = ['timeout' => $timeout];
        $sslSettings = ['ssl_verify_peer', 'ssl_verify_host', 'ssl_allow_self_signed', 'ssl_cafile'];
        foreach ($sslSettings as $sslSetting) {
            $value = Configure::read('Plugin.' . $moduleFamily . '_' . $sslSetting);
            if ($value && $value !== '') {
                $httpSocketSetting[$sslSetting] = $value;
            }
        }

        if (function_exists('curl_init')) {
            App::uses('CurlClient', 'Tools');
            $httpSocket = new CurlClient($httpSocketSetting);
        } else {
            App::uses('HttpSocketExtended', 'Tools');
            $httpSocket = new HttpSocketExtended($httpSocketSetting);
        }

        return $this->httpSocket[$unique] = $httpSocket;
    }

    /**
     * The `params` block of an AI request: the settings of AI_PARAM_SETTINGS,
     * un-prefixed. A setting without a value (null or the empty string) is
     * left out so the module's own configuration applies to it.
     *
     * @param callable $read function (string $name): mixed — the effective
     *        value of `Plugin.AI_<name>`, or null; injected to keep the
     *        builder free of Configure
     * @return array
     */
    public static function buildAiParams(callable $read)
    {
        $params = [];
        foreach (self::AI_PARAM_SETTINGS as $name) {
            $value = $read($name);
            if ($value === null || $value === '') {
                continue;
            }
            $params[$name] = $value;
        }
        return $params;
    }

    /**
     * The request envelope the AI module expects on POST /query. A use-case
     * of AI_DATALESS_USE_CASES (ping) gets no `data` key at all.
     *
     * @param string $useCase one of AI_USE_CASES
     * @param array $data {"Event": ...} or {"EventReport": ...}; ignored for a data-less use-case
     * @param array $params see buildAiParams()
     * @param int $timeout seconds, the module's time budget for the request
     * @return array
     * @throws InvalidArgumentException on an unknown use-case
     */
    public static function buildAiRequest($useCase, array $data, array $params, $timeout)
    {
        if (!in_array($useCase, self::AI_USE_CASES, true)) {
            throw new InvalidArgumentException("Unknown AI use-case `$useCase`.");
        }
        $request = ['module' => self::AI_MODULE_NAME];
        if (!in_array($useCase, self::AI_DATALESS_USE_CASES, true)) {
            $request['data'] = $data;
        }
        $request['use_case'] = $useCase;
        $request['params'] = $params;
        $request['timeout'] = (int)$timeout;
        return $request;
    }

    /**
     * Effective value of a Plugin.AI_* setting: what is configured, else the
     * default of its definition, so that a request carries exactly what the
     * settings page shows. A value stored encrypted is decrypted.
     *
     * @param string $name setting name without the `AI_` prefix
     * @return mixed|null
     */
    public function aiSetting($name)
    {
        $value = Configure::read('Plugin.AI_' . $name);
        if ($value instanceof EncryptedValue) {
            $value = $value->decrypt();
        }
        if ($value !== null) {
            return $value;
        }
        $this->Server = ClassRegistry::init('Server');
        return $this->Server->serverSettings['Plugin']['AI_' . $name]['value'] ?? null;
    }

    /**
     * Query the AI module: POST /query on the AI family server with the
     * envelope of buildAiRequest(), and return the `results` block of its
     * answer. Access control is the caller's job (perm_ai_tools + event ACL).
     *
     * @param string $useCase one of AI_USE_CASES
     * @param array $data {"Event": ...} or {"EventReport": ...}; [] for a data-less use-case
     * @param int|null $timeout seconds, default Plugin.AI_timeout
     * @param array|null $metadata receives the module's `metadata` block ([] when absent):
     *        counts, rejected candidates, model and prompt details
     * @return array the module's `results`, e.g. ['EventReport' => [...]] or ['Tag' => [...]]
     * @throws InvalidArgumentException on an unknown use-case
     * @throws Exception when the AI services are disabled or unreachable, the
     *         answer is not JSON, or the module answered with `error`
     */
    public function queryAI($useCase, array $data, $timeout = null, &$metadata = null)
    {
        if ($timeout === null) {
            $timeout = (int)$this->aiSetting('timeout') ?: 300;
        }
        $params = self::buildAiParams([$this, 'aiSetting']);
        $request = self::buildAiRequest($useCase, $data, $params, $timeout);
        $response = $this->sendRequest('/query', $timeout, $request, 'AI');
        if (!is_array($response)) {
            throw new Exception(__('The AI module returned an unreadable answer.'));
        }
        if (!empty($response['error'])) {
            $error = is_string($response['error']) ? $response['error'] : JsonTool::encode($response['error']);
            throw new Exception(__('The AI module reported an error: %s', $error));
        }
        $metadata = isset($response['metadata']) && is_array($response['metadata']) ? $response['metadata'] : [];
        return isset($response['results']) && is_array($response['results']) ? $response['results'] : [];
    }

    /**
     * Health of the AI family as the settings page shows it: whether the
     * family is enabled, which server it points at, whether that server
     * answers /modules, and whether the ai_connector module is listed there.
     * `llm` is the endpoint and model the module is told to use; only the
     * Test LLM button checks them.
     *
     * @return array {enabled: bool, server: string, reachable: bool,
     *         error: string|null, listed: bool, module: array|null,
     *         llm: {endpoint: string, model: string}}
     */
    public function aiStatus()
    {
        $status = [
            'enabled' => (bool)$this->aiSetting('services_enable'),
            'server' => rtrim((string)$this->aiSetting('services_url'), '/') . ':' . $this->aiSetting('services_port'),
            'reachable' => false,
            'error' => null,
            'listed' => false,
            'module' => null,
            'llm' => [
                'endpoint' => (string)$this->aiSetting('openai_api_base'),
                'model' => (string)$this->aiSetting('model_id'),
            ],
        ];
        if (!$status['enabled']) {
            return $status;
        }
        try {
            $modules = $this->getModules('AI', true);
        } catch (Exception $e) {
            $status['error'] = $e->getMessage();
            return $status;
        }
        $status['reachable'] = true;
        if (!is_array($modules)) {
            $status['error'] = __('The module server did not return a module list.');
            return $status;
        }
        foreach ($modules as $module) {
            if (isset($module['name']) && $module['name'] === self::AI_MODULE_NAME) {
                $status['listed'] = true;
                $status['module'] = [
                    'version' => $module['meta']['version'] ?? null,
                    'description' => $module['meta']['description'] ?? null,
                    'types' => $module['meta']['module-type'] ?? [],
                ];
                break;
            }
        }
        return $status;
    }


    /**
     * The installation guide (AI_GUIDE_URL) as markdown, kept a day in Redis.
     *
     * @return string
     * @throws Exception when GitHub cannot be reached or does not serve it
     */
    public function aiGuide()
    {
        $redis = RedisTool::init();
        $markdown = $redis->get('misp:ai_connector_guide');
        if (is_string($markdown)) {
            return $markdown;
        }
        App::uses('SyncTool', 'Tools');
        $socket = (new SyncTool())->createHttpSocket(['compress' => true, 'timeout' => 10]);
        $response = $socket->get(self::AI_GUIDE_URL, [], ['header' => ['User-Agent' => 'MISP']]);
        if (!$response->isOk()) {
            throw new Exception(__('GitHub answered HTTP %s for %s.', $response->code, self::AI_GUIDE_URL));
        }
        $redis->setex('misp:ai_connector_guide', 86400, $response->body);
        return $response->body;
    }

    /**
     * The guide as the modal shows it: an overview (what precedes the first
     * `## ` heading, less the `# ` title and HTML comments), then one tab per
     * `## ` section, keyed like GitHub's anchor of the heading so that a
     * `#section` link can switch tabs. A `## ` inside a code block is code.
     *
     * @param string $markdown
     * @return array{intro: string, sections: array<string, array{title: string, markdown: string}>}
     */
    public static function splitAiGuide($markdown)
    {
        $intro = '';
        $sections = [];
        $key = null;
        $fenced = false;
        foreach (preg_split('/\R/', preg_replace('/<!--.*?-->/s', '', $markdown)) as $line) {
            if (preg_match('/^(```|~~~)/', $line)) {
                $fenced = !$fenced;
            } elseif (!$fenced && preg_match('/^## +(.+?)\s*$/', $line, $matches)) {
                $key = str_replace(' ', '-', preg_replace('/[^\w\- ]/u', '', mb_strtolower($matches[1])));
                $sections[$key] = ['title' => $matches[1], 'markdown' => ''];
                continue;
            } elseif (!$fenced && $key === null && str_starts_with($line, '# ')) {
                continue;
            }
            if ($key === null) {
                $intro .= $line . "\n";
            } else {
                $sections[$key]['markdown'] .= $line . "\n";
            }
        }
        foreach ($sections as $key => $section) {
            $sections[$key]['markdown'] = trim($section['markdown']);
        }
        return ['intro' => trim($intro), 'sections' => $sections];
    }
}
