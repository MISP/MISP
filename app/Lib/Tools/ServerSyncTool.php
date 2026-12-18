<?php
App::uses('SyncTool', 'Tools');
App::uses('JsonTool', 'Tools');

class ServerSyncTool
{
    const FEATURE_BR = 'br',
        FEATURE_GZIP = 'gzip',
        FEATURE_ORG_RULE = 'org_rule',
        FEATURE_FILTER_SIGHTINGS = 'filter_sightings',
        FEATURE_PROPOSALS = 'proposals',
        FEATURE_PROTECTED_EVENT = 'protected_event',
        FEATURE_POST_TEST = 'post_test',
        FEATURE_EDIT_OF_GALAXY_CLUSTER = 'edit_of_galaxy_cluster',
        PERM_SYNC = 'perm_sync',
        PERM_GALAXY_EDITOR = 'perm_galaxy_editor',
        PERM_ANALYST_DATA = 'perm_analyst_data',
        FEATURE_SIGHTING_REST_SEARCH = 'sighting_rest',
        FEATURE_FAST_CACHING = 'fast_caching',
        FEATURE_COLLECTION_SYNC = 'collection_sync',
        FEATURE_ANALYST_GRAPH = 'analyst_graph',
        FEATURE_ANALYST_DATA_BATCH = 'analyst_data_batch_push',
        FEATURE_VALUE_TARGETS = 'value_targets',
        FEATURE_STANDALONE_OBJECTS = 'standalone_objects',
        FEATURE_SIGNATURE_V2 = 'signature_v2';

    /** @var array */
    private $server;

    /** @var array */
    private $request;

    /** @var HttpSocketExtended */
    private $socket;

    /** @var CryptographicKey */
    private $cryptographicKey;

    /** @var array|null */
    private $info;
    /** @var array|null */
    private $userInfo;

    /**
     * @param array $server
     * @param array $request
     * @throws InvalidArgumentException
     * @throws Exception
     */
    public function __construct(array $server, array $request)
    {
        if (!isset($server['Server'])) {
            throw new InvalidArgumentException("Invalid server provided.");
        }

        $this->server = $server;
        $this->request = $request;

        $syncTool = new SyncTool();
        $this->socket = $syncTool->setupHttpSocket($server);
    }

    /**
     * Check if event exists on remote server by event UUID.
     * @param array $event
     * @return bool
     * @throws Exception
     */
    public function eventExists(array $event)
    {
        $url = $this->server['Server']['url'] . '/events/view/' . $event['Event']['uuid'];
        $start = microtime(true);
        $exists = $this->socket->head($url, [], $this->request);
        $this->requestLog($start, 'HEAD', $url, $exists);
        if ($exists->code == '404') {
            return false;
        }
        if ($exists->code == '200') {
            return true;
        }
        throw new HttpSocketHttpException($exists, $url);
    }

    /**
     * @param array $params
     * @param string|null $etag
     * @return HttpSocketResponseExtended
     * @throws HttpSocketHttpException
     * @throws HttpSocketJsonException
     */
    public function eventIndex($params = [], $etag = null)
    {
        return $this->post('/events/index', $params, null, $etag);
    }

    /**
     * @param int|string $eventId Event ID or UUID
     * @param array $params
     * @return HttpSocketResponseExtended
     * @throws HttpSocketHttpException
     */
    public function fetchEvent($eventId, array $params = [])
    {
        $url = "/events/view/$eventId";
        $url .= $this->createParams($params);
        return $this->get($url);
    }

    /**
     * @param array $events
     * @return HttpSocketResponseExtended
     * @throws HttpSocketHttpException
     * @throws HttpSocketJsonException
     */
    public function filterEventIdsForPush(array $events)
    {
        return $this->post('/events/filterEventIdsForPush', $events);
    }

    /**
     * @param array $event
     * @return HttpSocketResponseExtended
     * @throws HttpSocketHttpException
     * @throws HttpSocketJsonException
     */
    public function pushEvent(array $event)
    {
        try {
            // Check if event exists on remote server to use proper endpoint
            $exists = $this->eventExists($event);
        } catch (Exception $e) {
            // In case of failure consider that event doesn't exists
            $exists = false;
        }

        try {
            return $exists ? $this->updateEvent($event) : $this->createEvent($event);
        } catch (HttpSocketHttpException $e) {
            if ($e->getCode() === 404) {
                // Maybe the check if event exists was not correct, try to create a new event
                if ($exists) {
                    return $this->createEvent($event);

                // There is bug in MISP API, that returns response code 404 with Location if event already exists
                } else if ($e->getResponse()->getHeader('Location')) {
                    $urlPath = $e->getResponse()->getHeader('Location');
                    $pieces = explode('/', $urlPath);
                    $lastPart = end($pieces);
                    return $this->updateEvent($event, $lastPart);
                }
            }
            throw $e;
        }
    }

    /**
     * @param array $event
     * @return HttpSocketResponseExtended
     * @throws HttpSocketHttpException
     * @throws HttpSocketJsonException
     */
    public function createEvent(array $event)
    {
        $this->debug("Pushing new event #{$event['Event']['id']} to remote server");
        $logMessage = "Pushing Event #{$event['Event']['id']} to Server #{$this->serverId()}";
        return $this->post("/events/add/metadata:1", $event, $logMessage);
    }

    /**
     * @param array $event
     * @param int|string|null $eventId Event ID or UUID that should be updated. If not provided, UUID from $event will be used
     * @return HttpSocketResponseExtended
     * @throws HttpSocketHttpException
     * @throws HttpSocketJsonException
     */
    public function updateEvent(array $event, $eventId = null)
    {
        if ($eventId === null) {
            $eventId = $event['Event']['uuid'];
        }
        $this->debug("Pushing updated event #{$event['Event']['id']} to remote server");
        $logMessage = "Pushing Event #{$event['Event']['id']} to Server #{$this->serverId()}";
        return $this->post("/events/edit/$eventId/metadata:1", $event, $logMessage);
    }

    /**
     * @param array $rules
     * @return HttpSocketResponseExtended
     * @throws HttpSocketHttpException
     * @throws HttpSocketJsonException
     */
    public function attributeSearch(array $rules)
    {
        return $this->post('/attributes/restSearch.json', $rules);
    }

    /**
     * @param array $rules
     * @return HttpSocketResponseExtended
     * @throws HttpSocketHttpException
     * @throws HttpSocketJsonException
     */
    public function galaxyClusterSearch(array $rules)
    {
        return $this->post('/galaxy_clusters/restSearch', $rules);
    }

    /**
     * @param int|string $galaxyClusterId Galaxy Cluster ID or UUID
     * @return HttpSocketResponseExtended
     * @throws HttpSocketHttpException
     */
    public function fetchGalaxyCluster($galaxyClusterId)
    {
        return $this->get('/galaxy_clusters/view/' . $galaxyClusterId);
    }

    /**
     * @param array $cluster
     * @return HttpSocketResponseExtended
     * @throws HttpSocketHttpException
     * @throws HttpSocketJsonException
     */
    public function pushGalaxyCluster(array $cluster)
    {
        $logMessage = "Pushing Galaxy Cluster #{$cluster['GalaxyCluster']['uuid']} to Server #{$this->serverId()}";
        return $this->post('/galaxies/pushCluster', [$cluster], $logMessage);
    }

    /**
     * @param array $candidates
     * @return HttpSocketResponseExtended
     * @throws HttpSocketHttpException
     * @throws HttpSocketJsonException
     */
    public function filterAnalystDataForPush(array $candidates)
    {
        if (!$this->isSupported(self::PERM_ANALYST_DATA)) {
            throw new RuntimeException("Remote server do not support analyst data");
        }

        return $this->post('/analyst_data/filterAnalystDataForPush', $candidates);
    }

    /**
     * @param array $rules
     * @return HttpSocketResponseExtended
     * @throws HttpSocketHttpException
     * @throws HttpSocketJsonException
     */
    public function fetchIndexMinimal(array $rules)
    {
        if (!$this->isSupported(self::PERM_ANALYST_DATA)) {
            throw new RuntimeException("Remote server do not support analyst data");
        }

        return $this->post('/analyst_data/indexMinimal', $rules);
    }

    /**
     * @param string $type
     * @param array $uuids
     * @return HttpSocketResponseExtended
     * @throws HttpSocketJsonException
     * @throws HttpSocketHttpException
     */
    public function fetchAnalystData($type, array $uuids)
    {
        if (!$this->isSupported(self::PERM_ANALYST_DATA)) {
            throw new RuntimeException("Remote server do not support analyst data");
        }

        // Send the UUID list in the POST body rather than the URL. As a GET
        // every UUID rode in the request line as a named parameter, so a large
        // batch overran the web server limit and the pull failed with 414. The
        // analyst_data/index action already harvests its filters (uuid among
        // them) from a POST body, the same shape fetchIndexMinimal() uses.
        return $this->post('/analyst_data/index/' . $type, ['uuid' => $uuids]);
    }

    /**
     * @param string $type
     * @param array $analystData
     * @return HttpSocketResponseExtended
     * @throws HttpSocketHttpException
     * @throws HttpSocketJsonException
     */
    public function pushAnalystData($type, array $analystData)
    {
        $logMessage = "Pushing Analyst Data #{$analystData[$type]['uuid']} to Server #{$this->serverId()}";
        return $this->post('/analyst_data/pushAnalystData', $analystData, $logMessage);
    }

    /**
     * @param array $records A list of {Type: record}
     * @return HttpSocketResponseExtended
     * @throws HttpSocketHttpException
     * @throws HttpSocketJsonException
     */
    public function pushAnalystDataBatch(array $records)
    {
        $logMessage = "Pushing a batch of " . count($records) . " Analyst Data to Server #{$this->serverId()}";
        return $this->post('/analyst_data/pushAnalystDataBatch', array_values($records), $logMessage);
    }

    /**
     * @param array $rules
     * @return HttpSocketResponseExtended
     * @throws HttpSocketHttpException
     * @throws HttpSocketJsonException
     * @throws InvalidArgumentException
     */
    public function collectionIndexMinimal(array $rules)
    {
        if (!$this->isSupported(self::FEATURE_COLLECTION_SYNC)) {
            throw new RuntimeException("Remote server does not support collection synchronisation");
        }

        return $this->post('/collections/indexMinimal', $rules);
    }

    /**
     * @param array $uuids
     * @return HttpSocketResponseExtended
     * @throws HttpSocketJsonException
     * @throws HttpSocketHttpException
     * @throws InvalidArgumentException
     */
    public function fetchCollections(array $uuids)
    {
        if (!$this->isSupported(self::FEATURE_COLLECTION_SYNC)) {
            throw new RuntimeException("Remote server does not support collection synchronisation");
        }

        $params = [
            'uuid' => $uuids,
        ];

        $url = '/collections/index';
        $url .= $this->createParams($params);
        $url .= '.json';
        return $this->get($url);
    }

    /**
     * Push dedup: send the local push candidates ({uuid: modified}) to the remote, which
     * replies with the subset of UUIDs it actually wants (missing locally or strictly older
     * there). Mirrors filterAnalystDataForPush (no type dimension).
     *
     * @param array $candidates uuid => modified map of collections eligible for push.
     * @return HttpSocketResponseExtended The UUIDs the remote wants (a flat list).
     * @throws HttpSocketHttpException
     * @throws HttpSocketJsonException
     * @throws InvalidArgumentException
     */
    public function filterCollectionsForPush(array $candidates)
    {
        if (!$this->isSupported(self::FEATURE_COLLECTION_SYNC)) {
            throw new RuntimeException("Remote server does not support collection synchronisation");
        }

        return $this->post('/collections/filterCollectionsForPush', $candidates);
    }

    /**
     * Upload a single collection (with its Orgc / SharingGroup / CollectionElement corpus) to
     * the remote's push-receive endpoint, which feeds it to the shared Collection::captureCollection
     * sink. Mirrors pushAnalystData — the caller (Collection::push) loops per collection.
     *
     * @param array $collection A collection payload nested under the 'Collection' key.
     * @return HttpSocketResponseExtended
     * @throws HttpSocketHttpException
     * @throws HttpSocketJsonException
     * @throws InvalidArgumentException
     */
    public function pushCollection(array $collection)
    {
        if (!$this->isSupported(self::FEATURE_COLLECTION_SYNC)) {
            throw new RuntimeException("Remote server does not support collection synchronisation");
        }

        $logMessage = "Pushing Collection #{$collection['Collection']['uuid']} to Server #{$this->serverId()}";
        return $this->post('/collections/captureCollection', $collection, $logMessage);
    }

    /**
     * @param array $params
     * @return HttpSocketResponseExtended
     * @throws HttpSocketHttpException
     */
    public function fetchProposals(array $params = [])
    {
        $url = '/shadow_attributes/index';
        $url .= $this->createParams($params);
        $url .= '.json';
        return $this->get($url);
    }

    /**
     * @param array $eventUuids
     * @param array $blockedOrgs Blocked organisation UUIDs
     * @return array
     * @throws HttpSocketHttpException
     * @throws HttpSocketJsonException
     * @throws JsonException
     */
    public function fetchSightingsForEvents(array $eventUuids, array $blockedOrgs = [])
    {
        $postParams = [
            'returnFormat' => 'json',
            'last' => 0, // fetch all
            'includeUuid' => true,
            'uuid' => $eventUuids,
        ];
        if (!empty($blockedOrgs)) {
            $postParams['org_id'] = array_map(function ($uuid) {
                return "!$uuid";
            }, $blockedOrgs);
        }
        return $this->post('/sightings/restSearch/event', $postParams)->json()['response'];
    }

    /**
     * @param array $event
     * @param array $sightingUuids
     * @return array Sighting UUIDs that exists on remote side
     * @throws HttpSocketJsonException
     * @throws HttpSocketHttpException
     */
    public function filterSightingUuidsForPush(array $event, array $sightingUuids)
    {
        if (!$this->isSupported(self::FEATURE_FILTER_SIGHTINGS)) {
            return [];
        }

        $response = $this->post('/sightings/filterSightingUuidsForPush/' . $event['Event']['uuid'], $sightingUuids);
        return $response->json();
    }

    /**
     * @param array $sightings
     * @param string $eventUuid
     * @throws HttpSocketHttpException
     * @throws HttpSocketJsonException
     */
    public function uploadSightings(array $sightings, $eventUuid)
    {
        foreach ($sightings as &$sighting) {
            if (!isset($sighting['org_id'])) {
                $sighting['org_id'] = '0';
            }
        }

        $logMessage = "Pushing Sightings for Event #{$eventUuid} to Server #{$this->serverId()}";
        $this->post('/sightings/bulkSaveSightings/' . $eventUuid, $sightings, $logMessage);
    }

    /**
     * @return HttpSocketResponseExtended
     * @throws HttpSocketHttpException
     */
    public function getAvailableSyncFilteringRules()
    {
        return $this->get('/servers/getAvailableSyncFilteringRules');
    }

    /**
     * The remote's index picker search (MISP 3.0+).
     *
     * @param string $controller galaxy_clusters, sharing_groups, tags or organisations
     * @param array $query
     * @return HttpSocketResponseExtended
     * @throws HttpSocketHttpException
     */
    public function pickerSearch($controller, array $query)
    {
        return $this->get('/' . $controller . '/pickerSearch?' . http_build_query($query));
    }

    /**
     * @return HttpSocketResponseExtended
     * @throws HttpSocketHttpException
     */
    public function sharingGroupIndex()
    {
        return $this->get('/sharing_groups/index');
    }

    /**
     * @return array
     * @throws HttpSocketJsonException
     * @throws HttpSocketHttpException
     * @throws Exception
     */
    public function info()
    {
        if ($this->info) {
            return $this->info;
        }

        $response = $this->get('/servers/getVersion');
        $info = $response->json();
        if (!isset($info['version'])) {
            throw new Exception("Invalid response when fetching server version: `version` field missing.");
        }
        $this->info = $info;
        return $info;
    }

    /**
     * @return HttpSocketResponseExtended
     * @throws HttpSocketHttpException
     */
    public function userInfo()
    {
        return $this->get('/users/view/me.json');
    }

    /**
     * @return HttpSocketResponseExtended
     * @throws HttpSocketHttpException
     */
    public function cachedUserInfo()
    {
        if ($this->userInfo) {
            return $this->userInfo;
        }

        $response = $this->userInfo();
        $userInfo = $response->json();
        $this->userInfo = $userInfo;
        return $userInfo;
    }

    /**
     * @return HttpSocketResponseExtended
     * @throws HttpSocketHttpException
     * @throws HttpSocketJsonException
     */
    public function resetAuthKey()
    {
        return $this->post('/users/resetauthkey/me', []);
    }

    /**
     * @param string $testString
     * @return HttpSocketResponseExtended
     * @throws Exception
     */
    public function postTest($testString)
    {
        return $this->post('/servers/postTest', ['testString' => $testString]);
    }

    /**
     * @return array
     */
    public function server()
    {
        return $this->server;
    }

    /**
     * @return int
     */
    public function serverId()
    {
        return $this->server['Server']['id'];
    }

    /**
     * @return string
     */
    public function serverName()
    {
        return $this->server['Server']['name'];
    }

    /**
     * @return array
     */
    public function pullRules()
    {
        return $this->decodeRule('pull_rules');
    }

    /**
     * @return array
     */
    public function pushRules()
    {
        return $this->decodeRule('push_rules');
    }

    public function getFastCache($lastId)
    {
        $url = sprintf(
            '%s/attributes/getInstanceCache/%s',
            $this->server['Server']['url'],
            $lastId ? intval($lastId) : 0
        );

        $start = microtime(true);
        $response = $this->socket->get($url, [], $this->request);
        $this->requestLog($start, 'GET', $url, $response);

        if (!$response->isOk()) {
            throw new HttpSocketHttpException($response, $url);
        }
        return $response;
    }

    /**
     * 2.5 and 3.x sync with each other across the major version.
     *
     * @param string $localVersion
     * @param string $remoteVersion
     * @return bool
     */
    public static function isCrossMajorCompatible($localVersion, $remoteVersion)
    {
        $local = array_map('intval', explode('.', $localVersion));
        $remote = array_map('intval', explode('.', $remoteVersion));
        $is25 = function (array $version) {
            return $version[0] === 2 && isset($version[1]) && $version[1] === 5;
        };
        return ($is25($local) && $remote[0] === 3) || ($local[0] === 3 && $is25($remote));
    }

    /**
     * @return bool Whether the remote is a MISP older than 3.0; false when its version cannot be read
     */
    private function remoteBelow30()
    {
        try {
            return version_compare($this->info()['version'], '3.0.0', '<');
        } catch (Exception $e) {
            return false;
        }
    }

    /**
     * @param string $flag
     * @return bool
     * @throws HttpSocketJsonException
     * @throws HttpSocketHttpException
     * @throws InvalidArgumentException
     */
    public function isSupported($flag)
    {
        $info = $this->info();
        switch ($flag) {
            case self::FEATURE_BR:
                return isset($info['request_encoding']) && in_array('br', $info['request_encoding'], true);
            case self::FEATURE_GZIP:
                return isset($info['request_encoding']) && in_array('gzip', $info['request_encoding'], true);
            case self::FEATURE_FILTER_SIGHTINGS:
                return isset($info['filter_sightings']) && $info['filter_sightings'];
            case self::FEATURE_ORG_RULE:
                return version_compare($info['version'], '2.4.124', '>=');
            case self::FEATURE_PROPOSALS:
                return version_compare($info['version'], '2.4.111', '>=');
            case self::FEATURE_POST_TEST:
                return version_compare($info['version'], '2.4.69', '>=');
            case self::FEATURE_PROTECTED_EVENT:
                return version_compare($info['version'], '2.4.156', '>=');
            case self::FEATURE_EDIT_OF_GALAXY_CLUSTER:
                return isset($info['perm_galaxy_editor']);
            case self::PERM_SYNC:
                return isset($info['perm_sync']) && $info['perm_sync'];
            case self::PERM_GALAXY_EDITOR:
                return isset($info['perm_galaxy_editor']) && $info['perm_galaxy_editor'];
            case self::PERM_ANALYST_DATA:
                return isset($info['perm_analyst_data']) && $info['perm_analyst_data'];
            case self::FEATURE_SIGHTING_REST_SEARCH:
                return version_compare($info['version'], '2.4.165', '>=');
            case self::FEATURE_FAST_CACHING:
                $version = explode('.', $info['version']);
                return $version[0] > 2 || ($version[0] == 2 && $version[1] == 5 && $version[2] >= 33);
            case self::FEATURE_COLLECTION_SYNC:
                return isset($info['collection_sync']) && $info['collection_sync'];
            case self::FEATURE_ANALYST_GRAPH:
                return isset($info['analyst_graph']) && $info['analyst_graph'];
            case self::FEATURE_ANALYST_DATA_BATCH:
                return isset($info['analyst_data_batch_push']) && $info['analyst_data_batch_push'];
            case self::FEATURE_VALUE_TARGETS:
                return version_compare($info['version'], '3.0.0', '>=');
            case self::FEATURE_STANDALONE_OBJECTS:
                return isset($info['standalone_objects']) && $info['standalone_objects'];
            case self::FEATURE_SIGNATURE_V2:
                return !empty($info['signature_v2']);
            default:
                throw new InvalidArgumentException("Invalid flag `$flag` provided");
        }
    }

    /**
     * @return array|null
     */
    public function connectionMetaData()
    {
        return $this->socket->getMetaData();
    }

    /**
     * @param string $message
     * @return void
     */
    public function debug($message)
    {
        $memoryUsage = round(memory_get_usage() / 1024 / 1024, 2);
        $memoryUsageReal = round(memory_get_usage(true) / 1024 / 1024, 2);
        CakeLog::debug("[Server sync #{$this->serverId()}]: $message. Memory usage: $memoryUsage MB (real $memoryUsageReal MB)");
    }

    /**
     * @params string $url Relative URL
     * @return HttpSocketResponseExtended
     * @throws HttpSocketHttpException
     */
    private function get($url)
    {
        $url = $this->server['Server']['url'] . $url;
        $start = microtime(true);
        $response = $this->socket->get($url, [], $this->request);
        $this->requestLog($start, 'GET', $url, $response);
        if (!$response->isOk()) {
            throw new HttpSocketHttpException($response, $url);
        }
        return $response;
    }

    /**
     * @param string $url Relative URL
     * @param mixed $data
     * @param string|null $logMessage
     * @param string|null $etag
     * @return HttpSocketResponseExtended
     * @throws HttpSocketHttpException
     * @throws HttpSocketJsonException
     * @throws JsonException
     */
    private function post($url, $data, $logMessage = null, $etag = null)
    {
        $protectedMode = !empty($data['Event']['protected']);
        if ($protectedMode) {
            // Signed along: a receiver that knows it then refuses this body
            // without its exact-byte signature
            $data['Event']['signature_version'] = 2;
        }
        $data = JsonTool::encode($data);
        if ($this->remoteBelow30()) {
            $data = SyncTool::withoutFourByteChars($data);
        }

        if ($logMessage && !empty(Configure::read('Security.sync_audit'))) {
            $pushLogEntry = sprintf(
                "==============================================================\n\n[%s] %s:\n\n%s\n\n",
                date("Y-m-d H:i:s"),
                $logMessage,
                $data
            );
            file_put_contents(APP . 'files/scripts/tmp/debug_server_' . $this->serverId() . '.log', $pushLogEntry, FILE_APPEND | LOCK_EX);
        }

        $request = $this->request;

        if ($protectedMode) {
            $request['header'] = array_merge($request['header'], $this->signEvent($data));
        }

        if ($etag) {
            // Remove compression marks that adds Apache for compressed content
            // This can be removed in future as this is already checked by MISP itself since 2024-03
            $etagWithoutQuotes = trim($etag, '"');
            $dashPos = strrpos($etagWithoutQuotes, '-');
            if ($dashPos && in_array(substr($etagWithoutQuotes, $dashPos + 1), ['br', 'gzip'], true)) {
                $etag = '"' . substr($etagWithoutQuotes, 0, $dashPos) . '"';
            }
            $request['header']['If-None-Match'] = $etag;
        }

        if (strlen($data) > 1024) { // do not compress small body
            if ($this->isSupported(self::FEATURE_BR) && function_exists('brotli_compress')) {
                $request['header']['Content-Encoding'] = 'br';
                $data = brotli_compress($data, 1, BROTLI_TEXT);
            } else if ($this->isSupported(self::FEATURE_GZIP) && function_exists('gzencode')) {
                $request['header']['Content-Encoding'] = 'gzip';
                $data = gzencode($data, 1);
            }
        }
        $url = $this->server['Server']['url'] . $url;
        $start = microtime(true);
        $response = $this->socket->post($url, $data, $request);
        $this->requestLog($start, 'POST', $url, $response);
        if ($etag && $response->isNotModified()) {
            return $response; // if etag was provided and response code is 304, it is valid response
        }
        if (!$response->isOk()) {
            throw new HttpSocketHttpException($response, $url);
        }
        return $response;
    }

    /**
     * @param string $data Data to sign
     * @return array Signature headers the remote verifies, base64 encoded
     * @throws Exception
     */
    private function signEvent($data)
    {
        if (!$this->isSupported(self::FEATURE_PROTECTED_EVENT)) {
            throw new Exception(__('Remote instance is not protected event aware yet (< 2.4.156), aborting.'));
        }

        if (!$this->cryptographicKey) {
            $this->cryptographicKey = ClassRegistry::init('CryptographicKey');
        }
        $headers = $this->cryptographicKey->signatureHeaders(
            $data,
            $this->isSupported(self::FEATURE_SIGNATURE_V2)
        );
        if (empty($headers)) {
            throw new Exception(__("Invalid signing key. This should never happen."));
        }
        return $headers;
    }

    /**
     * @param string $key
     * @return array
     */
    private function decodeRule($key)
    {
        $rules = $this->server['Server'][$key];
        return json_decode($rules, true);
    }

    /**
     * @param array $params
     * @return string
     */
    private function createParams(array $params)
    {
        $url = '';
        foreach ($params as $key => $value) {
            if (is_array($value)) {
                foreach ($value as $v) {
                    $url .= "/{$key}[]:$v";
                }
            } else {
                $url .= "/$key:$value";
            }
        }
        return $url;
    }

    /**
     * @param float $start Microtime when request was send
     * @param string $method HTTP method
     * @param string $url
     * @param HttpSocketResponse $response
     */
    private function requestLog($start, $method, $url, HttpSocketResponse $response)
    {
        $duration = round(microtime(true) - $start, 3);
        $responseSize = strlen($response->body);
        $ce = $response->getHeader('Content-Encoding');
        $logEntry = '[' . date('Y-m-d H:i:s', intval($start)) . "] \"$method $url\" {$response->code} $responseSize $duration $ce\n";
        file_put_contents(APP . 'tmp/logs/server-sync.log', $logEntry, FILE_APPEND | LOCK_EX);
    }
}
